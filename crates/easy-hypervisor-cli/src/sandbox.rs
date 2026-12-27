#[cfg(target_os = "linux")]
mod imp {
    //! Opt-in worker sandbox for the `run` VM process (`[sandbox] strict = true`).
    //!
    //! Applied in the single-threaded startup phase before any vCPU / device / worker thread exists, so
    //! every thread inherits the restrictions. Layers:
    //!   1. `PR_SET_NO_NEW_PRIVS` (required for unprivileged Landlock/seccomp and prevents setuid).
    //!   2. Landlock filesystem boundary (Linux 5.13+): only the paths a VM legitimately needs are
    //!      readable; only the work dir / serial log / disk files / explicitly configured directories are
    //!      writable. Anything else (e.g. `/etc/shadow`, `/root/.ssh`) is denied by the kernel with EACCES.
    //!   3. The existing seccomp denylist (host-tampering syscalls -> EPERM).
    //!
    //! Namespaces (mount/net/user) are NOT attempted here: they need CAP_SYS_ADMIN (unavailable in the
    //! container/pod deployment) and `unshare` would fail; the Landlock + seccomp + no_new_privs boundary
    //! works unprivileged. A host that wants namespace isolation can still wrap `ehyp run` in
    //! `unshare -m -n`.
    //!
    //! Failure policy: with `strict = true`, a failure to install the sandbox aborts the VM (no silent
    //! downgrade) — the caller exits with a clear error.

    use easy_hypervisor_config::MachineConfig;

    // Landlock syscalls (x86_64 and aarch64 share these numbers).
    const SYS_LANDLOCK_CREATE_RULESET: libc::c_long = 444;
    const SYS_LANDLOCK_ADD_RULE: libc::c_long = 445;
    const SYS_LANDLOCK_RESTRICT_SELF: libc::c_long = 446;
    const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1;
    const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;

    // Filesystem access rights (Landlock ABI).
    const FS_EXECUTE: u64 = 1 << 0;
    const FS_WRITE_FILE: u64 = 1 << 1;
    const FS_READ_FILE: u64 = 1 << 2;
    const FS_READ_DIR: u64 = 1 << 3;
    const FS_REMOVE_DIR: u64 = 1 << 4;
    const FS_REMOVE_FILE: u64 = 1 << 5;
    const FS_MAKE_CHAR: u64 = 1 << 6;
    const FS_MAKE_DIR: u64 = 1 << 7;
    const FS_MAKE_REG: u64 = 1 << 8;
    const FS_MAKE_SOCK: u64 = 1 << 9;
    const FS_MAKE_FIFO: u64 = 1 << 10;
    const FS_MAKE_BLOCK: u64 = 1 << 11;
    const FS_MAKE_SYM: u64 = 1 << 12;
    const FS_REFER: u64 = 1 << 13;
    const FS_TRUNCATE: u64 = 1 << 14;

    const FS_RO_DIR: u64 = FS_EXECUTE | FS_READ_FILE | FS_READ_DIR;
    const FS_RO_FILE: u64 = FS_EXECUTE | FS_READ_FILE;
    const FS_RW_DIR: u64 = FS_EXECUTE
        | FS_READ_FILE
        | FS_READ_DIR
        | FS_WRITE_FILE
        | FS_REMOVE_DIR
        | FS_REMOVE_FILE
        | FS_MAKE_DIR
        | FS_MAKE_REG
        | FS_MAKE_SOCK
        | FS_MAKE_FIFO
        | FS_MAKE_SYM
        | FS_REFER
        | FS_TRUNCATE;
    const FS_RW_FILE: u64 = FS_EXECUTE | FS_READ_FILE | FS_WRITE_FILE | FS_TRUNCATE;

    #[repr(C)]
    struct RulesetAttr {
        handled_access_fs: u64,
    }

    #[repr(C, packed)]
    struct PathBeneathAttr {
        allowed_access: u64,
        parent_fd: i32,
    }

    /// Landlock ABI version supported by the running kernel (0 = unavailable).
    pub(crate) fn landlock_abi() -> u32 {
        // SAFETY: landlock_create_ruleset(NULL, 0, VERSION) is the documented ABI query; returns the
        // ABI version or -1 with errno ENOSYS/EOPNOTSUPP.
        let r = unsafe {
            libc::syscall(
                SYS_LANDLOCK_CREATE_RULESET,
                std::ptr::null::<RulesetAttr>(),
                0usize,
                LANDLOCK_CREATE_RULESET_VERSION,
            )
        };
        if r < 0 {
            0
        } else {
            r as u32
        }
    }

    fn open_path(path: &str, writable: bool) -> Option<(i32, bool)> {
        let meta = std::fs::metadata(path).ok()?;
        let is_dir = meta.is_dir();
        let flags = if writable {
            libc::O_PATH | libc::O_CLOEXEC
        } else {
            libc::O_PATH | libc::O_CLOEXEC
        };
        let c = std::ffi::CString::new(path).ok()?;
        // SAFETY: c is a valid NUL-terminated path; open with O_PATH only inspects the inode.
        let fd = unsafe { libc::open(c.as_ptr(), flags) };
        if fd < 0 {
            None
        } else {
            Some((fd, is_dir))
        }
    }

    fn add_path_rule(ruleset_fd: i32, path: &str, writable: bool) -> bool {
        let Some((fd, is_dir)) = open_path(path, writable) else {
            return false;
        };
        let access = if is_dir {
            if writable {
                FS_RW_DIR
            } else {
                FS_RO_DIR
            }
        } else if writable {
            FS_RW_FILE
        } else {
            FS_RO_FILE
        };
        let attr = PathBeneathAttr {
            allowed_access: access,
            parent_fd: fd,
        };
        // SAFETY: attr is a valid path_beneath attribute referencing a live O_PATH fd; the kernel only
        // reads it during the syscall.
        let rc = unsafe {
            libc::syscall(
                SYS_LANDLOCK_ADD_RULE,
                ruleset_fd,
                LANDLOCK_RULE_PATH_BENEATH,
                &attr as *const PathBeneathAttr,
                0u32,
            )
        };
        // SAFETY: fd is owned by this function and no longer needed.
        unsafe { libc::close(fd) };
        rc == 0
    }

    /// Apply the sandbox. Returns Ok when `strict` is off (no-op) or all layers installed.
    pub(crate) fn apply(config: &MachineConfig) -> Result<(), String> {
        if !config.sandbox.strict {
            return Ok(());
        }
        // 1. no_new_privs (also required for unprivileged Landlock).
        // SAFETY: prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) is a simple process attribute set.
        let rc = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
        if rc != 0 {
            return Err(format!(
                "sandbox: PR_SET_NO_NEW_PRIVS failed: {}",
                std::io::Error::last_os_error()
            ));
        }

        // 2. Landlock filesystem boundary.
        let abi = landlock_abi();
        if abi == 0 {
            return Err("sandbox: Landlock is not available on this kernel".into());
        }
        let mut handled = FS_RO_DIR | FS_WRITE_FILE | FS_REMOVE_DIR | FS_REMOVE_FILE
            | FS_MAKE_CHAR | FS_MAKE_DIR | FS_MAKE_REG | FS_MAKE_SOCK | FS_MAKE_FIFO
            | FS_MAKE_BLOCK | FS_MAKE_SYM;
        if abi >= 2 {
            handled |= FS_REFER;
        }
        if abi >= 3 {
            handled |= FS_TRUNCATE;
        }
        let attr = RulesetAttr {
            handled_access_fs: handled,
        };
        // SAFETY: attr is a valid ruleset attribute for the queried ABI.
        let ruleset_fd = unsafe {
            libc::syscall(
                SYS_LANDLOCK_CREATE_RULESET,
                &attr as *const RulesetAttr,
                std::mem::size_of::<RulesetAttr>(),
                0u32,
            )
        };
        if ruleset_fd < 0 {
            return Err(format!(
                "sandbox: landlock_create_ruleset failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        let ruleset_fd = ruleset_fd as i32;

        // Read-only system paths needed to execute the VMM and talk to KVM.
        let base_ro: [&str; 20] = [
            "/usr/share",
            "/usr/lib",
            "/usr/lib64",
            "/lib",
            "/lib64",
            "/etc/ld.so.cache",
            "/etc/ld.so.preload",
            "/etc/localtime",
            "/etc/nsswitch.conf",
            "/etc/hosts",
            "/etc/resolv.conf",
            "/etc/ssl",
            "/etc/ca-certificates",
            "/proc",
            "/sys",
            "/dev/null",
            "/dev/zero",
            "/dev/full",
            "/dev/random",
            "/dev/urandom",
        ];
        let mut ro: Vec<String> = base_ro.iter().map(|s| s.to_string()).collect();
        ro.extend(config.sandbox.read_only.iter().cloned());

        // Writable paths: work dir, serial log, disks, cloud seed, shares. Device nodes the VMM opens
        // read-write (KVM, vhost, TUN) must allow FS_WRITE_FILE or O_RDWR is denied by Landlock.
        let mut rw: Vec<String> = vec![
            "/dev/kvm".to_string(),
            "/dev/vhost-net".to_string(),
            "/dev/vhost-vsock".to_string(),
            "/dev/vhost-scsi".to_string(),
            "/dev/vhost-ioeventfd".to_string(),
            "/dev/net/tun".to_string(),
            "/dev/urandom".to_string(),
        ];
        rw.push(config.work_dir.clone());
        if let Some(log) = &config.serial_log {
            rw.push(log.clone());
            if let Some(parent) = std::path::Path::new(log).parent() {
                rw.push(parent.to_string_lossy().into_owned());
            }
        }
        if let Some(d) = &config.disk {
            rw.push(d.clone());
        }
        for d in &config.disks {
            rw.push(d.path.clone());
        }
        for c in &config.cdroms {
            ro.push(c.clone());
        }
        if let Some(seed) = &config.cloud_seed {
            rw.push(seed.clone());
        }
        if let Some(sh) = &config.share {
            rw.push(sh.dir.clone());
        }
        if let Some(fw) = config.resolved_firmware() {
            ro.push(fw.code.clone());
            if !fw.vars.is_empty() {
                rw.push(fw.vars.clone());
            }
        }
        // Direct kernel boot (microvm): the kernel + initrd are read by the VMM process.
        if let Some(k) = &config.kernel {
            ro.push(k.clone());
        }
        if let Some(i) = &config.initrd {
            ro.push(i.clone());
        }
        rw.extend(config.sandbox.read_write.iter().cloned());

        for p in &ro {
            add_path_rule(ruleset_fd, p, false);
        }
        for p in &rw {
            add_path_rule(ruleset_fd, p, true);
        }
        // SAFETY: restrict_self takes the ruleset fd; no_new_privs is already set.
        let rc = unsafe { libc::syscall(SYS_LANDLOCK_RESTRICT_SELF, ruleset_fd, 0u32) };
        // SAFETY: close our ruleset fd after restricting.
        unsafe { libc::close(ruleset_fd) };
        if rc != 0 {
            return Err(format!(
                "sandbox: landlock_restrict_self failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        tracing::info!(abi, "sandbox: Landlock filesystem boundary installed");

        // 3. seccomp denylist (last, so Landlock setup syscalls were not filtered).
        match crate::seccomp::install_default_filter() {
            Ok(()) => tracing::info!("sandbox: seccomp denylist installed"),
            Err(e) => return Err(format!("sandbox: seccomp install failed: {e}")),
        }
        Ok(())
    }
}
#[cfg(target_os = "linux")]
pub(crate) use imp::apply;
#[cfg(all(target_os = "linux", test))]
pub(crate) use imp::landlock_abi;

#[cfg(not(target_os = "linux"))]
pub(crate) fn apply(_config: &easy_hypervisor_config::MachineConfig) -> Result<(), String> {
    Err("sandbox.strict requires Linux Landlock/seccomp; not available on Windows (set [sandbox] strict = false)".into())
}
#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::imp::*;
    use super::*;
    use easy_hypervisor_config::MachineConfig;

    #[test]
    fn abi_query_does_not_panic() {
        let _ = landlock_abi();
    }

    /// In a forked child, install the sandbox and confirm paths outside the allowlist are denied by
    /// the kernel (EACCES), while the configured work dir stays writable. Skipped when the kernel has
    /// no Landlock or no seccomp support.
    #[test]
    fn strict_sandbox_denies_unlisted_paths() {
        if landlock_abi() == 0 {
            return;
        }
        let wd = std::env::temp_dir().join(format!("ehyp-sandbox-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&wd);
        let toml = format!(
            "machine = \"microvm\"\nmemory_mib = 512\nvcpus = 1\nkernel = \"/boot/vmlinuz\"\nwork_dir = \"{}\"\n[sandbox]\nstrict = true\n",
            wd.display()
        );
        let cfg = MachineConfig::from_toml(&toml).expect("config");
        // SAFETY: fork in a single-threaded test; child only runs async-signal-safe-ish Rust and _exit.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork failed");
        if pid == 0 {
            let ok = apply(&cfg).is_ok();
            let denied = std::fs::read("/etc/passwd").is_err();
            let wd_ok = std::fs::write(wd.join("probe"), b"x").is_ok();
            // SAFETY: _exit avoids running atexit handlers in the forked child.
            unsafe { libc::_exit(if ok && denied && wd_ok { 0 } else { 1 }) };
        }
        let mut status = 0;
        // SAFETY: waitpid on our child pid.
        unsafe { libc::waitpid(pid, &mut status, 0) };
        let _ = std::fs::remove_dir_all(&wd);
        assert!(libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0, "sandbox child failed (status {status})");
    }
}
