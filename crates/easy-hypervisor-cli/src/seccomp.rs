#[cfg(target_os = "linux")]
mod imp {
    //! Optional seccomp syscall filter for the VM process (opt-in, default OFF).
    //!
    //! WHY a DENYLIST (not an allowlist): an allowlist (deny-by-default, permit only an enumerated set)
    //! is the strongest, but this VMM issues a very wide syscall surface (KVM ioctls, io_uring, epoll,
    //! futexes, threads, networking, file IO...) that cannot be exhaustively validated without a full
    //! strace of every guest/workload here. A wrong allowlist entry kills the process instantly. So the
    //! DEFAULT filter is a *denylist*: allow everything EXCEPT a small set of syscalls that a micro-VM
    //! VMM should never need and that are classic container-escape / privilege-escalation / host-tamper
    //! vectors (mount, module load, kexec, reboot, ptrace, bpf, userfaultfd, namespace re-entry, ...).
    //! Those return `EPERM` (mild) rather than killing the thread, so an accidental hit fails that one
    //! call instead of the whole VM.
    //!
    //! It is OPT-IN: enabled by `EASY_HYPERVISOR_SECCOMP=1` (or `--seccomp` on `serve`/`supervise`/`run`),
    //! installed once at startup BEFORE any worker threads are spawned (so it inherits to all threads).
    //! Default off keeps behaviour identical for the 7-OS regression and for debugging.

    use seccompiler::{
        BpfProgram, SeccompAction, SeccompFilter, SeccompRule,
    };
    use std::collections::BTreeMap;

    /// Syscalls the VMM never legitimately needs; blocked with EPERM. Deliberately conservative — only
    /// clearly host-tampering / escape / escalation primitives. (If a future feature needs one, remove it
    /// here; each is a one-line change.)
    fn denied_syscalls() -> Vec<libc::c_long> {
        [
            libc::SYS_mount,
            libc::SYS_umount2,
            libc::SYS_pivot_root,
            libc::SYS_chroot,
            libc::SYS_reboot,
            libc::SYS_kexec_load,
            libc::SYS_kexec_file_load,
            libc::SYS_init_module,
            libc::SYS_finit_module,
            libc::SYS_delete_module,
            libc::SYS_ptrace,
            libc::SYS_process_vm_readv,
            libc::SYS_process_vm_writev,
            libc::SYS_bpf,
            libc::SYS_userfaultfd,
            libc::SYS_perf_event_open,
            libc::SYS_setns,
            libc::SYS_unshare,
            libc::SYS_keyctl,
            libc::SYS_add_key,
            libc::SYS_request_key,
            libc::SYS_open_by_handle_at,
            libc::SYS_name_to_handle_at,
            libc::SYS_swapon,
            libc::SYS_swapoff,
            libc::SYS_acct,
            libc::SYS_quotactl,
            #[cfg(target_arch = "x86_64")]
            libc::SYS_mknod,
            libc::SYS_mknodat,
        ]
        .into_iter()
        .map(|n| n as libc::c_long)
        .collect()
    }

    /// Install the denylist seccomp filter on the calling thread. Call once at startup, before spawning
    /// worker threads, so all threads inherit it. Returns an error string on failure (caller logs it;
    /// a filter failure must NOT abort the VM).
    pub(crate) fn install_default_filter() -> Result<(), String> {
        // Map: syscall_nr -> rules. Empty rule vec = match unconditionally (deny the syscall).
        let mut filter_map: BTreeMap<i64, Vec<SeccompRule>> = BTreeMap::new();
        for nr in denied_syscalls() {
            filter_map.insert(nr as i64, vec![]);
        }
        // `mismatch_action = Allow` (only the listed syscalls are caught); for those caught, apply EPERM.
        let filter = SeccompFilter::new(
            filter_map,
            SeccompAction::Allow,        // default action for everything not listed
            SeccompAction::Errno(libc::EPERM as u32), // action for the listed (denied) syscalls
            // Target arch: the running arch.
            std::env::consts::ARCH
                .try_into()
                .map_err(|e| format!("seccomp arch: {e:?}"))?,
        )
        .map_err(|e| format!("seccomp filter build: {e}"))?;

        let prog: BpfProgram = filter
            .try_into()
            .map_err(|e| format!("seccomp compile: {e}"))?;

        // Apply to all threads of this process (covers already-spawned ones too).
        seccompiler::apply_filter_all_threads(&prog)
            .map_err(|e| format!("seccomp apply: {e}"))?;
        Ok(())
    }

    /// True when seccomp filtering was requested via env or an explicit flag.
    pub(crate) fn requested(flag: bool) -> bool {
        flag || std::env::var_os("EASY_HYPERVISOR_SECCOMP").is_some()
    }
}
#[cfg(target_os = "linux")]
pub(crate) use imp::{install_default_filter, requested};

#[cfg(not(target_os = "linux"))]
pub(crate) fn requested(flag: bool) -> bool {
    flag
}
#[cfg(not(target_os = "linux"))]
pub(crate) fn install_default_filter() -> Result<(), String> {
    Err("seccomp is Linux-only; not available on this host".into())
}
