#!/bin/bash
set -e
R=/tmp/initrd-root
rm -rf $R; mkdir -p $R/{bin,dev,proc,sys,tmp}
cp /usr/bin/busybox $R/bin/busybox
for l in sh mount poweroff echo cat sleep; do ln -sf busybox $R/bin/$l; done
mknod -m 600 $R/dev/console c 5 1 2>/dev/null || true
mknod -m 666 $R/dev/null c 1 3 2>/dev/null || true
mknod -m 620 $R/dev/kmsg c 1 11 2>/dev/null || true
cat > $R/init <<'INIT'
#!/bin/sh
mount -t proc none /proc 2>/dev/null
mount -t sysfs none /sys 2>/dev/null
# BENCHREADY via /dev/kmsg so it goes through printk -> captured on serial for every VMM.
echo "BENCHREADY" > /dev/kmsg
sleep 1
poweroff -f
INIT
chmod +x $R/init
cd $R && find . | cpio -o -H newc 2>/dev/null | gzip -9 > /opt/vmm/bench-initramfs.cpio.gz
ls -la /opt/vmm/bench-initramfs.cpio.gz
