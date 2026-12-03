# Mount sysfs, procfs, and devfs in /igloo/pfs/real
# for f in sys proc dev; do
#   /igloo/utils/busybox mkdir -p /igloo/pfs/real/$f
# done
/igloo/utils/busybox mkdir -p /sys /dev/ /proc
/igloo/utils/busybox mount -t sysfs sysfs /sys
/igloo/utils/busybox mount -t proc proc /proc
/igloo/utils/busybox mount -t devtmpfs devtmpfs /dev

# These are filesystem conveniences, not synthetic devfs devices.
/igloo/utils/busybox mkdir -p /dev/pts /dev/shm
/igloo/utils/busybox chmod 1777 /dev/shm
if [ ! -e /dev/fd ]; then
  /igloo/utils/busybox ln -s /proc/self/fd /dev/fd
fi
