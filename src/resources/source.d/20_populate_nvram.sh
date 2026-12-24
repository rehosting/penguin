for p in /run /tmp /igloo/libnvram_tmpfs; do
  if [ ! -d $p ]; then
    # If directory doesn't exist, create it
    /igloo/utils/busybox mkdir $p
  fi
  if [ ! -n "$(/igloo/utils/busybox ls -A "$p" 2>/dev/null)" ]; then
    # If directory isn't empty, mount it as tmpfs - otherwise don't mount to ensure we don't shadow files
    /igloo/utils/busybox mount -t tmpfs tmpfs $p
  fi
done

if ! /igloo/utils/busybox mountpoint -q /dev/pts 2>/dev/null; then
  /igloo/utils/busybox mkdir -p /dev/pts
  /igloo/utils/busybox mount -t devpts devpts /dev/pts
fi

# Populate tmpfs with hardcoded libnvram values
if [ -n "$(/igloo/utils/busybox ls -A /igloo/libnvram 2>/dev/null)" ]; then
  # The directory itself, not `*`: keys can start with a dot or have a slash
  # (pci/1/1/macaddr), and the list of all keys can be too long for a command.
  /igloo/utils/busybox cp -r /igloo/libnvram/. /igloo/libnvram_tmpfs/ || true
fi
