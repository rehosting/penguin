# Mix a fixed seed into the guest's input pool. This MIXES but never CREDITS:
# a plain write to /dev/random or /dev/urandom does not raise the entropy
# count, so it does nothing for a process blocked in getrandom() or a
# /dev/random read waiting for the CRNG to seed (that needs the RNDADDENTROPY
# ioctl, which busybox has no applet for). The hang is handled in the guest
# kernel by the igloo_settings plugin's random.mode setting instead (on by
# default as "unblock"). Kept as a harmless legacy step; the seed is a fixed
# file, so it adds no unpredictability either.
if [ -e /igloo/utils/random_seed ]; then
  /igloo/utils/busybox cat /igloo/utils/random_seed > /dev/random
  /igloo/utils/busybox cat /igloo/utils/random_seed > /dev/urandom
fi
