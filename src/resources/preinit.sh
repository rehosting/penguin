#!/igloo/boot/sh
# When analysis scoping is enabled, gen_image.py injects a line right after the
# shebang that re-executes this script with IGLOO_NO_SHELL_COV=1 in its
# environment (see gen_image.scope_preinit_script). It marks this process (and
# everything it spawns) as Penguin infrastructure so the busybox shell-coverage
# instrumentation stays silent; the marker is inherited across fork/exec through
# init.sh and the source.d helpers, and init.sh clears it at the handoff into the
# firmware init so only the firmware is covered. A plain `export` would not do:
# busybox reads the marker with getenv(), and ash's export does not change the
# exporting shell's own environment. With core.analysis_scope: none the line is
# omitted and all shells report.
# Everything below talks to the host through igloo.ko. If it did not load
# (most often a kernel/driver mismatch: "invalid module format"), every later
# step fails with errors that point elsewhere, so stop here and say why.
if ! /igloo/boot/busybox insmod /igloo/boot/igloo.ko; then
    echo "[IGLOO INIT] FATAL: igloo.ko failed to load (kernel/driver mismatch?). Last kernel messages:" >&2
    /igloo/boot/busybox dmesg 2>/dev/null | /igloo/boot/busybox tail -n 8 >&2
    exit 1
fi
# Penguin's internal env (ROOT_SHELL, igloo_init, IGLOO_*, ...) now arrives over
# the portal instead of the kernel cmdline (which MIPS caps at 256 bytes).
# Source it here so it lands in PID1's environment and propagates to
# /igloo/init and the whole guest process tree, exactly as cmdline env did.
/igloo/boot/hyp_file_op get igloo_env.sh /igloo/boot/igloo_env.sh
if [ -s /igloo/boot/igloo_env.sh ]; then
    . /igloo/boot/igloo_env.sh
fi
/igloo/boot/hyp_file_op get gen_live_image.sh /igloo/boot/gen_live_image.sh
if ! /igloo/boot/busybox sh /igloo/boot/gen_live_image.sh; then
    echo "[IGLOO INIT] ERROR: gen_live_image.sh failed. See /igloo/shared/host_files/live_image_guest.log for details." >&2
    exit 1
fi
exec /igloo/init