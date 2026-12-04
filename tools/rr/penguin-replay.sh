#!/usr/bin/env bash
# Replay a penguin recording (tools/rr/penguin-record.sh) under TCG, on the host.
#
# usage: tools/rr/penguin-replay.sh RESULTS_DIR [extra QEMU args...]
#
# Uses $QEMU, else the dev build ~/qemu-dev-rr/build/qemu-system-aarch64 if
# there is one, else qemu-system-aarch64 from PATH; it must be built from
# qemu_builder branch rr_kvm, which has the replayer. The replay
# needs no kernel, disk or devices: it starts from the recording's RAM and
# registers, and every device access comes from the log. Only the machine
# (virt, GICv2), the RAM size and the execution state must match the
# recording's; the size and arch are read from core_config.yaml.
#
# It prints its progress every 30 s; RR_REPLAY_PROGRESS=<seconds> changes
# that (0: never).
set -eu
dir=$1; shift
log=$dir/rr.log
qemu=${QEMU:-$HOME/qemu-dev-rr/build/qemu-system-aarch64}
[ -n "${QEMU:-}" ] || [ -x "$qemu" ] || qemu=qemu-system-aarch64
[ -f "$log" ] || { echo "no $log" >&2; exit 1; }
read -r mem arch < <(python3 -c "import yaml,sys; c = yaml.safe_load(open(sys.argv[1]))['core']; print(c['mem'], c['arch'])" "$dir/core_config.yaml")
cpu=cortex-a57,pmu=off,idregs-file=$log.idregs
# A 32-bit kernel ran on KVM's AArch32 view of the CPU (-cpu host,aarch64=off)
case $arch in armel|arm|armle) cpu=$cpu,aarch64=off ;; esac
frq=$(sed -n 's/^# cntfrq=//p' "$log.idregs")
[ -n "$frq" ] && cpu=$cpu,cntfrq=$frq
set -x
exec "$qemu" -accel "tcg,rr-replay=$log" -icount shift=0 -cpu "$cpu" \
    -M virt,gic-version=2 -m "$mem" -nographic -nic none -monitor none -serial none "$@"
