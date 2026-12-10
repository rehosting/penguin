#!/igloo/utils/sh
# Cause a known number of probe-context portal events while a tmpfs hog
# keeps the guest short of memory, then (on drivers with the test knobs)
# with the driver forced onto its fallback paths. The host plugin
# (portal_mem_pressure_test) counts what arrives, and checks that every
# event the guest caused either arrived or is counted in the driver's
# portal_dropped.
#
# Settings (defaults are the light run; a stress patch overrides them in
# /etc/portal_mem_pressure.env, see portal_stress.yaml):
#   MP_N         events of each kind per actor group in phase p (200)
#   MP_N_FORCED  the same for the forced phases a and n (50)
#   MP_PAR       actor groups running at once in each phase (1)
#   MP_NET       UDP datagrams over loopback per group, each one an ip_rcv()
#                in softirq context (0: off)
#   MP_DEEP      1: hold MemFree at the low watermark instead of a margin
#                above the high one (harsher; can call the OOM killer)
#
# How short of memory: by default, until MemFree is a margin (8 MB or 1% of
# RAM, whichever is larger) above the summed high watermarks, or above what
# protected zones keep out of reach if that is higher. Page cache is pushed
# out, allocations dip into the watermarks and wake kswapd, but nothing has
# to reclaim past what kswapd keeps free, so this is safe on every arch and
# RAM size the suite runs.
#
# Phases a and n are accounted exactly: while they run, the only processes
# are this shell (which uses builtins only) and the actors, whose exits are
# counted too, so every atomic portal call in the window is one the host
# expects.
BB=/igloo/utils/busybox
N=200
NF=50
PAR=1
NET=0
DEEP=0
[ -r /etc/portal_mem_pressure.env ] && . /etc/portal_mem_pressure.env
N=${MP_N:-$N}; NF=${MP_N_FORCED:-$NF}; PAR=${MP_PAR:-$PAR}; NET=${MP_NET:-$NET}; DEEP=${MP_DEEP:-$DEEP}
HOG=/mp_hog
WORK_RC=/tmp/mp_worker_done
P=/sys/module/igloo/parameters
echo "settings: n=$N n_forced=$NF par=$PAR net=$NET deep=$DEEP"

meminfo() { $BB awk -v k="$1:" '$1 == k { print $2 }' /proc/meminfo; }
# Sum of a zone watermark (min/low/high) over all zones, in pages.
wmark() { $BB awk -v w="$1" '$1 == w && NF == 2 { s += $2 } END { print s + 0 }' /proc/zoneinfo; }
vmstat_sum() { $BB awk -v p="$1" 'index($1, p) == 1 { s += $2 } END { print s + 0 }' /proc/vmstat; }
# Builtins only (no fork, so no exit event): VAR=<driver counter> or -1.
param() { eval $1=-1; [ -r $P/$2 ] && read $1 < $P/$2; }
# UT=<uptime in centiseconds>, builtins only.
uptime_cs() { read u r < /proc/uptime; UT=$(( ${u%.*} * 100 + 1${u#*.} - 100 )); }
# IR=<IPv4 InReceives>: one per ip_rcv().
inreceives() {
  IR=0
  # "Ip: Forwarding DefaultTTL InReceives ..." then the values: the 4th field.
  while read a b c d rest; do
    if [ "$a" = "Ip:" ] && [ "$b" != "Forwarding" ]; then IR=$d; fi
  done < /proc/net/snmp
}

# Page size in kB: MemTotal over the pages the zones manage, rounded.
managed=$($BB awk '$1 == "managed" { s += $2 } END { print s + 0 }' /proc/zoneinfo)
PKB=$($BB awk -v t="$(meminfo MemTotal)" -v m="$managed" 'BEGIN {
    r = t / m; p = 4; while (p * 1.5 < r) p *= 2; print p }')
# With a HighMem zone (32-bit), lowmem_reserve keeps user pages such as
# the tmpfs hog out of lowmem, which is where the driver's region pages
# come from. Shrink that reserve for the test so the hog presses on
# lowmem too, and put it back afterwards.
RATIO=/proc/sys/vm/lowmem_reserve_ratio
RATIO_SAVED=
if $BB grep -q '^Node.*zone *HighMem' /proc/zoneinfo && [ -w $RATIO ]; then
  RATIO_SAVED=$($BB cat $RATIO)
  echo $RATIO_SAVED | $BB awk '{ for (i = 1; i <= NF; i++) printf "%s%s", (i > 1 ? " " : ""), 1000000; print "" }' > $RATIO
  echo "lowmem_reserve_ratio: $RATIO_SAVED -> $($BB cat $RATIO)"
fi
MIN_KB=$(( $(wmark min) * PKB ))
LOW_KB=$(( $(wmark low) * PKB ))
HIGH_KB=$(( $(wmark high) * PKB ))
# Lowest MemFree the hog can reach: in each zone, user pages stop at min
# plus the zone's reserve against higher zones (or use none of the zone).
FLOOR_KB=$(( $($BB awk '
    $1 == "pages" && $2 == "free" { free = $3 }
    $1 == "min" && NF == 2 { min = $2 }
    $1 == "protection:" { gsub(/[(),]/, " "); p = $NF; f = min + p; s += (f < free ? f : free) }
    END { print s + 0 }' /proc/zoneinfo) * PKB ))
if [ "$DEEP" = 1 ]; then
  TARGET_KB=$LOW_KB
  [ $TARGET_KB -lt $((FLOOR_KB + 2048)) ] && TARGET_KB=$((FLOOR_KB + 2048))
  RELIEVE_KB=$(( MIN_KB + (TARGET_KB - MIN_KB) / 2 ))
else
  MARGIN_KB=$(( $(meminfo MemTotal) / 100 )); [ $MARGIN_KB -lt 8192 ] && MARGIN_KB=8192
  BASE_KB=$HIGH_KB; [ $BASE_KB -lt $FLOOR_KB ] && BASE_KB=$FLOOR_KB
  TARGET_KB=$((BASE_KB + MARGIN_KB))
  RELIEVE_KB=$((BASE_KB + MARGIN_KB / 2))
fi
echo "page_kb=$PKB min_kb=$MIN_KB low_kb=$LOW_KB high_kb=$HIGH_KB floor_kb=$FLOOR_KB deep=$DEEP target_memfree_kb=$TARGET_KB memfree_kb=$(meminfo MemFree)"

# Run $PAR groups of every event source at once, $2 events each, for phase
# $1. Each actor renames itself (its exit is an event the host counts too)
# and writes how many events it caused to /tmp/mp_r.<kind>.<group>. An actor
# the OOM killer takes writes nothing, and its count is reported as -1
# (incomplete), which the host keeps apart from events that were sent and
# lost.
phase() {
  t=$1; n=$2
  $BB rm -f /tmp/mp_r.*
  true < /mp_begin.$t 2>/dev/null
  param d0 portal_dropped; param o0 portal_slot_overflow; inreceives; ir0=$IR; uptime_cs; ut0=$UT
  g=0; actors=0; pids=
  while [ $g -lt $PAR ]; do
    # kprobe + kretprobe on the kill syscall: "kill -0" from mp_kp_<t>.
    $BB sh -c 'echo -n mp_kp_'$t' > /proc/self/comm; i=0; while [ $i -lt '$n' ]; do kill -0 $$; i=$((i+1)); done; echo $i > /tmp/mp_r.kp.'$g &
    pids="$pids $!"
    # dequeue_signal() kretprobe: self-sent, trapped SIGUSR1 from mp_sig_<t>.
    $BB sh -c 'echo -n mp_sig_'$t' > /proc/self/comm; c=0; trap "c=\$((c+1))" USR1; i=0; while [ $i -lt '$n' ]; do kill -USR1 $$; i=$((i+1)); done; echo $c > /tmp/mp_r.sig.'$g &
    pids="$pids $!"
    # do_exit kprobe: subshells named mp_exit_<t>, forked by mp_xw_<t>.
    $BB sh -c 'echo -n mp_xw_'$t' > /proc/self/comm; i=0; while [ $i -lt '$n' ]; do ( echo -n mp_exit_'$t' > /proc/self/comm ); i=$((i+1)); done; echo $i > /tmp/mp_r.ex.'$g &
    pids="$pids $!"
    # Syscall hook with a string filter (sleepable path, the control).
    $BB sh -c 'echo -n mp_sys_'$t' > /proc/self/comm; i=0; while [ $i -lt '$n' ]; do true < /mp_syscall_'$t'; i=$((i+1)); done 2>/dev/null; echo $i > /tmp/mp_r.sys.'$g &
    pids="$pids $!"
    actors=$((actors + 4))
    if [ "$NET" -gt 0 ]; then
      # ip_rcv() kprobe, no process filter: runs in softirq context.
      $BB sh -c 'exec /igloo/utils/python3 /etc/mp_net.py '$t' '$g' '$NET' > /tmp/mp_r.net.'$g &
    pids="$pids $!"
      actors=$((actors + 1))
    fi
    g=$((g+1))
  done
  # Only the actors: in phase p the pressure keeper is a child too.
  wait $pids
  uptime_cs; ut1=$UT
  param d1 portal_dropped; param o1 portal_slot_overflow; inreceives; ir1=$IR
  kp=0; sig=0; ex=0; sys=0
  g=0
  while [ $g -lt $PAR ]; do
    for k in kp sig ex sys; do
      v=-1; [ -r /tmp/mp_r.$k.$g ] && read v < /tmp/mp_r.$k.$g
      [ -z "$v" ] && v=-1
      eval cur=\$$k
      if [ $cur -lt 0 ] || [ $v -lt 0 ]; then eval $k=-1; else eval $k=$((cur + v)); fi
    done
    g=$((g+1))
  done
  net=-2
  [ "$NET" -gt 0 ] && net=$((ir1 - ir0))
  ddrop=-1; [ $d0 -ge 0 ] && [ $d1 -ge 0 ] && ddrop=$((d1 - d0))
  dov=-1; [ $o0 -ge 0 ] && [ $o1 -ge 0 ] && dov=$((o1 - o0))
  echo "phase $t sent: kprobe=$kp signal=$sig exit=$ex syscall=$sys net=$net actors=$actors dropped=$ddrop slot_overflow=$dov elapsed_cs=$((ut1 - ut0))"
  true < /mp_sent.$t.$n.$PAR.$kp.$sig.$ex.$sys.$net.$actors.$ddrop.$dov 2>/dev/null
}

# The hog and phase p run in a worker. If the OOM killer takes the worker
# (or its keeper), this shell, which it can't pick, still puts the memory
# back, so the rest of the suite isn't starved.
worker() {
  echo 0 > /proc/self/oom_score_adj 2>/dev/null
  chunk=0
  # Write half the distance to the target each step, so a step never
  # lands far below it; reclaim pushes the metric back up, so keep going.
  fill() {
    steps=0
    while [ $steps -lt ${1:-2000} ]; do
      gap=$(( $(meminfo MemFree) - TARGET_KB ))
      [ $gap -le 256 ] && return 0
      kb=$(( gap / 2 )); [ $kb -lt 64 ] && kb=64
      $BB dd if=/dev/zero of=$HOG/c$chunk bs=64k count=$(( (kb + 63) / 64 )) 2>/dev/null
      chunk=$((chunk + 1)); steps=$((steps + 1))
    done
  }
  # Give memory back if something else pushed the metric well below target.
  relieve() {
    while [ $(meminfo MemFree) -lt $RELIEVE_KB ] && [ $chunk -gt 0 ]; do
      chunk=$((chunk - 1)); $BB rm -f $HOG/c$chunk
    done
  }
  stall0=$(vmstat_sum allocstall); direct0=$(vmstat_sum pgscan_direct); kswapd0=$(vmstat_sum pgscan_kswapd)
  fill; fill
  reached=$(meminfo MemFree)
  echo "after fill: hog_kb=$($BB du -sk $HOG | $BB cut -f1) memfree_kb=$reached"
  $BB awk -v pkb=$PKB '$1 == "Node" { z = $4 } $1 == "pages" && $2 == "free" { f = $3 }
      $1 == "min" && NF == 2 { printf "  zone %s: free_kb=%d min_kb=%d\n", z, f * pkb, $2 * pkb }' /proc/zoneinfo
  # The hog got MemFree down to its target (page cache is gone and free
  # memory is within the margin of the watermarks).
  [ $reached -le $((TARGET_KB + 1024)) ] && echo "portal_mem_pressure: pressure reached"
  # Keep the pressure on in the background while the events run.
  ( while [ ! -e /tmp/mp_stop ]; do fill 50; relieve; $BB sleep 1; done ) &
  keeper=$!
  phase p $N
  echo "during events: memfree_end_kb=$(meminfo MemFree) allocstall=$(( $(vmstat_sum allocstall) - stall0 )) pgscan_direct=$(( $(vmstat_sum pgscan_direct) - direct0 )) pgscan_kswapd=$(( $(vmstat_sum pgscan_kswapd) - kswapd0 ))"
  $BB touch /tmp/mp_stop; wait $keeper
  $BB touch $WORK_RC
}

# Tell the host to turn on the do_exit hook now (it stays off for the rest
# of the suite), and give the registration a moment to reach the driver.
true < /mp_start 2>/dev/null
$BB sleep 1
echo -1000 > /proc/self/oom_score_adj 2>/dev/null
$BB rm -f /tmp/mp_stop $WORK_RC
$BB mkdir -p $HOG
if $BB mount -t tmpfs -o size=100% mp_hog $HOG; then
  worker &
  wait $!
  [ -e $WORK_RC ] || echo "worker did not finish (killed?)"
  # Stop a keeper the worker left behind, then give the memory back.
  $BB touch /tmp/mp_stop
  $BB sleep 2
  $BB umount $HOG || $BB umount -l $HOG
else
  echo "cannot mount tmpfs"
fi
$BB rmdir $HOG 2>/dev/null
$BB rm -f /tmp/mp_stop $WORK_RC
[ -n "$RATIO_SAVED" ] && echo $RATIO_SAVED > $RATIO
echo 0 > /proc/self/oom_score_adj 2>/dev/null

# On drivers built with the test knobs: force every atomic call onto the
# GFP_ATOMIC fallback (phase a), then also make that fail, so every atomic
# call is dropped (phase n). Phase a must deliver everything; in phase n,
# what doesn't arrive must equal what portal_dropped counted. Release
# drivers don't have the knobs, and these phases are skipped.
forced=-1
if [ -w $P/portal_atomic_slots ] && [ -w $P/portal_fail_atomic_alloc ]; then
  read slots < $P/portal_atomic_slots
  echo 0 > $P/portal_atomic_slots
  phase a $NF
  echo 1 > $P/portal_fail_atomic_alloc
  phase n $NF
  echo 0 > $P/portal_fail_atomic_alloc
  echo $slots > $P/portal_atomic_slots
  forced=1
else
  echo "forced: skipped (driver built without test knobs)"
fi

param dropped portal_dropped; param overflow portal_slot_overflow; param depth portal_max_depth
echo "portal_mem_pressure: events sent n=$N driver_portal_dropped=$dropped driver_portal_slot_overflow=$overflow driver_portal_max_depth=$depth"
true < /mp_done.$N.$dropped.$overflow.$depth.$forced 2>/dev/null
exit 0
