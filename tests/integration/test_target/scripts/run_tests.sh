#!/igloo/utils/sh
for f in /tests/*; do
  TEST_NAME=$(/igloo/utils/busybox basename $f)
  TEST_RESULTS_DIR=/igloo/shared/tests/$TEST_NAME/
  /igloo/utils/busybox mkdir -p $TEST_RESULTS_DIR

  echo "Running test $TEST_NAME"
  STDERR=$TEST_RESULTS_DIR/stderr
  STDOUT=$TEST_RESULTS_DIR/stdout
  if $f > $STDOUT 2> $STDERR; then
    result=PASS
  else
    result=FAIL
  fi
  echo "$result" > "$TEST_RESULTS_DIR/status" && echo "$f $result"
done
# console_scan.py fails the run on unexpected kernel taint flags (W, D, B, L,
# ...), which the kernel sets even when a report's text never reaches the
# console or is garbled there.
echo "test_target kernel taint mask: $(/igloo/utils/busybox cat /proc/sys/kernel/tainted)"
exit 0
