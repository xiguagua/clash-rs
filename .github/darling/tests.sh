#!/bin/bash
# Runs inside Darling, one process per test: its event notifications can get
# lost when many tests share a process. A test fails after three failed attempts.
binary=$1
export binary LIMIT=60 LOGS=/tmp/darling-tests
skip=/Volumes/SystemRoot/opt/darling-runner/skip.txt
rm -rf "$LOGS" && mkdir -p "$LOGS"

# Integration tests share fixed ports.
jobs=1
case ${binary##*/} in clash_lib-*) jobs=$(sysctl -n hw.ncpu) ;; esac

attempt() {
  "$binary" --exact "$1" --nocapture >"$2" 2>&1 &
  local pid=$! ticks=0
  while kill -0 $pid 2>/dev/null; do
    sleep 0.2
    ticks=$((ticks + 1))
    if [ $ticks -gt $((LIMIT * 5)) ]; then
      kill -9 $pid
      wait $pid 2>/dev/null
      return 124
    fi
  done
  wait $pid
}
run_test() {
  local log try status
  log="$LOGS/${1//[:\/]/_}"
  for try in 1 2 3; do
    attempt "$1" "$log"
    status=$?
    if [ $status = 0 ]; then
      if grep -q '; 1 ignored;' "$log"; then echo "test $1 ... ignored"; else echo "test $1 ... ok"; fi
      return 0
    fi
    echo "test $1 ... attempt $try failed ($status)"
    tail -n 40 "$log"
  done
  echo "test $1 ... FAILED"
  return 1
}
export -f attempt run_test

list=$("$binary" --list) || exit 1
all=$(sed -n 's/: test$//p' <<<"$list")
selected=$(grep -vE -f <(grep -vE '^(#|$)' "$skip") <<<"$all")
total=$(grep -c . <<<"$all")
count=$(grep -c . <<<"$selected")
echo "running $count tests in Darling, $((total - count)) skipped"
[ "$count" = 0 ] && exit 0
xargs -P "$jobs" -I{} bash -c 'run_test "$1"' _ {} <<<"$selected"
