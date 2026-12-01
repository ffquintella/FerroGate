#!/bin/sh
# Tests for docker/ferrogate-logrotate.sh (run: sh docker/test-logrotate.sh).
set -eu
HERE="$(cd "$(dirname "$0")" && pwd)"
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }

# 1. rotation archives the content, truncates in place, and the writer's
#    O_APPEND descriptor keeps working afterwards.
LOG="$T/cmis.log"
( exec 3>>"$LOG"; echo before >&3; sleep 2; echo after >&3 ) &
W=$!
sleep 1
sh "$HERE/ferrogate-logrotate.sh" --once "$LOG"
wait "$W"
set -- "$T"/cmis.log.*.gz
[ -e "$1" ] || fail "no archive created"
[ "$(gzip -dc "$1")" = "before" ] || fail "archive content wrong"
[ "$(cat "$LOG")" = "after" ] || fail "live file not truncated / writer lost"

# 2. an empty log is left alone.
: > "$T/empty.log"
sh "$HERE/ferrogate-logrotate.sh" --once "$T/empty.log"
ls "$T"/empty.log.*.gz >/dev/null 2>&1 && fail "empty log was archived"

# 3. retention keeps only the newest N archives.
R="$T/r.log"
for i in 1 2 3 4 5; do
    echo "run $i" > "$R"
    FERROGATE_LOG_RETAIN_DAYS=3 sh "$HERE/ferrogate-logrotate.sh" --once "$R"
    sleep 1
done
[ "$(ls "$T"/r.log.*.gz | wc -l | tr -d ' ')" = 3 ] || fail "retention not applied"
echo "ok"
