#!/bin/sh
# Daily rotation of the CMIS container log (the file the entrypoint tees into).
#
# Usage:
#   ferrogate-logrotate.sh --once LOG_FILE   rotate LOG_FILE now and exit
#   ferrogate-logrotate.sh LOG_FILE          rotate LOG_FILE at every UTC midnight
#
# Copy-truncate, like logrotate's `copytruncate`: the server keeps writing
# through `tee -a` (O_APPEND), which cannot reopen a renamed file, so the
# current contents are copied to LOG_FILE.<YYYY-MM-DD>.gz (the day that just
# ended) and the live file is truncated in place. Lines written in the instant
# between the copy and the truncation are lost; the container's stdout (the
# docker log driver) still has them.
#
# FERROGATE_LOG_RETAIN_DAYS (default 14) is how many rotated copies are kept.
set -eu

RETAIN="${FERROGATE_LOG_RETAIN_DAYS:-14}"
case "$RETAIN" in
    ''|*[!0-9]*) RETAIN=14 ;;
esac

# rotate_once FILE: archive and truncate FILE, then prune old archives.
rotate_once() {
    file="$1"
    [ -s "$file" ] || return 0            # nothing to rotate
    # Called at/after midnight: name the copy after the day that just ended.
    day="$(date -u -d '1 hour ago' +%Y-%m-%d 2>/dev/null || date -u -v-1H +%Y-%m-%d)"
    dest="${file}.${day}.gz"
    n=0
    while [ -e "$dest" ]; do              # rotated twice in one day: keep both
        n=$((n + 1))
        dest="${file}.${day}.${n}.gz"
    done
    gzip -c "$file" > "$dest"
    : > "$file"
    # Keep the newest $RETAIN archives.
    # shellcheck disable=SC2012
    ls -1t "${file}".*.gz 2>/dev/null | tail -n +"$((RETAIN + 1))" | while IFS= read -r old; do
        rm -f -- "$old"
    done
}

if [ "${1:-}" = "--once" ]; then
    [ -n "${2:-}" ] || { echo "usage: $0 --once LOG_FILE" >&2; exit 64; }
    rotate_once "$2"
    exit 0
fi

[ -n "${1:-}" ] || { echo "usage: $0 [--once] LOG_FILE" >&2; exit 64; }
FILE="$1"
while :; do
    # Seconds until the next UTC midnight (+1s so the clock is past it).
    now="$(date -u +%s)"
    sleep "$((86400 - now % 86400 + 1))"
    rotate_once "$FILE" || echo "ferrogate-logrotate: rotating $FILE failed" >&2
done
