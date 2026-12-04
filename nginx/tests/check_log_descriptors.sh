#!/bin/sh
# Read-only runtime preflight for OpenResty log rotation.
# Run as root with role master, and as UID:GID 101:101 with role worker.
# Do not print descriptor targets, request data, or environment variables.
set -eu

TELEMETRY=/usr/local/openresty/nginx/logs/security.v2.json.log
AUDIT=/var/log/asg-audit/security.events.json.log
LEGACY=/usr/local/openresty/nginx/logs/security.json.log

fail() {
    printf 'FAIL %s\n' "$1" >&2
    exit 1
}

inode() {
    stat -L -c '%d:%i' "$1"
}

regular_inode() {
    [ -f "$1" ] && [ ! -L "$1" ] || fail "unsafe log pathname"
    [ "$(stat -c '%h' "$1")" = 1 ] || fail "unexpected hard links"
    inode "$1"
}

worker_pids() {
    ps -o pid,ppid,user,comm | awk '
        $2 == 1 && $3 == "gateway" && ($4 == "openresty" || $4 == "nginx") {
            print $1
        }
    ' | sort -n
}

role=${1:-}
case "$role" in
    master)
        [ "$(id -u)" = 0 ] || fail "master probe requires UID 0"
        pids=1
        ;;
    worker)
        [ "$(id -u)" = 101 ] || fail "worker probe requires UID 101"
        pids=$(worker_pids)
        [ -n "$pids" ] || fail "no gateway child processes found"
        ;;
    *) fail "usage: check_log_descriptors.sh master|worker" ;;
esac

case "$(cat /proc/1/comm)" in
    nginx|openresty) ;;
    *) fail "PID 1 is not OpenResty/nginx" ;;
esac

telemetry_id=$(regular_inode "$TELEMETRY")
audit_id=$(regular_inode "$AUDIT")
legacy_id=none
if [ -e "$LEGACY" ] || [ -L "$LEGACY" ]; then
    legacy_id=$(regular_inode "$LEGACY")
fi

telemetry_total=0
audit_total=0
legacy_total=0
process_total=0

for pid in $pids; do
    fd_dir="/proc/$pid/fd"
    [ -r "$fd_dir" ] && [ -x "$fd_dir" ] || fail "FD directory inaccessible: PID $pid"
    telemetry_count=0
    audit_count=0
    legacy_count=0
    descriptor_count=0

    for fd in "$fd_dir"/*; do
        [ -L "$fd" ] || continue
        if ! fd_id=$(inode "$fd" 2>/dev/null); then
            # A descriptor may close during a snapshot; do not treat an
            # inaccessible live descriptor as evidence that it is closed.
            [ ! -L "$fd" ] && continue
            fail "live FD inaccessible or changed: PID $pid"
        fi
        descriptor_count=$((descriptor_count + 1))
        [ "$fd_id" != "$telemetry_id" ] || telemetry_count=$((telemetry_count + 1))
        [ "$fd_id" != "$audit_id" ] || audit_count=$((audit_count + 1))
        [ "$fd_id" != "$legacy_id" ] || legacy_count=$((legacy_count + 1))
    done

    [ "$descriptor_count" -gt 0 ] || fail "no readable descriptors: PID $pid"
    printf 'PID %s: readable=%s telemetry=%s audit=%s legacy=%s\n' \
        "$pid" "$descriptor_count" "$telemetry_count" "$audit_count" "$legacy_count"
    telemetry_total=$((telemetry_total + telemetry_count))
    audit_total=$((audit_total + audit_count))
    legacy_total=$((legacy_total + legacy_count))
    process_total=$((process_total + 1))
done

if [ "$role" = worker ]; then
    [ "$(worker_pids)" = "$pids" ] || fail "worker set changed during snapshot; retry"
fi

[ "$(regular_inode "$TELEMETRY")" = "$telemetry_id" ] || fail "telemetry inode changed"
[ "$(regular_inode "$AUDIT")" = "$audit_id" ] || fail "audit inode changed"
[ "$telemetry_total" -gt 0 ] || fail "no active telemetry descriptors observed"
[ "$audit_total" -gt 0 ] || fail "no active audit descriptors observed"
[ "$legacy_total" -eq 0 ] || fail "historical log still referenced"

printf 'PASS %s descriptor preflight: processes=%s telemetry=%s audit=%s legacy=%s\n' \
    "$role" "$process_total" "$telemetry_total" "$audit_total" "$legacy_total"
