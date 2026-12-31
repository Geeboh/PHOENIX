#!/usr/bin/env bash
set -eu
command -v pct >/dev/null || { echo 'Run on the Proxmox host, not in an LXC.' >&2; exit 2; }
[ "$#" -gt 0 ] || { echo "Usage: $0 CONTAINER_ID:EXPECTED_HOSTNAME [...]" >&2; exit 2; }
for entry in "$@"; do
  id=${entry%%:*}; expected=${entry#*:}
  [[ "$id" =~ ^[0-9]+$ && "$entry" == *:* && -n "$expected" ]] || { echo 'Invalid target identity' >&2; exit 2; }
  config=$(pct config "$id"); actual=$(printf '%s\n' "$config" | awk '/^hostname: / {print $2}')
  [ "$actual" = "$expected" ] || { echo "ID $id is $actual, expected $expected: stopped" >&2; exit 2; }
  printf '\n=== %s ===\n' "$expected"; pct status "$id"; printf '%s\n' "$config" | grep -E '^(hostname|rootfs|mp[0-9]+|net[0-9]+|unprivileged|memory|cores):' || true; pct listsnapshot "$id" || true
done
pvesm status || true
if command -v zfs >/dev/null; then zfs list -o name,used,avail,refer,mountpoint || true; fi
printf '\nRead-only report; no container or pool changed.\n'
