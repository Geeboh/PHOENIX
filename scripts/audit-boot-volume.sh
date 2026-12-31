#!/usr/bin/env bash
# Read-only, bounded inspection. Run in the environment whose boot volume is under pressure.
set -u
printf '\n=== FILESYSTEMS ===\n'
df -hT / /code /opt/tada /var /root 2>/dev/null || true
for p in / /code /opt/tada /opt/tada/releases /code/tada-resource-store /code/tada-resource-vault; do
  if [ -e "$p" ]; then printf '\n=== MOUNT %s ===\n' "$p"; findmnt -T "$p" -o TARGET,SOURCE,FSTYPE,OPTIONS || true; fi
done
printf '\n=== BOOT DEVICE USAGE (bounded, no cross-mount traversal) ===\n'
for p in / /opt /var /root; do
  if [ -d "$p" ]; then printf '\n%s\n' "$p"; timeout 60s du -x -h -d 1 -- "$p" 2>/dev/null | sort -hr | head -25 || true; fi
done
if [ -d /opt/tada ]; then printf '\n=== TADA SYMLINKS (not authority) ===\n'; find /opt/tada -xdev -maxdepth 2 -type l -printf '%p -> %l\n' 2>/dev/null || true; fi
if command -v lsof >/dev/null 2>&1; then printf '\n=== DELETED BUT OPEN (bounded view) ===\n'; timeout 30s lsof +L1 2>/dev/null | head -80 || true; fi
printf '\nNo deletion, service, mount or configuration changes made.\n'
