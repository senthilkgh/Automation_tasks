#!/usr/bin/env bash
# Runs automatically on `vagrant up` for rhel9-lab. Idempotent — safe to re-run
# with `vagrant provision`.
set -euo pipefail

echo "==> Installing exercise packages"
sudo dnf install -y \
  policycoreutils-python-utils setools-console audit \
  lvm2 mdadm targetcli \
  nfs-utils \
  scap-security-guide openscap-scanner \
  crypto-policies crypto-policies-scripts \
  aide \
  perf bpftrace strace \
  tcpdump wireshark-cli \
  xfsprogs e2fsprogs btrfs-progs

echo "==> Ensuring SELinux is Enforcing (some boxes ship Permissive by default)"
sudo setenforce 1 || true
sudo sed -i 's/^SELINUX=.*/SELINUX=enforcing/' /etc/selinux/config

echo "==> Ensuring auditd is running"
sudo systemctl enable --now auditd

echo "==> Initializing AIDE baseline (takes a minute)"
sudo aide --init
sudo mv /var/lib/aide/aide.db.new.gz /var/lib/aide/aide.db.gz 2>/dev/null || true

echo "==> Second disk available for LVM/RAID exercises:"
lsblk | grep -v loop

echo ""
echo "rhel9-lab provisioning complete."
echo "Second disk is /dev/sdb — start with exercise 23 (LVM) or 24 (RAID, use loop devices instead to keep sdb free for iSCSI)."
