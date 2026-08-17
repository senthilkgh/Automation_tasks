#!/usr/bin/env bash
# Runs automatically on `vagrant up` for ubuntu-lab. Idempotent.
set -euo pipefail

echo "==> Installing exercise packages"
sudo apt-get update
sudo apt-get install -y \
  open-iscsi \
  nfs-common \
  btrfs-progs xfsprogs \
  linux-tools-common linux-tools-generic bpftrace strace \
  tcpdump wireshark-common tshark \
  iproute2 \
  mdadm

echo "==> Second disk available for Btrfs/filesystem exercises:"
lsblk | grep -v loop

echo ""
echo "ubuntu-lab provisioning complete."
echo "Second disk is /dev/sdb — use for exercise 27 (Btrfs)."
echo "For exercise 25 (iSCSI initiator), discover the target on rhel9-lab at 192.168.56.10."
echo "For exercise 26 (NFS client), mount from rhel9-lab at 192.168.56.10:/export."
echo "For exercise 30 (TCP deep-dive), the private interface is eth1 at 192.168.56.11."
