# Tier 2 — Systems-Deep Lab (Vagrant + VirtualBox)

Two real, independent VMs — not containers — because SELinux enforcing mode,
LVM/RAID on real block devices, auditd, FIPS mode, and reliable kernel tracing
all need a kernel that belongs entirely to one guest.

## One-time install (free)

1. Install **VirtualBox**: https://www.virtualbox.org/
2. Install **Vagrant**: https://www.vagrantup.com/
3. Confirm hardware virtualization (VT-x/AMD-V) is enabled in your laptop's BIOS —
   Vagrant/VirtualBox cannot run nested inside another hypervisor (e.g. inside a
   cloud VM or another VirtualBox VM).

## Bring the lab up

```bash
cd tier2-systems-vagrant
vagrant up
```

First boot downloads two base boxes (~1-2 GB total) and runs the provisioning
scripts automatically — expect 5-10 minutes depending on connection speed.

```bash
vagrant ssh rhel9-lab     # SELinux, auditd, PAM, LVM, RAID, iSCSI target,
                           # OpenSCAP, FIPS, AIDE exercises
vagrant ssh ubuntu-lab    # NFS client, iSCSI initiator, Btrfs, TCP deep-dive
```

## Architecture

```
                 192.168.56.0/24 (Vagrant private network)
   ┌─────────────────────┐            ┌─────────────────────┐
   │   rhel9-lab          │            │   ubuntu-lab          │
   │   192.168.56.10       │◄──────────►│   192.168.56.11       │
   │   Rocky Linux 9       │  private   │   Ubuntu 22.04 LTS     │
   │   2 vCPU / 2GB RAM     │  network   │   2 vCPU / 2GB RAM     │
   │   +5GB second disk     │            │   +5GB second disk     │
   └─────────────────────┘            └─────────────────────┘
```

Each VM has its own kernel, its own SELinux/AppArmor state, its own block
devices — nothing is shared or emulated. This is the same isolation model as
two separate physical servers, just running on your laptop's CPU.

## What's pre-installed on each VM

**rhel9-lab:** `policycoreutils`, `setools-console`, `audit`, `lvm2`, `mdadm`,
`targetcli` (iSCSI target), `nfs-utils`, `scap-security-guide`,
`openscap-scanner`, `aide`, `perf`, `bpftrace`, `strace`, `tcpdump`,
`xfsprogs`/`e2fsprogs`/`btrfs-progs`. SELinux is forced into Enforcing mode
and an AIDE baseline is initialized automatically on first boot.

**ubuntu-lab:** `open-iscsi` (initiator), `nfs-common` (client),
`btrfs-progs`/`xfsprogs`, `linux-tools`/`bpftrace`/`strace`, `tcpdump`/`tshark`,
`mdadm`.

## Mapping exercises to VMs

| Exercise | Run on |
|---|---|
| 17 SELinux policy authoring | rhel9-lab |
| 18 auditd watch rules | rhel9-lab |
| 19 PAM / faillock | rhel9-lab |
| 20 CIS/STIG via OpenSCAP | rhel9-lab |
| 21 FIPS 140-2 mode | rhel9-lab |
| 22 AIDE integrity | rhel9-lab |
| 23 LVM | rhel9-lab (use `/dev/sdb`) |
| 24 mdadm RAID | either VM (uses loop devices, not the attached disk) |
| 25 iSCSI target + initiator | target on rhel9-lab, initiator on ubuntu-lab |
| 26 NFS export/mount | server on rhel9-lab, client on ubuntu-lab |
| 27 XFS/EXT4/Btrfs tuning | ubuntu-lab (use `/dev/sdb`) |
| 28 ftrace/perf/bpftrace + flame graph | either VM |
| 29 Kernel tuning (/proc/sys, nice/ionice) | either VM |
| 30 TCP deep-dive (tcpdump + netem) | both VMs simultaneously, over `eth1` |

Full step-by-step commands and the "how it works" explanation for each are in
the companion `senior-devops-secops-lab.html` guide, section 04.

## Tearing down

```bash
vagrant halt          # stop, keep disk state for next session
vagrant destroy -f    # fully delete both VMs and their disks
```

Nothing persists once destroyed — a completely clean slate for the next
practice session, at zero cost.
