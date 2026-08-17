# Senior Linux & DevOps/SecOps Practice Lab — All Files Inline

One document, in case zip or individual downloads are restricted on your
network. Copy each fenced block into a file at the path shown above it.

---

## Usage plan

**Tier 1 (containers/K8s/observability)** — extends the existing AWS/Azure
devcontainer package from earlier in this conversation:
1. Copy `tier1-setup-additions.sh` content into your existing
   `.devcontainer/setup.sh` (append it), or run it manually in an already-built
   Codespace.
2. Copy the observability compose files into `examples/observability/` in that
   same repo.
3. Copy the Kubernetes manifest into `examples/kubernetes/`.
4. Rebuild/reopen the Codespace, then work through exercises 1-16 in
   `senior-devops-secops-lab.html`.

**Tier 2 (kernel/storage/security)** — a new, separate Vagrant setup, run on
your own laptop (not in Codespaces):
1. Recreate this folder structure:
   ```
   tier2-systems-vagrant/
   ├── Vagrantfile
   ├── provision-rhel9.sh
   ├── provision-ubuntu.sh
   └── README.md
   ```
2. Install VirtualBox + Vagrant (both free, links in the README below).
3. `cd tier2-systems-vagrant && vagrant up`
4. `vagrant ssh rhel9-lab` or `vagrant ssh ubuntu-lab`, then work through
   exercises 17-30 in `senior-devops-secops-lab.html`.

The full guide with detailed "how it works" explanations for all 30 new
exercises, plus the isolation/architecture explanation, is in
`senior-devops-secops-lab.html` (presented separately — it's large, so it's
not duplicated inline here).

---

## File: `tier1-setup-additions.sh` (append to `.devcontainer/setup.sh`)

```bash
#!/usr/bin/env bash
# Extends the existing .devcontainer/setup.sh from the AWS/Azure lab package.
# Append this file's contents to that setup.sh, or run it manually after the
# Codespace has already built once.
set -euo pipefail

echo "==> Kubernetes: k3d (k3s-in-Docker) and kind (upstream k8s-in-Docker)"
curl -s https://raw.githubusercontent.com/k3d-io/k3d/main/install.sh | bash
curl -Lo ./kind https://kind.sigs.k8s.io/dl/latest/kind-linux-amd64
chmod +x ./kind && sudo mv ./kind /usr/local/bin/kind

echo "==> kubectl"
K8S_VERSION=$(curl -L -s https://dl.k8s.io/release/stable.txt)
curl -LO "https://dl.k8s.io/release/${K8S_VERSION}/bin/linux/amd64/kubectl"
sudo install -m 0755 kubectl /usr/local/bin/kubectl
rm -f kubectl

echo "==> Helm"
curl https://raw.githubusercontent.com/helm/helm/main/scripts/get-helm-3 | bash

echo "==> Podman (coexists fine alongside Docker)"
sudo apt-get update
sudo apt-get install -y podman

echo "==> Ansible"
pip install --user ansible

echo "==> Kernel-observing tracing tools (read live kernel state; do not need a private kernel)"
sudo apt-get install -y bpftrace linux-tools-common linux-tools-generic strace nftables iproute2

echo "==> Flame graph scripts (Brendan Gregg's FlameGraph toolkit)"
git clone --depth 1 https://github.com/brendangregg/FlameGraph.git "$HOME/.local/FlameGraph"
echo 'export PATH="$HOME/.local/FlameGraph:$PATH"' >> "$HOME/.bashrc"

echo ""
echo "Tier 1 additions installed. Open a new terminal, then try:"
echo "  k3d cluster create lab --servers 1 --agents 2"
echo "  kubectl get nodes"
```

## File: `examples/observability/prometheus-grafana-compose.yml`

```yaml
# Usage: docker compose -f prometheus-grafana-compose.yml up -d
# Prometheus:   http://localhost:9090
# Grafana:      http://localhost:3000  (admin/admin)
# node-exporter metrics feeding Prometheus: http://localhost:9100/metrics

version: "3.8"
services:
  node-exporter:
    image: prom/node-exporter:latest
    ports: ["9100:9100"]

  prometheus:
    image: prom/prometheus:latest
    volumes:
      - ./prometheus.yml:/etc/prometheus/prometheus.yml
    ports: ["9090:9090"]
    depends_on: [node-exporter]

  grafana:
    image: grafana/grafana:latest
    environment:
      GF_SECURITY_ADMIN_PASSWORD: admin
    ports: ["3000:3000"]
    depends_on: [prometheus]
```

## File: `examples/observability/prometheus.yml`

```yaml
global:
  scrape_interval: 10s

scrape_configs:
  - job_name: "node-exporter"
    static_configs:
      - targets: ["node-exporter:9100"]

  - job_name: "prometheus"
    static_configs:
      - targets: ["localhost:9090"]

# Example alert rule (attach via rule_files: and a separate alerts.yml):
# - alert: HighCPULoad
#   expr: 100 - (avg by(instance) (rate(node_cpu_seconds_total{mode="idle"}[5m])) * 100) > 90
#   for: 2m
#   labels: { severity: warning }
#   annotations: { summary: "CPU load above 90% on {{ $labels.instance }}" }
```

## File: `examples/observability/efk-compose.yml`

```yaml
# Usage: docker compose -f efk-compose.yml up -d
# Kibana: http://localhost:5601
# Elasticsearch: http://localhost:9200

version: "3.8"
services:
  elasticsearch:
    image: docker.elastic.co/elasticsearch/elasticsearch:8.13.4
    environment:
      - discovery.type=single-node
      - xpack.security.enabled=false
      - "ES_JAVA_OPTS=-Xms512m -Xmx512m"
    ports: ["9200:9200"]

  kibana:
    image: docker.elastic.co/kibana/kibana:8.13.4
    environment:
      - ELASTICSEARCH_HOSTS=http://elasticsearch:9200
    ports: ["5601:5601"]
    depends_on: [elasticsearch]

  filebeat:
    image: docker.elastic.co/beats/filebeat:8.13.4
    user: root
    volumes:
      - ./filebeat.yml:/usr/share/filebeat/filebeat.yml:ro
      - /var/lib/docker/containers:/var/lib/docker/containers:ro
      - /var/run/docker.sock:/var/run/docker.sock:ro
    depends_on: [elasticsearch]
```

## File: `examples/observability/filebeat.yml`

```yaml
filebeat.autodiscover:
  providers:
    - type: docker
      hints.enabled: true

output.elasticsearch:
  hosts: ["elasticsearch:9200"]

# Once running, in Kibana: Stack Management -> Data Views -> create a
# "filebeat-*" data view, then query specific container logs from Discover.
```

## File: `examples/kubernetes/statefulset-with-pvc.yaml`

```yaml
apiVersion: v1
kind: Service
metadata:
  name: web-headless
spec:
  clusterIP: None
  selector: { app: web }
  ports: [{ port: 80 }]
---
apiVersion: apps/v1
kind: StatefulSet
metadata:
  name: web
spec:
  serviceName: web-headless
  replicas: 3
  selector:
    matchLabels: { app: web }
  template:
    metadata:
      labels: { app: web }
    spec:
      containers:
        - name: nginx
          image: nginx
          volumeMounts:
            - name: data
              mountPath: /usr/share/nginx/html
  volumeClaimTemplates:
    - metadata: { name: data }
      spec:
        accessModes: ["ReadWriteOnce"]
        resources:
          requests: { storage: 100Mi }

# k3d's built-in local-path-provisioner satisfies these PVCs automatically —
# no StorageClass definition needed for this exercise.
# Verify: kubectl get pvc   (expect one PVC per replica: data-web-0, data-web-1, data-web-2)
```

## File: `tier2-systems-vagrant/Vagrantfile`

```ruby
# Tier 2 — Systems-deep lab: two real VMs, each with its own kernel.
# Free stack: Vagrant + VirtualBox (both from vagrantup.com / virtualbox.org).
#
# Usage:
#   vagrant up                # boots both VMs
#   vagrant ssh rhel9-lab      # SELinux / auditd / PAM / iSCSI target / LVM / RAID exercises
#   vagrant ssh ubuntu-lab     # NFS client, iSCSI initiator, Btrfs, TCP deep-dive exercises
#   vagrant halt               # stop both, keep disk state
#   vagrant destroy -f         # fully tear down, free all disk space

Vagrant.configure("2") do |config|

  # ---------------- RHEL-family VM (Rocky Linux — RHEL binary-compatible, no subscription needed) ----------------
  config.vm.define "rhel9-lab" do |rhel|
    rhel.vm.box = "generic/rocky9"
    rhel.vm.hostname = "rhel9-lab"
    rhel.vm.network "private_network", ip: "192.168.56.10"

    rhel.vm.provider "virtualbox" do |vb|
      vb.memory = 2048
      vb.cpus = 2
      # Second disk for LVM / RAID / iSCSI backstore exercises
      unless File.exist?("rhel9-disk2.vdi")
        vb.customize ["createhd", "--filename", "rhel9-disk2.vdi", "--size", 5 * 1024]
      end
      vb.customize ["storageattach", :id, "--storagectl", "SATA Controller",
                     "--port", 1, "--device", 0, "--type", "hdd", "--medium", "rhel9-disk2.vdi"]
    end

    rhel.vm.provision "shell", path: "provision-rhel9.sh"
  end

  # ---------------- Ubuntu LTS VM ----------------
  config.vm.define "ubuntu-lab" do |ubuntu|
    ubuntu.vm.box = "generic/ubuntu2204"
    ubuntu.vm.hostname = "ubuntu-lab"
    ubuntu.vm.network "private_network", ip: "192.168.56.11"

    ubuntu.vm.provider "virtualbox" do |vb|
      vb.memory = 2048
      vb.cpus = 2
      unless File.exist?("ubuntu-disk2.vdi")
        vb.customize ["createhd", "--filename", "ubuntu-disk2.vdi", "--size", 5 * 1024]
      end
      vb.customize ["storageattach", :id, "--storagectl", "SCSI Controller",
                     "--port", 1, "--device", 0, "--type", "hdd", "--medium", "ubuntu-disk2.vdi"]
    end

    ubuntu.vm.provision "shell", path: "provision-ubuntu.sh"
  end
end
```

## File: `tier2-systems-vagrant/provision-rhel9.sh`

```bash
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
```

## File: `tier2-systems-vagrant/provision-ubuntu.sh`

```bash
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
```

## File: `tier2-systems-vagrant/README.md`

```markdown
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
```
