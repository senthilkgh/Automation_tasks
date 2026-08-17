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
