#!/usr/bin/env bash
# Runs once when the Codespace / devcontainer is first built.
set -euo pipefail

echo "==> [1/6] Installing AWS-side Python tooling (LocalStack, tflocal, Moto, awslocal)"
pip install --user \
  localstack \
  terraform-local \
  awscli-local \
  'moto[all]' \
  boto3

echo "==> [2/6] Installing Azure-side Node tooling (Azurite, Functions Core Tools)"
sudo npm install -g azurite azure-functions-core-tools@4 --unsafe-perm true

echo "==> [3/6] Installing azure-storage / azure-cosmos / azure-servicebus / azure-data-tables python SDKs"
pip install --user \
  azure-storage-blob \
  azure-storage-queue \
  azure-data-tables \
  azure-cosmos \
  azure-servicebus

echo "==> [4/6] Adding local bin to PATH for this and future shells"
echo 'export PATH="$HOME/.local/bin:$PATH"' >> "$HOME/.bashrc"
export PATH="$HOME/.local/bin:$PATH"

echo "==> [5/6] Pre-pulling Docker images used by the guide (best-effort, non-fatal if it fails)"
docker pull mcr.microsoft.com/azure-storage/azurite            || true
docker pull mcr.microsoft.com/cosmosdb/linux/azure-cosmos-emulator || true

echo "==> [6/6] Creating working folders for exercises and case studies"
mkdir -p "$HOME/workspace/aws-exercises" "$HOME/workspace/azure-exercises" "$HOME/workspace/case-studies"

echo ""
echo "Setup complete. Open a new terminal (so PATH updates apply) and run:"
echo "  localstack start -d && awslocal s3 ls"
echo "  azurite --silent --location ~/workspace/azurite-data &"
