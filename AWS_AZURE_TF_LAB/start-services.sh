#!/usr/bin/env bash
# Runs every time the container starts or a Codespace resumes.
set -uo pipefail
export PATH="$HOME/.local/bin:$PATH"

# --- dummy AWS credentials (never validated by LocalStack or Moto) ---
{
  echo 'export AWS_ACCESS_KEY_ID=test'
  echo 'export AWS_SECRET_ACCESS_KEY=test'
  echo 'export AWS_DEFAULT_REGION=us-east-1'
} >> "$HOME/.bashrc" 2>/dev/null || true

export AWS_ACCESS_KEY_ID=test
export AWS_SECRET_ACCESS_KEY=test
export AWS_DEFAULT_REGION=us-east-1

echo "==> Starting LocalStack (AWS emulator) on :4566"
localstack start -d >/tmp/localstack-start.log 2>&1 || \
  echo "    (skipped — set your free auth token first: localstack auth set-token <TOKEN>)"

echo "==> Starting Azurite (Azure Storage emulator) on :10000-10002"
mkdir -p "$HOME/workspace/azurite-data"
nohup azurite --silent \
  --location "$HOME/workspace/azurite-data" \
  --debug "$HOME/workspace/azurite-data/debug.log" \
  > /tmp/azurite-start.log 2>&1 &

echo "==> Ready. LocalStack: awslocal s3 ls   |   Azurite conn string: UseDevelopmentStorage=true"
