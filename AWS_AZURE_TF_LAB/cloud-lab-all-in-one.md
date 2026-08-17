# Cloud IaaS Simulation Lab — Setup Package & Usage Plan

Everything below is one document. If file downloads are restricted on your network,
copy each fenced code block into a file at the path shown above it, preserving the
folder structure, then follow the usage plan.

---

## Usage plan

**1. Recreate the folder structure below** (either by copying each block manually,
or by downloading the individual files listed further down if that works for you):

```
cloud-lab/
├── README.md
├── .devcontainer/
│   ├── devcontainer.json
│   ├── setup.sh
│   └── start-services.sh
└── examples/
    ├── aws/
    │   ├── main.tf
    │   └── moto_practice.py
    ├── azure/
    │   └── blob_practice.py
    ├── optional-heavy-emulators-compose.yml
    └── servicebus-config.json
```

**2. Push `cloud-lab/` to a new GitHub repository** (public or private).

**3. Open it in GitHub Codespaces**: on the repo page → **Code → Codespaces →
Create codespace on main**. First build takes ~2-3 minutes while `setup.sh` installs
LocalStack, tflocal, Moto, Azurite, and Azure Functions Core Tools.

**4. One-time step:** get a free LocalStack auth token at `app.localstack.cloud`,
then run `localstack auth set-token <YOUR_TOKEN>` in the Codespace terminal.

**5. Try it immediately:**
```bash
cd examples/aws
tflocal init && tflocal apply -auto-approve
awslocal s3 ls

cd ../azure
python3 blob_practice.py
```

**Alternative — Gitpod:** visit `https://gitpod.io/#<your-repo-url>`; Gitpod reads
the same `.devcontainer/devcontainer.json` automatically, no extra config needed.

**No-repo-needed alternatives**, if you'd rather not push anything anywhere:
- **HashiCorp's Terraform Sandbox** — `developer.hashicorp.com/terraform/sandbox` —
  free, browser-based, Docker + LocalStack already preinstalled.
- **Killercoda** — `killercoda.com` — free community AWS/Terraform/Docker scenarios.
- **Microsoft Learn sandbox** — bundled into Azure learning modules — a real,
  time-boxed Azure subscription, no credit card, for VM/VNet exercises that have
  no local emulator.

---

## File: `.devcontainer/devcontainer.json`

```json
{
  "name": "cloud-iaas-simulation-lab",
  "image": "mcr.microsoft.com/devcontainers/base:ubuntu-24.04",

  "features": {
    "ghcr.io/devcontainers/features/docker-in-docker:2": {
      "version": "latest",
      "moby": true
    },
    "ghcr.io/devcontainers/features/python:1": {
      "version": "3.12"
    },
    "ghcr.io/devcontainers/features/node:1": {
      "version": "20"
    },
    "ghcr.io/devcontainers/features/terraform:1": {
      "version": "latest",
      "tflint": "false"
    },
    "ghcr.io/devcontainers/features/azure-cli:1": {
      "version": "latest"
    }
  },

  // Runs once, the first time the container is built
  "postCreateCommand": "bash .devcontainer/setup.sh",

  // Runs every time the container (re)starts / on Codespace resume
  "postStartCommand": "bash .devcontainer/start-services.sh",

  "forwardPorts": [4566, 10000, 10001, 10002, 7071, 5000],
  "portsAttributes": {
    "4566": { "label": "LocalStack (AWS emulator)" },
    "10000": { "label": "Azurite - Blob" },
    "10001": { "label": "Azurite - Queue" },
    "10002": { "label": "Azurite - Table" },
    "7071": { "label": "Azure Functions Core Tools" },
    "5000": { "label": "moto_server (optional)" }
  },

  "customizations": {
    "vscode": {
      "extensions": [
        "hashicorp.terraform",
        "ms-python.python",
        "ms-azuretools.vscode-azurefunctions",
        "ms-azuretools.vscode-docker"
      ]
    }
  },

  "remoteUser": "vscode"
}
```

## File: `.devcontainer/setup.sh`

```bash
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
```

## File: `.devcontainer/start-services.sh`

```bash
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
```

## File: `examples/aws/main.tf`

```hcl
terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region = "us-east-1"
}

# Exercise 1 — S3 bucket lifecycle
resource "aws_s3_bucket" "training" {
  bucket = "senthil-localstack-training"
}

# Exercise 2 — DynamoDB table + item
resource "aws_dynamodb_table" "servers" {
  name         = "servers"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "hostname"

  attribute {
    name = "hostname"
    type = "S"
  }
}

# Run with:
#   cd examples/aws
#   tflocal init
#   tflocal apply -auto-approve
#   awslocal s3 ls
#   awslocal dynamodb list-tables
#   tflocal destroy -auto-approve
```

## File: `examples/aws/moto_practice.py`

```python
"""
Run with: python3 examples/aws/moto_practice.py
No Docker, no signup — Moto mocks boto3 calls in-process.
"""
from moto import mock_aws
import boto3


@mock_aws
def s3_lifecycle():
    s3 = boto3.client("s3", region_name="us-east-1")
    s3.create_bucket(Bucket="moto-training")
    print("Buckets:", [b["Name"] for b in s3.list_buckets()["Buckets"]])
    s3.delete_bucket(Bucket="moto-training")


@mock_aws
def dynamodb_lifecycle():
    ddb = boto3.resource("dynamodb", region_name="us-east-1")
    table = ddb.create_table(
        TableName="servers",
        KeySchema=[{"AttributeName": "hostname", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "hostname", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
    )
    table.put_item(Item={"hostname": "rhel9-web01"})
    print("Item:", table.get_item(Key={"hostname": "rhel9-web01"}).get("Item"))


if __name__ == "__main__":
    s3_lifecycle()
    dynamodb_lifecycle()
```

## File: `examples/azure/blob_practice.py`

```python
"""
Run with: python3 examples/azure/blob_practice.py
Requires Azurite running (start-services.sh starts it automatically).
"""
from azure.storage.blob import BlobServiceClient

CONN_STR = "UseDevelopmentStorage=true"


def blob_lifecycle():
    client = BlobServiceClient.from_connection_string(CONN_STR)
    container = client.get_container_client("iaas-lab")
    if not container.exists():
        client.create_container("iaas-lab")

    container.upload_blob("note.txt", b"hello from Azurite", overwrite=True)
    print("Blobs:", [b.name for b in container.list_blobs()])


if __name__ == "__main__":
    blob_lifecycle()
```

## File: `examples/optional-heavy-emulators-compose.yml`

```yaml
# Optional — Cosmos DB Emulator and Service Bus Emulator are heavier
# than LocalStack/Azurite. Run these only if your Codespace machine type
# has enough cores/RAM (4-core or larger recommended).
#
# Usage:
#   docker compose -f examples/optional-heavy-emulators-compose.yml up -d
#
# Cosmos DB Emulator Data Explorer: https://localhost:8081/_explorer/index.html
# Service Bus Emulator connection:  Endpoint=sb://localhost;...;UseDevelopmentEmulator=true;

version: "3.8"
services:
  cosmos-emulator:
    image: mcr.microsoft.com/cosmosdb/linux/azure-cosmos-emulator
    ports:
      - "8081:8081"
      - "10250-10255:10250-10255"
    mem_limit: 3g

  servicebus-sql-edge:
    image: mcr.microsoft.com/azure-sql-edge:latest
    environment:
      ACCEPT_EULA: "Y"
      MSSQL_SA_PASSWORD: "yourStrong(!)Password"
    ports:
      - "1433:1433"

  servicebus-emulator:
    image: mcr.microsoft.com/azure-messaging/servicebus-emulator:latest
    depends_on:
      - servicebus-sql-edge
    environment:
      SQL_SERVER: servicebus-sql-edge
      MSSQL_SA_PASSWORD: "yourStrong(!)Password"
      ACCEPT_EULA: "Y"
    ports:
      - "5672:5672"
      - "5300:5300"
    volumes:
      - ./servicebus-config.json:/ServiceBus_Emulator/ConfigFiles/Config.json
```

## File: `examples/servicebus-config.json`

```json
{
  "UserConfig": {
    "Namespaces": [
      {
        "Name": "sbemulatorns",
        "Queues": [
          {
            "Name": "incident-queue",
            "Properties": {
              "DeadLetteringOnMessageExpiration": true,
              "DefaultMessageTimeToLive": "PT1H",
              "MaxDeliveryCount": 3
            }
          },
          { "Name": "patch-jobs" }
        ],
        "Topics": [
          {
            "Name": "alerts",
            "Subscriptions": [
              { "Name": "oncall-sub" }
            ]
          }
        ]
      }
    ],
    "Logging": { "Type": "File" }
  }
}
```

## File: `README.md`

```markdown
# Cloud IaaS Simulation Lab — ready-to-open online environment

Zero local install. Opens directly in your browser via GitHub Codespaces or Gitpod,
with LocalStack, tflocal, Moto, Azurite, and Azure Functions Core Tools preinstalled —
matching every exercise and case study in the companion guide
(`cloud-iaas-simulation-lab.html`).

## Option A — GitHub Codespaces (recommended, free tier: 60 core-hours/month)

1. Push this folder to a new GitHub repository (public or private).
2. On the repo page: **Code → Codespaces → Create codespace on main**.
3. Wait ~2-3 minutes for the first build (installs everything in `setup.sh`).
4. A terminal opens in-browser. LocalStack and Azurite are already running
   (`start-services.sh` runs automatically on every start/resume).
5. Try it immediately:
   ```bash
   cd examples/aws
   tflocal init && tflocal apply -auto-approve
   awslocal s3 ls

   cd ../azure
   python3 blob_practice.py
   ```

## Option B — Gitpod (also free tier available)

1. Push this folder to GitHub.
2. Visit `https://gitpod.io/#<your-repo-url>` — Gitpod reads the same
   `.devcontainer/devcontainer.json` automatically.

## What's preinstalled

| Tool | Purpose | Port |
|---|---|---|
| LocalStack | AWS emulator | 4566 |
| tflocal / awslocal | Terraform & CLI wrappers for LocalStack | — |
| Moto (`moto[all]`) | Pure-Python AWS mock | — |
| moto_server | Standalone Moto HTTP endpoint (start manually: `moto_server -p 5000`) | 5000 |
| Azurite | Azure Storage emulator (Blob/Queue/Table) | 10000-10002 |
| Azure Functions Core Tools | Local serverless runtime | 7071 |
| Terraform, Azure CLI | Core IaC/CLI tooling | — |

**Heavier, optional:** Cosmos DB Emulator and the Azure Service Bus Emulator are in
`examples/optional-heavy-emulators-compose.yml` — run manually with
`docker compose -f examples/optional-heavy-emulators-compose.yml up -d` on a 4-core-or-larger
Codespace machine type, since they're too heavy to auto-start on the default 2-core tier.

## One-time step for LocalStack

The free Hobby plan needs a one-time auth token (registration is free, non-commercial use):

```bash
localstack auth set-token <YOUR_TOKEN>
```

Get a token at https://app.localstack.cloud

## Folder layout

```
.devcontainer/          # environment definition — edit here to add/remove tools
examples/aws/           # starter Terraform + Moto scripts (exercises 1-2)
examples/azure/         # starter Azurite/Blob script (exercise 1)
examples/optional-heavy-emulators-compose.yml   # Cosmos DB + Service Bus emulators
```

## No-build alternatives (use these right now, nothing to push anywhere)

If you'd rather not set up a repo at all:

- **HashiCorp's official Terraform Sandbox** — `developer.hashicorp.com/terraform/sandbox`
  Free, browser-based, Docker + LocalStack preinstalled, a pre-wired provider override file
  included. Best single click for Terraform + LocalStack practice specifically.
- **Killercoda** — `killercoda.com` — free browser scenarios covering AWS, Terraform, Docker;
  community-authored, session-based, no signup required for free scenarios.
- **Microsoft Learn sandbox** — bundled into Microsoft Learn's Azure modules — a genuine
  time-boxed Azure subscription, no credit card, for the VM/VNet/ARM exercises that have
  no local emulator equivalent.
```
