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
