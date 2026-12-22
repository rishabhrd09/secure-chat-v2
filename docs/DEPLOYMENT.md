# Deploying Secure Chat v2

This guide takes the relay from your laptop to a public HTTPS address on AWS, then covers how to run it. Commands assume macOS, the repository root as the working directory, and the Mumbai region (`ap-south-1`).

You create the accounts and run every command that touches AWS or DNS yourself. Nothing in this repository holds credentials.

## What gets deployed

```mermaid
flowchart TB
  subgraph you["Your laptop"]
    direction LR
    cli["secure-chat-client"] ~~~ tf["Terraform"]
  end
  subgraph aws["AWS account, ap-south-1"]
    direction TB
    subgraph host["EC2 t4g.small, Amazon Linux 2023"]
      direction LR
      caddy["Caddy<br/>TLS 1.3, hybrid PQ"] -- "internal network" --> relay["Relay<br/>non-root, read-only"] -- "internal network" --> pg[("PostgreSQL 17")]
    end
    subgraph services["AWS services, encrypted with one KMS key"]
      direction LR
      s3[("S3<br/>config, backups, flow logs")] ~~~ ssm["SSM Parameter Store<br/>secrets"] ~~~ ecr[("ECR<br/>relay image")]
    end
    host -. "instance role" .-> services
  end
  subgraph outside["Outside AWS"]
    direction LR
    dns[("DuckDNS<br/>name to Elastic IP")] ~~~ acme["Let's Encrypt"]
  end
  cli -- "HTTPS and WSS" --> caddy
  tf -- "creates" --> aws
  caddy -. "certificate" .-> acme
```

| Layer | What it does | Where |
|---|---|---|
| Edge | Caddy terminates TLS 1.3 only, prefers the hybrid post-quantum group X25519MLKEM768, sends HSTS, caps bodies at 256 KB, proxies WebSockets, and drops the invite-token header from its logs | `deploy/Caddyfile` |
| Relay | The FastAPI relay in production mode. It refuses to start with unsafe settings, connects to Postgres as a role that cannot change the schema, and has no route to the internet | `deploy/compose.yaml` |
| Database | PostgreSQL 17 on an internal network, with two roles: the schema owner (migrations only) and the relay (rows only) | `deploy/postgres/initdb/10-roles.sh` |
| Host | IMDSv2 with hop limit 1 (containers cannot use the instance role), daily security updates, no SSH | `deploy/terraform/compute.tf` |
| AWS | Private VPC with 80/443 only, one KMS key for S3, SSM and ECR, a least-privilege instance role, and flow logs | `deploy/terraform/` |
| Secrets | Generated on the instance at first boot and stored in SSM. The database passwords never pass through Terraform state, user-data, CI or your laptop; the invite token is the one you fetch, to hand it out | `deploy/bin/secure-chat-secrets` |
| Operations | Deploy, nightly verified backups to S3, restore, operator commands | `deploy/bin/`, `deploy/systemd/` |

## What it costs

These are approximate on-demand prices for `ap-south-1` before tax. Check the [AWS Pricing Calculator](https://calculator.aws/) before you start. Accounts registered in India are billed by AISPL in rupees, with GST.

| Item | About |
|---|---|
| EC2 `t4g.small` (2 vCPU, 2 GiB), standard CPU credits | US$12 a month |
| Public IPv4 address (the Elastic IP; charged even while the instance is stopped) | US$3.60 a month |
| 20 GB encrypted gp3 volume | US$2 a month |
| KMS key | US$1 a month |
| S3, flow logs, requests, ECR storage | under US$1 a month |
| **Total** | **about US$20 a month** |

Guardrails:
- Set `budget_alert_email` in `terraform.tfvars` and AWS Budgets emails you at 80% of the monthly budget.
- Standard CPU credits mean a traffic flood slows the relay down; it does not raise the bill.
- `terraform destroy` stops all charges (see [Tearing down](#tearing-down)).
- New AWS accounts may have free-tier credits. Check the Billing console.

## Before you start (once)

1. **AWS account.** Create one, turn on MFA for the root user, and stop using root afterwards. For daily work, create an administrator in IAM Identity Center and sign in with `aws configure sso`. Use an account that runs nothing else: the instance role can read any SSM parameter in the account (see [Security notes](#security-notes)).
2. **Tools.**
   ```bash
   brew install awscli
   ```
   ```bash
   brew tap hashicorp/tap && brew install hashicorp/tap/terraform
   ```
   ```bash
   brew install --cask session-manager-plugin
   ```
   Docker (Colima) is already installed. Check that the AWS CLI works:
   ```bash
   aws sts get-caller-identity
   ```
3. **DuckDNS.** Sign in at [duckdns.org](https://www.duckdns.org) and create a subdomain, for example `yourname.duckdns.org`. DuckDNS signs you in through GitHub, Google or similar, so whoever controls that login controls your hostname: make sure it has MFA. Never share the DuckDNS token shown on that page.

## Step 1: rehearse locally

```bash
./deploy/rehearse.sh
```

This builds the image and starts the production stack on your machine. Caddy signs certificates with its own local CA instead of Let's Encrypt. The script then runs the end-to-end checks through Caddy (every endpoint, with its main error responses), checks isolation and database privileges, runs a backup-and-restore drill, rotates the invite token, and fails if any secret or bearer token appears in any log. If it passes here, the stack is right; what is left is AWS and DNS. `./deploy/rehearse.sh down` removes it.

## Step 2: create the infrastructure (first apply)

The first apply creates everything except the instance: the network, the bucket, the KMS key, the registry and the Elastic IP. That gives you the IP address for DNS before the instance asks Let's Encrypt for a certificate.

```bash
cd deploy/terraform
cp terraform.tfvars.example terraform.tfvars    # set domain = "yourname.duckdns.org"
terraform init
terraform plan -out plan.tfplan                 # read it: about 40 resources, no instance yet
terraform apply plan.tfplan
terraform output elastic_ip
```

## Step 3: point DuckDNS at the Elastic IP

On the DuckDNS page, paste the Elastic IP into **current ip** for your subdomain and press **update ip**. Then check:

```bash
dig +short yourname.duckdns.org
```

It should print the Elastic IP. The DuckDNS TTL is 60 seconds.

## Step 4: build and push the image

The `t4g` instance is arm64 (Graviton), like your Mac, so the build is native. Tags in the registry are immutable, so every build gets its own tag (the commit). Terraform takes the **digest**, never the tag.

```bash
REPO=$(terraform output -raw ecr_repository_url)
aws ecr get-login-password --region ap-south-1 | docker login --username AWS --password-stdin "${REPO%%/*}"
TAG=$(git rev-parse --short=12 HEAD)
docker buildx build --platform linux/arm64 --tag "$REPO:$TAG" --push ../..
echo "relay_image = \"$REPO@$(docker buildx imagetools inspect "$REPO:$TAG" --format '{{.Manifest.Digest}}')\""
docker logout "${REPO%%/*}"
```

Or let GitHub build it. When you push a tag such as `v2.0.0`, the release workflow (`.github/workflows/release.yml`) runs every CI check, builds for amd64 and arm64, pushes to GHCR, scans both platforms and signs the image. Its job summary shows the `relay_image` line and a `cosign verify` command. Run that command before you deploy, because the server does not check signatures itself. Make the GHCR package public, or the instance cannot pull it.

## Step 5: launch the relay (second apply)

Add the `relay_image = "...@sha256:..."` line to `terraform.tfvars`, then:

```bash
terraform plan -out plan.tfplan     # adds the instance and the Elastic IP association
terraform apply plan.tfplan
```

First boot takes three to five minutes. It installs Docker and the pinned Compose plugin, generates the secrets, pulls the images, migrates the database, starts the relay, confirms DNS points at the instance, and then starts Caddy, which fetches the certificate. To watch it:

```bash
eval "$(terraform output -raw shell_command)"
```
```bash
sudo journalctl -u secure-chat -f
```

## Step 6: verify

From the repository root:

```bash
export SECURE_CHAT_INVITE_TOKEN="$(eval "$(terraform -chdir=deploy/terraform output -raw invite_token_command)")"
.venv/bin/python scripts/smoke_test.py --url https://yourname.duckdns.org
```

These are the same checks as in the rehearsal, now over the internet with a Let's Encrypt certificate. They register three throwaway devices and revoke them all. Run them at most once a minute: they use 8 of the 10 registrations an IP may make per minute (they wait and retry if they hit the limit). Two optional outside opinions: [SSL Labs](https://www.ssllabs.com/ssltest/) for the TLS configuration, and [securityheaders.com](https://securityheaders.com/) for the headers.

To check the post-quantum key exchange yourself (Homebrew's OpenSSL is 3.5 or newer):

```bash
echo | /opt/homebrew/opt/openssl@3/bin/openssl s_client -connect yourname.duckdns.org:443 -brief 2>&1 | grep -E "Protocol|group"
```

It should show `TLSv1.3` and `X25519MLKEM768`.

## Step 7: use it

You and a friend each do this on your own laptop. Neither needs a copy of this repository, only Python 3.11 or newer, Git, [pipx](https://pipx.pypa.io) and the client:

```bash
pipx install "git+https://github.com/rishabhrd09/secure-chat-v2"
```

Over a channel you already trust, give your friend the relay's address, the invite token and your device name, and get theirs. The invite token lets anyone register, so treat it like a password. Then each of you creates a device with a name of your own, and registers it. `register` asks for the invite token:

```bash
secure-chat-client init alice-laptop
```
```bash
secure-chat-client register --server https://yourname.duckdns.org
```

The device lives in the encrypted file `.secure-chat-client.json` in the current folder, so run every command from the same folder, or name the file with `--state`.

Call each other, and compare the safety number. Both of you must see the same 60 digits:

```bash
secure-chat-client fingerprint bob-laptop
```

Now talk. `listen` shows what is waiting and then every new message; `send`, in a second terminal, asks for your message:

```bash
secure-chat-client listen
```
```bash
secure-chat-client send bob-laptop
```

Messages for someone who is offline wait on the relay, encrypted, for up to 30 days.

## Operations runbook

Run Terraform commands from `deploy/terraform`. Host commands run through Session Manager (`eval "$(terraform output -raw shell_command)"`), or non-interactively through Run Command.

### Deploy a new release

Build and push a new image (step 4), update `relay_image`, run `terraform apply`, then:

```bash
eval "$(terraform output -raw deploy_command)"
```

The host syncs the stack files from S3, pulls the image by digest, backs up the database, runs migrations as the schema owner, and recreates only the containers that changed. Changes to `compose.yaml`, the Caddyfile or the scripts ship the same way.

To roll back a release that did not change the schema, set the previous digest, run `terraform apply`, and deploy.

A release that changed the schema needs one more step, because the older relay refuses a newer schema. Every deploy prints the name of the backup it took just before migrating (`backup written: …`). Then:

1. Set the previous digest and run `terraform apply`.
2. On the host, restore that pre-upgrade backup and leave the services stopped:
   ```bash
   sudo secure-chat-restore --no-start secure_chat-<timestamp of the upgrade>.dump
   ```
3. Run the deploy command. It starts the previous release on the restored schema.

To read a Run Command's output:

```bash
aws ssm list-command-invocations --region ap-south-1 --details --command-id <CommandId from the deploy output>
```

### Rotate the invite token

```bash
token_file=$(mktemp) && python3 -c 'import secrets; print(secrets.token_hex(32), end="")' > "$token_file"
aws ssm put-parameter --region ap-south-1 --name /secure-chat/invite_token --type SecureString \
  --key-id alias/secure-chat --overwrite --value "file://$token_file" && rm -f "$token_file"
eval "$(terraform output -raw deploy_command)"
```

The deploy notices that the secret changed and recreates the relay. The old token stops working; registered devices are unaffected. `deploy/rehearse.sh` checks exactly this on every run.

### Revoke a lost device

On the host:

```bash
sudo secure-chat-admin revoke-device bob-laptop --reason lost
```

The token stops working immediately, messages queued to and from that device are purged, and the device ID can never be registered again.

### Backups and restore

A systemd timer dumps the database every night at about 03:00 IST, checks that the dump is readable, and uploads it to `s3://<bucket>/backups/`. Backups are kept for 30 days (`backup_retention_days`). They are write-once for the instance: it may only create new backup objects (S3 refuses a write that would replace one) and cannot delete them. To list them:

```bash
aws s3 ls "s3://$(terraform output -raw bucket)/backups/"
```

On the host:

```bash
sudo secure-chat-backup                                          # take one now
sudo secure-chat-restore                                         # restore the newest
sudo secure-chat-restore secure_chat-20261014T213000Z.dump       # or a specific one
```

A restore stops Caddy and the relay, replays the dump in one transaction as the schema owner (never the superuser), runs migrations and starts everything again. Devices registered after the backup must register again. After a suspected compromise, always name a backup from before it: the host cannot alter old backups, but it could have added new ones. Once a month, run `./deploy/rehearse.sh`, which includes a restore drill, or restore a real backup on a scratch stack.

### Logs

On the host:

```bash
cd /opt/secure-chat/stack && sudo docker compose --env-file release.env logs --since 1h relay caddy
```

The relay writes one JSON object per line: access lines with route, status, duration, client IP and request ID; `audit` lines for security decisions (registrations, refused invites, revocations, denied acknowledgements); and WebSocket refusals with a reason. Caddy's access log carries the same `X-Request-ID`. Logs rotate at 10 MB × 5 per container. Shipping them to a SIEM is Phase 3.

### Patching

- **Host:** `dnf-automatic` applies security updates daily. Kernel updates need a reboot: `sudo dnf needs-restarting -r`, then `sudo reboot` in a quiet hour. Containers come back on their own.
- **Images:** Dependabot proposes new base-image digests weekly. Merge, rebuild, deploy.
- **Python dependencies:** Dependabot opens pull requests; CI checks the lock files, runs the tests, and fails on any known vulnerability.

### Rotating the database passwords

The passwords are fixed when the database volume is first created. The simplest rotation is a rebuild: back up, replace the instance with `terraform apply -replace='aws_instance.relay[0]'` after deleting the three database parameters in SSM, then restore. To rotate the relay's password in place instead, open `psql` in the database container, run `\password secure_chat_app`, store the same value in SSM, and deploy:

```bash
cd /opt/secure-chat/stack && sudo docker compose --env-file release.env exec --user postgres postgres psql --dbname=secure_chat
```

### If you suspect the host is compromised

1. **Contain.** Stop the public service with `cd /opt/secure-chat/stack && sudo docker compose --env-file release.env stop caddy`, or remove the security group's ingress rules in the console.
2. **Preserve evidence.** Snapshot the volume (`aws ec2 create-snapshot`), and copy the logs and `/var/log` off the host.
3. **Rotate.** Rotate the invite token. Delete the database parameters so new ones are generated. Revoke devices that may be affected. Device tokens are stored only as hashes, so a database copy does not reveal them.
4. **Rebuild.** Replace the instance from known-good code and image digests, then restore a backup taken before the compromise, by name: `sudo secure-chat-restore secure_chat-<timestamp>.dump`.
5. **Tell users** what was exposed. Message content was never on the server; routing metadata and queued ciphertext were.

## Tearing down

```bash
terraform apply -var allow_destroy_with_data=true    # lets destroy empty the bucket and the registry
terraform destroy -var allow_destroy_with_data=true
aws ssm delete-parameters --region ap-south-1 --names \
  /secure-chat/postgres_superuser_password /secure-chat/db_owner_password \
  /secure-chat/db_app_password /secure-chat/invite_token
```

The SSM parameters were created by the instance, not by Terraform, so `destroy` does not delete them. The KMS key is scheduled for deletion after 30 days. **Point your DuckDNS name somewhere else, or delete it.** A name that still points at a released Elastic IP can be taken over by whoever gets that IP next, and they could then get certificates for your name.

## Troubleshooting

| Symptom | Likely cause | Check |
|---|---|---|
| `curl: (35)` TLS error right after launch | Caddy is still waiting for DNS or the certificate | `journalctl -u secure-chat`; `docker compose logs caddy`; does `dig` return the Elastic IP? |
| Caddy logs `too many failed authorizations` | DNS did not point at the instance during validation | Wait an hour (Let's Encrypt rate limit) and fix DNS. Caddy retries by itself; to retry at once: `cd /opt/secure-chat/stack && sudo docker compose --env-file release.env restart caddy` |
| 502 from Caddy | The relay is not healthy | `docker compose ps`; `docker compose logs relay migrate` |
| The relay exits with `refusing to start in production` | An unsafe setting; the message lists each one | `docker compose logs relay` |
| The relay exits with `SchemaOutdated` | Migrations did not run | `docker compose logs migrate` |
| Registration returns 403 | Missing or wrong invite token | `echo ${#SECURE_CHAT_INVITE_TOKEN}` (64), run the invite token command again |
| Registration returns 507, `this relay has no room for another device` | 50 devices are active, the limit | List them with `SELECT id, created_at FROM devices WHERE NOT revoked;` (how to open `psql`: see [Rotating the database passwords](#rotating-the-database-passwords)) and [revoke](#revoke-a-lost-device) those nobody uses, or set `SECURE_CHAT_MAX_ACTIVE_DEVICES` for the relay in `deploy/compose.yaml` and deploy |
| `send` reports 507, `too many of your messages are still waiting for delivery` | 200 of this sender's messages have not been fetched yet | Nothing is lost: the client keeps the message and tries again. The recipients have to run `sync` |
| `start-session` fails | Session Manager plugin missing, or the instance is not registered yet | `brew install --cask session-manager-plugin`; wait a minute after launch |
| Image pull `denied` | Private GHCR package, or the digest is not in the ECR repository | Make the package public, or push to the Terraform-created ECR repository |

## Security notes

What this deployment adds, and what it does not change, is in the [threat model](THREAT_MODEL.md#deployment-phase-1) and [security claims](SECURITY_CLAIMS_AND_LIMITATIONS.md). The design decisions are in [ADR-012](adr/012-single-host-aws-deployment.md), [ADR-013](adr/013-invite-only-registration.md) and [ADR-014](adr/014-migrations-and-least-privilege-database-roles.md).

Known residual risks:
- **One host.** There is no high availability, and a root compromise of the host compromises the relay. It still does not expose message plaintext or client keys.
- **Account-wide SSM read.** The AWS-managed Session Manager policy lets the instance read any SSM parameter in the account. That is why this stack needs an account of its own.
- **DNS.** Whoever controls the DuckDNS login can point the name elsewhere and get a certificate for it. Clients would then send their bearer tokens there. E2EE still protects message content, and safety numbers detect substituted keys. Optionally, watch certificate transparency for your name, for example with crt.sh.
- **Open egress destinations.** Outbound traffic is limited to ports 80 and 443, but not to specific destinations (recorded as an accepted risk in `network.tf`).
- **The protocol is still educational.** See [ADR-003](adr/003-educational-protocol-not-production-signal.md).
