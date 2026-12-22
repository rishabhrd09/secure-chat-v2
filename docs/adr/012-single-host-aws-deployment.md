# ADR-012: Deploy on one EC2 host with Compose, Caddy and PostgreSQL

**Status:** Accepted (v2, Phase 1)

The relay needs a public HTTPS deployment that a reviewer can reproduce, costs about US$15 a month, and shows real cloud-security controls. The relay is a single process by design: the rate limiter, WebSocket tickets and socket registry live in memory.

## Decision

One EC2 instance (Graviton `t4g.small`, Amazon Linux 2023) runs a Docker Compose stack: Caddy → relay → PostgreSQL 17. Terraform creates everything; nothing is clicked in the console.

- **Edge:** Caddy obtains Let's Encrypt certificates on its own, allows TLS 1.3 only, and offers X25519MLKEM768 (hybrid post-quantum) first. It sends HSTS, caps bodies at 256 KB and requests at 30 seconds, and has its admin API turned off.
- **Isolation:** the relay and Postgres sit on Docker networks with `internal: true`, so they have no route out. Every container is read-only and drops all Linux capabilities, adding back only what it needs: none for the relay and migrate, one for Caddy to bind ports 80 and 443, and five for the Postgres entrypoint. IMDSv2 with hop limit 1 keeps the instance role out of the containers' reach.
- **Access:** no SSH and no port 22. Operators use SSM Session Manager and Run Command, which are authenticated and logged by AWS.
- **Secrets:** the instance generates them on first boot and keeps them in SSM Parameter Store, encrypted with the stack's KMS key. Compose mounts them as files. The database passwords never pass through Terraform state, user-data, CI or a laptop. The invite token is the exception by design: you fetch it to hand it out, and a rotation generates the new one on your laptop.
- **Configuration:** Terraform uploads the stack files to S3. `secure-chat-deploy` syncs them, pulls images by digest, backs up, migrates and recreates what changed. Rolling out a change is `terraform apply` plus one Run Command.
- **Alerts:** an SNS topic emails the operator when the instance stops, when the backup or the start-up fails (`OnFailure=` in the systemd units), and AWS Budgets when the bill grows. The topic is not encrypted with the stack's key: its messages hold no secrets and leave as ordinary email, and CloudWatch would need access to the key that protects the backups.
- **Two-phase apply:** the Elastic IP exists before the instance, so DNS points at it before Caddy asks Let's Encrypt. That avoids failed validations, which count against rate limits.

## Alternatives considered

| Option | Why not now |
|---|---|
| ECS Fargate + ALB + RDS | Roughly three times the monthly cost (load balancer, Fargate, RDS), and the per-process state would need Redis first. It is the next step when the relay needs more than one process. |
| App Runner, Lambda | Poor fit for long-lived WebSockets; less control over TLS (no hybrid post-quantum key exchange). |
| Kubernetes (EKS) | The control plane alone costs more than this whole stack, and nothing here needs it. |
| A PaaS (Fly.io, Render) | Hides exactly the IAM, network and secrets work this phase exists to show. |

## Consequences

- No high availability. A host failure means downtime until `terraform apply -replace` and a restore (RTO about 30 minutes; RPO one day of backups, plus pre-deploy backups).
- Root on the host means control of the relay. It still does not expose message plaintext or client keys (ADR-002), and it cannot rewrite or delete the backup history: it can only add backups.
- The AWS-managed `AmazonSSMManagedInstanceCore` policy allows reading any SSM parameter in the account. An explicit deny in the role's own policy leaves only this stack's parameters. A dedicated account is still the better boundary.
- One client can use up Caddy's memory with 2,000 half-sent requests (471 MB, measured), because Caddy cannot limit connections per address. It restarts within about a second, and the attacker can repeat it. A load balancer or CDN would absorb this, at several times the cost.
- Each control is verified by `deploy/rehearse.sh` locally and in CI: the smoke test, isolation and privilege checks, the restore drill, the invite rotation and the leak gate. `terraform test` checks the settings that only AWS would show to be wrong, without an account.
