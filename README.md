# BakarCipher EndpointGuard

**Monitor. Detect. Investigate. Protect.**

A defensive EDR mini system: a FastAPI modular monolith, React security console and separately deployable, visible Python agent. Enrollment → telemetry → stored observations → structured detections → evidence-backed alerts → investigation → PDF/CSV export is implemented. The console starts empty; it contains no seeded endpoints, fabricated telemetry or synthetic threat findings. Only the public network illustration is demo content.

## Architecture and features

| Component | Implementation |
|---|---|
| Web console | React and TypeScript in `frontend/`, built with Vite |
| API and detection | FastAPI and Uvicorn in `backend/main.py`, with detection logic in `backend/detection.py` |
| Data layer | SQLAlchemy models and Alembic migrations, with SQLite for local use and PostgreSQL configuration for deployment |
| Endpoint agent | Python in `agent/`, using psutil for telemetry, watchdog for file changes and HTTPX for delivery |
| Reports | ReportLab for PDF and Python CSV generation |

- React, Vite, TypeScript, Tailwind, Radix/shadcn-style shared controls, Motion, Recharts, TanStack Query, React Router and Lucide.
- Midnight Aurora colors, responsive console, reduced-motion support, keyboard focus, public landing and split-screen authentication.
- FastAPI, SQLAlchemy, Alembic; SQLite locally, PostgreSQL deployment configuration.
- Argon2id passwords, email verification, reset links, opaque HttpOnly sessions, CSRF and origin validation, role checks, session revocation and audit logs.
- One-use, 15-minute enrollment tokens; hashed agent credentials, rotation and revocation.
- Real process and network metadata, heartbeats, bounded batch ingestion, idempotent event IDs, client observation timestamps and server receipt-based connectivity.
- SHA-256 file baselines and created/modified/deleted events, exclusions, size/count limits, and watchdog monitoring in explicitly approved directories.
- Safe JSON conditions, thresholds, time windows, suppression, rule CRUD and stored-event testing.
- Alert status, analyst assignment, notes, evidence IDs and related observations.
- Local IP/domain/SHA-256 indicators with source, confidence and expiration; matching on new ingestion.
- Authorized SSE invalidation with keepalives, session revalidation, bounded connection duration and native browser reconnection.
- Six PDF/CSV exports, export history records, retention settings, staff administration and audit trails.

`backend/database.py` defines users, sessions, one-use tokens, endpoints, events, rules, alerts, notes, indicators, reports, settings and audit records. Event kinds normalize process, network, heartbeat, file, authentication and system observations into an indexed event store. Alert records hold investigation state; notes and evidence references link the investigation. File baselines remain in the agent's local SQLite database. This avoids storing file contents centrally.

## 🖥️ Application Preview

![BakarCipher EndpointGuard Application Preview](./application-preview.png)

**Monitor. Detect. Investigate. Protect.**

*Endpoint Detection and Response Platform.*

---

## Local setup — Windows

Python 3.12+ and Node 22.12+ recommended. Open PowerShell in the repository.

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.lock.txt
npm ci
Copy-Item .env.example .env
```

For local sign-in, follow the [demo account setup](#demo-account-setup) before starting the backend.

```powershell
python run.py migrate
python run.py backend
# In a second terminal:
npm run dev -- --host localhost
```

Open **http://localhost:5173** to reach the landing page and sign in. `PUBLIC_URL` must exactly match the browser origin. Do not interchange `localhost` and `127.0.0.1` for the console origin.

If Windows reserves port 8000, use an available port:

```powershell
$env:API_PORT='18765'
python run.py backend
# In the frontend terminal:
$env:API_PROXY_TARGET='http://127.0.0.1:18765'
npm run dev -- --host localhost
```

This workspace also supports installed dependencies in `.python-packages`: `python run.py` discovers that directory automatically. A normal virtual environment is preferred for new installs. `requirements.lock.txt` records the dependency versions used during verification; `package-lock.json` locks frontend dependencies.

## Kali / Linux setup

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.lock.txt
npm ci
cp .env.example .env
# Edit .env using the demo account setup below.
python run.py migrate
python run.py backend
# Separate terminal:
npm run dev -- --host localhost
```

Install your distribution's Python venv package if `ensurepip` is unavailable. Do not install Python packages into Kali's system Python. Most process observations work without root; network and security log visibility depends on OS permissions. Grant only the read access your authorized monitoring needs.

## Demo account setup

Use a local development instance with a separate SQLite database. In your private `.env`, set `DEV_ADMIN_EMAIL` to an address you control and `DEV_ADMIN_PASSWORD` to a unique password of at least 14 characters. Start the backend, then sign in at `/login`. This development-only bootstrap creates a verified administrator on first startup. On later starts the account retains its current password.

To demonstrate least-privilege access, register a second account at `/register`, verify it using the local outbox and sign in as a viewer. The demo administrator can assign another role from the console. Keep both credentials, verification links and local data out of GitHub. The console starts without endpoint data. Enroll an authorized test endpoint if the demo needs telemetry.

## Registration, email and administration

In development, register at `/register` and verify the email before signing in. New registrations are VIEWER accounts. In production, administrators provision workspace accounts. Set `ALLOW_PUBLIC_REGISTRATION=true` only if anyone who verifies an email address should be able to view workspace telemetry. In development without SMTP, short-lived links are written to the ignored `dev-outbox/` directory. Keep those credentials private and delete used messages. SMTP uses STARTTLS and optional credentials. Delivery failures leave the transaction uncommitted so registration can be retried.

Forgot-password and reset-password routes use one-use, 30-minute tokens. Reset revokes all sessions. Staff created by an administrator must also verify email. An administrator cannot block or demote their own account through the console.

| Role | Access |
|---|---|
| `VIEWER` | Read operational data, including endpoints, telemetry and alerts |
| `SOC_ANALYST` | Viewer access plus alert updates, assignment, notes, rule testing and operational exports |
| `SOC_MANAGER` | Analyst access plus enrollment, endpoint revocation, rules, indicators and audit activity exports |
| `SUPER_ADMIN` | Manager access plus staff and role administration, session revocation, retention settings, health and audit views |

To provision an initial administrator, set both `INITIAL_ADMIN_EMAIL` and `INITIAL_ADMIN_PASSWORD`. Store the password in a production secret manager or a private, ignored local `.env`. Run migrations before starting an existing database. On startup the seeder creates one verified, active `SUPER_ADMIN` with an Argon2id hash and `must_change_password=true`. Repeated startup preserves existing account state.

The initial account can sign in immediately, then must enter its current password and choose a different password of at least 12 characters. Both UI and backend deny workspace access until this step completes. Changing the password rotates the browser session/CSRF token and revokes all previous sessions. Remove the initial secret from deployment configuration after provisioning; keep it in a secret manager only when needed for first-run deployment. Existing development-only bootstrap settings retain their earlier behavior.

For an instance with registration enabled, register and verify the first account, then have the trusted local operator promote it:

```bash
python scripts/promote_admin.py your-verified-address@example.com
# Docker deployment:
docker compose exec api python scripts/promote_admin.py your-verified-address@example.com
```

This explicit local operation records an audit entry and requires a verified, unblocked account. Restrict database and host access to trusted operators.

## Agent installation and enrollment

On each **authorized endpoint**, install Python and `requirements.txt` (or just `psutil`, `watchdog`, `httpx`). Copy the `agent/` package. The agent runs in a terminal and installs no service, startup hook or persistence mechanism.

1. In Agent Management, a manager generates a single-use enrollment token.
2. Copy `agent/config.example.json` to `agent/config.json`.
3. Set `server` to the HTTPS deployment origin. Set approved `watch_directories`; the default list is empty. Whole disks and home roots are rejected.
4. Configure exclusions, interval, file size/count and process/network limits.
5. Transfer the enrollment token securely and set it in the endpoint environment.

```powershell
$env:ENDPOINTGUARD_ENROLLMENT_TOKEN='<your short-lived token>'
python run.py agent --enroll
# After enrollment, clear the token. Subsequent launches:
Remove-Item Env:ENDPOINTGUARD_ENROLLMENT_TOKEN
python run.py agent
```

```bash
export ENDPOINTGUARD_ENROLLMENT_TOKEN='<your short-lived token>'
python -m agent.endpointguard --enroll
unset ENDPOINTGUARD_ENROLLMENT_TOKEN
python -m agent.endpointguard
```

`--once` performs one bounded collection/delivery cycle. `--rotate-token` rotates credentials and updates local identity. Rotation is server-first: if interrupted before the new identity is saved, revoke the endpoint and re-enroll with a fresh state directory.

For a local-only trial set `server` to `http://127.0.0.1:8000` (or your chosen port) and `allow_local_http` to `true`. HTTP is accepted only for explicit loopback addresses. HTTPS certificate validation stays enabled; a private CA can be supplied using `ca_bundle` in the agent config.

Identity and buffered metadata live in `state_dir`. On Linux the state directory and identity are restricted to the owner. On Windows use a private, user-owned directory and restrict its NTFS ACL; do not place it in shared storage. The server stores credential hashes. Lost or copied agent credentials should be revoked immediately.

### File integrity

The first scan creates local SHA-256 baselines. Existing baselines detect changes across restarts. Watchdog captures changes while running. Hashes and paths are uploaded, **never contents**. Exclusions use filename-pattern matching on full paths. Oversized files, symlinks and files beyond count limits are skipped. Offline create-and-delete activity cannot be reconstructed. Persistence-related path classification recognizes selected cron, systemd and Startup paths only when those directories are explicitly watched.

### Selected OS logs

`collect_os_logs` defaults to `false`. Enable it only with authorization and appropriate read privileges. Windows queries fixed Security event codes 4625 (failed logon) and 1102 (audit log cleared). Linux queries bounded journald records for authentication failure and audit-disabled indicators. Raw messages, usernames and authentication secrets are not uploaded. Systems without journald are reported as unsupported; there is no syslog file tailer. Unavailable permissions generate visible warnings. Event 1102 indicates an audit log clear; validate the context rather than assuming the logging service was disabled.

### Stopping and uninstalling

Press Ctrl+C. Revoke the agent in its endpoint detail page. Remove the agent package/config and its state directory when the retained local evidence is no longer needed. No remote command, remote shell, endpoint containment or software uninstall is performed by the server.

## Detection rules and evidence

Nine built-in rules cover authentication failure bursts, temporary execution paths, unexpected privileged flags, logging indicators, persistence paths, protected file changes, unexpected outbound flags and heartbeat loss. Rules only produce alerts from stored evidence.

Conditions use `kind`, `field`, `op` (`eq` or `contains_any`) and `value`. Rule fields are allowlisted. Thresholds count matching events per endpoint in the configured window; suppression prevents repeated alerts in a bounded interval. MITRE mappings are included only for relevant categories. A rule test evaluates conditions over the newest 5,000 events without creating alerts or applying live threshold/suppression semantics.

The agent only flags privilege or outbound policy violations when you explicitly configure `unexpected_privileged_names` (Linux effective UID 0) or `unexpected_outbound_ports`. These lists default to empty. No unsupported claim is made from ordinary admin processes or outbound traffic. IOC matches and observed temporary executable paths work directly from collected metadata. Domains are matched only when a producer supplies a domain; the agent does not inspect DNS packets or browser activity. The process tree uses real parent PIDs. An additional heuristic flags selected Office applications launching shell/script interpreters; legitimate automation may match and requires review.

An endpoint is Online only when a non-revoked agent has a heartbeat received within 180 seconds. Maintenance checks every 30 seconds and can generate heartbeat-loss evidence. Offline status does not prove tampering. A compromised endpoint can falsify telemetry; agent authentication identifies a credential, not hardware integrity.

## Reports

Reports: Endpoint Security Summary, Threat Detection, File Integrity, Endpoint Investigation, Agent Health, Analyst Activity. Select all endpoints or one endpoint (audit activity is organization-wide). PDF contains a cover, scope/date, real counts, findings, evidence references, recommendations, limitations and page numbers. CSV protects cells against formula injection. Exports include up to 1,000 primary records; investigation exports add up to 1,000 related notes. Security Summary and Threat Detection share the alert findings dataset. Export metadata and actions are persisted; generated file bytes are returned directly.

## Database, production and TLS

Local setup uses `endpointguard.db` by default. Run `python run.py migrate` from the project root to apply the schema. For PostgreSQL, set `DATABASE_URL` in private configuration using the `postgresql+psycopg` driver. URL-encode special characters in database credentials. Apply `python run.py migrate` before production startup. Development creates missing tables automatically; Alembic tracks the schema through its initial migration and the initial-password-change migration. Back up the database before migrations. Future schema changes need explicit migrations; editing model metadata is not an upgrade strategy.

`compose.yaml` provides PostgreSQL, the app and a Caddy HTTPS proxy. Set `DOMAIN`, `POSTGRES_PASSWORD` (URL-safe or encoded appropriately), SMTP values and correct DNS, then run `docker compose up --build -d`. Caddy needs inbound 80/443 and certificate issuance access. Backend and database ports are not publicly exposed. The production image builds and serves the React console from the same origin as the API. TLS is terminated by Caddy; secure cookies, HSTS and production CSP are enabled. Production refuses startup without HTTPS `PUBLIC_URL` and `SMTP_HOST`.

Environment variables:

| Variable | Purpose |
|---|---|
| `APP_ENV` | `development` or `production` |
| `DATABASE_URL` | SQLite/PostgreSQL connection string |
| `PUBLIC_URL` | Exact console origin used for links and CSRF |
| `DEV_ADMIN_EMAIL`, `DEV_ADMIN_PASSWORD` | Optional legacy development-only bootstrap |
| `INITIAL_ADMIN_EMAIL`, `INITIAL_ADMIN_PASSWORD` | Idempotent active admin seeder; initial password change enforced |
| `ALLOW_PUBLIC_REGISTRATION` | Production opt-in for self-registration with viewer access |
| `SMTP_HOST`, `SMTP_PORT` | STARTTLS mail host and port (587 default) |
| `SMTP_FROM`, `SMTP_USER`, `SMTP_PASSWORD` | Mail sender and optional authentication |
| `API_PORT` | Local Python launcher port (8000 default) |
| `API_PROXY_TARGET` | Vite development proxy target |
| `ENDPOINTGUARD_ENROLLMENT_TOKEN` | Short-lived agent enrollment credential |

Use a single API worker: the local auth rate limiter is in-memory. For multiple replicas, replace it with a shared limiter and coordinate maintenance. Configure reverse-proxy connection/rate limits, backups, SMTP delivery monitoring and database capacity before public deployment. Neither PostgreSQL nor Docker/TLS deployment was exercised in the Windows verification environment.

## Testing

```bash
python run.py test -q
npm test
npm run build
npx playwright install chromium
npm run test:e2e
```

API tests use an isolated temporary SQLite database. Browser tests start isolated local servers (API port 18765, console port 5173), generate an ephemeral administrator password and exercise public pages, all authenticated navigation, desktop/mobile layouts, and a real local agent confined to a temporary approved watch directory. The agent test verifies real metadata, a real hash change alert and PDF export. Screenshots are written to ignored `test-results/`. Do not run browser tests against an existing production server. Windows sandbox restrictions can prevent local Python event-loop sockets; run in a terminal with localhost networking permitted.

## Screenshots

The Playwright suite captures desktop and mobile overview screenshots in `test-results/`, along with an overview after local test-agent enrollment. These are local test artifacts. Review captures for account identifiers and endpoint metadata before publishing.

## Troubleshooting and limitations

- **401**: verify email, sign in again, or check agent revocation. Agent credentials and browser sessions are separate.
- **403**: confirm the account role, exact `PUBLIC_URL`, browser Origin and CSRF session state.
- **No endpoints/events**: generate enrollment, confirm server URL/certificate and check the visible agent log. The UI never adds sample monitoring data.
- **Offline**: check heartbeat timestamps, agent connectivity and server time. Resource readings are last observed values, not live probes.
- **No file alerts**: check explicit directories/exclusions, permissions, size/count limits and baseline state.
- **Events missing**: local queue is bounded and oldest events are discarded on overflow; dropped count is reported in heartbeats. Events older than 30 days or more than five minutes in the future are rejected. Correct endpoint clock drift. Retention removes expired events every 30 seconds; alert references can outlive their evidence, which the investigation view indicates.
- **SSE reconnecting**: permit streaming through the proxy; the UI also polls every 30 seconds. Sessions expire after eight hours.
- **Port access error**: Windows may reserve a port; select another with `API_PORT` and `API_PROXY_TARGET`.
- **SMTP failure**: check STARTTLS, credentials and sender authorization. Development outbox is only used when no SMTP host is set.

This is a portfolio EDR mini system, not a replacement for a hardened enterprise sensor. Process/network collection is periodic, bounded and privilege-dependent; short-lived activity can be missed, process-tree parents can be unavailable, and PID reuse complicates attribution. There is no kernel sensor, packet capture, reputation feed, automated response, integrity attestation, arbitrary remote execution, stealth, credential collection or endpoint containment. Do not classify heuristic findings as confirmed malware. Use only for authorized defensive monitoring.

## Developer

**Created by [BakarCipher](https://www.linkedin.com/in/bakarcipher/)**
