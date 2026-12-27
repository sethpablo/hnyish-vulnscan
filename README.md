# HNYISH VULNSCAN

**Discover. Verify. Remediate. Secure.**

HNYISH VULNSCAN is an early-stage Dynamic Application Security Testing (DAST) project from HNYISH VENTURES PRIVATE LIMITED.

## Phase 1 foundation (v0.2.0)

This branch upgrades the original TLS/header-only prototype with a self-hosted OWASP ZAP baseline workflow.

### Included
- Streamlit security workspace and scan-results UI.
- Per-session DNS TXT ownership challenge.
- Public DNS preflight that blocks non-global IP addresses.
- Exact-host ZAP context for crawling.
- OWASP ZAP spider crawl.
- Passive scan alert collection (active scanner is not invoked).
- JSON and CSV report downloads.
- Docker Compose deployment with the ZAP API kept off the host-published ports.

### Not included
- Active vulnerability scanning or exploit verification.
- Authenticated browser workflows.
- Dedicated REST/GraphQL/SOAP API scanner.
- Multi-user SaaS, billing, persistent database or tenant isolation.
- Enterprise SSO, team management or compliance certification.

## Run locally with Docker

Requirements: Docker Engine and Docker Compose plugin.

1. Clone the repository and switch to this branch:
   ```bash
   git clone https://github.com/sethpablo/hnyish-vulnscan.git
   cd hnyish-vulnscan
   git checkout phase1-dast-foundation
   ```
2. Create a local environment file and set a long random API key:
   ```bash
   cp .env.example .env
   ```
   Replace `ZAP_API_KEY` in `.env`. Never commit this file.
3. Start the services:
   ```bash
   docker compose up --build
   ```
4. Open [http://localhost:8501](http://localhost:8501).
5. Enter an HTTPS hostname you control. Add the displayed TXT record:
   - Name: `_hnyish-verify.your-domain.example`
   - Value: `hnyish-verification=<session-token>`
6. Verify ownership, then start the safe baseline scan.

Stop the services with `Ctrl+C`, or run `docker compose down`.

## Safety model and limitations

- Only scan websites you own or have explicit written permission to assess.
- The app requires a session-specific DNS TXT proof before starting a scan.
- The crawler context includes only the exact verified hostname.
- This release runs crawling and passive analysis only. It does not call the ZAP active scanner.
- The ZAP API is not published to the host; the app reaches it over a private Compose network.
- DNS preflight is not a complete defense against DNS rebinding or malicious redirect behavior. Do not expose this preview as a public multi-tenant scanner. Before any public SaaS deployment, add network-level egress filtering, DNS pinning/revalidation at the scanner boundary, redirect enforcement, authentication, tenant isolation, persistent audit logs, abuse controls, resource quotas and an independent security review.
- A passive scan can miss vulnerabilities. No alerts is not proof of security. Findings require expert review.
- This preview is not a penetration test, VAPT certificate or compliance attestation.

## Development roadmap

1. Phase 1: safe crawl, passive checks, ownership proof and export.
2. Phase 2: custom detection modules, evidence normalization and validated false-positive handling.
3. Phase 3: authenticated workflows and API security testing.
4. Phase 4: AI-assisted triage and remediation with evidence grounding.
5. Phase 5: secure multi-tenant SaaS, scheduling and subscriptions.
6. Phase 6: hardened self-hosted enterprise distribution, RBAC, SSO and audit controls.

## Project structure

- `app.py` — user interface.
- `scanner.py` — target validation, ownership proof and ZAP orchestration.
- `Dockerfile` — application container.
- `docker-compose.yml` — app and private ZAP service.
- `.env.example` — local configuration template.

## License

Add a license before accepting external contributions or distributing binaries.


## Phase 2 preview (v0.3.0)

Phase 2 adds passive response analysis to responses already captured during the in-scope ZAP crawl:
- Security-header presence checks (HSTS, CSP, nosniff, Referrer-Policy and Permissions-Policy).
- Cookie attribute review for Secure, HttpOnly and SameSite.
- Heuristic review signal for POST forms without a commonly named hidden CSRF token. This is not proof of a CSRF vulnerability.
- Finding normalization/deduplication using stable fingerprints.
- A transparent 0-100 triage score for prioritization. It is not CVSS, a security grade or proof of exploitability.
- Bounded analysis of up to 200 ZAP-captured responses; this module sends no extra requests and does not submit forms or inject payloads.
- Unit tests in `tests/test_detectors.py`.

All custom observations are passive review signals. They are marked unverified and should be manually validated. Phase 2 does not yet include active SQL injection or XSS payload testing, DOM execution analysis, authenticated scanning or API fuzzing.

## Windows 10/11 quick start (Phase 2 preview)

### Requirements
- Windows 10/11 64-bit.
- Docker Desktop for Windows, using the WSL 2 backend.
- Git for Windows (for cloning the repository).
- Virtualization enabled in BIOS/UEFI if Docker Desktop requests it.

### Install and run
1. Install Docker Desktop: https://www.docker.com/products/docker-desktop/
2. Install Git for Windows: https://git-scm.com/download/win
3. Start Docker Desktop and wait until its engine is running.
4. Open PowerShell and run:

   ```powershell
   git clone https://github.com/sethpablo/hnyish-vulnscan.git
   cd hnyish-vulnscan
   git fetch origin
   git checkout windows-runner-phase2-fix
   .\START-HNYISH-WINDOWS.bat
   ```

5. The launcher creates a local `.env` file with a random ZAP API key, builds the app and scanner containers, and opens http://localhost:8501 when ready.

To stop the stack, double-click `STOP-HNYISH-WINDOWS.bat` or run `docker compose down` in PowerShell.

### Troubleshooting
- If `docker` is not recognized, restart PowerShell after installing Docker Desktop. Confirm Docker Desktop is open and run `docker --version`.
- If Docker Engine is unavailable, open Docker Desktop and wait for the engine to finish starting.
- If the dashboard does not load, run `docker compose ps` and `docker compose logs --tail=100`.
- Keep the generated `.env` private. Never upload it to GitHub or share its API key.

### Phase 2 implementation status
This development branch includes passive response checks for security headers and cookie attributes, a heuristic CSRF form review signal, finding deduplication, and an internal triage score. These are not proof of exploitability. Active SQL injection/XSS testing, authenticated workflows, API fuzzing, and production SaaS hardening are not implemented in this release.
