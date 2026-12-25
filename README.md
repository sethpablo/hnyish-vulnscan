# HNYISH VULNSCAN — MVP

Founder-branded early-access prototype for limited website security hygiene checks.

## Included
- DNS TXT ownership verification per session.
- Public DNS resolution with non-public IP blocking.
- HTTPS TLS certificate expiry check.
- Selected HTTPS response-header checks.
- Downloadable plain-text findings report.

## Run locally
Python 3.10+:
```bash
pip install -r requirements.txt
streamlit run app.py
```

## Free hosting
Deploy on [Streamlit Community Cloud](https://share.streamlit.io/). Select this repository, branch `main`, and main file `app.py`. The service will assign a public `*.streamlit.app` URL.

## Important limitations
This is not a penetration testing platform, security certification, or guarantee of safety. It does not perform exploit testing, authenticated testing, crawling, or vulnerability exploitation. It has no user accounts, billing, database, persistent report storage, tenant isolation, or production monitoring. Do not process sensitive customer data or sell this as a comprehensive VAPT report.

Before commercial production use, obtain a qualified security review and add robust network-layer SSRF/DNS-rebinding protection, authentication/MFA, tenant isolation, audit logging, secure storage, rate limiting, monitoring, formal authorisation records, privacy/legal review, and independently validated checks.

Only assess domains you own or have explicit written permission to test. The source repository is public; never commit secrets, credentials, customer reports or private data.
