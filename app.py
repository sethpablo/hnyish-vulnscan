import json
import os
from datetime import datetime, timezone

import pandas as pd
import streamlit as st

from scanner import (
    ScanError,
    build_report,
    check_public_dns,
    make_verification_token,
    normalise_target,
    run_baseline_scan,
    verify_dns_txt,
)

st.set_page_config(
    page_title="HNYISH VULNSCAN",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.markdown("""
<style>
:root { color-scheme: dark; }
.stApp { background: #07111f; color: #eaf2ff; }
section[data-testid="stSidebar"] { background: #0b1b31; border-right: 1px solid #193657; }
.block-container { padding-top: 2rem; max-width: 1440px; }
.hero { padding: 28px 30px; border: 1px solid #24466d; border-radius: 18px;
        background: linear-gradient(115deg,#102d50 0%,#0b1a2e 65%,#101f37 100%); }
.brand { color: #79b7ff; font-size: 12px; font-weight: 800; letter-spacing: 3px; }
.hero h1 { margin: 8px 0 4px 0; font-size: 42px; color: #f3f7ff; }
.hero p { color: #b6c8df; margin: 0; }
.kicker { color: #8fbdf1; text-transform: uppercase; letter-spacing: 1.5px; font-size: 11px; font-weight: 700; }
.panel { background: #0d1e33; border: 1px solid #203b5c; border-radius: 14px; padding: 16px; }
.finding { background: #0d1e33; border: 1px solid #233d5d; border-left: 4px solid #4b8fe8;
           border-radius: 10px; padding: 14px 16px; margin: 9px 0; }
.muted { color: #9db1ca; font-size: 13px; }
div[data-testid="stMetric"] { background: #0d1e33; border: 1px solid #203b5c; padding: 14px; border-radius: 12px; }
.stButton button[kind="primary"] { background: #2878d8; border: 0; }
</style>
""", unsafe_allow_html=True)

if "verification_token" not in st.session_state:
    st.session_state.verification_token = make_verification_token()
if "verified_host" not in st.session_state:
    st.session_state.verified_host = None
if "report" not in st.session_state:
    st.session_state.report = None

with st.sidebar:
    st.markdown("## 🛡️ HNYISH")
    st.caption("VULNSCAN · Phase 2")
    page = st.radio("WORKSPACE", ["Overview", "New Scan", "Scan Results", "About"])
    st.divider()
    st.caption("DAST foundation")
    st.caption("Crawler · Detection · Verification")
    st.caption("Build 0.3.1 · Phase 2")

st.markdown("""
<div class="hero">
  <div class="brand">HNYISH VENTURES PRIVATE LIMITED</div>
  <h1>VULNSCAN</h1>
  <p>Discover. Verify. Remediate. Secure.</p>
  <p style="margin-top:14px;font-size:13px">Dynamic application security testing — built for developers, security teams and businesses.</p>
</div>
""", unsafe_allow_html=True)

st.warning(
    "Phase 1 preview. This build performs an ownership-gated, in-scope web crawl and "
    "OWASP ZAP passive analysis. It does not run active exploit tests and is not a "
    "penetration test or security certification. Scan only systems you own or are "
    "explicitly authorised to assess."
)

if page == "Overview":
    st.subheader("Security workspace")
    a, b, c = st.columns(3)
    a.metric("Scanning engine", "OWASP ZAP", "Passive baseline")
    b.metric("Deployment", "Self-hosted", "Docker Compose")
    c.metric("Scan mode", "Safe crawl", "No active attacks")
    st.markdown("### Phase 1 capabilities")
    cards = [
        ("01", "Domain ownership", "DNS TXT challenge before a scan can start."),
        ("02", "Scope controls", "Exact-host context with out-of-scope URLs excluded."),
        ("03", "Web crawling", "Discover pages and endpoints with the ZAP spider."),
        ("04", "Passive analysis", "Review security signals from observed HTTP traffic."),
        ("05", "Evidence-backed findings", "Severity, confidence, affected URL and remediation."),
        ("06", "Exportable reports", "Download structured JSON and CSV results."),
    ]
    for i in range(0, len(cards), 2):
        left, right = st.columns(2)
        for col, card in zip((left, right), cards[i:i+2]):
            with col:
                st.markdown(
                    f'<div class="panel"><div class="kicker">{card[0]}</div>'
                    f'<h4>{card[1]}</h4><div class="muted">{card[2]}</div></div>',
                    unsafe_allow_html=True,
                )
    st.markdown("### Getting started")
    st.write("Open **New Scan**, enter the HTTPS domain, publish the displayed DNS TXT record, verify ownership, and start a baseline scan.")

elif page == "New Scan":
    st.subheader("New security scan")
    st.write("Verify control of a public HTTPS domain before running a safe, passive baseline assessment.")
    raw_target = st.text_input("Target website", placeholder="https://example.com", help="HTTPS only. Standard port 443. Exact hostname scope.")
    target = None
    if raw_target:
        try:
            target = normalise_target(raw_target)
            st.success(f"Target format accepted: {target.host}")
            st.markdown("**Add this DNS TXT record to your domain's DNS zone:**")
            st.code(
                f"Type: TXT\nName: _hnyish-verify.{target.host}\nValue: hnyish-verification={st.session_state.verification_token}",
                language="text",
            )
            st.caption("DNS changes may take several minutes to propagate. The token is session-specific.")
        except ScanError as exc:
            st.error(str(exc))

    col1, col2 = st.columns(2)
    with col1:
        if st.button("Verify domain ownership", disabled=target is None, use_container_width=True):
            try:
                check_public_dns(target.host)
                if verify_dns_txt(target.host, st.session_state.verification_token):
                    st.session_state.verified_host = target.host
                    st.session_state.report = None
                    st.success("Domain ownership verified for this session.")
                else:
                    st.error("Verification TXT record was not found or did not match. Check the DNS name and value.")
            except ScanError as exc:
                st.error(str(exc))
    with col2:
        if st.session_state.verified_host:
            st.info(f"Verified target: {st.session_state.verified_host}")

    st.divider()
    st.markdown("### Scan profile")
    st.selectbox("Profile", ["Safe baseline — crawl + passive analysis"], disabled=True)
    st.caption("Active scanning, fuzzing and exploit verification are intentionally disabled in this first release.")
    if st.button("Start baseline scan", type="primary", disabled=not st.session_state.verified_host, use_container_width=True):
        try:
            with st.spinner("Starting OWASP ZAP, crawling in scope and collecting passive findings…"):
                st.session_state.report = run_baseline_scan(
                    st.session_state.verified_host,
                    progress_callback=lambda message: st.toast(message),
                )
            st.success("Baseline scan completed.")
            st.session_state.page_finished_at = datetime.now(timezone.utc).isoformat()
        except ScanError as exc:
            st.error(f"Scan could not be completed: {exc}")
        except Exception:
            st.error("Unexpected scan error. Check the application and ZAP container logs.")

elif page == "Scan Results":
    st.subheader("Scan results")
    report = st.session_state.report
    if not report:
        st.info("No scan results in this session yet. Complete a verified scan from New Scan.")
    else:
        findings = report.get("findings", [])
        counts = {risk: sum(1 for f in findings if f.get("risk") == risk) for risk in ["High", "Medium", "Low", "Informational"]}
        m1, m2, m3, m4, m5 = st.columns(5)
        m1.metric("Pages discovered", report.get("pages_discovered", 0))
        m2.metric("Responses analyzed", report.get("responses_analyzed", 0))
        m3.metric("Findings", len(findings))
        m4.metric("High risk", counts["High"])
        m5.metric("Triage score", str(report.get("risk_score", 0)) + "/100")
        st.caption(f"Target: {report['target']} · Completed: {report['completed_at']} · Engine: {report['engine']}")
        if findings:
            df = pd.DataFrame([{
                "Risk": f.get("risk"),
                "Confidence": f.get("confidence"),
                "Finding": f.get("name"),
                "URL": f.get("url"),
                "Parameter": f.get("parameter") or "—",
            } for f in findings])
            st.dataframe(df, use_container_width=True, hide_index=True)
            for f in findings:
                st.markdown(
                    f'<div class="finding"><b>{f.get("risk","Informational")} · {f.get("name","Finding")}</b>'
                    f'<div class="muted">Confidence: {f.get("confidence","Unknown")} · {f.get("url","")}</div>'
                    f'<p>{f.get("description","")}</p>'
                    f'<b>Evidence</b><br><code>{(f.get("evidence") or "No evidence supplied")[:700]}</code>'
                    f'<p><b>Recommended remediation</b><br>{f.get("solution","Review the affected component.")}</p></div>',
                    unsafe_allow_html=True,
                )
        else:
            st.success("No passive alerts were returned for this scan. This does not prove the application is secure.")
        st.download_button(
            "Download JSON report",
            data=json.dumps(report, indent=2),
            file_name="hnyish-vulnscan-report.json",
            mime="application/json",
            use_container_width=True,
        )
        if findings:
            st.download_button(
                "Download findings CSV",
                data=pd.DataFrame(findings).to_csv(index=False),
                file_name="hnyish-vulnscan-findings.csv",
                mime="text/csv",
                use_container_width=True,
            )

elif page == "About":
    st.subheader("About HNYISH VULNSCAN")
    st.write("HNYISH VULNSCAN is an early-stage Dynamic Application Security Testing platform from HNYISH VENTURES PRIVATE LIMITED.")
    st.markdown("**Current release:** Phase 1 foundation — self-hosted preview.")
    st.markdown("""
**Included now**
- DNS TXT ownership verification
- Public DNS preflight checks
- Exact-host crawling through OWASP ZAP
- Passive vulnerability alerts
- JSON and CSV exports

**Not included yet**
- Active vulnerability testing
- Authenticated workflows
- API-specific scanning
- Multi-user SaaS, billing or persistent scan history
- Enterprise SSO and team management

**Important:** DNS preflight is not a substitute for network-level egress controls. Run this preview in a trusted environment, keep ZAP's API private, and only scan explicitly authorised targets.
""")

st.divider()
st.caption("© 2026 HNYISH VENTURES PRIVATE LIMITED · HNYISH VULNSCAN 0.3.0 · Phase 2")
