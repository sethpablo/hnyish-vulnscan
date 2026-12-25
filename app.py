import datetime, ipaddress, re, secrets, socket, ssl
from urllib.parse import urlparse

import requests
import streamlit as st

st.set_page_config(page_title="HNYISH VULNSCAN", page_icon="🛡️", layout="wide")
st.markdown("""
<style>
.stApp{background:#07111f;color:#edf4ff}
section[data-testid="stSidebar"]{background:#0b1b31}
.hero{padding:28px;border:1px solid #1c3a60;border-radius:18px;background:linear-gradient(120deg,#102847,#0a1526)}
.brand{color:#78adff;font-weight:800;letter-spacing:2px}
.finding{background:#10223a;padding:14px;border-radius:12px;margin:8px 0;border-left:4px solid #287BFF}
</style>
""", unsafe_allow_html=True)

def normalise_domain(raw):
    raw = raw.strip()
    if not raw:
        raise ValueError("Enter a domain.")
    p = urlparse(raw if "://" in raw else "https://" + raw)
    host = (p.hostname or "").lower().rstrip(".")
    if not host or p.username or p.password or p.port not in (None, 80, 443):
        raise ValueError("Enter a valid domain using standard web ports.")
    if not re.fullmatch(r"[a-z0-9.-]+", host) or "." not in host or host == "localhost" or host.endswith(".local"):
        raise ValueError("Enter a valid public domain name.")
    return host

def public_ips(host):
    ips = sorted({x[4][0] for x in socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)})
    if not ips:
        raise RuntimeError("Domain did not resolve.")
    for value in ips:
        if not ipaddress.ip_address(value).is_global:
            raise RuntimeError("A non-public IP was detected; assessment blocked.")
    return ips

def txt_record(host):
    r = requests.get("https://dns.google/resolve",
        params={"name": "_hnyish-verify." + host, "type": "TXT"}, timeout=8)
    r.raise_for_status()
    return " ".join(x.get("data","").replace('"',"") for x in r.json().get("Answer",[]) if x.get("type")==16)

def assess(host):
    ips = public_ips(host)
    ctx = ssl.create_default_context()
    with socket.create_connection((host,443),timeout=6) as raw:
        with ctx.wrap_socket(raw,server_hostname=host) as conn:
            cert = conn.getpeercert()
    expiry = datetime.datetime.strptime(cert["notAfter"],"%b %d %H:%M:%S %Y %Z").replace(tzinfo=datetime.timezone.utc)
    days = (expiry-datetime.datetime.now(datetime.timezone.utc)).days
    response = requests.get("https://"+host+"/",timeout=8,allow_redirects=False,
        headers={"User-Agent":"HNYISH-VULNSCAN/0.1"})
    checks = [
        ("Strict-Transport-Security","HSTS","Medium","Enable HSTS after confirming HTTPS works site-wide."),
        ("Content-Security-Policy","Content Security Policy","Medium","Define a restrictive CSP for your application."),
        ("X-Content-Type-Options","MIME sniffing protection","Low","Set X-Content-Type-Options: nosniff."),
        ("X-Frame-Options","Clickjacking protection","Low","Set X-Frame-Options or CSP frame-ancestors."),
        ("Referrer-Policy","Referrer policy","Low","Set a privacy-conscious Referrer-Policy."),
        ("Permissions-Policy","Permissions policy","Info","Restrict browser features your site does not need.")
    ]
    findings=[]
    def add(title,severity,detail,recommendation):
        findings.append(dict(title=title,severity=severity,detail=detail,recommendation=recommendation))
    if days < 0: add("TLS certificate expired","High",f"Expired on {expiry.date()}.","Renew the certificate immediately.")
    elif days <= 30: add("TLS certificate expires soon","Medium",f"{days} days remaining.","Renew before expiry.")
    else: add("TLS certificate valid","Info",f"Valid until {expiry.date()}.","Continue monitoring expiry.")
    for key,label,severity,advice in checks:
        add(label+(" header present" if key in response.headers else " header missing"),
            "Info" if key in response.headers else severity,
            f"{key} "+("is present." if key in response.headers else "was not returned."),
            "Review its value periodically." if key in response.headers else advice)
    return {"ips":ips,"days":days,"expiry":expiry.date(),"status":response.status_code,
            "findings":findings,"checked":datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")}

if "token" not in st.session_state: st.session_state.token=secrets.token_hex(16)
if "verified" not in st.session_state: st.session_state.verified=None
if "report" not in st.session_state: st.session_state.report=None

st.markdown('<div class="hero"><div class="brand">HNYISH VENTURES</div><h1>🛡️ VULNSCAN</h1><p>Website security visibility for modern businesses.</p><small>Founder: Rishabh Suthar · Early-access MVP · v0.1</small></div>',unsafe_allow_html=True)
st.warning("Early-access prototype: limited, non-invasive TLS and HTTP security-header checks only. This is not a penetration test or a guarantee of security. Use only on domains you own or are explicitly authorised to assess.")
st.subheader("1. Verify your website")
raw=st.text_input("Website domain",placeholder="example.com")
if raw:
    try:
        host=normalise_domain(raw)
        st.info("Add this DNS TXT record to prove control of the domain before scanning.")
        st.code(f"Name: _hnyish-verify.{host}\nValue: hnyish-verification={st.session_state.token}")
        if st.button("Verify domain ownership",type="primary"):
            try:
                if "hnyish-verification="+st.session_state.token in txt_record(host):
                    st.session_state.verified=host
                    st.success("Domain verified for this session.")
                else: st.error("TXT record not found. Check the name/value and DNS propagation.")
            except Exception: st.error("DNS verification failed. Retry after DNS propagation.")
    except Exception as e: st.error(str(e))
if st.session_state.verified:
    st.success("Verified: "+st.session_state.verified)
    if st.button("Run safe security assessment",type="primary"):
        with st.spinner("Checking public DNS, TLS and HTTPS headers..."):
            try: st.session_state.report=assess(st.session_state.verified)
            except Exception as e: st.error("Assessment failed: "+str(e))
if st.session_state.report:
    r=st.session_state.report
    weights={"High":25,"Medium":12,"Low":5,"Info":0}
    score=max(0,100-sum(weights[x["severity"]] for x in r["findings"]))
    st.divider(); st.subheader("2. Assessment overview")
    a,b,c,d=st.columns(4)
    a.metric("Hygiene indicator",f"{score}/100"); b.metric("Checks",len(r["findings"]))
    c.metric("TLS days remaining",r["days"]); d.metric("HTTP status",r["status"])
    st.caption(f"Checked {r['checked']} · Public IPs: {', '.join(r['ips'])} · TLS expiry: {r['expiry']}")
    st.progress(score/100)
    st.subheader("3. Findings")
    for f in r["findings"]:
        st.markdown(f'<div class="finding"><b>{f["severity"]} · {f["title"]}</b><br>{f["detail"]}<br><i>Recommendation: {f["recommendation"]}</i></div>',unsafe_allow_html=True)
    lines=["HNYISH VULNSCAN — EARLY ACCESS REPORT",f"Domain: {st.session_state.verified}",f"Checked: {r['checked']}",f"Hygiene indicator: {score}/100",""]
    for f in r["findings"]: lines += [f'[{f["severity"]}] {f["title"]}',f'Evidence: {f["detail"]}',f'Recommendation: {f["recommendation"]}',""]
    lines += ["LIMITATION: Limited automated checks only; not a penetration test or security certification."]
    st.download_button("⬇ Download report (.txt)","\n".join(lines),file_name="hnyish-assessment.txt",mime="text/plain")
st.divider()
st.caption("© 2026 HNYISH VENTURES · Prototype only · No accounts, database or persistent report storage.")
