import streamlit as st
import anthropic
import json, re, pathlib
from datetime import datetime

st.set_page_config(
    page_title="AI Triage Assistant",
    page_icon="🤖",
    layout="wide",
    initial_sidebar_state="expanded"
)

st.markdown("""
<style>
.badge{display:inline-block;padding:3px 12px;border-radius:999px;font-size:12px;font-weight:600;}
.b-p1{background:#FCEBEB;color:#791F1F;border:1px solid #F09595;}
.b-p2{background:#FAEEDA;color:#633806;border:1px solid #EF9F27;}
.b-p3{background:#E6F1FB;color:#0C447C;border:1px solid #85B7EB;}
.b-p4{background:#EAF3DE;color:#27500A;border:1px solid #97C459;}
.b-unknown{background:#F3F3F3;color:#555;border:1px solid #CCC;}
.kpi{background:#F8F9FA;border-radius:10px;padding:1rem;text-align:center;border:1px solid #E9ECEF;}
.kpi-val{font-size:22px;font-weight:700;line-height:1.2;}
.kpi-lbl{font-size:11px;color:#6C757D;margin-top:3px;}
.result-box{border-radius:10px;padding:1.1rem 1.25rem;border:1px solid;}
.slack-box{background:#1a1d21;color:#d1d2d3;font-family:monospace;font-size:13px;
           border-radius:10px;padding:1.1rem 1.25rem;line-height:1.7;white-space:pre-wrap;}
.slack-mention{color:#1d9bd1;font-weight:600;}
.slack-bold{font-weight:700;color:#fff;}
.history-item{border-left:3px solid;padding:.5rem .75rem;margin-bottom:6px;
              border-radius:0 6px 6px 0;background:#FAFAFA;font-size:13px;}
.step-row{display:flex;gap:10px;margin-bottom:8px;align-items:flex-start;}
.step-num{min-width:22px;height:22px;border-radius:50%;display:flex;align-items:center;
          justify-content:center;font-size:11px;font-weight:600;flex-shrink:0;margin-top:1px;}
</style>
""", unsafe_allow_html=True)

# ── sample alerts ────────────────────────────────────────────────
SAMPLE_ALERTS = {
    "🔴 Ransomware (CVE-2024-38077)": """[CRITICAL] 2026-06-22 03:14:02 UTC - IP 185.220.101.5 via exploit CVE-2024-38077
[WARN] SMBv3 memory corruption initiated on SQL-DB-02.
[INFO] LSASS dump initiated. Exfiltrating tokens via encoded PowerShell.
[CRITICAL] Data exfiltration stream active to rogue endpoint /api/v1/dump.
[CRITICAL] Ransomware encryption started — files renamed with .locked extension.
[CRITICAL] vssadmin delete shadows /all executed.""",

    "🟠 Phishing campaign detected": """Alert: Suspicious email campaign detected
- 47 users received email from: noreply@micros0ft-secure.com
- Subject: "Urgent: Your account will be suspended"
- 3 users clicked the link (proxy log confirms)
- Link resolves to: 185.62.190.45/login.php (new domain, 2 days old)
- One user (dave.jones@company.com) entered credentials
- MFA push sent to user but not approved yet""",

    "🟠 Privilege escalation": """EDR Alert - High Severity
Host: WORKST-044 (10.0.1.44)
User: j.smith (standard user)
Time: 2026-06-22 14:32:11 UTC
Event: Process injection detected - svchost.exe -> explorer.exe
Follow-up: whoami /all returned NT AUTHORITY\\SYSTEM
Subsequent: net user /add backdoor P@ssw0rd123!
AV: Disabled via registry tamper 5 minutes prior""",

    "🔵 Suspicious login": """[WARN] 2026-06-22 09:14:33 UTC auth-service LOGIN_FAILED
User: carol.white@company.com
Source IP: 91.108.4.1 (Russia - not in allowed countries list)
Attempts: 12 failed in 8 minutes
Note: User is currently on approved leave (HR system confirms)
Previous successful login was from London, UK (3 days ago)""",

    "🟢 Misconfiguration": """Cloud Security Alert - AWS S3
Bucket: prod-customer-data-backup
Change detected: Bucket ACL modified to public-read
Changed by: IAM user 'deploy-bot' at 2026-06-22 11:05 UTC
Bucket contains: ~2.3M customer records (PII)
No evidence of external access yet (CloudTrail clean for past 4 hours)
Change appears accidental based on recent CI/CD pipeline run""",
}

SYSTEM_PROMPT = """You are an expert SOC (Security Operations Centre) analyst and incident response specialist with 15 years of experience. Your job is to triage security alerts quickly and accurately.

When given a raw alert or log snippet, you MUST respond with a single valid JSON object — no markdown fences, no preamble, just the JSON.

The JSON must have exactly these fields:

{
  "severity": "P1|P2|P3|P4",
  "severity_label": "Critical|High|Medium|Low",
  "confidence": 85,
  "incident_type": "short type e.g. Ransomware, Phishing, Privilege Escalation",
  "summary": "2-3 sentence plain-English summary of what happened",
  "immediate_actions": ["action 1", "action 2", "action 3"],
  "playbook": "Ransomware|Data Exfiltration|Phishing / BEC|Insider Threat|DDoS|Vulnerability Exploit|General IR",
  "mitre_techniques": ["T1059 - Command & Scripting", "T1003 - OS Credential Dumping"],
  "affected_assets": ["SQL-DB-02", "185.220.101.5"],
  "iocs": ["ip:185.220.101.5", "cve:CVE-2024-38077"],
  "gdpr_risk": true,
  "estimated_blast_radius": "Single host|Multiple hosts|Domain-wide|Organisation-wide",
  "slack_message": "The full Slack message text here — use *bold* for emphasis, format clearly for a channel post",
  "reasoning": "Brief explanation of your severity classification decision"
}

Severity guide:
- P1 Critical: Active breach, ransomware, data exfil, full compromise — respond NOW
- P2 High: Privilege escalation, credential theft, active C2, lateral movement — respond within 1 hour  
- P3 Medium: Suspicious login, policy violation, recon activity — respond within 4 hours
- P4 Low: Misconfiguration (no breach), low-confidence alert, informational — respond next business day

For the slack_message field, write a complete ready-to-post Slack message for the #security-incidents channel. Include:
- Opening line with severity emoji and incident type
- What happened (2-3 sentences)
- Affected systems
- Immediate action required
- Who to @mention (use @soc-team for P3/P4, @ir-lead for P2, @ir-lead @ciso for P1)
- Timeline/SLA expectation

Return ONLY the JSON object. No other text."""

# ── claude caller ────────────────────────────────────────────────
def call_claude(alert_text: str) -> dict:
    client = anthropic.Anthropic()
    msg = client.messages.create(
        model="claude-sonnet-4-6",
        max_tokens=1500,
        system=SYSTEM_PROMPT,
        messages=[{"role":"user","content":f"Triage this alert:\n\n{alert_text}"}]
    )
    raw = msg.content[0].text.strip()
    # strip any accidental fences
    raw = re.sub(r'^```(?:json)?\s*', '', raw)
    raw = re.sub(r'\s*```$', '', raw)
    return json.loads(raw)

def call_claude_stream(alert_text: str):
    """Stream the response for live typing effect."""
    client = anthropic.Anthropic()
    with client.messages.stream(
        model="claude-sonnet-4-6",
        max_tokens=1500,
        system=SYSTEM_PROMPT,
        messages=[{"role":"user","content":f"Triage this alert:\n\n{alert_text}"}]
    ) as stream:
        full = ""
        for text in stream.text_stream:
            full += text
            yield text, full

SEV_META = {
    "P1": {"badge":"b-p1","color":"#E24B4A","emoji":"🔴","label":"Critical","border":"#F09595","bg":"#FFF5F5"},
    "P2": {"badge":"b-p2","color":"#EF9F27","emoji":"🟠","label":"High",    "border":"#EF9F27","bg":"#FFFAF2"},
    "P3": {"badge":"b-p3","color":"#378ADD","emoji":"🔵","label":"Medium",  "border":"#85B7EB","bg":"#F3F8FE"},
    "P4": {"badge":"b-p4","color":"#639922","emoji":"🟢","label":"Low",     "border":"#97C459","bg":"#F4FAF0"},
}

# ── sidebar ──────────────────────────────────────────────────────
st.sidebar.title("🤖 AI Triage Assistant")
st.sidebar.caption("Powered by Claude · SOC Dashboard Series #9")

st.sidebar.subheader("Sample alerts")
sample_choice = st.sidebar.selectbox("Load a sample", ["— paste your own —"] + list(SAMPLE_ALERTS.keys()))

st.sidebar.divider()
st.sidebar.subheader("Settings")
stream_mode  = st.sidebar.checkbox("Streaming response (live typing)", value=True)
show_mitre   = st.sidebar.checkbox("Show MITRE ATT&CK mapping", value=True)
show_reasoning = st.sidebar.checkbox("Show AI reasoning", value=True)
auto_copy    = st.sidebar.checkbox("Show Slack message prominently", value=True)

st.sidebar.divider()
st.sidebar.subheader("Triage history")
if "history" not in st.session_state: st.session_state.history = []
if st.session_state.history:
    for h in reversed(st.session_state.history[-6:]):
        meta = SEV_META.get(h["severity"], SEV_META["P3"])
        st.sidebar.markdown(
            f'<div class="history-item" style="border-color:{meta["color"]};">'
            f'{meta["emoji"]} <b>{h["incident_type"]}</b><br>'
            f'<span style="color:#888;font-size:11px;">{h["ts"]} · {h["severity"]}</span></div>',
            unsafe_allow_html=True
        )
    if st.sidebar.button("Clear history"):
        st.session_state.history = []
        st.rerun()
else:
    st.sidebar.caption("No triaged alerts yet.")

st.sidebar.divider()
st.sidebar.markdown("**SOC Dashboard Series**")
st.sidebar.markdown("✅ SLA · ✅ Threat Map · ✅ Insider\n\n✅ MTTR · ✅ CVE · ✅ Log Detector\n\n✅ IR Playbook · ✅ Attack Path\n\n✅ AI Triage ← here")

# ── main ────────────────────────────────────────────────────────
st.title("🤖 AI Triage Assistant")
st.caption("Paste any raw alert, log snippet, or IOC list — Claude classifies severity, maps to ATT&CK, and drafts your Slack message")

# alert input
default_text = SAMPLE_ALERTS.get(sample_choice, "") if sample_choice != "— paste your own —" else ""
if "last_sample" not in st.session_state: st.session_state.last_sample = ""
if sample_choice != st.session_state.last_sample:
    st.session_state.last_sample = sample_choice
    st.session_state.alert_text  = default_text

alert_input = st.text_area(
    "Paste alert / log / IOCs here",
    value=st.session_state.get("alert_text", default_text),
    height=180,
    placeholder="Paste raw alert text, log lines, EDR output, email headers, or IOC list…",
    key="alert_input_box"
)

col_btn, col_info = st.columns([1,4])
triage_btn = col_btn.button("🔍 Triage alert", type="primary", use_container_width=True)
col_info.markdown('<span style="font-size:13px;color:#888;">Calls Claude claude-sonnet-4-6 · Response in ~5 seconds · All 5 sections stream live</span>', unsafe_allow_html=True)

if "result" not in st.session_state: st.session_state.result = None
if "triage_error" not in st.session_state: st.session_state.triage_error = None

# ── triage ───────────────────────────────────────────────────────
if triage_btn and alert_input.strip():
    st.session_state.result      = None
    st.session_state.triage_error= None

    with st.spinner("Claude is analysing the alert…"):
        try:
            if stream_mode:
                placeholder = st.empty()
                full_text = ""
                for chunk, accumulated in call_claude_stream(alert_input):
                    full_text = accumulated
                    placeholder.markdown(
                        f'<div style="font-family:monospace;font-size:12px;color:#888;'
                        f'background:#F8F9FA;border-radius:6px;padding:.5rem .75rem;">'
                        f'⚡ Receiving… {len(full_text)} chars</div>',
                        unsafe_allow_html=True
                    )
                placeholder.empty()
                raw = re.sub(r'^```(?:json)?\s*','',full_text.strip())
                raw = re.sub(r'\s*```$','',raw)
                result = json.loads(raw)
            else:
                result = call_claude(alert_input)

            result["ts"]           = datetime.now().strftime("%H:%M")
            result["alert_snippet"]= alert_input[:120]
            st.session_state.result= result
            st.session_state.history.append({
                "severity":      result.get("severity","P3"),
                "incident_type": result.get("incident_type","Unknown"),
                "ts":            result["ts"],
            })
        except json.JSONDecodeError as e:
            st.session_state.triage_error = f"Could not parse Claude response as JSON: {e}"
        except Exception as e:
            st.session_state.triage_error = str(e)

elif triage_btn:
    st.warning("Paste an alert first.")

if st.session_state.triage_error:
    st.error(f"Error: {st.session_state.triage_error}")

# ── render result ─────────────────────────────────────────────────
if st.session_state.result:
    r    = st.session_state.result
    sev  = r.get("severity","P3")
    meta = SEV_META.get(sev, SEV_META["P3"])

    st.divider()

    # ── Hero severity banner ─────────────────────────────────────
    conf = r.get("confidence", 80)
    conf_color = "#639922" if conf >= 80 else "#EF9F27" if conf >= 60 else "#E24B4A"
    st.markdown(f"""
    <div style="background:{meta['bg']};border:1.5px solid {meta['border']};border-radius:12px;
         padding:1.25rem 1.5rem;margin-bottom:1.25rem;">
      <div style="display:flex;justify-content:space-between;align-items:flex-start;flex-wrap:wrap;gap:12px;">
        <div>
          <div style="display:flex;align-items:center;gap:12px;margin-bottom:8px;">
            <span style="font-size:36px;">{meta['emoji']}</span>
            <div>
              <span style="font-size:22px;font-weight:700;color:{meta['color']};">{sev} — {r.get('severity_label','')}</span>
              &nbsp;&nbsp;<span class="badge {meta['badge']}">{r.get('incident_type','')}</span>
            </div>
          </div>
          <div style="font-size:14px;color:#333;max-width:680px;line-height:1.6;">{r.get('summary','')}</div>
        </div>
        <div style="text-align:right;flex-shrink:0;">
          <div style="font-size:28px;font-weight:700;color:{conf_color};">{conf}%</div>
          <div style="font-size:11px;color:#888;">AI confidence</div>
          <div style="font-size:12px;color:#888;margin-top:6px;">Playbook: <b>{r.get('playbook','')}</b></div>
          <div style="font-size:12px;color:#888;">Blast radius: <b>{r.get('estimated_blast_radius','')}</b></div>
          {"<div style='font-size:11px;background:#FCEBEB;color:#791F1F;border-radius:4px;padding:2px 6px;margin-top:4px;'>⚠️ GDPR risk</div>" if r.get('gdpr_risk') else ""}
        </div>
      </div>
    </div>
    """, unsafe_allow_html=True)

    # ── 5 columns of KPIs ────────────────────────────────────────
    sla_map = {"P1":"15 min","P2":"1 hour","P3":"4 hours","P4":"Next BD"}
    c1,c2,c3,c4,c5 = st.columns(5)
    c1.markdown(f'<div class="kpi"><div class="kpi-val" style="color:{meta["color"]}">{sev}</div><div class="kpi-lbl">Severity</div></div>',unsafe_allow_html=True)
    c2.markdown(f'<div class="kpi"><div class="kpi-val">{sla_map.get(sev,"—")}</div><div class="kpi-lbl">Response SLA</div></div>',unsafe_allow_html=True)
    c3.markdown(f'<div class="kpi"><div class="kpi-val">{len(r.get("affected_assets",[]))}</div><div class="kpi-lbl">Assets affected</div></div>',unsafe_allow_html=True)
    c4.markdown(f'<div class="kpi"><div class="kpi-val">{len(r.get("iocs",[]))}</div><div class="kpi-lbl">IOCs extracted</div></div>',unsafe_allow_html=True)
    c5.markdown(f'<div class="kpi"><div class="kpi-val">{len(r.get("mitre_techniques",[]))}</div><div class="kpi-lbl">MITRE techniques</div></div>',unsafe_allow_html=True)

    st.divider()
    tab1, tab2, tab3, tab4 = st.tabs(["📋 Triage report", "💬 Slack message", "🔬 Technical detail", "📚 History"])

    # ── TAB 1 — TRIAGE REPORT ────────────────────────────────────
    with tab1:
        col_l, col_r = st.columns([3, 2])

        with col_l:
            # Immediate actions
            st.subheader("🚨 Immediate actions")
            actions = r.get("immediate_actions", [])
            for i, action in enumerate(actions, 1):
                priority_color = meta["color"] if i == 1 else "#EF9F27" if i == 2 else "#378ADD"
                st.markdown(f"""
                <div class="step-row">
                  <div class="step-num" style="background:{priority_color};color:#fff;">{i}</div>
                  <div style="font-size:14px;padding-top:2px;">{action}</div>
                </div>""", unsafe_allow_html=True)

            # Recommended playbook
            st.subheader("📋 Recommended playbook")
            st.markdown(f"""
            <div style="background:#EEEDFE;border:1px solid #AFA9EC;border-radius:10px;padding:1rem 1.25rem;">
              <div style="font-size:16px;font-weight:500;color:#3C3489;">{r.get('playbook','')}</div>
              <div style="font-size:13px;color:#534AB7;margin-top:6px;">
                Open the IR Playbook app and select this playbook to activate the full step-by-step checklist with owner assignments and SLA timers.
              </div>
            </div>""", unsafe_allow_html=True)

            if show_reasoning and r.get("reasoning"):
                st.subheader("🧠 AI reasoning")
                st.info(r["reasoning"])

        with col_r:
            # Affected assets
            if r.get("affected_assets"):
                st.subheader("🖥️ Affected assets")
                for asset in r["affected_assets"]:
                    st.markdown(f'<div style="font-family:monospace;font-size:13px;background:#F3F8FE;'
                                f'padding:5px 10px;border-radius:6px;margin-bottom:4px;'
                                f'border-left:3px solid #378ADD;">{asset}</div>', unsafe_allow_html=True)

            # IOCs
            if r.get("iocs"):
                st.subheader("🔍 Extracted IOCs")
                for ioc in r["iocs"]:
                    ioc_type = ioc.split(":")[0] if ":" in ioc else "ioc"
                    ioc_val  = ioc.split(":",1)[1] if ":" in ioc else ioc
                    type_colors = {"ip":"#E24B4A","cve":"#7F77DD","domain":"#EF9F27",
                                   "hash":"#378ADD","url":"#639922"}
                    tc = type_colors.get(ioc_type, "#888")
                    st.markdown(
                        f'<div style="font-family:monospace;font-size:12px;background:#F8F9FA;'
                        f'padding:4px 10px;border-radius:6px;margin-bottom:3px;">'
                        f'<span style="color:{tc};font-weight:600;font-size:10px;">{ioc_type.upper()}</span>'
                        f'&nbsp;&nbsp;{ioc_val}</div>',
                        unsafe_allow_html=True
                    )

            # GDPR / regulatory
            if r.get("gdpr_risk"):
                st.subheader("⚠️ Regulatory risk")
                st.error("GDPR breach risk detected — notify DPO immediately. 72-hour Article 33 notification clock may have started.")

    # ── TAB 2 — SLACK MESSAGE ────────────────────────────────────
    with tab2:
        st.subheader("Ready-to-post Slack message")
        st.caption("Copy and paste into #security-incidents")

        slack_msg = r.get("slack_message","")

        # Render a styled preview
        # Convert *bold* → styled, @mentions → styled
        def render_slack(text):
            text = re.sub(r'\*(.+?)\*', r'<span class="slack-bold">\1</span>', text)
            text = re.sub(r'(@[\w-]+)', r'<span class="slack-mention">\1</span>', text)
            return text

        st.markdown(
            f'<div class="slack-box">{render_slack(slack_msg)}</div>',
            unsafe_allow_html=True
        )

        col_c1, col_c2 = st.columns(2)
        col_c1.download_button(
            "Download Slack message",
            slack_msg.encode(), "slack_message.txt","text/plain",
            use_container_width=True
        )

        # Also show as plain copyable text area
        with st.expander("Plain text (select all → copy)"):
            st.text_area("", slack_msg, height=200, label_visibility="collapsed")

        # Email version
        st.subheader("Email version (for formal escalation)")
        email_body = f"""Subject: [{sev}] Security Incident — {r.get('incident_type','')}

Dear Team,

{r.get('summary','')}

SEVERITY: {sev} — {r.get('severity_label','')}
INCIDENT TYPE: {r.get('incident_type','')}
PLAYBOOK: {r.get('playbook','')}
BLAST RADIUS: {r.get('estimated_blast_radius','')}
RESPONSE SLA: {sla_map.get(sev,'—')}

IMMEDIATE ACTIONS REQUIRED:
{chr(10).join(f'{i}. {a}' for i,a in enumerate(r.get('immediate_actions',[]),1))}

AFFECTED ASSETS: {', '.join(r.get('affected_assets',[])) or 'Under investigation'}
IOCs: {', '.join(r.get('iocs',[])) or 'None extracted'}
{'GDPR RISK: Yes — DPO notification required' if r.get('gdpr_risk') else ''}

This is an automated triage alert generated by the AI Triage Assistant.
Please refer to the {r.get('playbook','')} playbook for full response procedures.

Regards,
SOC Team"""
        with st.expander("View email draft"):
            st.text_area("Email", email_body, height=280, label_visibility="collapsed")
            st.download_button("Download email draft", email_body.encode(),
                               "incident_email.txt","text/plain", use_container_width=True)

    # ── TAB 3 — TECHNICAL ────────────────────────────────────────
    with tab3:
        col_t1, col_t2 = st.columns(2)

        with col_t1:
            if show_mitre and r.get("mitre_techniques"):
                st.subheader("🗺️ MITRE ATT&CK techniques")
                for tech in r["mitre_techniques"]:
                    tid_match = re.match(r'(T\d{4}(?:\.\d{3})?)', tech)
                    if tid_match:
                        tid  = tid_match.group(1)
                        name = tech.replace(tid,"").strip(" -–")
                        url  = f"https://attack.mitre.org/techniques/{tid.replace('.','/') }/"
                        st.markdown(
                            f'<div style="background:#F8F9FA;border-radius:6px;padding:6px 10px;'
                            f'margin-bottom:5px;border-left:3px solid #7F77DD;">'
                            f'<a href="{url}" target="_blank" style="color:#3C3489;font-weight:600;'
                            f'font-family:monospace;">{tid}</a>'
                            f'<span style="font-size:13px;color:#333;"> — {name}</span></div>',
                            unsafe_allow_html=True
                        )

        with col_t2:
            st.subheader("📊 Triage metadata")
            meta_rows = [
                ("Severity",        f"{sev} — {r.get('severity_label','')}"),
                ("Incident type",   r.get("incident_type","")),
                ("AI confidence",   f"{r.get('confidence',0)}%"),
                ("Playbook",        r.get("playbook","")),
                ("Blast radius",    r.get("estimated_blast_radius","")),
                ("GDPR risk",       "Yes ⚠️" if r.get("gdpr_risk") else "No"),
                ("Response SLA",    sla_map.get(sev,"—")),
                ("Triaged at",      r.get("ts","—")),
            ]
            for label, value in meta_rows:
                st.markdown(
                    f'<div style="display:flex;justify-content:space-between;'
                    f'padding:5px 0;border-bottom:0.5px solid #F1EFE8;font-size:13px;">'
                    f'<span style="color:#888;">{label}</span>'
                    f'<span style="font-weight:500;">{value}</span></div>',
                    unsafe_allow_html=True
                )

        # Raw JSON
        with st.expander("Raw Claude JSON response"):
            display = {k:v for k,v in r.items() if k not in ("ts","alert_snippet")}
            st.json(display)

        # Export full report
        st.divider()
        full_report = json.dumps(
            {k:v for k,v in r.items() if k not in ("ts","alert_snippet")},
            indent=2
        )
        st.download_button(
            "Download full triage report (JSON)",
            full_report.encode(),
            f"triage_{sev}_{datetime.now().strftime('%Y%m%d_%H%M')}.json",
            "application/json",
            use_container_width=True
        )

    # ── TAB 4 — HISTORY ──────────────────────────────────────────
    with tab4:
        st.subheader("Triage history this session")
        if len(st.session_state.history) <= 1:
            st.info("Triage more alerts to build up a history. Each result is saved automatically.")
        else:
            hist_df = [{
                "Time":    h["ts"],
                "Severity":h["severity"],
                "Type":    h["incident_type"],
            } for h in st.session_state.history]
            st.dataframe(hist_df, use_container_width=True, hide_index=True)

            sev_counts = {}
            for h in st.session_state.history:
                sev_counts[h["severity"]] = sev_counts.get(h["severity"],0)+1
            st.markdown("**Volume by severity:**")
            for s,c in sorted(sev_counts.items()):
                m = SEV_META.get(s,SEV_META["P3"])
                st.markdown(f'{m["emoji"]} **{s}**: {c} alert{"s" if c>1 else ""}')

else:
    # ── empty state ──────────────────────────────────────────────
    st.divider()
    st.subheader("What this does")
    col_d1, col_d2, col_d3 = st.columns(3)
    col_d1.markdown("""
**Paste any of these:**
- Raw log lines
- EDR / SIEM alerts
- Email phishing reports
- IOC lists (IPs, CVEs, hashes)
- Incident descriptions
""")
    col_d2.markdown("""
**Claude returns:**
- P1–P4 severity with confidence %
- Incident type classification
- 3 immediate actions
- Playbook recommendation
- MITRE ATT&CK mapping
""")
    col_d3.markdown("""
**Plus ready-to-send:**
- Slack message (formatted)
- Email escalation draft
- IOC extraction
- GDPR risk flag
- Exportable JSON report
""")

st.divider()
st.caption("AI Triage Assistant · Powered by Claude claude-sonnet-4-6 · SOC Dashboard Series #9")
