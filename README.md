# 🤖 AI Triage Assistant

Paste any raw security alert — Claude classifies severity, maps to MITRE ATT&CK, recommends a playbook, and drafts your Slack message. Powered by the Anthropic API.

## Features

- **5 sample alerts** built-in (Ransomware, Phishing, Privilege Escalation, Suspicious Login, Misconfiguration)
- **Claude classifies** severity P1–P4 with confidence score, incident type, blast radius, GDPR risk
- **Immediate actions** — 3 prioritised response steps generated per alert
- **Playbook recommendation** — maps to the IR Playbook app in the SOC series
- **MITRE ATT&CK** — technique IDs with direct links to attack.mitre.org
- **Slack message** — formatted, ready-to-post with @mentions and severity emoji
- **Email draft** — formal escalation email generated alongside the Slack message
- **IOC extraction** — IPs, CVEs, domains, hashes pulled from the alert
- **Streaming** — live typing effect as Claude responds
- **Session history** — all triaged alerts saved for the session

## Quick Start

```bash
git clone https://github.com/YOUR_USERNAME/ai-triage-assistant.git
cd ai-triage-assistant
pip install -r requirements.txt

# Add your Anthropic API key
cp .streamlit/secrets.toml.example .streamlit/secrets.toml
# Edit secrets.toml and add your key

streamlit run app.py
```

## Get an API Key

1. Go to [console.anthropic.com](https://console.anthropic.com)
2. Create an account and generate an API key
3. Add to `.streamlit/secrets.toml` for local use, or Streamlit Cloud secrets for deployment

## Deploy to Streamlit Cloud

1. Push to GitHub (make sure secrets.toml is in .gitignore — it is)
2. Go to [share.streamlit.io](https://share.streamlit.io)
3. New app → select repo → app.py → Deploy
4. Settings → Secrets → add: `ANTHROPIC_API_KEY = "sk-ant-..."`

## SOC Dashboard Series (complete)
- ✅ SOC SLA Dashboard
- ✅ Threat Intelligence Map
- ✅ Insider Threat Scorer
- ✅ MTTR / MTTD Tracker
- ✅ CVE Vulnerability Scanner
- ✅ Log Anomaly Detector
- ✅ IR Playbook
- ✅ Attack Path Visualiser
- ✅ AI Triage Assistant ← this app

## License
MIT
