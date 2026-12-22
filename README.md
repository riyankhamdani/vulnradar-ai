# 🛡️ VulnRadar AI: Automated Personal CVE Triage & Remediation Radar (Zero-Cost)

An autonomous, lightweight cybersecurity agent engineered to eliminate alert fatigue for independent developers, DevOps practitioners, and Site Reliability Engineers. It monitors newly disclosed actively exploited vulnerabilities (CVEs) across open threat feeds, maps them directly to your personal tech stack, evaluates real-world exploitability with AI reasoning, and dispatches action-ready remediation commands straight to Telegram.

Powered by **Google Gemini API (`google-genai` SDK)**, **CISA KEV Live JSON Feed**, **Streamlit**, and **Telegram Bot API** — operating at **100% zero infrastructure cost ($0)**.

---

## 🏗️ Architecture & Pipeline Flow

The agent runs a four-stage autonomous pipeline: ingesting live exploited vulnerability feeds, running local deterministic version pre-filtering, semantically triaging exposure via Gemini AI, and dispatching zero-noise verdicts and upgrade commands straight to Telegram.

```text
CISA KEV Live Feed ──► Deterministic Pre-Filter ──► Gemini AI Triage ──► Actionable Output
  (Open JSON API)       (~90% Noise Dropped)         (Risk Verdict)     (Fix Command + Telegram Alert)
```

---

## 🎯 Key Engineering Highlights

- **Zero-Noise Deterministic Pre-Filtering:** Parses user tech stacks (`requirements.txt`, `package.json`, server components) locally before calling the LLM, eliminating ~90% of irrelevant CVEs and conserving free-tier API quotas.
- **Autonomous 3-Tier Risk Triage:** Semantically evaluates CVSS context, active exploitation status (KEV), and exact software versions to classify each advisory into **Immediate Action**, **Scheduled Update**, or **Not Affected**.
- **Action-Ready Remediation Synthesis:** Generates plain-English impact summaries paired with copy-paste upgrade/mitigation commands—compressing manual vulnerability research from hours down to seconds.
- **Instant Telegram Dispatch:** Pushes critical **Immediate Action** alerts straight to your mobile device via Telegram Bot API while silently archiving irrelevant noise.
- **100% Zero-Cost ($0) Stack:** Requires zero paid servers, zero enterprise licenses, and zero credit cards—built entirely on public security feeds and free-tier developer APIs.
- **Human-in-the-Loop Safety:** Monitoring, filtering, and alert synthesis run autonomously, while applying patches or executing upgrade commands explicitly requires human approval.

---

## 📱 Live Sample Output (Telegram Notification)

```text
🛡️ VULNRADAR AI — CRITICAL ALERT (ZERO-NOISE) 🛡️
====================================

🚨 IMMEDIATE ACTION — CVE-2026-XXXXX (OpenSSL)
   Stack Match: openssl==3.0.7 | Source: CISA KEV (Actively Exploited)
   🧠 AI Triage Reason:
   "Your declared OpenSSL 3.0.7 falls inside the affected range for this actively exploited remote vulnerability, exposing TLS-terminated services to potential compromise."
   🛠️ Fix Command:
   `sudo apt-get update && sudo apt-get install --only-upgrade openssl`

---

⚠️ SCHEDULED UPDATE — CVE-2026-YYYYY (Flask)
   Stack Match: flask==2.2.5 | Source: CISA KEV / NVD
   🧠 AI Triage Reason:
   "Vulnerability affects older 2.2.x builds under specific request configurations; schedule a minor version upgrade during your next maintenance window."
   🛠️ Fix Command:
   `pip install --upgrade "flask>=3.0.0"`

---

✅ SILENTLY ARCHIVED: 38 unaffected CVEs suppressed (0 noise sent).
```

---

## 🛠️ Tech Stack

- **Runtime:** Python 3.11+
- **Dashboard & UI:** Streamlit
- **LLM Reasoning:** Google Gemini API (`google-genai` SDK, Free Tier)
- **Threat Intelligence Feeds:** CISA Known Exploited Vulnerabilities (KEV) Catalog (JSON)
- **Notification Service:** Telegram Bot API
- **Configuration Management:** `python-dotenv` (`.env` / Sidebar Injection)

---

## ⚙️ Environment Configuration

Configure the following environment variables in a local `.env` file (or paste them directly into the Streamlit sidebar):

| Variable Name | Description |
| --- | --- |
| `GEMINI_API_KEY` | Free-tier Google AI Studio API Token |
| `TELEGRAM_BOT_TOKEN` | *(Optional)* Bot API Token from `@BotFather` |
| `TELEGRAM_CHAT_ID` | *(Optional)* Telegram User or Channel ID |

---

## 🚀 Local Execution

```bash
# Clone repository
git clone [https://github.com/riyankhamdani/vulnradar-ai.git](https://github.com/riyankhamdani/vulnradar-ai.git)
cd vulnradar-ai

# Install dependencies
pip install -r requirements.txt

# Export environment variables (or configure in UI sidebar)
export GEMINI_API_KEY="your-gemini-key"
export TELEGRAM_BOT_TOKEN="your-bot-token"
export TELEGRAM_CHAT_ID="your-chat-id"

# Launch VulnRadar AI dashboard
streamlit run app.py
```

---

## 🔒 Privacy & Responsible AI

- **Minimal Data Exposure:** Processes only software names, version numbers, and public CVE metadata—never source code, passwords, or private hostnames.
- **No Hardcoded Secrets:** Credentials are loaded strictly via environment variables or runtime sidebar inputs and excluded via `.gitignore`.
- **Human Oversight:** All state-changing remediation commands require manual developer verification and execution.

---

## 📄 License

This project is licensed under the MIT License — see the [LICENSE](LICENSE) file for details.
