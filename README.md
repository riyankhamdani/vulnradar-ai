# 🛡️ VulnRadar AI — Personal CVE Triage & Remediation Agent

**VulnRadar AI** is a zero-cost, autonomous personal cybersecurity AI agent that continuously monitors newly disclosed vulnerabilities (CVEs) across platforms, maps them directly to your personal tech stack, decides what actually matters, and delivers ready-to-run remediation commands and instant alerts.

Built by **Muchamat Riyan Khamdani** for the **Create AI Agents Championship** (*Category: Best Personal AI Agent | Industry: Technology, IT & Cybersecurity*).

## 🎯 The Problem
Developers, sysadmins, and self-hosting enthusiasts are overwhelmed by the daily volume of CVEs published across NVD, CISA KEV, and GitHub Advisories. Without a dedicated enterprise SOC team, individuals either suffer from **alert fatigue** or **miss critical zero-day patches**.

## 💡 The Solution
Instead of forwarding raw security feeds, VulnRadar AI executes a four-step autonomous pipeline:

`CISA KEV Live Feed` → `Local Deterministic Pre-Filter (~90% Noise Dropped)` → `Gemini AI Triage (Risk Verdict)` → `Fix Command + Telegram Alert`

## ✨ Key Features
- **100% Zero-Cost ($0) Stack:** Powered by open public feeds (CISA KEV JSON), Google Gemini API free tier, and optional Telegram Bot API.
- **Autonomous Decision-Making:** Classifies each threat into **Immediate Action**, **Scheduled Update**, or **Not Affected** based on real-world exploitability and your exact software stack.
- **Zero Alert Fatigue:** Irrelevant CVEs are silently archived locally.
- **Action-Ready Remediation:** Provides copy-paste upgrade commands and sends instant alerts directly to your phone via Telegram.

## 🛠️ Tech Stack
- **Language & UI:** Python 3, Streamlit
- **AI Reasoning:** Google Gemini API (Free Tier via `google-genai`)
- **Threat Feeds:** CISA Known Exploited Vulnerabilities (KEV) Catalog (JSON)
- **Notifications:** Telegram Bot API (optional)

## 🚀 Quick Start (Local)
1. Clone the repository:
   ```bash
   git clone https://github.com/<your-username>/vulnradar-ai.git
   cd vulnradar-ai
   ```
2. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```
3. Run the application:
   ```bash
   streamlit run app.py
   ```
4. Configure in the sidebar:
   - Paste your free **Gemini API Key** (from [Google AI Studio](https://aistudio.google.com/)).
   - *(Optional)* Add your **Telegram Bot Token** & **Chat ID** for live phone alerts.
   - Paste your tech stack (`requirements.txt` or server list) and click **Run VulnRadar Agent**.

## 🔒 Privacy & Human Oversight
- Only software names, version numbers, and public CVE metadata are processed.
- API keys are never stored in the repository (use `.env` or sidebar input).
- Monitoring and triage run autonomously, while applying patches or executing upgrade commands requires explicit human approval.

## 📄 License
This project is licensed under the MIT License — see the [LICENSE](LICENSE) file for details.
