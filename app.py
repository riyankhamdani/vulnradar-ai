import os
import json
import requests
import streamlit as st
from google import genai
from dotenv import load_dotenv

load_dotenv()

st.set_page_config(page_title="VulnRadar AI", page_icon="🛡️", layout="wide")
st.title("🛡️ VulnRadar AI — Personal CVE Triage Agent")
st.caption("Zero-cost autonomous agent: Monitor → Match → Decide → Act")

# --- Sidebar Configuration (100% Free Stack) ---
with st.sidebar:
    st.header("⚙️ Configuration ($0 Stack)")
    gemini_key = st.text_input(
        "Gemini API Key (Free Tier)",
        value=os.getenv("GEMINI_API_KEY", ""),
        type="password",
    )
    tg_token = st.text_input(
        "Telegram Bot Token (Optional)",
        value=os.getenv("TELEGRAM_BOT_TOKEN", ""),
        type="password",
    )
    tg_chat_id = st.text_input(
        "Telegram Chat ID (Optional)",
        value=os.getenv("TELEGRAM_CHAT_ID", ""),
    )
    max_cves = st.slider("Max CISA KEV entries to scan", 10, 100, 40)

# --- User Tech Stack Input ---
default_stack = """requests==2.31.0
urllib3==1.26.15
flask==2.2.5
django==4.2.0
openssl==3.0.7
nginx==1.22.1"""

col1, col2 = st.columns([1, 2])
with col1:
    st.subheader("1. Your Tech Stack")
    stack_text = st.text_area(
        "Paste requirements.txt / stack list:", value=default_stack, height=200
    )
    run_btn = st.button(
        "🚀 Run VulnRadar Agent", type="primary", use_container_width=True
    )


# --- Helper Functions ---
def fetch_cisa_kev(limit=40):
    url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    r = requests.get(url, timeout=15)
    r.raise_for_status()
    vulns = r.json().get("vulnerabilities", [])
    return sorted(vulns, key=lambda x: x.get("dateAdded", ""), reverse=True)[:limit]


def send_telegram_alert(token, chat_id, message):
    if not token or not chat_id:
        return False
    url = f"https://api.telegram.org/bot{token}/sendMessage"
    payload = {"chat_id": chat_id, "text": message, "parse_mode": "Markdown"}
    try:
        r = requests.post(url, json=payload, timeout=10)
        return r.status_code == 200
    except Exception:
        return False


def triage_with_gemini(api_key, user_stack, cve_candidates):
    client = genai.Client(api_key=api_key)
    prompt = f"""
You are VulnRadar AI, an autonomous personal cybersecurity triage agent.
Compare the user's tech stack against these actively exploited CVEs (from CISA KEV).

User Tech Stack:
{user_stack}

Recent CISA KEV CVEs:
{json.dumps(cve_candidates, indent=2)}

Return ONLY valid JSON as a list of objects (no markdown fences). Each object must have:
- "cveID": string
- "product": string
- "verdict": one of ["Immediate Action", "Scheduled Update", "Not Affected"]
- "reason": 1 short sentence explaining why
- "action_command": exact upgrade/mitigation command or "None" if Not Affected
"""
    response = client.models.generate_content(
        model="gemini-2.5-flash",
        contents=prompt,
    )
    text = response.text.strip()
    if text.startswith("```"):
        text = text.strip("`").replace("json", "", 1).strip()
    return json.loads(text)


# --- Main Execution ---
with col2:
    st.subheader("2. Agent Decision & Actions")
    if run_btn:
        if not gemini_key:
            st.error("Please enter your free Gemini API Key from Google AI Studio in the left sidebar.")
        else:
            with st.status("Running autonomous pipeline...", expanded=True) as status:
                st.write("📡 Pulling live exploited CVEs from CISA KEV...")
                kev_list = fetch_cisa_kev(max_cves)
                st.write(f"✅ Fetched {len(kev_list)} recent actively exploited CVEs.")

                stack_keywords = [
                    line.split("==")[0].strip().lower()
                    for line in stack_text.splitlines()
                    if line.strip()
                ]
                candidates = []
                for v in kev_list:
                    blob = f"{v.get('vendorProject','')} {v.get('product','')} {v.get('shortDescription','')}".lower()
                    if any(k in blob for k in stack_keywords):
                        candidates.append(
                            {
                                "cveID": v.get("cveID"),
                                "vendor": v.get("vendorProject"),
                                "product": v.get("product"),
                                "dateAdded": v.get("dateAdded"),
                                "description": v.get("shortDescription"),
                                "requiredAction": v.get("requiredAction"),
                            }
                        )

                if not candidates:
                    st.write("ℹ️ No exact keyword match in top feed — running AI triage on 5 latest KEV items for verification.")
                    candidates = [
                        {
                            "cveID": v.get("cveID"),
                            "vendor": v.get("vendorProject"),
                            "product": v.get("product"),
                            "dateAdded": v.get("dateAdded"),
                            "description": v.get("shortDescription"),
                            "requiredAction": v.get("requiredAction"),
                        }
                        for v in kev_list[:5]
                    ]
                else:
                    st.write(f"🔍 Deterministic pre-filter narrowed {len(kev_list)} CVEs → {len(candidates)} candidate(s).")

                st.write("🧠 Running Gemini AI triage (decision-making)...")
                try:
                    results = triage_with_gemini(gemini_key, stack_text, candidates)
                except Exception as e:
                    st.error(f"AI Triage error: {e}")
                    results = []

                status.update(label="Pipeline complete!", state="complete")

            if results:
                for item in results:
                    verdict = item.get("verdict", "Not Affected")
                    if verdict == "Immediate Action":
                        st.error(
                            f"**🚨 {item['cveID']} — {item['product']} | {verdict}**\n\n{item['reason']}\n\n**Fix:** `{item['action_command']}`"
                        )
                        if tg_token and tg_chat_id:
                            msg = (
                                f"🚨 *VulnRadar AI Alert*\n"
                                f"*CVE:* {item['cveID']}\n"
                                f"*Product:* {item['product']}\n"
                                f"*Verdict:* {verdict}\n"
                                f"*Reason:* {item['reason']}\n"
                                f"*Fix:* `{item['action_command']}`"
                            )
                            if send_telegram_alert(tg_token, tg_chat_id, msg):
                                st.caption("📲 Alert automatically sent to Telegram.")
                    elif verdict == "Scheduled Update":
                        st.warning(
                            f"**⚠️ {item['cveID']} — {item['product']} | {verdict}**\n\n{item['reason']}\n\n**Fix:** `{item['action_command']}`"
                        )
                    else:
                        st.success(
                            f"**✅ {item['cveID']} — {item['product']} | {verdict}** — Silently archived."
                        )
