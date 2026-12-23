import os
import json
import requests
import streamlit as st
from google import genai
from dotenv import load_dotenv

load_dotenv()

st.set_page_config(
    page_title="VulnRadar — Vulnerability Triage",
    page_icon="V",
    layout="wide",
    initial_sidebar_state="expanded",
)

# --- Custom Modern CSS (Clean Dark/Minimalist Security Console) ---
st.markdown(
    """
    <style>
    @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500&display=swap');

    html, body, [class*="css"] {
        font-family: 'Inter', sans-serif;
    }
    .stApp {
        background-color: #0b0e14;
        color: #e6edf3;
    }
    section[data-testid="stSidebar"] {
        background-color: #0f131a;
        border-right: 1px solid #1f2633;
    }
    /* Sidebar text colors */
    section[data-testid="stSidebar"] label,
    section[data-testid="stSidebar"] p,
    section[data-testid="stSidebar"] h3,
    section[data-testid="stSidebar"] span {
        color: #e6edf3 !important;
    }
    /* Full dark mode for sidebar inputs (including BaseWeb wrappers) */
    section[data-testid="stSidebar"] div[data-baseweb="base-input"],
    section[data-testid="stSidebar"] div[data-baseweb="input"],
    section[data-testid="stSidebar"] input {
        background-color: #161b22 !important;
        color: #f0f6fc !important;
        -webkit-text-fill-color: #f0f6fc !important;
    }
    section[data-testid="stSidebar"] div[data-baseweb="input"] {
        border: 1px solid #30363d !important;
        border-radius: 6px !important;
    }
    section[data-testid="stSidebar"] input {
        border: none !important;
    }
    section[data-testid="stSidebar"] input::placeholder {
        color: #8b949e !important;
        -webkit-text-fill-color: #8b949e !important;
    }
    /* Fix white background on password eye-toggle button */
    section[data-testid="stSidebar"] button[aria-label*="password"],
    section[data-testid="stSidebar"] div[data-baseweb="input"] button {
        background-color: #161b22 !important;
        color: #8b949e !important;
        border: none !important;
    }
    section[data-testid="stSidebar"] div[data-baseweb="input"] button:hover {
        background-color: #1f2633 !important;
        color: #f0f6fc !important;
    }
    section[data-testid="stSidebar"] div[data-baseweb="input"] button svg {
        fill: #8b949e !important;
    }
    section[data-testid="stSidebar"] hr {
        border-color: #1f2633 !important;
    }
    /* Inline code badge (requirements.txt) */
    code {
        background-color: #161b22 !important;
        color: #79c0ff !important;
        border: 1px solid #30363d !important;
    }
    .block-container {
        padding-top: 2rem;
        padding-bottom: 2rem;
        max-width: 1280px;
    }
    .top-header {
        display: flex;
        align-items: center;
        justify-content: space-between;
        padding-bottom: 1.25rem;
        margin-bottom: 1.5rem;
        border-bottom: 1px solid #1f2633;
    }
    .brand-title {
        font-size: 1.5rem;
        font-weight: 700;
        letter-spacing: -0.02em;
        color: #f0f6fc;
        margin: 0;
    }
    .brand-sub {
        font-size: 0.875rem;
        color: #8b949e;
        margin: 0.15rem 0 0 0;
    }
    .status-pill {
        font-size: 0.75rem;
        font-weight: 500;
        color: #3fb950;
        background: rgba(63, 185, 80, 0.1);
        border: 1px solid rgba(63, 185, 80, 0.25);
        padding: 0.3rem 0.7rem;
        border-radius: 999px;
    }
    .kpi-grid {
        display: grid;
        grid-template-columns: repeat(4, 1fr);
        gap: 1rem;
        margin-bottom: 1.5rem;
    }
    .kpi-card {
        background: #11161f;
        border: 1px solid #1f2633;
        border-radius: 10px;
        padding: 1rem 1.2rem;
    }
    .kpi-label {
        font-size: 0.75rem;
        color: #8b949e;
        text-transform: uppercase;
        letter-spacing: 0.05em;
        margin-bottom: 0.35rem;
    }
    .kpi-value {
        font-size: 1.6rem;
        font-weight: 700;
        color: #f0f6fc;
        line-height: 1.2;
    }
    .finding-card {
        background: #11161f;
        border: 1px solid #1f2633;
        border-radius: 10px;
        padding: 1.1rem 1.25rem;
        margin-bottom: 0.85rem;
    }
    .finding-header {
        display: flex;
        justify-content: space-between;
        align-items: center;
        margin-bottom: 0.5rem;
    }
    .cve-id {
        font-family: 'JetBrains Mono', monospace;
        font-size: 0.9rem;
        font-weight: 600;
        color: #f0f6fc;
    }
    .product-name {
        color: #8b949e;
        font-size: 0.875rem;
        margin-left: 0.5rem;
    }
    .badge {
        font-size: 0.72rem;
        font-weight: 600;
        padding: 0.2rem 0.6rem;
        border-radius: 6px;
        letter-spacing: 0.02em;
    }
    .badge-critical {
        color: #ff7b72;
        background: rgba(248, 81, 73, 0.12);
        border: 1px solid rgba(248, 81, 73, 0.3);
    }
    .badge-warning {
        color: #d29922;
        background: rgba(210, 153, 34, 0.12);
        border: 1px solid rgba(210, 153, 34, 0.3);
    }
    .badge-safe {
        color: #8b949e;
        background: rgba(139, 148, 158, 0.1);
        border: 1px solid rgba(139, 148, 158, 0.25);
    }
    .finding-reason {
        font-size: 0.875rem;
        color: #c9d1d9;
        margin: 0.35rem 0 0.75rem 0;
        line-height: 1.5;
    }
    .cmd-box {
        font-family: 'JetBrains Mono', monospace;
        font-size: 0.8rem;
        background: #0b0e14;
        border: 1px solid #1f2633;
        border-radius: 6px;
        padding: 0.55rem 0.8rem;
        color: #79c0ff;
        overflow-x: auto;
    }
    /* Fix white outline on textarea */
    .stTextArea textarea {
        font-family: 'JetBrains Mono', monospace !important;
        font-size: 0.82rem !important;
        background-color: #11161f !important;
        color: #e6edf3 !important;
        border: 1px solid #1f2633 !important;
        border-radius: 8px !important;
        outline: none !important;
        box-shadow: none !important;
    }
    div[data-baseweb="textarea"] {
        border: 1px solid #1f2633 !important;
        background-color: #11161f !important;
    }
    div.stButton > button[kind="primary"] {
        background-color: #2f81f7;
        border: 1px solid #388bfd;
        color: #ffffff;
        font-weight: 500;
        border-radius: 8px;
        padding: 0.5rem 1rem;
    }
    div.stButton > button[kind="primary"]:hover {
        background-color: #388bfd;
    }
    /* Keep sidebar toggle button visible while keeping top bar clean */
    #MainMenu {visibility: hidden;}
    footer {visibility: hidden;}
    header[data-testid="stHeader"] {
        background: transparent !important;
    }
    [data-testid="collapsedControl"],
    button[data-testid="stSidebarCollapseButton"] {
        color: #e6edf3 !important;
        visibility: visible !important;
    }
    </style>
    """,
    unsafe_allow_html=True,
)

# --- Header ---
st.markdown(
    """
    <div class="top-header">
        <div>
            <p class="brand-title">VulnRadar</p>
            <p class="brand-sub">Autonomous vulnerability triage & stack remediation console</p>
        </div>
        <span class="status-pill">CISA KEV Live Feed</span>
    </div>
    """,
    unsafe_allow_html=True,
)

# --- Sidebar ---
with st.sidebar:
    st.markdown("### Settings")
    gemini_key = st.text_input(
        "Gemini API Key",
        value=os.getenv("GEMINI_API_KEY", ""),
        type="password",
        placeholder="Paste free-tier key",
    )
    st.divider()
    st.markdown("### Alerting (Optional)")
    tg_token = st.text_input(
        "Telegram Bot Token",
        value=os.getenv("TELEGRAM_BOT_TOKEN", ""),
        type="password",
    )
    tg_chat_id = st.text_input(
        "Telegram Chat ID",
        value=os.getenv("TELEGRAM_CHAT_ID", ""),
    )
    st.divider()
    max_cves = st.slider("Feed sample size", 10, 100, 40)


# --- Backend Helpers ---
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
You are VulnRadar, an autonomous personal cybersecurity triage engine.
Compare the user's tech stack against these actively exploited CVEs (from CISA KEV).

User Tech Stack:
{user_stack}

Recent CISA KEV CVEs:
{json.dumps(cve_candidates, indent=2)}

Return ONLY valid JSON as a list of objects (no markdown fences). Each object must have:
- "cveID": string
- "product": string
- "verdict": one of ["Immediate Action", "Scheduled Update", "Not Affected"]
- "reason": 1 concise sentence explaining the risk or why it does not apply
- "action_command": exact upgrade/mitigation command or "None" if Not Affected
"""
    response = client.models.generate_content(
        model="gemini-3.5-flash-lite",
        contents=prompt,
    )
    text = response.text.strip()
    if text.startswith("```"):
        text = text.strip("`").replace("json", "", 1).strip()
    return json.loads(text)


# --- Layout ---
default_stack = """requests==2.31.0
urllib3==1.26.15
flask==2.2.5
django==4.2.0
openssl==3.0.7
nginx==1.22.1"""

col_left, col_right = st.columns([1, 2.2], gap="large")

with col_left:
    st.markdown("**Tech Stack Manifest**")
    st.caption("Paste `requirements.txt`, package versions, or server components.")
    stack_text = st.text_area(
        "Stack", value=default_stack, height=260, label_visibility="collapsed"
    )
    run_btn = st.button("Run Triage Scan", type="primary", use_container_width=True)

with col_right:
    if not run_btn:
        st.markdown(
            """
            <div class="kpi-grid">
                <div class="kpi-card"><div class="kpi-label">Feed Scanned</div><div class="kpi-value">—</div></div>
                <div class="kpi-card"><div class="kpi-label">Immediate Action</div><div class="kpi-value" style="color:#ff7b72;">—</div></div>
                <div class="kpi-card"><div class="kpi-label">Scheduled</div><div class="kpi-value" style="color:#d29922;">—</div></div>
                <div class="kpi-card"><div class="kpi-label">Suppressed</div><div class="kpi-value" style="color:#8b949e;">—</div></div>
            </div>
            <div class="finding-card" style="text-align:center; padding: 3rem 1rem; color:#8b949e;">
                Enter your Gemini API key in the sidebar and click <strong>Run Triage Scan</strong> to evaluate live CISA KEV advisories against your stack.
            </div>
            """,
            unsafe_allow_html=True,
        )
    else:
        if not gemini_key:
            st.error("Missing Gemini API key. Add it in the left sidebar to start scanning.")
        else:
            with st.spinner("Scanning CISA KEV feed and triaging exposure..."):
                kev_list = fetch_cisa_kev(max_cves)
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

                try:
                    results = triage_with_gemini(gemini_key, stack_text, candidates)
                except Exception as e:
                    st.error(f"Triage error: {e}")
                    results = []

            if results:
                immediate = [r for r in results if r.get("verdict") == "Immediate Action"]
                scheduled = [r for r in results if r.get("verdict") == "Scheduled Update"]
                not_affected = [r for r in results if r.get("verdict") == "Not Affected"]
                suppressed_total = (len(kev_list) - len(candidates)) + len(not_affected)

                st.markdown(
                    f"""
                    <div class="kpi-grid">
                        <div class="kpi-card"><div class="kpi-label">Feed Scanned</div><div class="kpi-value">{len(kev_list)}</div></div>
                        <div class="kpi-card"><div class="kpi-label">Immediate Action</div><div class="kpi-value" style="color:#ff7b72;">{len(immediate)}</div></div>
                        <div class="kpi-card"><div class="kpi-label">Scheduled</div><div class="kpi-value" style="color:#d29922;">{len(scheduled)}</div></div>
                        <div class="kpi-card"><div class="kpi-label">Suppressed</div><div class="kpi-value" style="color:#8b949e;">{suppressed_total}</div></div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )

                for item in immediate + scheduled + not_affected:
                    verdict = item.get("verdict", "Not Affected")
                    if verdict == "Immediate Action":
                        badge_cls = "badge-critical"
                    elif verdict == "Scheduled Update":
                        badge_cls = "badge-warning"
                    else:
                        badge_cls = "badge-safe"

                    cmd = item.get("action_command", "None")
                    cmd_html = f'<div class="cmd-box">$ {cmd}</div>' if cmd and cmd != "None" else ""

                    st.markdown(
                        f"""
                        <div class="finding-card">
                            <div class="finding-header">
                                <div>
                                    <span class="cve-id">{item.get('cveID')}</span>
                                    <span class="product-name">{item.get('product')}</span>
                                </div>
                                <span class="badge {badge_cls}">{verdict}</span>
                            </div>
                            <p class="finding-reason">{item.get('reason')}</p>
                            {cmd_html}
                        </div>
                        """,
                        unsafe_allow_html=True,
                    )

                    if verdict == "Immediate Action" and tg_token and tg_chat_id:
                        msg = (
                            f"*VulnRadar Alert*\n"
                            f"CVE: {item.get('cveID')}\n"
                            f"Product: {item.get('product')}\n"
                            f"Verdict: {verdict}\n"
                            f"Reason: {item.get('reason')}\n"
                            f"Fix: `{cmd}`"
                        )
                        send_telegram_alert(tg_token, tg_chat_id, msg)
