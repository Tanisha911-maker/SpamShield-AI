from html import escape
import shutil
import streamlit as st
import pandas as pd
import re
import ipaddress
from urllib.parse import urlparse
import math
from collections import Counter
import pytesseract
import pickle
from pathlib import Path
MODEL_PATH = Path(__file__).parent / "spamshield_model.pkl"

with open(MODEL_PATH, "rb") as model_file:
    ML_MODEL = pickle.load(model_file)

from PIL import Image, ImageDraw, ImageFont
from io import BytesIO
from datetime import datetime
from email_parser import parse_eml_file

# Email Header Analysis
from email import policy
from email.parser import BytesParser
from email.utils import getaddresses, parseaddr
# Configure Tesseract OCR
tesseract_executable = shutil.which("tesseract")

if tesseract_executable is None:
    windows_tesseract = Path(
        r"C:\Program Files\Tesseract-OCR\tesseract.exe"
    )

    if windows_tesseract.exists():
        tesseract_executable = str(windows_tesseract)

if tesseract_executable:
 pytesseract.pytesseract.tesseract_cmd = tesseract_executable


# ==========================================
# EMAIL HEADER ANALYZER
# ==========================================


def analyze_urls(email_text):
    """Check email URLs for common suspicious characteristics."""

    url_pattern = r"https?://[^\s<>\"']+|www\.[^\s<>\"']+"

    found_urls = re.findall(
        url_pattern, email_text, flags=re.IGNORECASE
    )

    shorteners = {
        "bit.ly", "tinyurl.com", "t.co", "goo.gl",
        "ow.ly", "is.gd", "buff.ly", "cutt.ly",
        "rebrand.ly"
    }

    results = []

    for raw_url in found_urls:
        clean_url = raw_url.rstrip(".,!?;:)]}")

        if clean_url.lower().startswith(("http://", "https://")):
            parsed_url = clean_url
        else:
            parsed_url = "https://" + clean_url

        parsed = urlparse(parsed_url)
        host = (parsed.hostname or "").lower()

        warnings = []

        if not host:
            warnings.append("Could not identify the domain")
        else:
            if parsed.scheme.lower() == "http":
                warnings.append("Uses HTTP instead of HTTPS")

            try:
                ipaddress.ip_address(host.strip("[]"))
                warnings.append("Uses an IP address instead of a domain")
            except ValueError:
                pass

            if any(
                host == domain or host.endswith("." + domain)
                for domain in shorteners
            ):
                warnings.append("Uses a shortened URL")

            if any(
                part.startswith("xn--")
                for part in host.split(".")
            ):
                warnings.append("Contains an internationalized domain")

            if parsed.username is not None:
                warnings.append("Contains username information in URL")

        results.append({
            "url": clean_url,
            "warnings": warnings
        })

    return results
def extract_text_from_image(uploaded_image):
    """Extract text from an email screenshot."""
    image = Image.open(uploaded_image).convert("RGB")

    extracted_text = pytesseract.image_to_string(
        image,
        lang="eng"
    )

    return extracted_text.strip()

def load_report_font(size):
    font_paths = [
        Path(r"C:\Windows\Fonts\arial.ttf"),
        Path("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"),
        Path("/Library/Fonts/Arial.ttf"),
    ]

    for font_path in font_paths:
        try:
            return ImageFont.truetype(str(font_path), size)
        except OSError:
            continue

    return ImageFont.load_default()

def create_scan_report(email_text, scores):
    width, height = 900, 1050

    report = Image.new("RGB", (width, height), "#F4F7FB")
    draw = ImageDraw.Draw(report)

    title_font = load_report_font(36)
    heading_font = load_report_font(24)
    body_font = load_report_font(18)

    is_spam = scores["is_spam"]
    is_suspicious = scores.get("is_suspicious", False)

    if is_spam:
        result = "LIKELY SPAM"
        confidence = scores["spam_prob"]
        result_color = "#B42318"

    elif is_suspicious:
        result = "NEEDS REVIEW"
        confidence = scores["spam_prob"]
        result_color = "#D97706"

    else:
        result = "LIKELY LEGITIMATE"
        confidence = scores["ham_prob"]
        result_color = "#147D50"

    draw.rounded_rectangle(
        (30, 30, 870, 1020),
        radius=24,
        fill="white",
        outline="#D9E2F0",
        width=3
    )

    draw.text(
        (65, 65), "SpamShield AI",
        fill="#173B70", font=title_font
    )
    draw.text(
        (65, 120), "EMAIL SECURITY SCAN REPORT",
        fill="#52647A", font=body_font
    )
    draw.line(
        (65, 170, 835, 170),
        fill="#D9E2F0", width=3
    )

    draw.text(
        (65, 205), "SCAN RESULT",
        fill="#52647A", font=body_font
    )
    draw.text(
        (65, 245), result,
        fill=result_color, font=heading_font
    )
    draw.text(
        (65, 305),
        f"Classifier confidence: {confidence:.1%}",
        fill="#173B70", font=heading_font
    )
    draw.text(
        (65, 370), "EXTRACTED EMAIL TEXT",
        fill="#52647A", font=body_font
    )

    words = email_text.split()
    lines = []
    current_line = ""

    for word in words:
        candidate = f"{current_line} {word}".strip()

        if draw.textlength(candidate, font=body_font) > 750:
            if current_line:
                lines.append(current_line)
            current_line = word
        else:
            current_line = candidate

    if current_line:
        lines.append(current_line)

    y = 415

    for line in lines:
        if y > 850:
            draw.text(
                (65, y), "... (text shortened to fit report)",
                fill="#52647A", font=body_font
            )
            break

        draw.text(
            (65, y), line,
            fill="#26364A", font=body_font
        )
        y += 30

    draw.line(
        (65, 930, 835, 930),
        fill="#D9E2F0", width=2
    )
    draw.text(
        (65, 950),
        "Generated by SpamShield AI | "
        + datetime.now().strftime("%d %b %Y, %I:%M %p"),
        fill="#52647A", font=body_font
    )

    output = BytesIO()
    report.save(output, format="PNG")

    return output.getvalue()

# ─────────────────────────────────────────────
#  PAGE CONFIG
# ─────────────────────────────────────────────
st.set_page_config(
    page_title="SpamShield AI",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",

)

# ─────────────────────────────────────────────
#  GLOBAL CSS  –  Colorful / Gradient theme
# ─────────────────────────────────────────────
st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=Syne:wght@400;600;700;800&family=DM+Sans:ital,wght@0,300;0,400;0,500;1,400&display=swap');

/* ── Root Variables ── */
:root {
  --grad-1: #f72585;
  --grad-2: #7209b7;
  --grad-3: #3a0ca3;
  --grad-4: #4361ee;
  --grad-5: #4cc9f0;
  --spam-red: #ff4d6d;
  --ham-green: #06d6a0;
  --card-bg: rgba(255,255,255,0.07);
  --border: rgba(255,255,255,0.12);
  --text: #f0f0f8;
  --muted: rgba(240,240,248,0.55);
}

/* ── Full-page gradient background ── */
html, body, [data-testid="stAppViewContainer"] {
  background: linear-gradient(135deg, #0d0221 0%, #1a0533 30%, #0d1b5e 65%, #041630 100%) !important;
  color: var(--text) !important;
  font-family: 'DM Sans', sans-serif !important;
}

[data-testid="stSidebar"] {
  background: linear-gradient(180deg, rgba(114,9,183,0.35) 0%, rgba(58,12,163,0.25) 100%) !important;
  border-right: 1px solid var(--border) !important;
  backdrop-filter: blur(20px);
}

/* ── Hide default Streamlit chrome ── */
#MainMenu, footer, header { visibility: hidden; }
[data-testid="stDecoration"] { display: none; }

/* ── Global heading font ── */
h1, h2, h3, h4, h5 {
  font-family: 'Syne', sans-serif !important;
  color: var(--text) !important;
}

/* ── Neon hero title ── */
.hero-title {
  font-family: 'Syne', sans-serif;
  font-size: 3.2rem;
  font-weight: 800;
  background: linear-gradient(90deg, #f72585, #b5179e, #7209b7, #4cc9f0);
  -webkit-background-clip: text;
  -webkit-text-fill-color: transparent;
  background-clip: text;
  line-height: 1.1;
  margin-bottom: 0.25rem;
}

.hero-sub {
  font-size: 1.05rem;
  color: var(--muted);
  margin-bottom: 2rem;
  font-weight: 300;
  letter-spacing: 0.03em;
}

/* ── Glass cards ── */
.glass-card {
  background: var(--card-bg);
  border: 1px solid var(--border);
  border-radius: 20px;
  padding: 1.8rem 2rem;
  backdrop-filter: blur(18px);
  margin-bottom: 1.2rem;
  transition: border-color 0.3s ease;
}
.glass-card:hover { border-color: rgba(255,255,255,0.25); }

/* ── Result banner ── */
.result-spam {
  background: linear-gradient(135deg, rgba(247,37,133,0.25), rgba(255,77,109,0.15));
  border: 1.5px solid var(--spam-red);
  border-radius: 18px;
  padding: 1.6rem 2rem;
  text-align: center;
  animation: pulse-red 2s infinite;
}
.result-ham {
  background: linear-gradient(135deg, rgba(6,214,160,0.2), rgba(76,201,240,0.1));
  border: 1.5px solid var(--ham-green);
  border-radius: 18px;
  padding: 1.6rem 2rem;
  text-align: center;
  animation: pulse-green 2s infinite;
}
/* Needs Review Result Card */

.result-review {
    background: #FFFAEB !important;
    border: 1px solid #FEDF89 !important;
    border-radius: 16px !important;
    padding: 1.5rem !important;
    box-shadow: none !important;
    animation: none !important;
    text-align: center;
}

.result-review .result-label {
    color: #B54708 !important;
}

.result-review .result-desc {
    color: #7A2E0E !important;
}
@keyframes pulse-red {
  0%,100% { box-shadow: 0 0 0 0 rgba(247,37,133,0.35); }
  50%      { box-shadow: 0 0 18px 6px rgba(247,37,133,0.15); }
}
@keyframes pulse-green {
  0%,100% { box-shadow: 0 0 0 0 rgba(6,214,160,0.3); }
  50%      { box-shadow: 0 0 18px 6px rgba(6,214,160,0.12); }
}

.result-label {
  font-family: 'Syne', sans-serif;
  font-size: 2.6rem;
  font-weight: 800;
  margin: 0;
}
.result-spam .result-label  { color: var(--spam-red); }
.result-ham  .result-label  { color: var(--ham-green); }
.result-desc {
  font-size: 0.92rem;
  color: var(--muted);
  margin-top: 0.3rem;
}

/* ── Progress bar override ── */
[data-testid="stProgress"] > div > div {
  background: linear-gradient(90deg, #f72585, #7209b7, #4cc9f0) !important;
  border-radius: 99px !important;
}

/* ── Metric cards ── */
.metric-row {
  display: flex;
  gap: 1rem;
  margin: 1rem 0;
  flex-wrap: wrap;
}
.metric-box {
  flex: 1;
  min-width: 120px;
  background: rgba(255,255,255,0.06);
  border: 1px solid var(--border);
  border-radius: 14px;
  padding: 1rem 1.2rem;
  text-align: center;
}
.metric-box .m-val {
  font-family: 'Syne', sans-serif;
  font-size: 1.7rem;
  font-weight: 800;
  background: linear-gradient(90deg, #f72585, #4cc9f0);
  -webkit-background-clip: text;
  -webkit-text-fill-color: transparent;
  background-clip: text;
}
.metric-box .m-lbl {
  font-size: 0.75rem;
  color: var(--muted);
  margin-top: 0.15rem;
  text-transform: uppercase;
  letter-spacing: 0.06em;
}

/* ── Keyword chips ── */
.chip-wrap { display: flex; flex-wrap: wrap; gap: 0.5rem; margin-top: 0.6rem; }
.chip {
  padding: 0.28rem 0.75rem;
  border-radius: 99px;
  font-size: 0.78rem;
  font-weight: 500;
}
.chip-spam {
  background: rgba(247,37,133,0.22);
  border: 1px solid rgba(247,37,133,0.55);
  color: #ff8fab;
}
.chip-neutral {
  background: rgba(76,201,240,0.15);
  border: 1px solid rgba(76,201,240,0.4);
  color: #90e0ef;
}

/* ── Sidebar labels ── */
.sidebar-label {
  font-family: 'Syne', sans-serif;
  font-size: 0.7rem;
  text-transform: uppercase;
  letter-spacing: 0.1em;
  color: var(--muted);
  margin-bottom: 0.3rem;
}

/* ── Textarea & button ── */
/* Streamlit/BaseWeb may apply its own light textarea styles.
   Use more specific selectors so the email text stays readable. */
[data-testid="stTextArea"] textarea,
div[data-baseweb="textarea"] textarea,
textarea {
  background-color: #17152f !important;
  background: #17152f !important;
  color: #ffffff !important;
  -webkit-text-fill-color: #ffffff !important;
  caret-color: #ffffff !important;
  border: 1px solid rgba(255,255,255,0.22) !important;
  border-radius: 14px !important;
  font-family: 'DM Sans', sans-serif !important;
  opacity: 1 !important;
  color-scheme: dark;
}
[data-testid="stTextArea"] textarea::placeholder,
div[data-baseweb="textarea"] textarea::placeholder,
textarea::placeholder {
  color: rgba(255,255,255,0.55) !important;
  -webkit-text-fill-color: rgba(255,255,255,0.55) !important;
  opacity: 1 !important;
}
[data-testid="stTextArea"] textarea:focus,
div[data-baseweb="textarea"] textarea:focus,
textarea:focus {
  border-color: rgba(247,37,133,0.8) !important;
  box-shadow: 0 0 0 3px rgba(247,37,133,0.12) !important;
}

[data-testid="stButton"] > button {
  background: linear-gradient(135deg, #f72585 0%, #7209b7 50%, #4361ee 100%) !important;
  color: white !important;
  border: none !important;
  border-radius: 12px !important;
  font-family: 'Syne', sans-serif !important;
  font-weight: 700 !important;
  font-size: 1rem !important;
  padding: 0.6rem 2rem !important;
  letter-spacing: 0.04em;
  transition: opacity 0.2s, transform 0.15s !important;
  width: 100% !important;
}
[data-testid="stButton"] > button:hover {
  opacity: 0.88 !important;
  transform: translateY(-1px) !important;
}

/* ── Section divider ── */
.gradient-divider {
  height: 2px;
  background: linear-gradient(90deg, transparent, #f72585, #4cc9f0, transparent);
  border: none;
  margin: 1.5rem 0;
  border-radius: 99px;
}

/* ── History table ── */
.hist-row {
  display: flex;
  align-items: center;
  gap: 0.8rem;
  padding: 0.6rem 0.9rem;
  border-radius: 10px;
  background: rgba(255,255,255,0.04);
  border: 1px solid var(--border);
  margin-bottom: 0.5rem;
  font-size: 0.85rem;
}
.hist-badge-spam {
  background: rgba(247,37,133,0.25);
  color: #ff8fab;
  border-radius: 99px;
  padding: 0.15rem 0.65rem;
  font-size: 0.72rem;
  font-weight: 700;
  white-space: nowrap;
}
.hist-badge-ham {
  background: rgba(6,214,160,0.2);
  color: #06d6a0;
  border-radius: 99px;
  padding: 0.15rem 0.65rem;
  font-size: 0.72rem;
  font-weight: 700;
  white-space: nowrap;
}
.hist-text { color: var(--muted); flex: 1; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.hist-conf { color: var(--text); font-weight: 600; white-space: nowrap; }

/* scrollbar */
::-webkit-scrollbar { width: 6px; }
::-webkit-scrollbar-track { background: transparent; }
::-webkit-scrollbar-thumb { background: rgba(247,37,133,0.4); border-radius: 99px; }

/* selectbox & input */
[data-baseweb="select"] > div {
  background: rgba(255,255,255,0.06) !important;
  border-color: var(--border) !important;
  color: var(--text) !important;
  border-radius: 10px !important;
}



/* Email screenshot upload area */
[data-testid="stFileUploaderDropzone"] {
  background: rgba(255,255,255,0.06) !important;
  border: 1px dashed rgba(255,255,255,0.32) !important;
  border-radius: 12px !important;
}
[data-testid="stFileUploaderDropzone"] * {
  color: var(--text) !important;
}
[data-testid="stFileUploaderDropzone"] button {
  background: rgba(67,97,238,0.22) !important;
  color: #ffffff !important;
  border: 1px solid rgba(255,255,255,0.28) !important;
  border-radius: 9px !important;
}
[data-testid="stFileUploaderDropzone"] button * {
  color: #ffffff !important;
  -webkit-text-fill-color: #ffffff !important;
}

/* Download button: prevent white-on-white text. */
[data-testid="stDownloadButton"] button {
  background: linear-gradient(135deg, #f72585 0%, #7209b7 50%, #4361ee 100%) !important;
  color: #ffffff !important;
  border: none !important;
  border-radius: 12px !important;
}
[data-testid="stDownloadButton"] button,
[data-testid="stDownloadButton"] button * {
  color: #ffffff !important;
  -webkit-text-fill-color: #ffffff !important;
}

/* Metric text (including the OCR classifier confidence). */
[data-testid="stMetricLabel"],
[data-testid="stMetricLabel"] *,
[data-testid="stMetricValue"],
[data-testid="stMetricValue"] *,
[data-testid="stMetricDelta"] {
  color: var(--text) !important;
  -webkit-text-fill-color: var(--text) !important;
}
[data-testid="stMetricLabel"] {
  opacity: 1 !important;
}
/* FIX 2: Hide default uploader file chip */

.stFileUploaderFile {
    display: none !important;
}

[data-testid="stFileUploaderPagination"] {
    display: none !important;
}/* Fix uploaded filename visibility */
[data-testid="stFileChip"] [data-testid="stFileChipName"] {
    color: #172033 !important;
    -webkit-text-fill-color: #172033 !important;
    opacity: 1 !important;
    font-weight: 600 !important;
}

/* ==========================================
   SPAMSHIELD AI — PREMIUM SECURITY THEME
   ========================================== */

:root {
    --ss-navy: #0B1F33;
    --ss-teal: #0F766E;
    --ss-teal-dark: #115E59;
    --ss-page: #F4F7FB;
    --ss-white: #FFFFFF;
    --ss-ink: #172B4D;
    --ss-muted: #64748B;
    --ss-border: #E2E8F0;
    --ss-red: #B42318;
    --ss-red-bg: #FEF3F2;
    --ss-green: #027A48;
    --ss-green-bg: #ECFDF3;
}

/* Main application background */

html,
body,
.stApp,
[data-testid="stAppViewContainer"] {
    background: var(--ss-page) !important;
    color: var(--ss-ink) !important;
    font-family: Inter, "Segoe UI", sans-serif !important;
}

[data-testid="stMain"] {
    background: var(--ss-page) !important;
}

[data-testid="stMainBlockContainer"] {
    max-width: 1440px;
    padding-top: 2rem !important;
    padding-bottom: 3rem !important;
}

/* Global typography */


h1, h2, h3, h4, h5, h6 {
    color: var(--ss-navy) !important;
    font-family: Inter, "Segoe UI", sans-serif !important;
    letter-spacing: -0.025em !important;
}

[data-testid="stMarkdownContainer"] p,
[data-testid="stCaptionContainer"] {
    color: var(--ss-muted) !important;
}
/* FINAL TEXT VISIBILITY FIX — LIGHT MAIN CONTENT */

[data-testid="stAppViewContainer"] label,
[data-testid="stAppViewContainer"] [data-testid="stMarkdownContainer"] p,
[data-testid="stAppViewContainer"] [data-testid="stCaptionContainer"],
[data-testid="stAppViewContainer"] [data-testid="stFileUploader"] small {
    color: #334155 !important;
    -webkit-text-fill-color: #334155 !important;
    opacity: 1 !important;
}

[data-testid="stAppViewContainer"] [data-testid="stFileUploaderDropzone"] * {
    color: #172B4D !important;
    -webkit-text-fill-color: #172B4D !important;
}

/* Hero section */

.hero-title {
    color: var(--ss-navy) !important;
    background: none !important;
    -webkit-text-fill-color: var(--ss-navy) !important;
    font-family: Inter, "Segoe UI", sans-serif !important;
    font-size: 2.7rem !important;
    font-weight: 800 !important;
    line-height: 1.2 !important;
    margin-bottom: 0.5rem !important;
}

.hero-sub {
    color: var(--ss-muted) !important;
    font-size: 1rem !important;
    font-weight: 400 !important;
    letter-spacing: 0 !important;
}

/* Sidebar */

[data-testid="stSidebar"] {
    background: var(--ss-navy) !important;
    border-right: 1px solid #19364D !important;
}

[data-testid="stSidebar"] * {
    color: #E8F0F7 !important;
}

[data-testid="stSidebar"] h1,
[data-testid="stSidebar"] h2,
[data-testid="stSidebar"] h3 {
    color: #FFFFFF !important;
}

[data-testid="stSidebar"] [data-testid="stMetricValue"] {
    color: #FFFFFF !important;
}

[data-testid="stSidebar"] [data-testid="stMarkdownContainer"] {
    color: #E8F0F7 !important;
}

/* Sidebar brand: remove old gradient text */

[data-testid="stSidebar"] [style*="linear-gradient"] {
    background: none !important;
    color: #FFFFFF !important;
    -webkit-text-fill-color: #FFFFFF !important;
}

/* Main content cards */

.glass-card {
    background: var(--ss-white) !important;
    border: 1px solid var(--ss-border) !important;
    border-radius: 16px !important;
    padding: 1.6rem !important;
    box-shadow: 0 4px 18px rgba(15, 35, 55, 0.045) !important;
    backdrop-filter: none !important;
    margin-bottom: 1.2rem !important;
}

.glass-card:hover {
    border-color: #B6D5D0 !important;
}

/* Spam and legitimate result cards */

.result-spam {
    background: var(--ss-red-bg) !important;
    border: 1px solid #FDA29B !important;
    border-radius: 16px !important;
    padding: 1.5rem !important;
    box-shadow: none !important;
    animation: none !important;
}

.result-ham {
    background: var(--ss-green-bg) !important;
    border: 1px solid #A6F4C5 !important;
    border-radius: 16px !important;
    padding: 1.5rem !important;
    box-shadow: none !important;
    animation: none !important;
}

.result-spam .result-label {
    color: var(--ss-red) !important;
}

.result-ham .result-label {
    color: var(--ss-green) !important;
}

.result-desc {
    color: #475569 !important;
}

/* Metrics */

.metric-box {
    background: #FFFFFF !important;
    border: 1px solid var(--ss-border) !important;
    border-radius: 14px !important;
    padding: 1.15rem !important;
    box-shadow: 0 2px 10px rgba(15, 35, 55, 0.035) !important;
}

.metric-box .m-val {
    background: none !important;
    color: var(--ss-teal) !important;
    -webkit-text-fill-color: var(--ss-teal) !important;
}

.metric-box .m-lbl {
    color: var(--ss-muted) !important;
}

[data-testid="stMetricLabel"],
[data-testid="stMetricLabel"] *,
[data-testid="stMetricValue"],
[data-testid="stMetricValue"] *,
[data-testid="stMetricDelta"] {
    color: var(--ss-ink) !important;
    -webkit-text-fill-color: var(--ss-ink) !important;
}

/* Input fields */

[data-testid="stTextArea"] textarea,
[data-testid="stTextInput"] input,
div[data-baseweb="textarea"] textarea,
textarea {
    background: #FFFFFF !important;
    color: var(--ss-ink) !important;
    -webkit-text-fill-color: var(--ss-ink) !important;
    caret-color: var(--ss-teal) !important;
    border: 1px solid #CBD5E1 !important;
    border-radius: 10px !important;
    font-family: Inter, "Segoe UI", sans-serif !important;
    opacity: 1 !important;
    color-scheme: light !important;
}

[data-testid="stTextArea"] textarea::placeholder,
textarea::placeholder,
input::placeholder {
    color: #94A3B8 !important;
    -webkit-text-fill-color: #94A3B8 !important;
    opacity: 1 !important;
}

[data-testid="stTextArea"] textarea:focus,
[data-testid="stTextInput"] input:focus {
    border-color: var(--ss-teal) !important;
    box-shadow: 0 0 0 3px rgba(15, 118, 110, 0.10) !important;
}

/* Buttons */

[data-testid="stButton"] > button,
[data-testid="stDownloadButton"] > button {
    background: var(--ss-teal) !important;
    color: #FFFFFF !important;
    -webkit-text-fill-color: #FFFFFF !important;
    border: 1px solid var(--ss-teal) !important;
    border-radius: 10px !important;
    font-family: Inter, "Segoe UI", sans-serif !important;
    font-weight: 600 !important;
    letter-spacing: 0 !important;
    box-shadow: none !important;
    transition: background 0.2s ease, transform 0.2s ease !important;
}

[data-testid="stButton"] > button *,
[data-testid="stDownloadButton"] > button * {
    color: #FFFFFF !important;
    -webkit-text-fill-color: #FFFFFF !important;
}

[data-testid="stButton"] > button:hover,
[data-testid="stDownloadButton"] > button:hover {
    background: var(--ss-teal-dark) !important;
    border-color: var(--ss-teal-dark) !important;
    transform: translateY(-1px) !important;
}

/* Tabs */

[data-testid="stTabs"] [role="tablist"] {
    border-bottom: 1px solid var(--ss-border) !important;
    gap: 1rem !important;
}

[data-testid="stTabs"] button[role="tab"] {
    color: var(--ss-muted) !important;
    font-weight: 600 !important;
}

[data-testid="stTabs"] button[role="tab"][aria-selected="true"] {
    color: var(--ss-teal) !important;
    border-bottom-color: var(--ss-teal) !important;
}

/* Selectboxes */

[data-baseweb="select"] > div {
    background: #FFFFFF !important;
    border-color: #CBD5E1 !important;
    border-radius: 10px !important;
}

[data-baseweb="select"] * {
    color: var(--ss-ink) !important;
}

/* File uploader */

[data-testid="stFileUploaderDropzone"] {
    background: #FFFFFF !important;
    border: 1px dashed #94A3B8 !important;
    border-radius: 12px !important;
}

[data-testid="stFileUploaderDropzone"] * {
    color: var(--ss-ink) !important;
    -webkit-text-fill-color: var(--ss-ink) !important;
}

[data-testid="stFileUploader"] [data-testid="stFileChip"] {
    background: #FFFFFF !important;
    border: 1px solid var(--ss-border) !important;
    border-radius: 10px !important;
}

[data-testid="stFileUploader"] [data-testid="stFileChipName"] {
    color: var(--ss-ink) !important;
    -webkit-text-fill-color: var(--ss-ink) !important;
    opacity: 1 !important;
    font-weight: 600 !important;
}

[data-testid="stFileUploader"] [data-testid="stFileChipSize"] {
    color: var(--ss-muted) !important;
    -webkit-text-fill-color: var(--ss-muted) !important;
}

/* Notifications */

[data-testid="stAlert"],
[data-testid="stAlert"] * {
    color: var(--ss-ink) !important;
    -webkit-text-fill-color: var(--ss-ink) !important;
}

/* Keyword chips */

.chip-spam {
    background: #FEF3F2 !important;
    border: 1px solid #FDA29B !important;
    color: var(--ss-red) !important;
}

.chip-neutral {
    background: #EFF6FF !important;
    border: 1px solid #BFDBFE !important;
    color: #1D4ED8 !important;
}

/* History */

.hist-row {
    background: #FFFFFF !important;
    border: 1px solid var(--ss-border) !important;
}

.hist-text {
    color: var(--ss-muted) !important;
}

.hist-conf {
    color: var(--ss-ink) !important;
}

.hist-badge-spam {
    background: var(--ss-red-bg) !important;
    color: var(--ss-red) !important;
}

.hist-badge-ham {
    background: var(--ss-green-bg) !important;
    color: var(--ss-green) !important;
}
.hist-badge-review {
    background: rgba(245, 158, 11, 0.15) !important;
    color: #d97706 !important;
    border-radius: 99px;
    padding: 0.15rem 0.65rem;
    font-size: 0.72rem;
    font-weight: 700;
    white-space: nowrap;
}

/* Progress and dividers */

[data-testid="stProgress"] > div > div {
    background: var(--ss-teal) !important;
}

.gradient-divider {
    background: var(--ss-border) !important;
    height: 1px !important;
}

/* Tables and expanders */

[data-testid="stDataFrame"],
[data-testid="stTable"],
[data-testid="stExpander"] {
    border-color: var(--ss-border) !important;
    border-radius: 12px !important;
}

[data-testid="stExpander"] {
    background: #FFFFFF !important;
}

/* Scrollbar */

::-webkit-scrollbar {
    width: 7px;
}

::-webkit-scrollbar-thumb {
    background: #CBD5E1;
    border-radius: 10px;
}

::-webkit-scrollbar-thumb:hover {
    background: #94A3B8;
}

/* Responsive layout */

@media (max-width: 768px) {
    .hero-title {
        font-size: 2rem !important;
    }

    .glass-card {
        padding: 1rem !important;
    }
}
/* Fix: Ready-to-scan result card text */

.glass-card > div[style*="font-family: Syne"] {
    color: #172B4D !important;
    -webkit-text-fill-color: #172B4D !important;
}

.glass-card > div[style*="var(--muted)"] {
    color: #64748B !important;
    -webkit-text-fill-color: #64748B !important;
}
/* PREMIUM TAB NAVIGATION */

[data-testid="stAppViewContainer"] [data-testid="stTabs"] button[role="tab"],
[data-testid="stAppViewContainer"] [data-testid="stTabs"] button[role="tab"] * {
    color: #475569 !important;
    -webkit-text-fill-color: #475569 !important;
    opacity: 1 !important;
    font-weight: 600 !important;
}

[data-testid="stAppViewContainer"] [data-testid="stTabs"] button[role="tab"][aria-selected="true"],
[data-testid="stAppViewContainer"] [data-testid="stTabs"] button[role="tab"][aria-selected="true"] * {
    color: #0F766E !important;
    -webkit-text-fill-color: #0F766E !important;
}

/* Active tab underline */
[data-testid="stTabs"] [data-baseweb="tab-highlight"] {
    background-color: #0F766E !important;
}/* PREMIUM SIDEBAR BRANDING */

[data-testid="stSidebar"] div[style*="font-family:Syne"] {
    font-family: Inter, "Segoe UI", sans-serif !important;
    font-size: 1.05rem !important;
    font-weight: 800 !important;
    line-height: 1.5 !important;
    letter-spacing: -0.02em !important;
    text-align: center !important;
    width: 100% !important;
    max-width: 100% !important;
    box-sizing: border-box !important;
    overflow-wrap: anywhere !important;
    white-space: normal !important;
    background: none !important;
    color: #FFFFFF !important;
    -webkit-text-fill-color: #FFFFFF !important;
    padding: 0 8px !important;
}

[data-testid="stSidebar"] {
    min-width: 250px !important;
}/* FIX: Streamlit tab labels */

[data-testid="stTab"][role="tab"] p,
[data-testid="stTab"][role="tab"] [data-testid="stMarkdownContainer"] p {
    color: #475569 !important;
    -webkit-text-fill-color: #475569 !important;
    opacity: 1 !important;
    font-weight: 600 !important;
    visibility: visible !important;
}

/* Active tab */

[data-testid="stTab"][role="tab"][aria-selected="true"] p {
    color: #0F766E !important;
    -webkit-text-fill-color: #0F766E !important;
    font-weight: 700 !important;
}/* FIX: Sidebar brand title and gradient text */

[data-testid="stSidebar"] div[style*="font-family: Syne"] {
    font-family: Inter, "Segoe UI", sans-serif !important;
    font-size: 1.15rem !important;
    font-weight: 800 !important;
    line-height: 1.4 !important;
    text-align: center !important;
    width: 100% !important;
    max-width: 100% !important;
    box-sizing: border-box !important;
    padding: 0 8px !important;
    overflow-wrap: anywhere !important;
    white-space: normal !important;

    background: none !important;
    background-image: none !important;
    color: #FFFFFF !important;
    -webkit-text-fill-color: #FFFFFF !important;
}

/* Sidebar subtitle */

[data-testid="stSidebar"] div[style*="font-size: 0.72rem"] {
    color: #CBD5E1 !important;
    -webkit-text-fill-color: #CBD5E1 !important;
    text-align: center !important;
}/* Result card: prevent horizontal overflow */

.glass-card {
    width: 100% !important;
    max-width: 100% !important;
    min-width: 0 !important;
    box-sizing: border-box !important;
    overflow-wrap: anywhere !important;
    margin-left: 0 !important;
    margin-right: 0 !important;
}

[data-testid="stHorizontalBlock"] > [data-testid="column"] {
    min-width: 0 !important;
    box-sizing: border-box !important;
}/* TF-IDF card: dedicated readable styling */

.st-key-howworks-tfidf-card {
    background: #F8FAFC !important;
    border: 1px solid #CBD5E1 !important;
    border-radius: 14px !important;
    padding: 20px !important;
}

.st-key-howworks-tfidf-card,
.st-key-howworks-tfidf-card p,
.st-key-howworks-tfidf-card h4,
.st-key-howworks-tfidf-card strong,
.st-key-howworks-tfidf-card div {
    color: #334155 !important;
    -webkit-text-fill-color: #334155 !important;
}

.st-key-howworks-tfidf-card h4,
.st-key-howworks-tfidf-card strong {
    color: #0B1F33 !important;
    -webkit-text-fill-color: #0B1F33 !important;
    font-weight: 800 !important;
}
</style>
""", unsafe_allow_html=True)


# ─────────────────────────────────────────────
#  NAIVE BAYES CLASSIFIER  (built from scratch)
# ─────────────────────────────────────────────

SPAM_KEYWORDS = [
    "free", "win", "winner", "won", "prize", "cash", "money", "earn", "income",
    "click", "urgent", "offer", "limited", "deal", "discount", "buy now", "order",
    "credit", "loan", "debt", "investment", "profit", "bonus", "reward",
    "congratulations", "selected", "guaranteed", "risk-free", "apply now",
    "viagra", "pills", "weight loss", "miracle", "diet", "lose weight",
    "password", "verify", "account", "bank", "paypal", "ssn", "social security",
    "dear friend", "dear customer", "dear winner", "act now", "expire",
    "million dollars", "lottery", "inheritance", "nigerian", "prince",
    "unsubscribe", "opt-out", "remove", "click here", "link below", "subscribe",
    "100%", "#1", "!!!", "$$$", "---", "www", "http", "bit.ly",
    "make money", "work from home", "extra income", "easy money",
    "no obligation", "cancel anytime", "satisfaction guaranteed",
]

HAM_KEYWORDS = [
    "meeting", "schedule", "agenda", "project", "update", "report", "team",
    "thanks", "thank you", "please", "regards", "sincerely", "best",
    "attached", "document", "review", "feedback", "discuss", "call",
    "hello", "hi", "hey", "dear", "good morning", "good afternoon",
    "invoice", "receipt", "confirmation", "booking", "order confirmation",
    "appointment", "reminder", "calendar", "event",
]

# Machine Learning Classifier - TF-IDF + Logistic Regression

def tokenize(text: str) -> list[str]:
    text = text.lower()
    text = re.sub(r'[^a-z0-9\s]', ' ', text)
    return text.split()



def explain_prediction(text: str, top_n: int = 5) -> dict:
    vectorizer = ML_MODEL.named_steps["tfidf"]
    classifier = ML_MODEL.named_steps["classifier"]

    vector = vectorizer.transform([text]).tocsr()
    feature_names = vectorizer.get_feature_names_out()
    coefficients = classifier.coef_[0]

    classes = list(classifier.classes_)

    if len(classes) != 2 or "spam" not in classes:
        return {"spam_terms": [], "ham_terms": []}

    # Ensure positive contributions indicate spam
    if classes[1] != "spam":
        coefficients = -coefficients

    spam_terms = []
    ham_terms = []

    for index, value in zip(vector.indices, vector.data):
        contribution = float(value * coefficients[index])
        word = feature_names[index]

        if contribution > 0:
            spam_terms.append((word, contribution))
        elif contribution < 0:
            ham_terms.append((word, abs(contribution)))

    spam_terms.sort(key=lambda x: x[1], reverse=True)
    ham_terms.sort(key=lambda x: x[1], reverse=True)

    return {
        "spam_terms": spam_terms[:top_n],
        "ham_terms": ham_terms[:top_n]
    }

def compute_scores(text: str) -> dict:
    text_lower = text.lower()
    tokens = tokenize(text)
    word_count = len(tokens)

    # Keep keyword matches for the app's existing interface
    spam_hits = [
        kw for kw in SPAM_KEYWORDS if kw in text_lower
    ]
    ham_hits = [
        kw for kw in HAM_KEYWORDS if kw in text_lower
    ]

    # Existing email features
    upper_ratio = sum(1 for c in text if c.isupper()) / max(len(text), 1)
    excl_count = text.count("!")
    dollar_count = text.count("$")
    link_count = len(re.findall(r"http|www|\.com|\.net|bit\.ly", text_lower))

    # Predict using the trained machine-learning model
    probabilities = ML_MODEL.predict_proba([text])[0]
    classes = list(ML_MODEL.classes_)

    spam_prob = float(probabilities[classes.index("spam")])
    ham_prob = float(probabilities[classes.index("ham")])

    return {
        "spam_prob": spam_prob,
        "ham_prob": ham_prob,
        "spam_keywords": spam_hits,
        "ham_keywords": ham_hits,
        "upper_ratio": upper_ratio,
        "excl_count": excl_count,
        "dollar_count": dollar_count,
        "link_count": link_count,
        "word_count": word_count,
       "is_spam": spam_prob >= 0.70,
       "is_suspicious": 0.50 <= spam_prob < 0.70,
    }


# ─────────────────────────────────────────────
#  SESSION STATE
# ─────────────────────────────────────────────
if "history" not in st.session_state:
    st.session_state.history = []
if "total_scanned" not in st.session_state:
    st.session_state.total_scanned = 0
if "total_spam" not in st.session_state:
    st.session_state.total_spam = 0


# ─────────────────────────────────────────────
#  SIDEBAR
# ─────────────────────────────────────────────
with st.sidebar:
    st.markdown("""
    <div style='text-align:center; padding: 1.2rem 0 0.5rem;'>
      <div style='font-size:2.5rem;'>🛡️</div>
      <div style='font-family:Syne,sans-serif; font-size:1.3rem; font-weight:800;
                  background:linear-gradient(90deg,#f72585,#4cc9f0);
                  -webkit-background-clip:text; -webkit-text-fill-color:transparent;
                  background-clip:text;'>SpamShield AI<br>By Tanisha Pardhi </div>
      <div style='font-size:0.72rem; color:rgba(240,240,248,0.5); margin-top:0.2rem;'>
       TF-IDF + Logistic Regression v1.0
      </div>
    </div>
    <hr style='border:none; border-top:1px solid rgba(255,255,255,0.1); margin:1rem 0;'>
    """, unsafe_allow_html=True)

    # Session stats
    spam_rate = (st.session_state.total_spam /
                 max(st.session_state.total_scanned, 1)) * 100
    st.markdown(f"""
    <div class='sidebar-label'>📊 Session Stats</div>
    <div class='metric-row'>
      <div class='metric-box'>
        <div class='m-val'>{st.session_state.total_scanned}</div>
        <div class='m-lbl'>Scanned</div>
      </div>
      <div class='metric-box'>
        <div class='m-val'>{st.session_state.total_spam}</div>
        <div class='m-lbl'>Spam</div>
      </div>
      <div class='metric-box'>
        <div class='m-val'>{spam_rate:.0f}%</div>
        <div class='m-lbl'>Rate</div>
      </div>
    </div>
    """, unsafe_allow_html=True)

    st.markdown("<hr style='border:none;border-top:1px solid rgba(255,255,255,0.1);margin:1rem 0;'>",
                unsafe_allow_html=True)

    # Model info
    st.markdown("""
    <div class='sidebar-label'>🤖 About the Model</div>
    <div style='font-size:0.82rem; color:rgba(240,240,248,0.65); line-height:1.6;'>
   This app uses a <b style='color:#f72585'>TF-IDF + Logistic Regression</b> machine-learning classifier trained on email data.<br><br>
    It analyses:<br>
    • Spam keyword frequency<br>
    • UPPERCASE ratio<br>
    • Exclamation marks<br>
    • Currency symbols ($)<br>
    • Suspicious links<br>
    • Ham (legit) keyword presence
    </div>
    """, unsafe_allow_html=True)

    st.markdown("<hr style='border:none;border-top:1px solid rgba(255,255,255,0.1);margin:1rem 0;'>",
                unsafe_allow_html=True)

    # Clear history
    if st.button("🗑️ Clear History"):
        st.session_state.history = []
        st.session_state.total_scanned = 0
        st.session_state.total_spam = 0
        st.rerun()

    st.markdown("""
    <div style='font-size:0.7rem; color:rgba(240,240,248,0.3); text-align:center; margin-top:2rem;'>
    Built with using Python & Streamlit<br>CEP Project — Spam Email Classifier<br>Tanisha Pardhi<br> B-45 SOE25201030159
    </div>
    """, unsafe_allow_html=True)


# ─────────────────────────────────────────────
#  MAIN CONTENT
# ─────────────────────────────────────────────
st.markdown("""
<div class='hero-title'>SpamShield AI 🛡️</div>
<div class='hero-sub'>Intelligent spam detection powered by TF-IDF and Logistic Regression</div>
""", unsafe_allow_html=True)

# Tabs
tab1, tab2, tab3, tab4, tab5, tab6 = st.tabs([
    "🔍 Classifier",
    "📜 History",
    "📚 How It Works",
    "📊 Model Performance",
    "📸 Screenshot Scanner",
    "📨 Email Header Analyzer"
])
# ────────── TAB 1: CLASSIFIER ──────────
with tab1:
    col_left, col_right = st.columns([1.2, 0.8], gap="large")

    with col_left:
        st.markdown("### ✉️ Paste Your Email")

        # Sample emails
        sample_choice = st.selectbox(
            "Load a sample email:",
            ["— Custom input —",
             "🔴 Sample Spam #1 – Prize Winner",
             "🔴 Sample Spam #2 – Bank Phishing",
             "🔴 Sample Spam #3 – Weight Loss",
             "🟢 Sample Ham #1 – Work Meeting",
             "🟢 Sample Ham #2 – Order Receipt"],
            label_visibility="collapsed"
        )

        SAMPLES = {
            "🔴 Sample Spam #1 – Prize Winner":
                "CONGRATULATIONS!!! You have been SELECTED as the WINNER of our $1,000,000 lottery! "
                "Click here NOW to claim your FREE prize! This is a LIMITED TIME OFFER — ACT NOW! "
                "Send your bank details to receive your cash reward. GUARANTEED! No risk! Apply now!!!",
            "🔴 Sample Spam #2 – Bank Phishing":
                "Dear Customer, Your account has been SUSPENDED. Verify your password immediately "
                "to avoid losing access. Click the link below: http://bit.ly/securebank-verify "
                "Provide your SSN and credit card number to confirm identity. Urgent action required!!!",
            "🔴 Sample Spam #3 – Weight Loss":
                "MIRACLE weight loss pills — LOSE 30 pounds in 30 days GUARANTEED! "
                "Buy now and get 100% FREE bonus bottle! Limited stock. Order today for $$$savings. "
                "Work from home and earn extra income too! No obligation — cancel anytime.",
            "🟢 Sample Ham #1 – Work Meeting":
                "Hi team, please find attached the agenda for tomorrow's project review meeting at 10 AM. "
                "Kindly review the report beforehand and share your feedback. Best regards, Priya.",
            "🟢 Sample Ham #2 – Order Receipt":
                "Dear Rahul, thank you for your order #ORD-2025-4872. Your booking confirmation is attached. "
                "Your appointment is scheduled for March 25th. Please feel free to reach out if you have questions.",
        }

        default_text = SAMPLES.get(sample_choice, "")
        email_text = st.text_area(
            "Email content",
            value=default_text,
            height=220,
            placeholder="Paste the email content here…",
            label_visibility="collapsed"
        )

        char_count = len(email_text)
        word_count_live = len(email_text.split()) if email_text.strip() else 0
        st.markdown(f"<div style='font-size:0.75rem; color:var(--muted); text-align:right; margin-top:0.3rem;'>"
                    f"{word_count_live} words • {char_count} characters</div>", unsafe_allow_html=True)

        analyse_btn = st.button("⚡ Analyse Email", use_container_width=True)
        st.markdown("</div>", unsafe_allow_html=True)

    with col_right:
        if analyse_btn and email_text.strip():
            scores = compute_scores(email_text)
            # URL Safety Analysis
            url_results = analyze_urls(email_text)

            st.markdown("#### 🔗 URL Safety Analysis")

            if not url_results:
                st.write("No URLs detected in this email.")
            else:
                for item in url_results:
                    st.write(f"URL: {item['url']}")

                    if item["warnings"]:
                        for warning in item["warnings"]:
                            st.markdown(f"- ⚠️ {warning}")
                    else:
                        st.markdown(
                            "- ✅ No basic warning indicators found. "
                            "This does not guarantee the URL is safe."
                        )

            # Save to history
            st.session_state.history.insert(0, {
                "text": email_text[:80] + ("…" if len(email_text) > 80 else ""),
                "is_spam": scores["is_spam"],
                "is_suspicious": scores["is_suspicious"],
                "confidence": (
                    scores["spam_prob"]
                    if scores["is_spam"] or scores["is_suspicious"]
                    else scores["ham_prob"]
                ),
            })
            st.session_state.total_scanned += 1
            if scores["is_spam"]:
                st.session_state.total_spam += 1

            # Result banner
            if scores["is_spam"]:
                st.markdown("""
<div class='result-spam'>
  <div class='result-label'>🚨 LIKELY SPAM</div>
</div>
""", unsafe_allow_html=True)
            elif scores["is_suspicious"]:
                st.markdown("""
<div class='result-review'>
    <div class='result-label'>⚠️ NEEDS REVIEW</div>
    <div class='result-desc'>
        This email contains suspicious signals.
        Verify the sender and links before taking action.
    </div>
</div>
""", unsafe_allow_html=True)
            else:
                st.markdown("""
<div class='result-ham'>
  <div class='result-label'>✅ LIKELY LEGITIMATE</div>
</div>
""", unsafe_allow_html=True)

            st.markdown("<div class='gradient-divider'></div>",
                        unsafe_allow_html=True)
            # Explainable AI
            explanation = explain_prediction(email_text)

            st.markdown("#### 🧠 Why did SpamShield make this prediction?")

            explain_col1, explain_col2 = st.columns(2)

            
            with explain_col1:
                spam_terms_text = (
                    ", ".join(
                        f"{word} ({strength:.3f})"
                        for word, strength in explanation["spam_terms"]
                    )
                    if explanation["spam_terms"]
                    else "No strong spam indicators found."
                )

                st.markdown(
                    f"""
                    <div style="
                        background: #F1F5F9;
                        border: 1px solid #CBD5E1;
                        border-radius: 12px;
                        padding: 16px;
                        margin-top: 8px;
                    ">
                        <div style="
                            color: #0B1F33 !important;
                            -webkit-text-fill-color: #0B1F33 !important;
                            font-weight: 700;
                            font-size: 1rem;
                            margin-bottom: 12px;
                        ">
                            🚨 Words pushing toward SPAM
                        </div>
                        <div style="
                            color: #334155 !important;
                            -webkit-text-fill-color: #334155 !important;
                            font-size: 0.95rem;
                            line-height: 1.7;
                            font-weight: 500;
                        ">
                            {escape(spam_terms_text)}
                        </div>
                    </div>
                    """,
                    unsafe_allow_html=True
                )

            with explain_col2:
                ham_terms_text = (
                    ", ".join(
                        f"{word} ({strength:.3f})"
                        for word, strength in explanation["ham_terms"]
                    )
                    if explanation["ham_terms"]
                    else "No strong legitimate indicators found."
                )

                st.markdown(
                    f"""
                    <div style="
                        background: #F1F5F9;
                        border: 1px solid #CBD5E1;
                        border-radius: 12px;
                        padding: 16px;
                        margin-top: 8px;
                    ">
                        <div style="
                            color: #0B1F33 !important;
                            -webkit-text-fill-color: #0B1F33 !important;
                            font-weight: 700;
                            font-size: 1rem;
                            margin-bottom: 12px;
                        ">
                            🟢 Words pushing toward HAM
                        </div>
                        <div style="
                            color: #334155 !important;
                            -webkit-text-fill-color: #334155 !important;
                            font-size: 0.95rem;
                            line-height: 1.7;
                            font-weight: 500;
                        ">
                            {escape(ham_terms_text)}
                        </div>
                    </div>
                    """,
                    unsafe_allow_html=True
                )

            # Confidence bars
            st.markdown("#### 📊 Confidence Scores")
            spam_pct = scores["spam_prob"] * 100
            ham_pct = scores["ham_prob"] * 100

            st.markdown(
                f"<div style='font-size:0.85rem; color:#ff8fab; margin-bottom:2px;'>🔴 Spam &nbsp;{spam_pct:.1f}%</div>", unsafe_allow_html=True)
            st.progress(scores["spam_prob"])

            st.markdown(
                f"<div style='font-size:0.85rem; color:#06d6a0; margin-bottom:2px; margin-top:0.6rem;'>🟢 Ham &nbsp;{ham_pct:.1f}%</div>", unsafe_allow_html=True)
            st.progress(scores["ham_prob"])

            st.markdown("<div class='gradient-divider'></div>",
                        unsafe_allow_html=True)

            # Feature metrics
            st.markdown("#### 🔬 Feature Analysis")
            st.markdown(f"""
            <div class='metric-row'>
              <div class='metric-box'>
                <div class='m-val'>{scores['word_count']}</div>
                <div class='m-lbl'>Words</div>
              </div>
              <div class='metric-box'>
                <div class='m-val'>{scores['excl_count']}</div>
                <div class='m-lbl'>! Marks</div>
              </div>
              <div class='metric-box'>
                <div class='m-val'>{scores['dollar_count']}</div>
                <div class='m-lbl'>$ Symbols</div>
              </div>
              <div class='metric-box'>
                <div class='m-val'>{scores['link_count']}</div>
                <div class='m-lbl'>Links</div>
              </div>
              <div class='metric-box'>
                <div class='m-val'>{scores['upper_ratio']*100:.0f}%</div>
                <div class='m-lbl'>CAPS</div>
              </div>
            </div>
            """, unsafe_allow_html=True)

            # Spam keywords found
            if scores["spam_keywords"]:
                unique_spam_kw = list(dict.fromkeys(
                    scores["spam_keywords"]))[:12]
                chips = "".join(
                    [f"<span class='chip chip-spam'>{k}</span>" for k in unique_spam_kw])
                st.markdown(f"<div style='margin-top:0.8rem; font-size:0.82rem; color:var(--muted);'>⚠️ Spam triggers detected:</div>"
                            f"<div class='chip-wrap'>{chips}</div>", unsafe_allow_html=True)

            if scores["ham_keywords"]:
                unique_ham_kw = list(dict.fromkeys(scores["ham_keywords"]))[:8]
                chips = "".join(
                    [f"<span class='chip chip-neutral'>{k}</span>" for k in unique_ham_kw])
                st.markdown(f"<div style='margin-top:0.8rem; font-size:0.82rem; color:var(--muted);'>✅ Legitimate signals:</div>"
                            f"<div class='chip-wrap'>{chips}</div>", unsafe_allow_html=True)

        elif analyse_btn:
            st.warning("⚠️ Please enter some email text first.")
        else:
            st.markdown("""
            <div class='glass-card' style='text-align:center; padding:3rem 1.5rem;'>
              <div style='font-size:3rem; margin-bottom:1rem;'>🛡️</div>
              <div style='font-family:Syne,sans-serif; font-size:1.15rem; font-weight:700; color:rgba(240,240,248,0.8);'>
                Ready to scan
              </div>
              <div style='font-size:0.85rem; color:var(--muted); margin-top:0.5rem;'>
                Paste an email on the left and click<br><b>Analyse Email</b> to get results
              </div>
            </div>
            """, unsafe_allow_html=True)


# ────────── TAB 2: HISTORY ──────────
with tab2:
    st.markdown("### 📜 Scan History")
    if not st.session_state.history:
        st.markdown("""
        <div class='glass-card' style='text-align:center; padding:2.5rem;'>
          <div style='font-size:2rem;'>📭</div>
          <div style='color:var(--muted); margin-top:0.5rem;'>No emails scanned yet.</div>
        </div>
        """, unsafe_allow_html=True)
    else:
        for i, item in enumerate(st.session_state.history):
            if item.get("is_suspicious", False):
                badge = "<span class='hist-badge-review'>NEEDS REVIEW</span>"
            elif item["is_spam"]:
                badge = "<span class='hist-badge-spam'>SPAM</span>"
            else:
                badge = "<span class='hist-badge-ham'>LEGITIMATE</span>"
            conf = f"{item['confidence']*100:.1f}%"
            st.markdown(f"""
            <div class='hist-row'>
              {badge}
              <div class='hist-text'>{item['text']}</div>
              <div class='hist-conf'>{conf}</div>
            </div>
            """, unsafe_allow_html=True)



# ----------------------------------
# TAB 3: HOW IT WORKS
# ----------------------------------

with tab3:

    st.markdown("### 📚 How SpamShield AI Works")

    # Dedicated styling for all four cards
    st.markdown("""
    <style>
    .st-key-howworks-tfidf,
    .st-key-howworks-features,
    .st-key-howworks-pipeline,
    .st-key-howworks-benefits {
        background: #F8FAFC !important;
        border: 1px solid #CBD5E1 !important;
        border-radius: 14px !important;
        padding: 18px !important;
        margin-bottom: 16px !important;
    }

    .st-key-howworks-tfidf *,
    .st-key-howworks-features *,
    .st-key-howworks-pipeline *,
    .st-key-howworks-benefits * {
        color: #334155 !important;
        -webkit-text-fill-color: #334155 !important;
    }

    .st-key-howworks-tfidf h1,
    .st-key-howworks-tfidf h2,
    .st-key-howworks-tfidf h3,
    .st-key-howworks-tfidf h4,
    .st-key-howworks-features h1,
    .st-key-howworks-features h2,
    .st-key-howworks-features h3,
    .st-key-howworks-features h4,
    .st-key-howworks-pipeline h1,
    .st-key-howworks-pipeline h2,
    .st-key-howworks-pipeline h3,
    .st-key-howworks-pipeline h4,
    .st-key-howworks-benefits h1,
    .st-key-howworks-benefits h2,
    .st-key-howworks-benefits h3,
    .st-key-howworks-benefits h4 {
        color: #0B1F33 !important;
        -webkit-text-fill-color: #0B1F33 !important;
        font-weight: 800 !important;
    }
    </style>
    """, unsafe_allow_html=True)

    col1, col2 = st.columns(2, gap="large")

    # LEFT COLUMN

    with col1:

        # CARD 1: TF-IDF
        with st.container(border=True, key="howworks-tfidf"):

            st.markdown("#### 🧠 TF-IDF + Logistic Regression")

            st.write(
                "SpamShield AI uses **TF-IDF "
                "(Term Frequency–Inverse Document Frequency)** "
                "to convert email text into numerical features."
            )

            st.write(
                "These features are passed to a trained "
                "**Logistic Regression** classifier, which predicts "
                "whether an email is Spam or Legitimate (Ham)."
            )

            st.write(
                "The model is evaluated using a held-out email "
                "test dataset. See the Model Performance tab "
                "for evaluation metrics."
            )

        # CARD 2: FEATURES ANALYSED
        with st.container(border=True, key="howworks-features"):

            st.markdown("#### 🔬 Features Analysed")

            st.markdown("""
- **Spam keyword signals:** free, win, urgent, offer
- **Legitimate keyword signals:** meeting, regards, attached
- **UPPERCASE ratio:** excessive capitalisation
- **Exclamation marks:** possible urgency signals
- **Currency symbols ($):** financial bait indicators
- **Link count:** potentially suspicious links
            """)

            st.caption(
                "These indicators provide additional context. "
                "They do not independently prove that an email is fraudulent."
            )

    # RIGHT COLUMN

    with col2:

        # CARD 3: CLASSIFICATION PIPELINE
        with st.container(border=True, key="howworks-pipeline"):

            st.markdown("#### 🔄 Classification Pipeline")

            st.markdown("""
**Step 1:** Receive email text as input.

**Step 2:** Prepare and process the email text.

**Step 3:** Convert text into numerical TF-IDF features.

**Step 4:** Pass features to the trained Logistic Regression model.

**Step 5:** Generate Spam/Ham predictions and confidence scores.

**Step 6:** Display the prediction and supporting analysis.
            """)

        # CARD 4: WHY THESE TECHNIQUES?
        with st.container(border=True, key="howworks-benefits"):

            st.markdown("#### 📈 Why TF-IDF + Logistic Regression?")

            st.markdown("""
- ✅ Effective for text classification tasks.
- ✅ TF-IDF represents the importance of words.
- ✅ Logistic Regression supports binary classification.
- ✅ Efficient for processing email text data.
- ✅ Supports probability-based predictions.
            """)

    # PROJECT FOOTER

    st.divider()

    st.caption(
        "🎓 CEP Python + AI Project | "
        "Built with Python, Streamlit and Scikit-learn | "
        "NLP · Machine Learning · Classification · UI Design"
    )

# ----------------------------------
# END TAB 3
# ----------------------------------

# TAB 4: MODEL PERFORMANCE
# ----------------------------------

with tab4:
    st.markdown("### 📊 Model Performance Dashboard")

    st.caption(
        "Performance comparison using the same 653-email test dataset."
    )

    original_path = Path(__file__).parent / "confusion_matrix_unbalanced.csv"
    balanced_path = Path(__file__).parent / "confusion_matrix.csv"

    if not original_path.exists() or not balanced_path.exists():
        st.warning("Model evaluation files are missing. Please train and evaluate both models first.")

    else:
        original_cm = pd.read_csv(original_path, index_col=0)
        balanced_cm = pd.read_csv(balanced_path, index_col=0)

        def calculate_metrics(cm):

            tn = int(cm.loc["Actual_Ham", "Predicted_Ham"])
            fp = int(cm.loc["Actual_Ham", "Predicted_Spam"])
            fn = int(cm.loc["Actual_Spam", "Predicted_Ham"])
            tp = int(cm.loc["Actual_Spam", "Predicted_Spam"])

            total = tn + fp + fn + tp

            accuracy = (tp + tn) / total if total else 0
            precision = tp / (tp + fp) if (tp + fp) else 0
            recall = tp / (tp + fn) if (tp + fn) else 0

            f1 = (
                2 * precision * recall / (precision + recall)
                if (precision + recall) else 0
            )

            return {
                "accuracy": accuracy,
                "precision": precision,
                "recall": recall,
                "f1": f1,
                "fp": fp,
                "fn": fn
            }

        old = calculate_metrics(original_cm)
        new = calculate_metrics(balanced_cm)

        st.markdown("#### 🏆 Balanced Model Performance")

        c1, c2, c3, c4 = st.columns(4)

        c1.metric("Accuracy", f"{new['accuracy']:.2%}")
        c2.metric("Spam Precision", f"{new['precision']:.2%}")
        c3.metric("Spam Recall", f"{new['recall']:.2%}")
        c4.metric("Spam F1-Score", f"{new['f1']:.2%}")

        st.divider()

        st.markdown("#### ⚖️ Original vs Balanced Model")

        comparison = pd.DataFrame({
            "Original Model": [
                f"{old['accuracy']:.2%}",
                f"{old['precision']:.2%}",
                f"{old['recall']:.2%}",
                f"{old['f1']:.2%}",
                old["fp"],
                old["fn"]
            ],
            "Balanced Model": [
                f"{new['accuracy']:.2%}",
                f"{new['precision']:.2%}",
                f"{new['recall']:.2%}",
                f"{new['f1']:.2%}",
                new["fp"],
                new["fn"]
            ]
        }, index=[
            "Accuracy",
            "Spam Precision",
            "Spam Recall",
            "Spam F1-Score",
            "False Positives",
            "False Negatives"
        ])

        st.dataframe(comparison, use_container_width=True)

        st.divider()

        st.markdown("#### 🔍 Confusion Matrix")

        col1, col2 = st.columns(2)

        with col1:
            st.markdown("**Original Model**")
            st.dataframe(original_cm, use_container_width=True)

        with col2:
            st.markdown("**Balanced Model**")
            st.dataframe(balanced_cm, use_container_width=True)

        st.divider()

        st.markdown("#### 💡 Model Improvement Insights")

        st.success(
            f"Missed spam emails reduced from {old['fn']} to {new['fn']}."
        )

        st.info(
            f"False positives changed from {old['fp']} to {new['fp']}."
        )

        st.caption(
            "Evaluation uses a held-out SpamAssassin dataset. "
            "These results do not guarantee performance on modern real-world emails."
        )

# ----------------------------------
# TAB 5: SCREENSHOT SCANNER
# ----------------------------------

with tab5:
    st.divider()
    st.header("📸 Scan an Email Screenshot")

    
    # Screenshot uploader styling
    st.markdown("""
    <style>
    [data-testid="stFileUploader"] {
        background: #F8FAFC !important;
        border: 1px solid #CBD5E1 !important;
        border-radius: 12px !important;
        padding: 12px !important;
    }

    [data-testid="stFileUploader"] * {
        color: #334155 !important;
        -webkit-text-fill-color: #334155 !important;
    }

    [data-testid="stFileUploader"] button {
        background: #0F766E !important;
        color: #FFFFFF !important;
        -webkit-text-fill-color: #FFFFFF !important;
    }
    </style>
    """, unsafe_allow_html=True)

    st.markdown(
        "<p style='color:#334155 !important; "
        "-webkit-text-fill-color:#334155 !important; "
        "font-size:0.95rem; font-weight:600;'>"
        "Upload a screenshot of an email to extract its text "
        "for spam and phishing analysis.</p>",
        unsafe_allow_html=True
    )

    
    # SCREENSHOT UPLOAD SECTION
    st.markdown("""
    <style>
    .st-key-screenshot-upload-section .stMarkdown,
    .st-key-screenshot-upload-section .stMarkdown p,
    .st-key-screenshot-upload-section .stMarkdown strong {
        color: #0B1F33 !important;
        -webkit-text-fill-color: #0B1F33 !important;
        opacity: 1 !important;
        visibility: visible !important;
    }

    .st-key-screenshot-upload-section .stMarkdown p {
        font-size: 0.95rem !important;
        font-weight: 600 !important;
        line-height: 1.7 !important;
    }

    </style>
    """, unsafe_allow_html=True)

    with st.container(key="screenshot-upload-section", border=True):

        st.markdown(
            "**Upload a screenshot of an email to extract its text "
            "for spam and phishing analysis.**"
        )

        st.markdown(
            "**Choose an email screenshot**"
        )

        uploaded_image = st.file_uploader(
            "Choose an email screenshot",
            type=["png", "jpg", "jpeg"],
            key="email_screenshot_uploader",
            label_visibility="collapsed"
        )

    if uploaded_image is not None:
        st.markdown(
            f"**📎 Selected file:** `{uploaded_image.name}` "
            f"· {uploaded_image.size / 1024:.1f} KB"
        )


        try:
            uploaded_image.seek(0)

            st.image(
                uploaded_image,
                caption="Uploaded email screenshot",
                use_container_width=True
            )

            uploaded_image.seek(0)
            extracted_text = extract_text_from_image(uploaded_image)

            if extracted_text:
                st.success("Text extracted successfully!")

                edited_text = st.text_area(
                    "Extracted Email Text (you can edit this)",
                    value=extracted_text,
                    height=220,
                    key="ocr_extracted_text"
                )

                if st.button("🔍 Analyse Screenshot Email"):

                    if edited_text.strip():
                        scores = compute_scores(edited_text)

                        # URL Safety Analysis
                        url_results = analyze_urls(edited_text)

                        st.markdown("#### 🔗 URL Safety Analysis")

                        if not url_results:
                            st.write(
                                "No URLs detected in this screenshot."
                            )
                        else:
                            for item in url_results:
                                st.write(f"URL: {item['url']}")

                                if item["warnings"]:
                                    for warning in item["warnings"]:
                                        st.markdown(f"- ⚠️ {warning}")
                                else:
                                    st.markdown(
                                        "- ✅ No basic warning indicators found. "
                                        "This does not guarantee the URL is safe."
                                    )

                        # Classification result
                        if scores["is_spam"]:
                            st.error("🚨 LIKELY SPAM")
                        elif scores["is_suspicious"]:
                            st.warning(
                                "⚠️ NEEDS REVIEW — Verify the sender and links."
                            )
                        else:
                            st.success("✅ LIKELY LEGITIMATE")

                        if scores["is_spam"]:
                            confidence = scores["spam_prob"]
                        elif scores["is_suspicious"]:
                            confidence = scores["spam_prob"]
                        else:
                            confidence = scores["ham_prob"]

                        st.metric(
                            "Classifier confidence",
                            f"{confidence:.1%}"
                        )

                        # Downloadable PNG report
                        report_image = create_scan_report(
                            edited_text, scores
                        )

                        st.download_button(
                            label="📥 Download PNG Scan Report",
                            data=report_image,
                            file_name="SpamShield_Scan_Report.png",
                            mime="image/png",
                            use_container_width=True
                        )

                    else:
                        st.warning("No text available to analyse.")

            else:
                st.warning(
                    "No text detected. Try a clearer screenshot."
                )

        except Exception as e:
            st.error(f"Could not read the image: {e}")


# ----------------------------------
# TAB 6: EMAIL HEADER ANALYZER
# ----------------------------------

with tab6:
    st.markdown("### 📨 Email Header Analyzer")

    st.write(
        "Upload an .eml file to inspect sender information, "
        "email routing and reported authentication results."
    )

    uploaded_eml = st.file_uploader(
        "Upload an email file",
        type=["eml"],
        key="email_header_uploader",
        max_upload_size=5
    )
    if uploaded_eml is not None:
        try:
            email_data = parse_eml_file(uploaded_eml.getvalue())

            st.success("Email headers extracted successfully!")

            st.markdown("#### 📧 Basic Email Information")

            col1, col2 = st.columns(2)

            with col1:
                st.markdown("**Sender (From)**")
                st.write(email_data["from"] or ["Not available"])

                st.markdown("**Reply-To**")
                st.write(email_data["reply_to"] or ["Not available"])

                st.markdown("**Return-Path**")
                st.write(email_data["return_path"] or ["Not available"])

            with col2:
                st.markdown("**Subject**")
                st.write(email_data["subject"])

                st.markdown("**Date**")
                st.write(email_data["date"])

                st.markdown("**Message ID**")
                st.write(email_data["message_id"])

            st.divider()

            st.markdown("#### 🔍 Sender Consistency")

            if email_data["sender_reply_mismatch"]:
                st.warning(
                    "The From and Reply-To email addresses differ. "
                    "Verify the destination before replying."
                )
            elif email_data["reply_email"]:
                st.success(
                    "The From and Reply-To email addresses match."
                )
            else:
                st.info(
                    "No Reply-To address was provided for comparison."
                )

            st.divider()

            st.markdown("#### 🛡️ Email Authentication Results")

            st.caption(
                "These are results reported in the uploaded headers. "
                "They are not independently verified authentication."
            )

            def display_auth_result(label, statuses):
                if not statuses:
                    st.info(f"{label}: No reported result found.")
                else:
                    for status in statuses:
                        if status == "pass":
                            st.success(f"{label}: Reported PASS")
                        elif status in ("fail", "softfail", "permerror"):
                            st.error(f"{label}: Reported {status.upper()}")
                        else:
                            st.warning(
                                f"{label}: Reported {status.upper()}"
                            )

            auth_col1, auth_col2, auth_col3 = st.columns(3)

            with auth_col1:
                display_auth_result(
                    "SPF", email_data["spf_status"]
                )

            with auth_col2:
                display_auth_result(
                    "DKIM", email_data["dkim_status"]
                )

            with auth_col3:
                display_auth_result(
                    "DMARC", email_data["dmarc_status"]
                )

            st.caption(
                "DKIM signature header present: "
                + (
                    "Yes"
                    if email_data["dkim_signature_present"]
                    else "No"
                )
            )

            st.divider()

            st.markdown("#### 📡 Email Routing Information")

            received_headers = email_data["received"]

            if received_headers:
                for index, header in enumerate(received_headers, 1):
                    with st.expander(f"Received header {index}"):
                        st.code(header)
            else:
                st.info("No Received headers found.")

            with st.expander("View raw authentication headers"):
                st.write(
                    email_data["authentication_results"]
                    or ["No Authentication-Results headers found."]
                )

                st.write(
                    email_data["received_spf"]
                    or ["No Received-SPF headers found."]
                )

        except Exception as e:
            st.error(f"Could not analyse this email file: {e}")

