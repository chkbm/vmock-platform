import streamlit as st
import pdfplumber
import re
import requests
import base64
import json
import hashlib
import secrets
import os
import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from collections import Counter
from datetime import datetime, timedelta
import plotly.graph_objects as go

try:
    import psycopg2
    HAS_POSTGRES = True
except ImportError:
    HAS_POSTGRES = False

st.set_page_config(page_title="VMock Enterprise | Career Acceleration", page_icon="🎯", layout="wide")

st.markdown("""
    <style>
    .zone-green { background-color: #e6f4ea; color: #137333; padding: 10px; border-radius: 8px; font-weight: bold; text-align: center; border: 1px solid #137333; }
    .zone-yellow { background-color: #fef7e0; color: #b06000; padding: 10px; border-radius: 8px; font-weight: bold; text-align: center; border: 1px solid #b06000; }
    .zone-red { background-color: #fce8e6; color: #c5221f; padding: 10px; border-radius: 8px; font-weight: bold; text-align: center; border: 1px solid #c5221f; }
    .bullet-card { padding: 14px; border-radius: 8px; margin-bottom: 12px; border-left: 5px solid; background-color: #f8f9fa; color: #1f1f1f; }
    .card-green { border-left-color: #188038; }
    .card-yellow { border-left-color: #f29900; }
    .card-red { border-left-color: #d93025; }
    .interview-card { padding: 16px; border-radius: 8px; margin-bottom: 14px; border: 1px solid #dadce0; background-color: #ffffff; color: #1f1f1f; }
    .kw-match { display: inline-block; background-color: #e6f4ea; color: #137333; border: 1px solid #137333; padding: 4px 10px; border-radius: 16px; margin: 3px; font-size: 0.88em; font-weight: 600; }
    .kw-miss { display: inline-block; background-color: #fce8e6; color: #c5221f; border: 1px solid #c5221f; padding: 4px 10px; border-radius: 16px; margin: 3px; font-size: 0.88em; font-weight: 600; }
    </style>
""", unsafe_allow_html=True)

def get_secret(key_name, default_val=""):
    try:
        if key_name in st.secrets:
            return str(st.secrets[key_name])
    except Exception:
        pass
    return os.environ.get(key_name, default_val)

ADMIN_PASSCODE = get_secret("ADMIN_PASSCODE", "admin123")
DATABASE_URL = get_secret("DATABASE_URL", "").strip()
SMTP_EMAIL = get_secret("SMTP_EMAIL", "").strip()
SMTP_PASSWORD = get_secret("SMTP_PASSWORD", "").strip()
SMTP_SERVER = get_secret("SMTP_SERVER", "https://gmail.com").strip()
SMTP_PORT = int(get_secret("SMTP_PORT", "587"))

if not HAS_POSTGRES:
    st.error("❌ `psycopg2-binary` is not installed. Make sure your `requirements.txt` in GitHub includes `psycopg2-binary`.")
    st.stop()

if not DATABASE_URL:
    st.error("❌ **Permanent Database Not Connected (`DATABASE_URL` missing)** — Add `DATABASE_URL` in Streamlit Secrets and reboot.")
    st.stop()

def get_conn():
    url = DATABASE_URL
    if url.startswith("postgres://"):
        url = url.replace("postgres://", "postgresql://", 1)
    if "sslmode=" not in url:
        sep = "&" if "?" in url else "?"
        url = f"{url}{sep}sslmode=require"
    return psycopg2.connect(url)

def init_db():
    try:
        conn = get_conn()
        c = conn.cursor()
        c.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id SERIAL PRIMARY KEY,
                username TEXT UNIQUE NOT NULL,
                email TEXT UNIQUE,
                full_name TEXT NOT NULL,
                target_role TEXT,
                is_admin INTEGER DEFAULT 0,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
        """)
        c.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS email TEXT;")
        c.execute("""
            CREATE TABLE IF NOT EXISTS resume_history (
                id SERIAL PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                filename TEXT NOT NULL,
                total_score INTEGER NOT NULL,
                impact_score INTEGER NOT NULL,
                pres_score INTEGER NOT NULL,
                comp_score INTEGER NOT NULL,
                resume_text TEXT NOT NULL,
                pres_notes_json TEXT DEFAULT '[]',
                comp_breakdown_json TEXT DEFAULT '{}',
                bullet_reviews_json TEXT DEFAULT '[]',
                uploaded_at TEXT NOT NULL
            )
        """)
        c.execute("""
            CREATE TABLE IF NOT EXISTS user_sessions (
                token TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                expires_at TEXT NOT NULL
            )
        """)
        c.execute("""
            CREATE TABLE IF NOT EXISTS password_resets (
                id SERIAL PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                reset_code TEXT NOT NULL,
                expires_at TEXT NOT NULL
            )
        """)
        conn.commit()
        conn.close()
    except Exception as e:
        st.error(f"❌ **Could not connect to Neon PostgreSQL:** `{e}`")
        st.stop()

def hash_password(password):
    return hashlib.sha256(password.encode("utf-8")).hexdigest()

def send_reset_email(to_email, full_name, reset_code):
    if not SMTP_EMAIL or not SMTP_PASSWORD:
        return False, "SMTP email credentials (`SMTP_EMAIL` and `SMTP_PASSWORD`) are not configured in Streamlit Secrets yet."
    try:
        msg = MIMEMultipart()
        msg["From"] = f"VMock Career Platform <{SMTP_EMAIL}>"
        msg["To"] = to_email
        msg["Subject"] = f"Your Password Reset Code: {reset_code}"
        body = f"Hi {full_name},\n\nYour 6-digit password reset code is: {reset_code}\n\nThis code expires in 15 minutes."
        msg.attach(MIMEText(body, "plain"))
        server = smtplib.SMTP(SMTP_SERVER, SMTP_PORT, timeout=15)
        server.starttls()
        server.login(SMTP_EMAIL, SMTP_PASSWORD.replace(" ", ""))
        server.send_message(msg)
        server.quit()
        return True, f"A 6-digit reset code has been sent to {to_email}."
    except Exception as e:
        return False, f"Failed to send email: {e}"

def request_password_reset(email_input):
    clean_email = email_input.strip().lower()
    if not clean_email or "@" not in clean_email:
        return False, "Please enter a valid email address."
    conn = get_conn()
    c = conn.cursor()
    c.execute("SELECT id, full_name, email FROM users WHERE LOWER(email) = %s", (clean_email,))
    row = c.fetchone()
    if not row:
        conn.close()
        return False, "No account found with that email address."
    user_id, full_name, user_email = row
    code = f"{secrets.randbelow(900000) + 100000}"
    expires_at = (datetime.now() + timedelta(minutes=15)).isoformat()
    c.execute("DELETE FROM password_resets WHERE user_id = %s", (user_id,))
    c.execute("INSERT INTO password_resets (user_id, reset_code, expires_at) VALUES (%s, %s, %s)", (user_id, code, expires_at))
    conn.commit()
    conn.close()
    return send_reset_email(user_email, full_name, code)

def complete_password_reset(email_input, code_input, new_password):
    clean_email = email_input.strip().lower()
    clean_code = code_input.strip()
    if not clean_email or not clean_code or len(new_password) < 4:
        return False, "Enter your email, the 6-digit code, and a new password (at least 4 characters)."
    conn = get_conn()
    c = conn.cursor()
    c.execute("""
        SELECT pr.id, pr.user_id, pr.expires_at
        FROM password_resets pr
        JOIN users u ON pr.user_id = u.id
        WHERE LOWER(u.email) = %s AND pr.reset_code = %s
        ORDER BY pr.id DESC LIMIT 1
    """, (clean_email, clean_code))
    row = c.fetchone()
    if not row:
        conn.close()
        return False, "Invalid email or reset code."
    reset_id, user_id, expires_at = row
    if datetime.fromisoformat(expires_at) < datetime.now():
        c.execute("DELETE FROM password_resets WHERE id = %s", (reset_id,))
        conn.commit()
        conn.close()
        return False, "That reset code has expired. Request a new code."
    c.execute("UPDATE users SET password_hash = %s WHERE id = %s", (hash_password(new_password), user_id))
    c.execute("DELETE FROM password_resets WHERE user_id = %s", (user_id,))
    c.execute("DELETE FROM user_sessions WHERE user_id = %s", (user_id,))
    conn.commit()
    conn.close()
    return True, "Password updated successfully! You can now sign in with your new password."
def create_session_token(user_id):
    token = secrets.token_urlsafe(32)
    expires_at = (datetime.now() + timedelta(days=7)).isoformat()
    conn = get_conn()
    c = conn.cursor()
    c.execute("INSERT INTO user_sessions (token, user_id, expires_at) VALUES (%s, %s, %s)", (token, user_id, expires_at))
    conn.commit()
    conn.close()
    return token

def get_user_by_token(token):
    if not token:
        return None
    conn = get_conn()
    c = conn.cursor()
    c.execute("""
        SELECT u.id, u.username, u.email, u.full_name, u.target_role, u.is_admin, s.expires_at
        FROM user_sessions s
        JOIN users u ON s.user_id = u.id
        WHERE s.token = %s
    """, (token,))
    row = c.fetchone()
    conn.close()
    if not row:
        return None
    if datetime.fromisoformat(row[6]) < datetime.now():
        delete_session_token(token)
        return None
    return {
        "id": row[0], "username": row[1], "email": row[2],
        "full_name": row[3], "target_role": row[4], "is_admin": bool(row[5])
    }

def delete_session_token(token):
    if not token:
        return
    conn = get_conn()
    c = conn.cursor()
    c.execute("DELETE FROM user_sessions WHERE token = %s", (token,))
    conn.commit()
    conn.close()

def register_user(username, email, full_name, target_role, password, admin_code=""):
    if not username.strip() or not password.strip() or not full_name.strip() or not email.strip():
        return False, "Full Name, Email, Username, and Password are required."
    if "@" not in email:
        return False, "Please enter a valid email address."
    is_admin = 1 if admin_code.strip() == ADMIN_PASSCODE else 0
    conn = get_conn()
    c = conn.cursor()
    try:
        c.execute("SELECT id FROM users WHERE LOWER(email) = %s", (email.strip().lower(),))
        if c.fetchone():
            return False, "An account with that email address already exists."
        c.execute(
            "INSERT INTO users (username, email, full_name, target_role, is_admin, password_hash, created_at) VALUES (%s, %s, %s, %s, %s, %s, %s)",
            (username.strip().lower(), email.strip().lower(), full_name.strip(), target_role.strip(), is_admin, hash_password(password), datetime.now().strftime("%Y-%m-%d %H:%M"))
        )
        conn.commit()
        role_msg = " (Admin privileges granted)" if is_admin else ""
        return True, f"Account created{role_msg}! Switch to Sign In to continue."
    except Exception as e:
        conn.rollback()
        if "unique" in str(e).lower() or "duplicate" in str(e).lower():
            return False, "That username or email is already taken."
        return False, f"Registration error: {e}"
    finally:
        conn.close()

def authenticate_user(login_identifier, password):
    ident = login_identifier.strip().lower()
    conn = get_conn()
    c = conn.cursor()
    c.execute(
        """SELECT id, username, email, full_name, target_role, is_admin
           FROM users
           WHERE (LOWER(username) = %s OR LOWER(email) = %s) AND password_hash = %s""",
        (ident, ident, hash_password(password))
    )
    user = c.fetchone()
    conn.close()
    if user:
        return {
            "id": user[0], "username": user[1], "email": user[2],
            "full_name": user[3], "target_role": user[4], "is_admin": bool(user[5])
        }
    return None

def save_resume_record(user_id, filename, scores, raw_text):
    conn = get_conn()
    c = conn.cursor()
    pres_json = json.dumps(scores.get("pres_notes", []))
    comp_json = json.dumps(scores.get("comp_breakdown", {}))
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M")
    c.execute(
        """INSERT INTO resume_history 
           (user_id, filename, total_score, impact_score, pres_score, comp_score, resume_text, pres_notes_json, comp_breakdown_json, bullet_reviews_json, uploaded_at)
           VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s) RETURNING id""",
        (user_id, filename, scores["total"], scores["impact"], scores["presentation"], scores["competencies"], raw_text, pres_json, comp_json, "[]", now_str)
    )
    record_id = c.fetchone()[0]
    conn.commit()
    conn.close()
    return record_id

def update_scan_bullet_reviews(record_id, bullet_reviews):
    if not record_id:
        return
    conn = get_conn()
    c = conn.cursor()
    c.execute("UPDATE resume_history SET bullet_reviews_json = %s WHERE id = %s", (json.dumps(bullet_reviews), record_id))
    conn.commit()
    conn.close()

def delete_scan_record(record_id, user_id):
    conn = get_conn()
    c = conn.cursor()
    c.execute("DELETE FROM resume_history WHERE id = %s AND user_id = %s", (record_id, user_id))
    conn.commit()
    conn.close()

def get_user_history(user_id):
    conn = get_conn()
    c = conn.cursor()
    c.execute(
        """SELECT id, filename, total_score, impact_score, pres_score, comp_score,
                  pres_notes_json, comp_breakdown_json, bullet_reviews_json, uploaded_at
           FROM resume_history WHERE user_id = %s ORDER BY id DESC""",
        (user_id,)
    )
    rows = c.fetchall()
    conn.close()
    return rows

def get_all_users_admin():
    conn = get_conn()
    c = conn.cursor()
    c.execute("""
        SELECT u.id, u.username, u.email, u.full_name, u.target_role, u.is_admin, u.created_at,
               COUNT(r.id) as scan_count, COALESCE(ROUND(AVG(r.total_score), 1), 0) as avg_score,
               COALESCE(MAX(r.total_score), 0) as best_score
        FROM users u
        LEFT JOIN resume_history r ON u.id = r.user_id
        GROUP BY u.id, u.username, u.email, u.full_name, u.target_role, u.is_admin, u.created_at
        ORDER BY u.id DESC
    """)
    rows = c.fetchall()
    conn.close()
    return rows

def get_all_submissions_admin():
    conn = get_conn()
    c = conn.cursor()
    c.execute("""
        SELECT r.id, u.full_name, u.username, u.target_role, r.filename,
               r.total_score, r.impact_score, r.pres_score, r.comp_score, r.uploaded_at
        FROM resume_history r
        JOIN users u ON r.user_id = u.id
        ORDER BY r.id DESC
    """)
    rows = c.fetchall()
    conn.close()
    return rows

def toggle_admin_status(target_user_id, make_admin):
    conn = get_conn()
    c = conn.cursor()
    c.execute("UPDATE users SET is_admin = %s WHERE id = %s", (1 if make_admin else 0, target_user_id))
    conn.commit()
    conn.close()

def delete_user_admin(target_user_id):
    conn = get_conn()
    c = conn.cursor()
    c.execute("DELETE FROM password_resets WHERE user_id = %s", (target_user_id,))
    c.execute("DELETE FROM user_sessions WHERE user_id = %s", (target_user_id,))
    c.execute("DELETE FROM resume_history WHERE user_id = %s", (target_user_id,))
    c.execute("DELETE FROM users WHERE id = %s", (target_user_id,))
    conn.commit()
    conn.close()

class VMockGeminiEngine:
    def __init__(self, api_key="", model_name="gemini-3.8-flash"):
        self.api_key = api_key.strip()
        self.model_name = model_name
        self.action_verbs = {
            'analyzed', 'automated', 'built', 'calculated', 'created', 'designed',
            'developed', 'directed', 'engineered', 'established', 'executed',
            'forecasted', 'generated', 'implemented', 'improved', 'increased',
            'initiated', 'led', 'managed', 'maximized', 'minimized', 'modeled',
            'optimized', 'orchestrated', 'reduced', 'spearheaded', 'streamlined',
            'structured', 'transformed', 'validated'
        }
        self.weak_starters = {'responsible', 'helped', 'worked', 'assisted', 'participated', 'tasked', 'duties'}
        self.competencies = {
            "Analytical": ['analyzed', 'modeled', 'data', 'sql', 'python', 'forecasted', 'metrics', 'quantitative', 'statistical', 'risk', 'regression', 'basel', 'rwa'],
            "Leadership": ['led', 'spearheaded', 'managed', 'directed', 'mentored', 'owned', 'initiated', 'orchestrated'],
            "Execution & Tech": ['built', 'engineered', 'automated', 'deployed', 'developed', 'implemented', 'optimized', 'pipeline', 'system'],
            "Communication": ['presented', 'collaborated', 'authored', 'stakeholders', 'reported', 'aligned', 'translated']
        }
        self.stopwords = {
            'the', 'and', 'to', 'of', 'a', 'in', 'for', 'is', 'on', 'that', 'by', 'this', 'with', 'i', 'you', 'it',
            'not', 'or', 'be', 'are', 'from', 'at', 'as', 'your', 'all', 'have', 'new', 'more', 'an', 'was', 'we',
            'will', 'can', 'us', 'about', 'if', 'my', 'has', 'but', 'our', 'one', 'other', 'do', 'no', 'time', 'they',
            'he', 'up', 'may', 'what', 'which', 'their', 'out', 'use', 'any', 'there', 'see', 'only', 'so', 'his',
            'when', 'who', 'also', 'now', 'get', 'like', 'than', 'then', 'its', 'into', 'just', 'over', 'such', 'how',
            'work', 'working', 'experience', 'years', 'year', 'role', 'team', 'ability', 'skills', 'required',
            'preferred', 'including', 'strong', 'using', 'based', 'support', 'across', 'within', 'ensure', 'provide',
            'build', 'develop', 'manage', 'create', 'must', 'well', 'both', 'through', 'related', 'degree', 'bachelor',
            'master', 'plus', 'equivalent', 'knowledge', 'understanding', 'excellent', 'good', 'high', 'level', 'etc'
        }

    def call_gemini(self, prompt):
        if not self.api_key:
            raise ValueError("Missing Gemini API key. Add GEMINI_API_KEY in Streamlit Cloud Secrets or paste it in the sidebar.")
        url = f"https://googleapis.com{self.model_name}:generateContent?key={self.api_key}"
        payload = {"contents": [{"parts": [{"text": prompt}]}]}
        res = requests.post(url, json=payload, timeout=60)
        if res.status_code != 200:
            raise RuntimeError(f"Gemini API Error {res.status_code}: {res.text}")
        data = res.json()
        return data["candidates"][0]["content"]["parts"][0]["text"]

def generate_markdown_report(user_name, filename, scores, page_count, bullet_reviews, timestamp_str=None):
    ts = timestamp_str or datetime.now().strftime('%Y-%m-%d %H:%M')
    zone = "GREEN ZONE (Benchmark Ready)" if scores["total"] >= 75 else ("YELLOW ZONE (Needs Targeted Polish)" if scores["total"] >= 50 else "RED ZONE (High Improvement Potential)")
    lines = [
        "# VMock SMART Resume Feedback Report",
        f"**Candidate:** {user_name} | **File:** {filename} | **Generated:** {ts}",
        f"## Overall Score: {scores['total']} / 100 — {zone}",
        f"- **Impact:** {scores['impact']} / 40 | **Presentation:** {scores['presentation']} / 30 | **Competencies:** {scores['competencies']} / 30",
        ""
    ]
    if bullet_reviews:
        lines.append("### Bullet-Level Smart Feedback & XYZ Rewrites")
        for idx, item in enumerate(bullet_reviews, 1):
            lines.extend([
                f"#### {idx}. [{item.get('status', 'Yellow').upper()}] {item.get('original', '')}",
                f"- **Feedback:** {item.get('feedback', '')}",
                f"- **Rewrite:** {item.get('rewrite', '')}",
                ""
            ])
    return "\n".join(lines)

def render_gauge(score, height=230):
    color = "#188038" if score >= 75 else ("#f29900" if score >= 50 else "#d93025")
    fig = go.Figure(go.Indicator(
        mode="gauge+number", value=score, domain=dict(x=[0, 1], y=[0, 1]),
        number=dict(font=dict(size=44, color=color)),
        gauge=dict(
            axis=dict(range=[0, 100], tickwidth=1), bar=dict(color=color),
            steps=[dict(range=[0, 50], color="#fce8e6"), dict(range=[50, 75], color="#fef7e0"), dict(range=[75, 100], color="#e6f4ea")],
            threshold=dict(line=dict(color="black", width=3), thickness=0.75, value=75)
        )
    ))
    fig.update_layout(height=height, margin=dict(l=20, r=20, t=20, b=10))
    return fig

def render_resume_preview(file_bytes, layout_text, filename):
    view_mode = st.radio("Preview Mode", ["📝 Formatted Text View (All Browsers)", "📄 Native PDF Embed"], horizontal=True, label_visibility="collapsed")
    if view_mode == "📝 Formatted Text View (All Browsers)":
        st.text_area("Extracted Resume Layout", value=layout_text, height=620, disabled=True, label_visibility="collapsed")
    else:
        st.caption("⚠️ Brave/strict shields may block inline PDF frames. Switch to Formatted Text View if blocked.")
        base64_pdf = base64.b64encode(file_bytes).decode('utf-8')
        st.markdown(f'<iframe src="data:application/pdf;base64,{base64_pdf}" width="100%" height="620" type="application/pdf"></iframe>', unsafe_allow_html=True)
    st.download_button("⬇️ Download Uploaded PDF", data=file_bytes, file_name=filename, mime="application/pdf")

def build_pillars_section(col_pillars, scores, page_count):
    with col_pillars:
        st.subheader("Core Module Breakdown")
        p1, p2, p3 = st.columns(3)
        p1.metric("💥 Impact", f"{scores['impact']} / 40", f"{scores['quant_ratio']}% Quantified")
        p2.metric("📐 Presentation", f"{scores['presentation']} / 30", f"{page_count} Page(s)")
        p3.metric("🧠 Competencies", f"{scores['competencies']} / 30", "4 Core Skills")
        st.write("**Competency Radar:**")
        c_cols = st.columns(4)
        for idx, (comp_name, pct) in enumerate(scores["comp_breakdown"].items()):
            c_cols[idx].progress(pct / 100, text=f"{comp_name}: {pct}%")
        with st.expander("📋 View Presentation & Formatting Checklist"):
            for note in scores["pres_notes"]:
                st.write(f"- {note}")

init_db()
if "current_user" not in st.session_state:
    st.session_state.current_user = None

if st.session_state.current_user is None:
    saved_token = st.query_params.get("session")
    if saved_token:
        restored_user = get_user_by_token(saved_token)
        if restored_user:
            st.session_state.current_user = restored_user
        else:
            del st.query_params["session"]

if st.session_state.current_user is None:
    st.title("🎯 VMock Career Acceleration Platform")
    st.caption("Permanent Cloud Storage • Resume Benchmarking • ATS Alignment • AI Interview Prep")
    auth_col1, auth_col2 = st.columns([1.25, 1])
    with auth_col1:
        tab_login, tab_signup, tab_forgot = st.tabs(["🔐 Sign In", "📝 Create Account", "🔑 Forgot Password"])
        with tab_login:
            with st.form("login_form"):
                login_user = st.text_input("Username or Email")
                login_pass = st.text_input("Password", type="password")
                if st.form_submit_button("Log In", type="primary"):
                    user_record = authenticate_user(login_user, login_pass)
                    if user_record:
                        st.session_state.current_user = user_record
                        st.query_params["session"] = create_session_token(user_record["id"])
                        st.rerun()
                    else:
                        st.error("Invalid username/email or password.")
        with tab_signup:
            with st.form("signup_form"):
                new_full_name = st.text_input("Full Name")
                new_email = st.text_input("Email Address (used for password recovery)")
                new_username = st.text_input("Choose Username")
                new_target_role = st.text_input("Target Career Track")
                new_password = st.text_input("Choose Password", type="password")
                admin_code_input = st.text_input("Optional: Admin Passcode", type="password")
                if st.form_submit_button("Create Account"):
                    ok, msg = register_user(new_username, new_email, new_full_name, new_target_role, new_password, admin_code_input)
                    st.success(msg) if ok else st.error(msg)
        with tab_forgot:
            st.write("Step 1: Request a 6-digit password reset code via email.")
            with st.form("forgot_request_form"):
                reset_email = st.text_input("Registered Email Address")
                if st.form_submit_button("Send Reset Code to Email"):
                    ok, msg = request_password_reset(reset_email)
                    st.success(msg) if ok else st.error(msg)
            st.divider()
            st.write("Step 2: Enter the 6-digit code from your email to set a new password.")
            with st.form("forgot_confirm_form"):
                confirm_email = st.text_input("Email Address")
                confirm_code = st.text_input("6-Digit Reset Code")
                confirm_new_pass = st.text_input("New Password", type="password")
                if st.form_submit_button("Reset Password", type="primary"):
                    ok, msg = complete_password_reset(confirm_email, confirm_code, confirm_new_pass)
                    st.success(msg) if ok else st.error(msg)
    with auth_col2:
        st.success("☁️ **Permanent Cloud Database Active:** User accounts and resume history live permanently in Neon PostgreSQL and never wipe across updates or inactivity.")
else:
    user = st.session_state.current_user
    with st.sidebar:
        role_badge = "🛡️ Admin" if user.get("is_admin") else "🎓 Candidate"
        st.header(f"👤 {user['full_name']}")
        st.caption(f"Role: {role_badge} | Track: {user.get('target_role') or 'General'}")
        st.success("☁️ Permanent Cloud DB Connected (Neon Postgres)")
        if st.button("🚪 Log Out"):
            delete_session_token(st.query_params.get("session"))
            if "session" in st.query_params:
                del st.query_params["session"]
            st.session_state.current_user = None
            st.session_state.bullet_reviews = None
            st.session_state.interview_qs = None
            st.session_state.current_scan_id = None
            st.rerun()
        st.divider()
        st.header("✨ Google Gemini AI")
        model_choice = st.selectbox("Gemini Model", ["gemini-3.8-flash", "gemini-3.8-flash-lite", "gemini-2.5-pro"])
        default_key = get_secret("GEMINI_API_KEY")
        if default_key:
            st.success("✅ Gemini API Key active")
            api_key_input = default_key
        else:
            api_key_input = st.text_input("Enter Free Gemini API Key", type="password")
        st.divider()
        uploaded_pdf = st.file_uploader("Upload Resume (PDF)", type=["pdf"])

    st.title("🎯 SMART Career & Resume Studio")
    tab_labels = ["📊 SMART Resume Dashboard", "🎯 ATS Keyword Gap Analyzer", "🎙️ AI Interview Question Studio", "📈 My Score History & Past Feedback", "⚖️ Side-by-Side Comparison"]
    if user.get("is_admin"):
        tab_labels.append("🛡️ Career Center Admin Portal")
    tabs = st.tabs(tab_labels)
    nav_resume, nav_ats, nav_interview, nav_history, nav_compare = tabs[0], tabs[1], tabs[2], tabs[3], tabs[4]

    raw_text, layout_text, page_count, scores, pdf_bytes = "", "", 0, None, None
    engine = VMockGeminiEngine(api_key=api_key_input, model_name=model_choice)

    if uploaded_pdf is not None:
        pdf_bytes = uploaded_pdf.getvalue()
        raw_text, layout_text, page_count = engine.parse_pdf(uploaded_pdf)
        if raw_text.strip():
            scores = engine.score_resume(raw_text, page_count)
            upload_key = f"saved_{user['id']}_{uploaded_pdf.name}_{scores['total']}"
            if upload_key not in st.session_state:
                rec_id = save_resume_record(user["id"], uploaded_pdf.name, scores, raw_text)
                st.session_state[upload_key] = rec_id
                st.session_state.current_scan_id = rec_id
                st.session_state.bullet_reviews = None
            else:
                st.session_state.current_scan_id = st.session_state[upload_key]

    with nav_resume:
        if uploaded_pdf is None:
            st.info("👈 Upload a resume PDF in the left sidebar to run your SMART Resume Analysis.")
        elif not raw_text.strip():
            pass
