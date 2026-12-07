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

# --- CUSTOM STYLING ---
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

# --- STRICT PERMANENT POSTGRES ENFORCEMENT ---
if not HAS_POSTGRES:
    st.error("❌ `psycopg2-binary` is not installed. Make sure your `requirements.txt` in GitHub includes `psycopg2-binary`.")
    st.stop()

if not DATABASE_URL:
    st.error("""
    ❌ **Permanent Database Not Connected (`DATABASE_URL` missing)**
    
    To guarantee that user accounts and resume scans **never wipe** after inactivity or code updates, this app requires your Neon PostgreSQL `DATABASE_URL` in Streamlit Secrets:
    1. Open **App Settings -> Secrets** on Streamlit Cloud.
    2. Add `DATABASE_URL = "postgresql://..."` from your Neon project dashboard.
    3. Click **Save** and reboot the app.
    """)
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
        st.error(f"❌ **Could not connect to Neon PostgreSQL:** `{e}`\n\nCheck that `DATABASE_URL` in Streamlit Secrets matches your Neon connection string.")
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
        body = f"""Hi {full_name},

We received a request to reset your password for VMock Career Acceleration Platform.

Your 6-digit password reset code is:
{reset_code}

This code expires in 15 minutes. If you did not request a password reset, you can safely ignore this email.
"""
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
