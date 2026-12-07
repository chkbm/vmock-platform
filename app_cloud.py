import streamlit as st
import pdfplumber
import re
import requests
import base64
import json
import sqlite3
import hashlib
import secrets
import os
from collections import Counter
from datetime import datetime, timedelta
import plotly.graph_objects as go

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
    .doc-preview-box { background-color: #ffffff; color: #1f1f1f; padding: 20px; border-radius: 8px; border: 1px solid #dadce0; max-height: 750px; overflow-y: auto; font-family: 'Georgia', serif; line-height: 1.5; white-space: pre-wrap; font-size: 0.92em; }
    </style>
""", unsafe_allow_html=True)

def get_secret(key_name, default_val=""):
    try:
        if key_name in st.secrets:
            return st.secrets[key_name]
    except Exception:
        pass
    return os.environ.get(key_name, default_val)

ADMIN_PASSCODE = get_secret("ADMIN_PASSCODE", "admin123")
DB_PATH = "vmock_cloud.db"

def get_conn():
    return sqlite3.connect(DB_PATH)

def init_db():
    conn = get_conn()
    c = conn.cursor()
    c.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            full_name TEXT NOT NULL,
            target_role TEXT,
            is_admin INTEGER DEFAULT 0,
            password_hash TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
    """)
    c.execute("""
        CREATE TABLE IF NOT EXISTS resume_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            filename TEXT NOT NULL,
            total_score INTEGER NOT NULL,
            impact_score INTEGER NOT NULL,
            pres_score INTEGER NOT NULL,
            comp_score INTEGER NOT NULL,
            resume_text TEXT NOT NULL,
            pres_notes_json TEXT DEFAULT '[]',
            comp_breakdown_json TEXT DEFAULT '{}',
            bullet_reviews_json TEXT DEFAULT '[]',
            uploaded_at TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
    """)
    c.execute("""
        CREATE TABLE IF NOT EXISTS user_sessions (
            token TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL,
            expires_at TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
    """)
    conn.commit()
    conn.close()

def hash_password(password):
    return hashlib.sha256(password.encode("utf-8")).hexdigest()

def create_session_token(user_id):
    token = secrets.token_urlsafe(32)
    expires_at = (datetime.now() + timedelta(days=7)).isoformat()
    conn = get_conn()
    c = conn.cursor()
    c.execute("INSERT INTO user_sessions (token, user_id, expires_at) VALUES (?, ?, ?)", (token, user_id, expires_at))
    conn.commit()
    conn.close()
    return token

def get_user_by_token(token):
    if not token:
        return None
    conn = get_conn()
    c = conn.cursor()
    c.execute("""
        SELECT u.id, u.username, u.full_name, u.target_role, u.is_admin, s.expires_at
        FROM user_sessions s
        JOIN users u ON s.user_id = u.id
        WHERE s.token = ?
    """, (token,))
    row = c.fetchone()
    conn.close()
    if not row:
        return None
    if datetime.fromisoformat(row[5]) < datetime.now():
        delete_session_token(token)
        return None
    return {"id": row[0], "username": row[1], "full_name": row[2], "target_role": row[3], "is_admin": bool(row[4])}

def delete_session_token(token):
    if not token:
        return
    conn = get_conn()
    c = conn.cursor()
    c.execute("DELETE FROM user_sessions WHERE token = ?", (token,))
    conn.commit()
    conn.close()

def register_user(username, full_name, target_role, password, admin_code=""):
    if not username.strip() or not password.strip() or not full_name.strip():
        return False, "Full Name, Username, and Password are required."
    is_admin = 1 if admin_code.strip() == ADMIN_PASSCODE else 0
    try:
        conn = get_conn()
        c = conn.cursor()
        c.execute(
            "INSERT INTO users (username, full_name, target_role, is_admin, password_hash, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            (username.strip().lower(), full_name.strip(), target_role.strip(), is_admin, hash_password(password), datetime.now().strftime("%Y-%m-%d %H:%M"))
        )
        conn.commit()
        conn.close()
        role_msg = " (Admin privileges granted)" if is_admin else ""
        return True, f"Account created{role_msg}! Switch to Sign In to continue."
    except sqlite3.IntegrityError:
        return False, "That username is already taken."
    except Exception as e:
        return False, f"Registration error: {e}"

def authenticate_user(username, password):
    conn = get_conn()
    c = conn.cursor()
    c.execute(
        "SELECT id, username, full_name, target_role, is_admin FROM users WHERE username = ? AND password_hash = ?",
        (username.strip().lower(), hash_password(password))
    )
    user = c.fetchone()
    conn.close()
    if user:
        return {"id": user[0], "username": user[1], "full_name": user[2], "target_role": user[3], "is_admin": bool(user[4])}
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
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (user_id, filename, scores["total"], scores["impact"], scores["presentation"], scores["competencies"], raw_text, pres_json, comp_json, "[]", now_str)
    )
    record_id = c.lastrowid
    conn.commit()
    conn.close()
    return record_id

def update_scan_bullet_reviews(record_id, bullet_reviews):
    if not record_id:
        return
    conn = get_conn()
    c = conn.cursor()
    c.execute(
        "UPDATE resume_history SET bullet_reviews_json = ? WHERE id = ?",
        (json.dumps(bullet_reviews), record_id)
    )
    conn.commit()
    conn.close()

def delete_scan_record(record_id, user_id):
    conn = get_conn()
    c = conn.cursor()
    c.execute("DELETE FROM resume_history WHERE id = ? AND user_id = ?", (record_id, user_id))
    conn.commit()
    conn.close()

def get_user_history(user_id):
    conn = get_conn()
    c = conn.cursor()
    c.execute(
        """SELECT id, filename, total_score, impact_score, pres_score, comp_score,
                  pres_notes_json, comp_breakdown_json, bullet_reviews_json, uploaded_at
           FROM resume_history WHERE user_id = ? ORDER BY id DESC""",
        (user_id,)
    )
    rows = c.fetchall()
    conn.close()
    return rows

def get_all_users_admin():
    conn = get_conn()
    c = conn.cursor()
    c.execute("""
        SELECT u.id, u.username, u.full_name, u.target_role, u.is_admin, u.created_at,
               COUNT(r.id) as scan_count, COALESCE(ROUND(AVG(r.total_score), 1), 0) as avg_score,
               COALESCE(MAX(r.total_score), 0) as best_score
        FROM users u
        LEFT JOIN resume_history r ON u.id = r.user_id
        GROUP BY u.id, u.username, u.full_name, u.target_role, u.is_admin, u.created_at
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
    c.execute("UPDATE users SET is_admin = ? WHERE id = ?", (1 if make_admin else 0, target_user_id))
    conn.commit()
    conn.close()

def delete_user_admin(target_user_id):
    conn = get_conn()
    c = conn.cursor()
    c.execute("DELETE FROM user_sessions WHERE user_id = ?", (target_user_id,))
    c.execute("DELETE FROM resume_history WHERE user_id = ?", (target_user_id,))
    c.execute("DELETE FROM users WHERE id = ?", (target_user_id,))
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
        
        url = f"https://generativelanguage.googleapis.com/v1beta/models/{self.model_name}:generateContent?key={self.api_key}"
        payload = {"contents": [{"parts": [{"text": prompt}]}]}
        res = requests.post(url, json=payload, timeout=60)
        if res.status_code != 200:
            raise RuntimeError(f"Gemini API Error {res.status_code}: {res.text}")
        data = res.json()
        return data["candidates"][0]["content"]["parts"][0]["text"]

    def parse_pdf(self, uploaded_file):
        text_pages = []
        layout_pages = []
        with pdfplumber.open(uploaded_file) as pdf:
            page_count = len(pdf.pages)
            for idx, page in enumerate(pdf.pages, 1):
                txt = page.extract_text(layout=False)
                if txt:
                    text_pages.append(txt)
                l_txt = page.extract_text(layout=True) or txt or ""
                layout_pages.append(f"--- PAGE {idx} ---\n{l_txt}")
        return "\n".join(text_pages), "\n\n".join(layout_pages), page_count

    def extract_bullets_smart(self, lines):
        symbol_bullets = [l for l in lines if l.startswith(('•', '-', '▪', '*', '➢', '–', '—', '●', '○'))]
        if len(symbol_bullets) >= 3:
            return symbol_bullets
        fallback_bullets = [l for l in lines if len(l.split()) >= 7 and not l.isupper()]
        return fallback_bullets

    def score_resume(self, text, page_count):
        lines = [l.strip() for l in text.split('\n') if l.strip()]
        words = text.split()
        word_count = len(words)
        bullets = self.extract_bullets_smart(lines)
        
        metric_regex = r'(\d+%|\$\d+|\d+\s?(?:years|months|hrs|hours|users|clients|models)|\d+\+x|\b\d{2,}\b)'
        quantified = [b for b in bullets if re.search(metric_regex, b, re.IGNORECASE)]
        quant_ratio = (len(quantified) / len(bullets)) if bullets else 0
        
        strong_verb_bullets = 0
        weak_bullets_found = []
        for b in bullets:
            clean_words = [re.sub(r'[^\w]', '', w).lower() for w in b.split()[:3]]
            if any(w in self.action_verbs for w in clean_words[:2]):
                strong_verb_bullets += 1
            if any(w in self.weak_starters for w in clean_words):
                weak_bullets_found.append(b)
                
        verb_ratio = (strong_verb_bullets / len(bullets)) if bullets else 0
        impact_score = round((quant_ratio * 22) + (verb_ratio * 18))
        impact_score = min(40, max(0, impact_score))

        pres_score = 30
        pres_notes = []
        if page_count > 1:
            pres_score -= 8
            pres_notes.append(f"Resume is {page_count} pages (1 page recommended).")
        else:
            pres_notes.append("Optimal 1-page length.")
            
        if word_count < 250 or word_count > 750:
            pres_score -= 6
            pres_notes.append(f"Word count ({word_count}) is outside the 300–700 sweet spot.")
        else:
            pres_notes.append(f"Balanced word density ({word_count} words).")
            
        required_sections = ['education', 'experience', 'skills']
        missing_sec = [s.title() for s in required_sections if s not in text.lower()]
        if missing_sec:
            pres_score -= (4 * len(missing_sec))
            pres_notes.append(f"Missing standard sections: {', '.join(missing_sec)}.")
        else:
            pres_notes.append("All core sections (Education, Experience, Skills) detected.")
            
        has_email = bool(re.search(r'[\w\.-]+@[\w\.-]+\.\w+', text))
        has_linkedin = 'linkedin.com' in text.lower()
        if not has_email:
            pres_score -= 5
            pres_notes.append("No email address detected.")
        if not has_linkedin:
            pres_score -= 3
            pres_notes.append("Consider adding a LinkedIn URL.")
        pres_score = max(0, pres_score)

        text_lower = text.lower()
        comp_breakdown = {}
        comp_points = 0
        for comp, keywords in self.competencies.items():
            hits = sum(1 for kw in keywords if kw in text_lower)
            score_pct = min(100, int((hits / 4) * 100))
            comp_breakdown[comp] = score_pct
            comp_points += (score_pct / 100) * 7.5
        comp_score = min(30, round(comp_points))

        total_score = impact_score + pres_score + comp_score

        return {
            "total": total_score,
            "impact": impact_score,
            "presentation": pres_score,
            "competencies": comp_score,
            "bullets": bullets,
            "quant_ratio": round(quant_ratio * 100, 1),
            "verb_ratio": round(verb_ratio * 100, 1),
            "pres_notes": pres_notes,
            "comp_breakdown": comp_breakdown,
            "weak_bullets": weak_bullets_found
        }

    def analyze_ats_gap(self, resume_text, jd_text):
        res_lower = resume_text.lower()
        jd_lower = jd_text.lower()
        
        tokens = re.findall(r'[a-zA-Z][a-zA-Z0-9\+\#\.-]{1,}', jd_lower)
        clean_tokens = [t.strip('.-') for t in tokens if len(t.strip('.-')) >= 2 and t.strip('.-') not in self.stopwords]
        
        unigram_counts = Counter(clean_tokens)
        bigrams = [f"{clean_tokens[i]} {clean_tokens[i+1]}" for i in range(len(clean_tokens) - 1)]
        bigram_counts = Counter(bigrams)
        
        target_terms = {}
        for bg, cnt in bigram_counts.most_common(15):
            if cnt >= 2:
                target_terms[bg] = cnt * 2
        for ug, cnt in unigram_counts.most_common(30):
            if ug not in target_terms and len(target_terms) < 28:
                target_terms[ug] = cnt

        if not target_terms:
            return {"ats_score": 0, "matched": [], "missing": []}

        matched = []
        missing = []
        total_weight = sum(target_terms.values())
        matched_weight = 0

        for term, weight in sorted(target_terms.items(), key=lambda x: -x[1]):
            pattern = r'(?<![a-zA-Z0-9])' + re.escape(term) + r'(?![a-zA-Z0-9])'
            in_resume = bool(re.search(pattern, res_lower))
            freq_in_jd = unigram_counts.get(term, bigram_counts.get(term, 1))
            if in_resume:
                matched.append((term, freq_in_jd))
                matched_weight += weight
            else:
                missing.append((term, freq_in_jd))

        ats_score = round((matched_weight / total_weight) * 100) if total_weight else 0
        return {
            "ats_score": min(100, max(0, ats_score)),
            "matched": matched,
            "missing": missing
        }

    def generate_ats_tailoring_advice(self, resume_text, jd_text, missing_keywords):
        top_missing = [kw for kw, _ in missing_keywords[:12]]
        prompt = f"""
        You are an ATS Optimization Specialist. The candidate wants to tailor their resume to the Target Job Description below.
        Missing high-priority keywords detected: {', '.join(top_missing)}

        Provide:
        1. **Top 3 Quick Wins:** Where in the resume (Skills section, Summary, or Experience bullets) to naturally integrate the highest-impact missing keywords without keyword stuffing.
        2. **2 Tailored Bullet Rewrites:** Rewrite or create 2 strong, metric-driven resume bullets based on the candidate's existing background that seamlessly incorporate key terms from the job description.

        Target Job Description:
        {jd_text[:1800]}

        Candidate Resume:
        {resume_text[:2200]}
        """
        try:
            return self.call_gemini(prompt)
        except Exception as e:
            return f"API Error: {e}"

    def analyze_bullets_with_ai(self, bullets):
        if not bullets:
            return [{"original": "No Bullets Detected", "status": "Red", "feedback": "Could not extract bullet lines from this PDF.", "rewrite": "Ensure your PDF contains selectable text."}]
        sample_bullets = bullets[:8]
        prompt = f"""
        You are VMock's AI Bullet Coach. Evaluate each resume bullet below.
        For EACH bullet, return ONLY a valid JSON list of objects with these exact keys:
        - "original": the original bullet text
        - "status": "Green" (strong action verb + clear metric/impact), "Yellow" (good action but missing metric or slightly vague), or "Red" (passive, weak starter, or no measurable result)
        - "feedback": 1 short sentence explaining why
        - "rewrite": a stronger rewrite using the Google XYZ formula (Accomplished X, as measured by Y, by doing Z)

        Bullets:
        {json.dumps(sample_bullets)}
        
        Respond ONLY with the JSON array. No markdown formatting, no intro text.
        """
        try:
            raw = self.call_gemini(prompt)
            start = raw.find('[')
            end = raw.rfind(']') + 1
            if start != -1 and end != 0:
                return json.loads(raw[start:end])
            return [{"original": "Parsing Note", "status": "Yellow", "feedback": "Model returned plain text.", "rewrite": raw[:300]}]
        except Exception as e:
            return [{"original": "API Configuration Notice", "status": "Red", "feedback": str(e), "rewrite": "Verify your Gemini API key or switch the Gemini Model dropdown in the sidebar."}]

    def generate_interview_questions(self, resume_text, target_role, job_description):
        prompt = f"""
        You are VMock Aspire & Elevator Pitch Interview Coach. Based on the candidate's resume and target role, generate 6 tailored interview questions (2 Behavioral, 2 Technical/Role-Specific, 2 Resume Deep-Dive).
        Return ONLY a valid JSON array of objects with these exact keys:
        - "category": "Behavioral", "Technical", or "Resume Deep-Dive"
        - "question": the exact interview question
        - "why_asked": 1 short sentence on what the interviewer is testing
        - "star_guide": concise bullet tips on how the candidate should structure their STAR (Situation, Task, Action, Result) answer using details from their resume

        Target Role: {target_role or 'General Professional Role'}
        Job Description Context: {job_description[:1200] if job_description else 'Not provided'}
        Candidate Resume:
        {resume_text[:2500]}

        Respond ONLY with the JSON array. No markdown formatting, no intro text.
        """
        try:
            raw = self.call_gemini(prompt)
            start = raw.find('[')
            end = raw.rfind(']') + 1
            if start != -1 and end != 0:
                return json.loads(raw[start:end])
            return []
        except Exception as e:
            return [{"category": "API Error", "question": "Could not reach Google Gemini.", "why_asked": str(e), "star_guide": "Verify your Gemini API key or switch the Gemini Model dropdown in the sidebar."}]

    def evaluate_mock_answer(self, question, candidate_answer):
        prompt = f"""
        You are an executive interview coach. Grade the candidate's answer to the interview question below.
        Provide:
        1. A score out of 10
        2. What worked well (1-2 bullets)
        3. How to improve using the STAR method (1-2 bullets)
        4. A polished sample response

        Question: {question}
        Candidate Answer: {candidate_answer}
        """
        try:
            return self.call_gemini(prompt)
        except Exception as e:
            return f"API error: {e}"

def generate_markdown_report(user_name, filename, scores, page_count, bullet_reviews, timestamp_str=None):
    ts = timestamp_str or datetime.now().strftime('%Y-%m-%d %H:%M')
    zone = "GREEN ZONE (Benchmark Ready)" if scores["total"] >= 75 else ("YELLOW ZONE (Needs Targeted Polish)" if scores["total"] >= 50 else "RED ZONE (High Improvement Potential)")
    report_lines = [
        "# VMock SMART Resume Feedback Report",
        f"**Candidate:** {user_name} | **File:** {filename} | **Generated:** {ts}",
        "",
        f"## Overall Score: {scores['total']} / 100 — {zone}",
        "",
        "### Core Module Breakdown",
        f"- **Impact:** {scores['impact']} / 40",
        f"- **Presentation:** {scores['presentation']} / 30" + (f" ({page_count} page(s))" if page_count else ""),
        f"- **Competencies:** {scores['competencies']} / 30",
        ""
    ]
    if scores.get("comp_breakdown"):
        report_lines.append("### Competency Breakdown")
        for comp, pct in scores["comp_breakdown"].items():
            report_lines.append(f"- **{comp}:** {pct}%")
        report_lines.append("")
    
    if scores.get("pres_notes"):
        report_lines.append("### Presentation & Formatting Checklist")
        for note in scores["pres_notes"]:
            report_lines.append(f"- {note}")
        report_lines.append("")

    if bullet_reviews:
        report_lines.append("### Bullet-Level Smart Feedback & XYZ Rewrites")
        for idx, item in enumerate(bullet_reviews, 1):
            status = item.get("status", "Yellow").upper()
            report_lines.extend([
                f"#### {idx}. [{status}] Original:",
                f"> {item.get('original', '')}",
                f"- **Feedback:** {item.get('feedback', '')}",
                f"- **Suggested XYZ Rewrite:** {item.get('rewrite', '')}",
                ""
            ])
    return "\n".join(report_lines)

def render_gauge(score, height=230):
    color = "#188038" if score >= 75 else ("#f29900" if score >= 50 else "#d93025")
    step_red = dict(range=[0, 50], color="#fce8e6")
    step_yellow = dict(range=[50, 75], color="#fef7e0")
    step_green = dict(range=[75, 100], color="#e6f4ea")
    gauge_cfg = dict(
        axis=dict(range=[0, 100], tickwidth=1),
        bar=dict(color=color),
        steps=[step_red, step_yellow, step_green],
        threshold=dict(line=dict(color="black", width=3), thickness=0.75, value=75)
    )
    fig = go.Figure(go.Indicator(
        mode="gauge+number",
        value=score,
        domain=dict(x=[0, 1], y=[0, 1]),
        number=dict(font=dict(size=44, color=color)),
        gauge=gauge_cfg
    ))
    fig.update_layout(height=height, margin=dict(l=20, r=20, t=20, b=10))
    return fig

def display_resume_preview(file_bytes, layout_text, filename):
    view_mode = st.radio(
        "Preview Mode",
        ["📝 Formatted Text View (Works in All Browsers)", "📄 Native PDF Viewer (Requires Browser PDF Support)"],
        horizontal=True,
        label_visibility="collapsed"
    )
    if "Formatted Text" in view_mode:
        escaped_text = layout_text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        st.markdown(f'<div class="doc-preview-box">{escaped_text}</div>', unsafe_allow_html=True)
    else:
        st.caption("ℹ️ Note: Brave Shields or strict privacy blockers block embedded `data:application/pdf` frames. Use the Formatted Text View above or download the PDF below.")
        base64_pdf = base64.b64encode(file_bytes).decode('utf-8')
        pdf_display = f'<iframe src="data:application/pdf;base64,{base64_pdf}" width="100%" height="700" type="application/pdf"></iframe>'
        st.markdown(pdf_display, unsafe_allow_html=True)
        st.download_button("⬇️ Open / Download Original PDF", data=file_bytes, file_name=filename, mime="application/pdf")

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

# --- INITIALIZE DATABASE & RESTORE SESSION ---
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

# --- AUTHENTICATION GATE ---
if st.session_state.current_user is None:
    st.title("🎯 VMock Career Acceleration Platform")
    st.caption("Powered by Google Gemini 3.8 Flash • Resume Benchmarking • ATS Alignment • AI Interview Prep")
    
    auth_col1, auth_col2 = st.columns([1.2, 1])
    with auth_col1:
        tab_login, tab_signup = st.tabs(["🔐 Sign In", "📝 Create Account"])
        
        with tab_login:
            with st.form("login_form"):
                login_user = st.text_input("Username")
                login_pass = st.text_input("Password", type="password")
                submitted_login = st.form_submit_button("Log In", type="primary")
                if submitted_login:
                    user_record = authenticate_user(login_user, login_pass)
                    if user_record:
                        st.session_state.current_user = user_record
                        st.query_params["session"] = create_session_token(user_record["id"])
                        st.rerun()
                    else:
                        st.error("Invalid username or password.")

        with tab_signup:
            with st.form("signup_form"):
                new_full_name = st.text_input("Full Name")
                new_username = st.text_input("Choose Username")
                new_target_role = st.text_input("Target Career Track (e.g., Data Scientist / Risk Analytics)")
                new_password = st.text_input("Choose Password", type="password")
                admin_code_input = st.text_input("Optional: Admin Passcode (leave blank for Candidate)", type="password")
                submitted_signup = st.form_submit_button("Create Account")
                if submitted_signup:
                    ok, msg = register_user(new_username, new_full_name, new_target_role, new_password, admin_code_input)
                    if ok:
                        st.success(msg)
                    else:
                        st.error(msg)

    with auth_col2:
        st.info("""
        **Platform Capabilities:**
        - **Persistent Login Sessions:** Refreshing the browser keeps you signed in automatically.
        - **SMART Resume Scoring & AI Rewrites:** 0–100 benchmark gauge plus Google XYZ bullet critiques.
        - **ATS Keyword Gap Analyzer:** Compares your resume against any target job description.
        - **AI Interview Studio & Past Scan Vault:** Generates tailored STAR questions and stores every scan + critique in your account history.
        """)

# --- LOGGED-IN WORKSPACE ---
else:
    user = st.session_state.current_user
    
    with st.sidebar:
        role_badge = "🛡️ Admin" if user.get("is_admin") else "🎓 Candidate"
        st.header(f"👤 {user['full_name']}")
        st.caption(f"Role: {role_badge} | Track: {user.get('target_role') or 'General'}")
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
            api_key_input = st.text_input("Enter Free Gemini API Key", type="password", help="Get a free key at aistudio.google.com/apikey")

        st.divider()
        uploaded_pdf = st.file_uploader("Upload Resume (PDF)", type=["pdf"])

    st.title("🎯 SMART Career & Resume Studio")
    
    tab_labels = [
        "📊 SMART Resume Dashboard",
        "🎯 ATS Keyword Gap Analyzer",
        "🎙️ AI Interview Question Studio",
        "📈 My Score History & Past Feedback"
    ]
    if user.get("is_admin"):
        tab_labels.append("🛡️ Career Center Admin Portal")
        
    tabs = st.tabs(tab_labels)
    nav_resume, nav_ats, nav_interview, nav_history = tabs[0], tabs[1], tabs[2], tabs[3]

    raw_text = ""
    layout_text = ""
    page_count = 0
    scores = None
    pdf_bytes = None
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

    # --- TAB 1: RESUME DASHBOARD ---
    with nav_resume:
        if uploaded_pdf is None:
            st.info("👈 Upload a resume PDF in the left sidebar to run your SMART Resume Analysis.")
        elif not raw_text.strip():
            st.error("⚠️ No readable text found in this PDF. Please upload a text-based PDF exported from Word or Google Docs.")
        else:
            if "bullet_reviews" not in st.session_state:
                st.session_state.bullet_reviews = None

            col_gauge, col_pillars = st.columns([1, 2])
            with col_gauge:
                st.plotly_chart(render_gauge(scores["total"]), use_container_width=True)
                if scores["total"] >= 75:
                    st.markdown('<div class="zone-green">🟢 GREEN ZONE: Benchmark Ready</div>', unsafe_allow_html=True)
                elif scores["total"] >= 50:
                    st.markdown('<div class="zone-yellow">🟡 YELLOW ZONE: Needs Targeted Polish</div>', unsafe_allow_html=True)
                else:
                    st.markdown('<div class="zone-red">🔴 RED ZONE: High Improvement Potential</div>', unsafe_allow_html=True)

            build_pillars_section(col_pillars, scores, page_count)

            report_md = generate_markdown_report(user["full_name"], uploaded_pdf.name, scores, page_count, st.session_state.bullet_reviews)
            st.download_button(
                label="📥 Download Full Feedback Report (.md)",
                data=report_md,
                file_name=f"vmock_report_{user['username']}.md",
                mime="text/markdown"
            )

            st.divider()
            left_pane, right_pane = st.columns([1.1, 1])

            with left_pane:
                st.subheader("📄 Resume Document")
                display_resume_preview(pdf_bytes, layout_text, uploaded_pdf.name)

            with right_pane:
                st.subheader(f"🔍 Bullet-Level Smart Feedback ({len(scores['bullets'])} lines)")
                if st.button("✨ Analyze & Score Individual Bullets (AI)", type="primary"):
                    with st.spinner(f"Evaluating bullets with {model_choice}..."):
                        reviews = engine.analyze_bullets_with_ai(scores["bullets"])
                        st.session_state.bullet_reviews = reviews
                        update_scan_bullet_reviews(st.session_state.get("current_scan_id"), reviews)
                        st.rerun()

                if st.session_state.bullet_reviews:
                    for item in st.session_state.bullet_reviews:
                        status = item.get("status", "Yellow").lower()
                        css_class = "card-green" if "green" in status else ("card-red" if "red" in status else "card-yellow")
                        badge = "🟢" if "green" in status else ("🔴" if "red" in status else "🟡")
                        st.markdown(f"""
                        <div class="bullet-card {css_class}">
                            <strong>{badge} Original:</strong> {item.get('original', '')}<br><br>
                            <strong>💡 Feedback:</strong> {item.get('feedback', '')}<br>
                            <strong>✍️ Suggested XYZ Rewrite:</strong> <em>{item.get('rewrite', '')}</em>
                        </div>
                        """, unsafe_allow_html=True)
                else:
                    st.write("Click the button above to grade each bullet point Red, Yellow, or Green with instant XYZ rewrites (automatically saved to your profile history).")

    # --- TAB 2: ATS KEYWORD GAP ANALYZER ---
    with nav_ats:
        st.subheader("🎯 Target Job Description Keyword Gap Analyzer")
        st.write("Paste a target job description below to measure ATS keyword alignment and uncover missing high-value terms.")
        
        jd_ats_input = st.text_area("Paste Full Target Job Description Here:", height=180, key="ats_jd_box")
        
        if st.button("🔍 Scan ATS Keyword Alignment", type="primary"):
            if not raw_text.strip():
                st.warning("Please upload your resume PDF in the left sidebar first.")
            elif not jd_ats_input.strip():
                st.warning("Please paste a target job description above.")
            else:
                st.session_state.ats_result = engine.analyze_ats_gap(raw_text, jd_ats_input)
                st.session_state.ats_ai_tips = None

        if st.session_state.get("ats_result"):
            ats_res = st.session_state.ats_result
            ats_score = ats_res["ats_score"]
            matched_kws = ats_res["matched"]
            missing_kws = ats_res["missing"]
            
            g_col, info_col = st.columns([1, 2])
            with g_col:
                st.plotly_chart(render_gauge(ats_score, height=210), use_container_width=True)
                if ats_score >= 75:
                    st.markdown('<div class="zone-green">🟢 Strong ATS Alignment</div>', unsafe_allow_html=True)
                elif ats_score >= 50:
                    st.markdown('<div class="zone-yellow">🟡 Moderate ATS Match</div>', unsafe_allow_html=True)
                else:
                    st.markdown('<div class="zone-red">🔴 Low ATS Keyword Coverage</div>', unsafe_allow_html=True)
                    
            with info_col:
                st.metric("Matched High-Signal Terms", f"{len(matched_kws)} / {len(matched_kws) + len(missing_kws)}")
                st.write("**❌ Missing Keywords (Prioritized by Job Description Frequency):**")
                if missing_kws:
                    miss_html = "".join([f'<span class="kw-miss">{kw} ({cnt}x)</span>' for kw, cnt in missing_kws])
                    st.markdown(miss_html, unsafe_allow_html=True)
                else:
                    st.success("Zero high-frequency keyword gaps detected!")
                    
                st.write("")
                st.write("**✅ Matched Keywords Found in Your Resume:**")
                if matched_kws:
                    match_html = "".join([f'<span class="kw-match">{kw} ({cnt}x)</span>' for kw, cnt in matched_kws])
                    st.markdown(match_html, unsafe_allow_html=True)
                else:
                    st.warning("No top keywords from this posting were found in your resume.")

            st.divider()
            if missing_kws:
                if st.button("🤖 Generate AI Keyword Integration Strategy & Tailored Bullets"):
                    with st.spinner("Crafting tailored ATS keyword placement strategy..."):
                        st.session_state.ats_ai_tips = engine.generate_ats_tailoring_advice(raw_text, jd_ats_input, missing_kws)
                if st.session_state.get("ats_ai_tips"):
                    st.markdown(st.session_state.ats_ai_tips)

    # --- TAB 3: INTERVIEW QUESTION GENERATOR ---
    with nav_interview:
        st.subheader("🎙️ AI Interview Question Studio")
        st.write("Generate customized behavioral, technical, and resume deep-dive questions based on your profile and target job.")
        
        if "interview_qs" not in st.session_state:
            st.session_state.interview_qs = None

        jd_input = st.text_area("Optional: Paste Target Job Description (for hyper-targeted questions)", height=120, key="int_jd_box")
        
        if st.button("🎯 Generate Tailored Interview Questions", type="primary"):
            if not raw_text.strip():
                st.warning("Please upload your resume PDF in the left sidebar first so the AI can tailor questions to your experience.")
            else:
                with st.spinner("Generating interview questions and STAR frameworks..."):
                    st.session_state.interview_qs = engine.generate_interview_questions(raw_text, user.get("target_role"), jd_input)

        if st.session_state.interview_qs:
            for idx, q_item in enumerate(st.session_state.interview_qs, 1):
                st.markdown(f"""
                <div class="interview-card">
                    <strong>Q{idx} [{q_item.get('category', 'General')}]: {q_item.get('question', '')}</strong><br>
                    <small>🎯 <em>What they are testing:</em> {q_item.get('why_asked', '')}</small><br><br>
                    <strong>💡 STAR Answer Blueprint:</strong> {q_item.get('star_guide', '')}
                </div>
                """, unsafe_allow_html=True)
                
                with st.expander(f"✍️ Practice & Grade Your Answer for Q{idx}"):
                    user_ans = st.text_area("Type your response here:", key=f"ans_{idx}", height=100)
                    if st.button("Grade My Answer", key=f"grade_btn_{idx}"):
                        if user_ans.strip():
                            with st.spinner("Evaluating your STAR response..."):
                                critique = engine.evaluate_mock_answer(q_item.get("question", ""), user_ans)
                                st.markdown(critique)
                        else:
                            st.warning("Enter an answer first.")

    # --- TAB 4: ACCOUNT SCORE HISTORY & PAST FEEDBACK ---
    with nav_history:
        st.subheader(f"📈 Resume Benchmark History & Saved Critiques for {user['full_name']}")
        history_rows = get_user_history(user["id"])
        if not history_rows:
            st.info("No resume scans saved yet. Upload a PDF in the sidebar to record your first benchmark score.")
        else:
            st.caption("Click any scan below to view its score breakdown, saved AI bullet critiques, and re-download the feedback report.")
            for row in history_rows:
                rec_id, fname, tot, imp, pres, comp, pres_json, comp_json, bullets_json, ts = row
                zone_icon = "🟢" if tot >= 75 else ("🟡" if tot >= 50 else "🔴")
                saved_bullets = json.loads(bullets_json) if bullets_json else []
                saved_notes = json.loads(pres_json) if pres_json else []
                saved_comps = json.loads(comp_json) if comp_json else {}
                
                ai_tag = f" • {len(saved_bullets)} AI Bullet Reviews Saved" if saved_bullets else ""
                with st.expander(f"{zone_icon} {ts} — {fname} | Overall: {tot}/100{ai_tag}"):
                    hm1, hm2, hm3, hm4 = st.columns(4)
                    hm1.metric("Overall Score", f"{tot} / 100")
                    hm2.metric("💥 Impact", f"{imp} / 40")
                    hm3.metric("📐 Presentation", f"{pres} / 30")
                    hm4.metric("🧠 Competencies", f"{comp} / 30")
                    
                    if saved_comps:
                        st.write("**Saved Competency Breakdown:**")
                        hc_cols = st.columns(len(saved_comps))
                        for idx, (cname, cpct) in enumerate(saved_comps.items()):
                            hc_cols[idx].progress(cpct / 100, text=f"{cname}: {cpct}%")
                            
                    if saved_notes:
                        st.write("**Saved Presentation Checklist:**")
                        for note in saved_notes:
                            st.write(f"- {note}")
                            
                    if saved_bullets:
                        st.write("**Saved Bullet-Level Smart Feedback:**")
                        for item in saved_bullets:
                            status = item.get("status", "Yellow").lower()
                            css_class = "card-green" if "green" in status else ("card-red" if "red" in status else "card-yellow")
                            badge = "🟢" if "green" in status else ("🔴" if "red" in status else "🟡")
                            st.markdown(f"""
                            <div class="bullet-card {css_class}">
                                <strong>{badge} Original:</strong> {item.get('original', '')}<br><br>
                                <strong>💡 Feedback:</strong> {item.get('feedback', '')}<br>
                                <strong>✍️ Suggested XYZ Rewrite:</strong> <em>{item.get('rewrite', '')}</em>
                            </div>
                            """, unsafe_allow_html=True)
                    else:
                        st.info("No AI bullet feedback was saved for this scan.")
                        
                    btn_col1, btn_col2 = st.columns([2, 1])
                    past_scores_dict = {
                        "total": tot, "impact": imp, "presentation": pres, "competencies": comp,
                        "pres_notes": saved_notes, "comp_breakdown": saved_comps
                    }
                    past_md = generate_markdown_report(user["full_name"], fname, past_scores_dict, None, saved_bullets, timestamp_str=ts)
                    btn_col1.download_button(
                        label="📥 Download This Past Report (.md)",
                        data=past_md,
                        file_name=f"vmock_report_{user['username']}_scan{rec_id}.md",
                        mime="text/markdown",
                        key=f"dl_past_{rec_id}"
                    )
                    if btn_col2.button("🗑️ Delete This Scan", key=f"del_scan_{rec_id}"):
                        delete_scan_record(rec_id, user["id"])
                        st.rerun()

    # --- TAB 5: CAREER CENTER ADMIN PORTAL ---
    if user.get("is_admin"):
        with tabs[4]:
            st.subheader("🛡️ Career Center Admin Portal — Cohort Analytics & Account Management")
            all_users = get_all_users_admin()
            all_subs = get_all_submissions_admin()
            
            total_users = len(all_users)
            total_scans = len(all_subs)
            avg_platform_score = round(sum(s[5] for s in all_subs) / total_scans, 1) if total_scans else 0
            green_zone_count = sum(1 for s in all_subs if s[5] >= 75)
            
            m1, m2, m3, m4 = st.columns(4)
            m1.metric("👥 Registered Accounts", total_users)
            m2.metric("📄 Total Resumes Scanned", total_scans)
            m3.metric("📊 Platform Avg Score", f"{avg_platform_score} / 100")
            m4.metric("🟢 Green Zone Resumes", green_zone_count)
            
            st.divider()
            st.write("### 👥 Registered User Accounts")
            if all_users:
                user_table_data = []
                for u_row in all_users:
                    uid, uname, fname, trole, is_adm, created, scount, avg_s, best_s = u_row
                    user_table_data.append({
                        "User ID": uid,
                        "Full Name": fname,
                        "Username": uname,
                        "Target Track": trole or "—",
                        "Role": "Admin" if is_adm else "Candidate",
                        "Joined": created,
                        "Scans": scount,
                        "Avg Score": avg_s,
                        "Best Score": best_s
                    })
                st.dataframe(user_table_data, use_container_width=True)
                
                with st.expander("⚙️ Manage User Roles or Delete Test Accounts"):
                    target_uid = st.number_input("Enter User ID to manage", min_value=1, step=1)
                    act_col1, act_col2, act_col3 = st.columns(3)
                    if act_col1.button("Promote to Admin"):
                        toggle_admin_status(target_uid, True)
                        st.success(f"User ID {target_uid} promoted to Admin.")
                        st.rerun()
                    if act_col2.button("Demote to Candidate"):
                        if target_uid == user["id"]:
                            st.warning("You cannot demote your own active account.")
                        else:
                            toggle_admin_status(target_uid, False)
                            st.success(f"User ID {target_uid} set to Candidate.")
                            st.rerun()
                    if act_col3.button("🗑️ Delete User & Scans"):
                        if target_uid == user["id"]:
                            st.warning("You cannot delete your own active account.")
                        else:
                            delete_user_admin(target_uid)
                            st.success(f"Deleted User ID {target_uid} and all associated scans.")
                            st.rerun()

            st.divider()
            st.write("### 📄 All Platform Resume Submissions")
            if all_subs:
                sub_table_data = []
                for s_row in all_subs:
                    sid, fname, uname, trole, doc_name, tot, imp, pres, comp, ts = s_row
                    sub_table_data.append({
                        "Scan ID": sid,
                        "Candidate": fname,
                        "Username": uname,
                        "Track": trole or "—",
                        "File": doc_name,
                        "Total": tot,
                        "Impact (/40)": imp,
                        "Presentation (/30)": pres,
                        "Competencies (/30)": comp,
                        "Timestamp": ts
                    })
                st.dataframe(sub_table_data, use_container_width=True)
                
                exp_col1, exp_col2 = st.columns(2)
                csv_lines = ["Scan ID,Candidate,Username,Track,File,Total,Impact,Presentation,Competencies,Timestamp"]
                for r in sub_table_data:
                    csv_lines.append(f"{r['Scan ID']},\"{r['Candidate']}\",{r['Username']},\"{r['Track']}\",\"{r['File']}\",{r['Total']},{r['Impact (/40)']},{r['Presentation (/30)']},{r['Competencies (/30)']},{r['Timestamp']}")
                exp_col1.download_button(
                    label="📥 Export All Cohort Scores (.csv)",
                    data="\n".join(csv_lines),
                    file_name="vmock_cohort_analytics.csv",
                    mime="text/csv"
                )
                if os.path.exists(DB_PATH):
                    with open(DB_PATH, "rb") as db_file:
                        exp_col2.download_button(
                            label="🗄️ Download SQLite Database (.db for SQLiteStudio)",
                            data=db_file.read(),
                            file_name="vmock_cloud.db",
                            mime="application/octet-stream"
                        )
            else:
                st.info("No resume submissions recorded yet.")
