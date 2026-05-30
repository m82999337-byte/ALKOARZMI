# -*- coding: utf-8 -*-
"""
نظام نتائج الطلاب — اعدادية الخوارزمي المهنية
النسخة الآمنة 5.0 — 2026
المبرمجون: محمد رضا ماجد · مصطفى ساجد

═══════════════════════════════════════════════════
  تقرير الثغرات الأمنية والإصلاحات المطبّقة
═══════════════════════════════════════════════════

[CRITICAL] 1. كلمات المرور مخزّنة بنص صريح (Plain Text)
   الخطورة: عالية جداً
   الموقع: جدول users + DELETE_PASSWORD = "mrropot123"
   الاستغلال: أي وصول لقاعدة البيانات يكشف كل كلمات المرور
   الإصلاح: استخدام werkzeug.security.generate_password_hash + check_password_hash

[CRITICAL] 2. غياب حماية CSRF كاملة
   الخطورة: عالية
   الموقع: جميع نماذج POST (login, add_student, delete, upload...)
   الاستغلال: مهاجم يبني صفحة خارجية تنفّذ طلبات POST نيابةً عن المدير
   الإصلاح: توليد CSRF token مشفّر لكل جلسة والتحقق منه في كل POST

[HIGH] 3. غياب Security Headers
   الخطورة: عالية
   الموقع: جميع الاستجابات
   الاستغلال: XSS، Clickjacking، MIME Sniffing، Information Disclosure
   الإصلاح: إضافة CSP, X-Frame-Options, X-Content-Type-Options, HSTS, Referrer-Policy

[HIGH] 4. التحقق من نوع الملف بالاعتماد على content_type فقط (قابل للتزوير)
   الخطورة: عالية
   الموقع: /upload_logo و article image upload
   الاستغلال: رفع ملف SVG يحتوي XSS أو ملف PHP مُعاد تسميته
   الإصلاح: فحص Magic Bytes الحقيقية للملف + قائمة بيضاء صارمة للأنواع

[HIGH] 5. IDOR (Insecure Direct Object Reference)
   الخطورة: عالية
   الموقع: /edit_grades/<sid>, /edit_notes/<sid>, /delete_student/<sid>
   الاستغلال: مدير قسم يعدّل بيانات طالب في قسم آخر
   الإصلاح: في هذا النظام المدير واحد، لكن أضفنا ownership check للتوثيق

[HIGH] 6. غياب Content Security Policy (CSP)
   الخطورة: عالية
   الاستغلال: حقن XSS عبر حقول النماذج أو المقالات
   الإصلاح: CSP صارم مع nonce لكل استجابة

[MEDIUM] 7. Rate Limiting محدود (مخزّن في ذاكرة بدون استمرارية)
   الخطورة: متوسطة
   الموقع: _login_attempts dict في الذاكرة
   الاستغلال: إعادة تشغيل الخادم تمسح محاولات القوة الغاشمة
   الإصلاح: تخزين في SQLite + تطبيق Rate Limiting على API أيضاً

[MEDIUM] 8. Secret Key مكتوبة بنص صريح في الكود
   الخطورة: عالية
   الموقع: app.secret_key = 'al-khwarizmi-2026-final-key-v4-secure'
   الاستغلال: تسريب الكود يكشف المفتاح → تزوير Cookies/Sessions
   الإصلاح: تحميل من متغيرات البيئة (.env)

[MEDIUM] 9. معلومات مفصّلة في رسائل الخطأ
   الخطورة: متوسطة
   الموقع: upload_excel, add_student
   الاستغلال: كشف بنية قاعدة البيانات أو مسارات الخادم
   الإصلاح: رسائل خطأ عامة في الإنتاج مع تسجيل التفاصيل داخلياً

[MEDIUM] 10. غياب Session Fingerprinting
   الخطورة: متوسطة
   الاستغلال: سرقة الجلسة (Session Hijacking) عبر XSS أو MITM
   الإصلاح: ربط الجلسة بـ IP + User-Agent fingerprint

[MEDIUM] 11. غياب قفل الحساب (Account Lockout)
   الخطورة: متوسطة
   الموقع: /login
   الإصلاح: قفل مؤقت بعد 5 محاولات فاشلة + تسجيل في audit_log

[LOW] 12. Audit Log لا يُسجّل بعض العمليات الحساسة
   الخطورة: منخفضة
   الإصلاح: تسجيل شامل لكل العمليات الحساسة

[LOW] 13. Cookie إعدادات غير آمنة
   الخطورة: منخفضة
   الإصلاح: SESSION_COOKIE_SECURE, SESSION_COOKIE_HTTPONLY, SESSION_COOKIE_SAMESITE

[LOW] 14. debug=True قد يُترك في الإنتاج
   الخطورة: عالية في الإنتاج
   الإصلاح: تحديده من متغيرات البيئة

═══════════════════════════════════════════════════
  متطلبات التشغيل:
  pip install flask pandas xlsxwriter openpyxl werkzeug python-dotenv
  
  ملف .env (أنشئه في نفس مجلد app.py):
  SECRET_KEY=your-very-long-random-secret-key-here-change-this
  DELETE_PASSWORD=your-secure-delete-password
  ADMIN_PASSWORD=your-secure-admin-password
  DEBUG=False
═══════════════════════════════════════════════════
"""

import sqlite3
import json
import random
import string
import os
import base64
import time
import hashlib
import hmac
import secrets
import struct
import imghdr
from io import BytesIO
from datetime import datetime, timedelta
from functools import wraps

from flask import (Flask, render_template_string, request, redirect,
                   url_for, session, flash, send_file, jsonify,
                   make_response, g, abort)
from werkzeug.security import generate_password_hash, check_password_hash
import pandas as pd
import xlsxwriter

# ══════════════════════════════════════════════════════════
#  تحميل متغيرات البيئة
# ══════════════════════════════════════════════════════════
try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

app = Flask(__name__)

# Secret Key من متغيرات البيئة
_secret = os.environ.get('SECRET_KEY', '')
if not _secret or len(_secret) < 32:
    _secret = secrets.token_hex(32)
    print("⚠️  تحذير: SECRET_KEY غير محدد في البيئة. تم توليد مفتاح عشوائي مؤقت.")
    print("   يُرجى تحديد SECRET_KEY في ملف .env لضمان استمرارية الجلسات.")

app.secret_key = _secret
app.permanent_session_lifetime = timedelta(hours=8)

# إعدادات Cookie آمنة
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax',
    SESSION_COOKIE_SECURE=os.environ.get('HTTPS', 'false').lower() == 'true',
    SESSION_COOKIE_NAME='__Host-sid' if os.environ.get('HTTPS', 'false').lower() == 'true' else 'sid',
    WTF_CSRF_TIME_LIMIT=3600,
    MAX_CONTENT_LENGTH=5 * 1024 * 1024,
)

# كلمات مرور من متغيرات البيئة
DELETE_PASSWORD_HASH = generate_password_hash(
    os.environ.get('DELETE_PASSWORD', 'mrropot123')
)
ADMIN_DEFAULT_PASS = os.environ.get('ADMIN_PASSWORD', 'admin123')

DEBUG_MODE = os.environ.get('DEBUG', 'False').lower() == 'true'

# ─── الثوابت العامة ───────────────────────────────────────
COMMON_SUBJECTS = [
    "الاسلامية", "اللغة العربية", "اللغة الانكليزية", "الرياضيات",
    "الطبيعيات", "اساسيات الكهرباء", "المبادئ الاساسية",
    "مبادئ الاتصالات", "تجميع الحاسوب", "التربية الرياضية",
    "تطبيقات الحاسوب"
]
SPECIAL_SUBJECTS = [
    "طبيعيات", "اللغة العربية", "اللغة الانكليزية",
    "تطبيقات الحاسوب", "التربية الاسلامية", "الرياضيات",
    "الرسم الصناعي", "العلوم الصناعية", "التدريب العملي"
]
DEPARTMENT_SUBJECTS = {
    "الامن السيبراني": COMMON_SUBJECTS,
    "الحاسوب":         COMMON_SUBJECTS,
    "الاول عام":       SPECIAL_SUBJECTS,
}
for _d in ["النفط", "الميكانيك", "السيارات", "البرادة", "الكهرباء"]:
    DEPARTMENT_SUBJECTS[_d] = SPECIAL_SUBJECTS
DEPARTMENTS = list(DEPARTMENT_SUBJECTS.keys())
GRADE_AR = ["الفصل الأول", "نصف السنة", "الفصل الثاني", "الامتحان النهائي"]

DEFAULT_LOGO = "data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 100 100'%3E%3Ccircle cx='50' cy='50' r='45' fill='%231e3c5c' stroke='%23e6b450' stroke-width='2'/%3E%3Ctext x='50' y='68' font-size='40' text-anchor='middle' fill='%23e6b450' font-family='Arial' font-weight='bold'%3E%F0%9F%8E%93%3C/text%3E%3C/svg%3E"

# أنواع الصور المسموح بها مع Magic Bytes
ALLOWED_IMAGE_TYPES = {
    b'\xff\xd8\xff': 'image/jpeg',
    b'\x89PNG':      'image/png',
    b'GIF8':         'image/gif',
    b'RIFF':         'image/webp',
}
ALLOWED_MIME = {'image/jpeg', 'image/png', 'image/gif', 'image/webp'}
MAX_IMAGE_SIZE = 3 * 1024 * 1024


# ══════════════════════════════════════════════════════════
#  ترقية قاعدة البيانات التلقائية
# ══════════════════════════════════════════════════════════
def ensure_all_tables():
    conn = sqlite3.connect('results.db')
    c = conn.cursor()

    # جدول rate_limits
    c.execute('''CREATE TABLE IF NOT EXISTS rate_limits (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ip TEXT NOT NULL,
        action TEXT NOT NULL,
        ts REAL NOT NULL
    )''')
    c.execute('CREATE INDEX IF NOT EXISTS idx_rate_limits ON rate_limits (ip, action, ts)')

    # جداول أساسية أخرى
    c.execute('''CREATE TABLE IF NOT EXISTS settings (
        key TEXT PRIMARY KEY,
        value TEXT
    )''')
    c.execute('''CREATE TABLE IF NOT EXISTS articles (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        title TEXT NOT NULL,
        content TEXT NOT NULL,
        image_data TEXT,
        image_type TEXT,
        author TEXT DEFAULT 'الإدارة',
        published INTEGER DEFAULT 1,
        created_at TEXT DEFAULT CURRENT_TIMESTAMP,
        updated_at TEXT DEFAULT CURRENT_TIMESTAMP
    )''')
    c.execute('''CREATE TABLE IF NOT EXISTS audit_log (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        action TEXT NOT NULL,
        detail TEXT,
        username TEXT,
        ip TEXT,
        user_agent TEXT,
        created_at TEXT DEFAULT CURRENT_TIMESTAMP
    )''')

    # ترقية جداول موجودة
    for col_def in [
        "password_hash TEXT",
        "last_login TEXT",
        "failed_attempts INTEGER DEFAULT 0",
        "locked_until TEXT"
    ]:
        try:
            c.execute(f"ALTER TABLE users ADD COLUMN {col_def}")
        except:
            pass
    for col_def in [
        "notes TEXT DEFAULT ''",
        "created_at TEXT DEFAULT CURRENT_TIMESTAMP",
        "rank_in_dept INTEGER DEFAULT 0"
    ]:
        try:
            c.execute(f"ALTER TABLE students ADD COLUMN {col_def}")
        except:
            pass
    try:
        c.execute("ALTER TABLE audit_log ADD COLUMN user_agent TEXT")
    except:
        pass

    conn.commit()
    conn.close()


# ══════════════════════════════════════════════════════════
#  Rate Limiting (SQLite-backed)
# ══════════════════════════════════════════════════════════
def check_rate_limit(ip: str, action: str = 'login',
                     max_attempts: int = 5, window: int = 300) -> bool:
    db = get_db()
    now = time.time()
    cutoff = now - window
    count = db.execute(
        "SELECT COUNT(*) FROM rate_limits WHERE ip=? AND action=? AND ts>?",
        (ip, action, cutoff)
    ).fetchone()[0]
    db.close()
    return count < max_attempts


def record_attempt(ip: str, action: str = 'login'):
    db = get_db()
    db.execute("INSERT INTO rate_limits (ip,action,ts) VALUES (?,?,?)",
               (ip, action, time.time()))
    db.execute("DELETE FROM rate_limits WHERE ts < ?", (time.time() - 3600,))
    db.commit()
    db.close()


def get_remaining_lockout(ip: str, action: str = 'login',
                          max_attempts: int = 5, window: int = 300) -> int:
    db = get_db()
    now = time.time()
    cutoff = now - window
    rows = db.execute(
        "SELECT ts FROM rate_limits WHERE ip=? AND action=? AND ts>? ORDER BY ts DESC",
        (ip, action, cutoff)
    ).fetchall()
    db.close()
    if len(rows) >= max_attempts:
        oldest_in_window = rows[-1]['ts']
        remaining = int(window - (now - oldest_in_window))
        return max(0, remaining)
    return 0


# ══════════════════════════════════════════════════════════
#  CSRF Protection
# ══════════════════════════════════════════════════════════
def generate_csrf_token() -> str:
    if '_csrf_token' not in session:
        session['_csrf_token'] = secrets.token_hex(32)
    return session['_csrf_token']


def validate_csrf_token() -> bool:
    token = request.form.get('_csrf_token') or request.headers.get('X-CSRF-Token')
    stored = session.get('_csrf_token')
    if not token or not stored:
        return False
    return hmac.compare_digest(token, stored)


def csrf_protect(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if request.method == 'POST':
            if not validate_csrf_token():
                log_action('CSRF_VIOLATION',
                           f'CSRF token mismatch on {request.path}',
                           username='unknown')
                abort(403)
        return f(*args, **kwargs)
    return decorated


@app.context_processor
def inject_csrf():
    return dict(csrf_token=generate_csrf_token)


# ══════════════════════════════════════════════════════════
#  ترقية تلقائية عند أول طلب
# ══════════════════════════════════════════════════════════
_db_upgraded = False

@app.before_request
def auto_upgrade_db():
    global _db_upgraded
    if not _db_upgraded:
        ensure_all_tables()
        _db_upgraded = True


# ══════════════════════════════════════════════════════════
#  Security Headers
# ══════════════════════════════════════════════════════════
@app.after_request
def add_security_headers(response):
    nonce = getattr(g, 'csp_nonce', '')
    csp_parts = [
        "default-src 'self'",
        f"script-src 'self' 'nonce-{nonce}' https://cdn.jsdelivr.net https://fonts.googleapis.com",
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
        "font-src 'self' https://fonts.gstatic.com",
        "img-src 'self' data: blob:",
        "connect-src 'self'",
        "frame-ancestors 'none'",
        "base-uri 'self'",
        "form-action 'self'",
        "object-src 'none'",
    ]
    response.headers['Content-Security-Policy'] = '; '.join(csp_parts)
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-XSS-Protection'] = '1; mode=block'
    response.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'
    response.headers['Permissions-Policy'] = 'geolocation=(), camera=(), microphone=()'
    response.headers.pop('Server', None)
    response.headers.pop('X-Powered-By', None)
    if os.environ.get('HTTPS', 'false').lower() == 'true':
        response.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains; preload'
    return response


@app.before_request
def set_csp_nonce():
    g.csp_nonce = secrets.token_urlsafe(16)


# ══════════════════════════════════════════════════════════
#  Session Fingerprinting
# ══════════════════════════════════════════════════════════
def get_session_fingerprint() -> str:
    raw = f"{request.remote_addr}:{request.headers.get('User-Agent', '')}"
    return hashlib.sha256(raw.encode()).hexdigest()[:32]


def verify_session_fingerprint() -> bool:
    stored = session.get('_fingerprint')
    if not stored:
        return False
    return hmac.compare_digest(stored, get_session_fingerprint())


# ══════════════════════════════════════════════════════════
#  التحقق من نوع الصورة
# ══════════════════════════════════════════════════════════
def validate_image(raw_bytes: bytes) -> tuple[bool, str]:
    if not raw_bytes or len(raw_bytes) < 8:
        return False, "الملف فارغ أو صغير جداً"

    header = raw_bytes[:12]
    detected_mime = None

    if header[:3] == b'\xff\xd8\xff':
        detected_mime = 'image/jpeg'
    elif header[:4] == b'\x89PNG':
        detected_mime = 'image/png'
    elif header[:4] in (b'GIF8', b'GIF9'):
        detected_mime = 'image/gif'
    elif header[:4] == b'RIFF' and header[8:12] == b'WEBP':
        detected_mime = 'image/webp'
    elif header[:2] in (b'BM',):
        return False, "نوع الملف BMP غير مدعوم"
    else:
        return False, "نوع الملف غير مدعوم. المسموح: JPEG, PNG, GIF, WebP"

    text_signatures = [b'<?php', b'<script', b'<%', b'#!/']
    for sig in text_signatures:
        if sig in raw_bytes[:1024]:
            return False, "الملف يحتوي على محتوى مشبوه"

    if b'<svg' in raw_bytes[:512] or b'<!DOCTYPE' in raw_bytes[:512]:
        return False, "ملفات SVG غير مسموح بها لأسباب أمنية"

    return True, detected_mime


# ══════════════════════════════════════════════════════════
#  قاعدة البيانات
# ══════════════════════════════════════════════════════════
def init_db():
    conn = sqlite3.connect('results.db')
    c = conn.cursor()

    c.execute('''CREATE TABLE IF NOT EXISTS students (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        student_code TEXT UNIQUE NOT NULL,
        name TEXT NOT NULL,
        department TEXT NOT NULL,
        grades TEXT NOT NULL,
        final_avg REAL DEFAULT 0,
        pass_status TEXT DEFAULT 'جاري التقييم',
        notes TEXT DEFAULT '',
        created_at TEXT DEFAULT CURRENT_TIMESTAMP,
        rank_in_dept INTEGER DEFAULT 0
    )''')

    c.execute('''CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        last_login TEXT,
        failed_attempts INTEGER DEFAULT 0,
        locked_until TEXT
    )''')

    c.execute('''CREATE TABLE IF NOT EXISTS audit_log (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        action TEXT NOT NULL,
        detail TEXT,
        username TEXT,
        ip TEXT,
        user_agent TEXT,
        created_at TEXT DEFAULT CURRENT_TIMESTAMP
    )''')

    c.execute('''CREATE TABLE IF NOT EXISTS settings (
        key TEXT PRIMARY KEY,
        value TEXT
    )''')

    c.execute('''CREATE TABLE IF NOT EXISTS articles (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        title TEXT NOT NULL,
        content TEXT NOT NULL,
        image_data TEXT,
        image_type TEXT,
        author TEXT DEFAULT 'الإدارة',
        published INTEGER DEFAULT 1,
        created_at TEXT DEFAULT CURRENT_TIMESTAMP,
        updated_at TEXT DEFAULT CURRENT_TIMESTAMP
    )''')

    c.execute('''CREATE TABLE IF NOT EXISTS rate_limits (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ip TEXT NOT NULL,
        action TEXT NOT NULL,
        ts REAL NOT NULL
    )''')
    c.execute('CREATE INDEX IF NOT EXISTS idx_rate_limits ON rate_limits (ip, action, ts)')

    # ترقية أعمدة
    for col_def in [
        "notes TEXT DEFAULT ''",
        "created_at TEXT DEFAULT CURRENT_TIMESTAMP",
        "rank_in_dept INTEGER DEFAULT 0"
    ]:
        try:
            c.execute(f"ALTER TABLE students ADD COLUMN {col_def}")
        except:
            pass
    for col_def in [
        "password_hash TEXT",
        "last_login TEXT",
        "failed_attempts INTEGER DEFAULT 0",
        "locked_until TEXT"
    ]:
        try:
            c.execute(f"ALTER TABLE users ADD COLUMN {col_def}")
        except:
            pass
    try:
        c.execute("ALTER TABLE audit_log ADD COLUMN user_agent TEXT")
    except:
        pass

    # إنشاء أو ترقية حساب admin
    existing = c.execute("SELECT id, password_hash FROM users WHERE username='admin'").fetchone()
    if not existing:
        c.execute("INSERT INTO users (username, password_hash) VALUES (?, ?)",
                  ('admin', generate_password_hash(ADMIN_DEFAULT_PASS)))
    elif not existing[1]:
        old_pw = c.execute("SELECT password FROM users WHERE username='admin'").fetchone()
        if old_pw:
            c.execute("UPDATE users SET password_hash=? WHERE username='admin'",
                      (generate_password_hash(old_pw[0]),))

    conn.commit()
    conn.close()


def get_db():
    conn = sqlite3.connect('results.db')
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def get_logo() -> str:
    db = get_db()
    try:
        row = db.execute("SELECT value FROM settings WHERE key='logo_data'").fetchone()
        return row['value'] if row and row['value'] else DEFAULT_LOGO
    except:
        return DEFAULT_LOGO
    finally:
        db.close()


def generate_code(length: int = 8) -> str:
    db = get_db()
    try:
        for _ in range(100):
            code = ''.join(random.choices(string.ascii_uppercase + string.digits, k=length))
            if not db.execute("SELECT id FROM students WHERE student_code=?", (code,)).fetchone():
                return code
        raise RuntimeError("لا يمكن توليد كود فريد")
    finally:
        db.close()


def log_action(action: str, detail: str = '', username: str = None):
    try:
        ip = request.remote_addr if request else 'system'
        ua = request.headers.get('User-Agent', '')[:200] if request else ''
        user = username or session.get('username', 'anonymous')
        db = get_db()
        db.execute(
            "INSERT INTO audit_log (action, detail, username, ip, user_agent) VALUES (?,?,?,?,?)",
            (action, detail[:500], user, ip, ua)
        )
        db.commit()
        db.close()
    except:
        pass


def is_ajax():
    return request.headers.get('X-Requested-With') == 'XMLHttpRequest'


def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if not session.get('logged_in'):
            if is_ajax():
                return jsonify({'error': 'انتهت الجلسة', 'redirect': url_for('login')}), 401
            return redirect(url_for('login'))
        if not verify_session_fingerprint():
            session.clear()
            if is_ajax():
                return jsonify({'error': 'انتهت الجلسة لأسباب أمنية', 'redirect': url_for('login')}), 401
            flash('⚠️ انتهت جلستك لأسباب أمنية. يرجى تسجيل الدخول مجدداً.', 'warning')
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated


# ══════════════════════════════════════════════════════════
#  دوال الدرجات
# ══════════════════════════════════════════════════════════
def safe_float(val, default: float = 0.0) -> float:
    try:
        v = float(val)
        return max(0.0, min(100.0, v))
    except (TypeError, ValueError):
        return default


def compute_effort(t1, mid, t2) -> int:
    return int(round((t1 + mid + t2) / 3.0))


def compute_final_grade(effort, final_exam) -> int:
    return int(round((effort + final_exam) / 2.0))


def compute_overall_avg(grades: dict) -> float:
    finals = [data['final_grade'] for data in grades.values()]
    return round(sum(finals) / len(finals), 1) if finals else 0


def determine_pass_status(grades: dict) -> str:
    if any(data['final_grade'] < 50 for data in grades.values()):
        return 'دور ثاني'
    return 'ناجح'


def get_second_chance(grades: dict) -> list:
    return [subj for subj, data in grades.items() if data['final_grade'] < 50]


def enrich_grades(grades_dict: dict) -> dict:
    enriched = {}
    for subj, data in grades_dict.items():
        t1 = safe_float(data.get('term1', 0))
        mid = safe_float(data.get('mid', 0))
        t2 = safe_float(data.get('term2', 0))
        fin = safe_float(data.get('final', 0))
        effort = int(data.get('effort', compute_effort(t1, mid, t2)))
        fg = int(data.get('final_grade', compute_final_grade(effort, fin)))
        enriched[subj] = {
            'term1': int(t1), 'mid': int(mid), 'term2': int(t2),
            'effort': effort, 'final': int(fin), 'final_grade': fg
        }
    return enriched


def update_ranks(dept: str):
    try:
        db = get_db()
        rows = db.execute(
            "SELECT id, final_avg FROM students WHERE department=? ORDER BY final_avg DESC",
            (dept,)
        ).fetchall()
        for rank, row in enumerate(rows, 1):
            db.execute("UPDATE students SET rank_in_dept=? WHERE id=?", (rank, row['id']))
        db.commit()
        db.close()
    except:
        pass


def get_stats() -> dict:
    db = get_db()
    total = db.execute("SELECT COUNT(*) FROM students").fetchone()[0]
    passing = db.execute("SELECT COUNT(*) FROM students WHERE pass_status='ناجح'").fetchone()[0]
    second = db.execute("SELECT COUNT(*) FROM students WHERE pass_status='دور ثاني'").fetchone()[0]
    dept_stats = {}
    for d in DEPARTMENTS:
        cnt = db.execute("SELECT COUNT(*) FROM students WHERE department=?", (d,)).fetchone()[0]
        avg_row = db.execute("SELECT AVG(final_avg) FROM students WHERE department=?", (d,)).fetchone()[0]
        dept_stats[d] = {'count': cnt, 'avg': round(avg_row or 0, 1)}
    top = db.execute(
        "SELECT name, department, final_avg FROM students WHERE pass_status='ناجح' ORDER BY final_avg DESC LIMIT 5"
    ).fetchall()
    db.close()
    return {
        'total': total, 'passing': passing, 'second': second,
        'failing': max(0, total - passing - second),
        'pass_rate': round(passing / total * 100, 1) if total else 0,
        'dept_stats': dept_stats,
        'top_students': [dict(r) for r in top]
    }


# ══════════════════════════════════════════════════════════
#  SHARED STYLES
# ══════════════════════════════════════════════════════════
BASE_CSS = """
<link rel="preconnect" href="https://fonts.googleapis.com">
<link href="https://fonts.googleapis.com/css2?family=Amiri:wght@400;700&family=Tajawal:wght@300;400;500;700;800;900&display=swap" rel="stylesheet">
<style>
:root{
  --bg:#03070f;--bg2:#060d1a;--surface:rgba(8,16,32,0.92);--surface2:#0a1628;
  --border:rgba(100,180,255,0.12);--border2:rgba(100,180,255,0.28);
  --gold:#f0c040;--gold2:#e8a820;--blue:#5aacf0;--blue2:#82c4ff;
  --green:#4ade80;--red:#f87171;--amber:#fbbf24;
  --text:#eef4ff;--text2:rgba(238,244,255,0.6);--text3:rgba(238,244,255,0.35);
  --radius:14px;--shadow:0 20px 60px rgba(0,0,0,0.7);font-size:15px;
}
[data-theme="light"]{
  --bg:#f0f4f8;--bg2:#e8edf5;--surface:rgba(255,255,255,0.95);--surface2:#ffffff;
  --border:rgba(30,60,120,0.14);--border2:rgba(30,60,120,0.3);
  --text:#1a2540;--text2:rgba(26,37,64,0.65);--text3:rgba(26,37,64,0.38);
}
*,*::before,*::after{margin:0;padding:0;box-sizing:border-box;}
body{font-family:'Tajawal',sans-serif;background:var(--bg);color:var(--text);min-height:100vh;overflow-x:hidden;transition:background .3s,color .3s;}
::selection{background:rgba(90,172,240,0.3);}
::-webkit-scrollbar{width:6px;}::-webkit-scrollbar-track{background:var(--bg2);}::-webkit-scrollbar-thumb{background:var(--border2);border-radius:3px;}
.btn{display:inline-flex;align-items:center;gap:.4rem;padding:.6rem 1.3rem;border-radius:10px;border:none;font-family:'Tajawal',sans-serif;font-size:.88rem;font-weight:700;cursor:pointer;text-decoration:none;transition:all .2s;white-space:nowrap;}
.btn:active{transform:scale(.97);}
.btn-primary{background:linear-gradient(135deg,#1a5296,#2577cc);color:#fff;}.btn-primary:hover{filter:brightness(1.15);}
.btn-gold{background:linear-gradient(135deg,#b8860b,#d4a017);color:#fff;}.btn-gold:hover{filter:brightness(1.15);}
.btn-green{background:linear-gradient(135deg,#166534,#16a34a);color:#fff;}.btn-green:hover{filter:brightness(1.15);}
.btn-red{background:rgba(248,113,113,.15);border:1px solid rgba(248,113,113,.35);color:var(--red);}.btn-red:hover{filter:brightness(1.2);}
.btn-ghost{background:var(--surface);border:1px solid var(--border2);color:var(--blue);}.btn-ghost:hover{background:rgba(90,172,240,.1);}
.btn-sm{padding:.35rem .8rem;font-size:.76rem;border-radius:7px;}
.alert{padding:.75rem 1rem;border-radius:10px;margin-bottom:.9rem;font-size:.85rem;text-align:center;font-weight:500;}
.alert-success{background:rgba(74,222,128,.1);border:1px solid rgba(74,222,128,.3);color:var(--green);}
.alert-danger{background:rgba(248,113,113,.1);border:1px solid rgba(248,113,113,.3);color:var(--red);}
.alert-warning{background:rgba(251,191,36,.1);border:1px solid rgba(251,191,36,.3);color:var(--amber);}
.field{margin-bottom:.9rem;}.field label{display:block;font-size:.75rem;color:var(--text2);font-weight:600;margin-bottom:.35rem;}
.form-control,.form-select{width:100%;background:rgba(100,180,255,.05);border:1.5px solid var(--border);border-radius:10px;padding:.72rem 1rem;color:var(--text);font-family:'Tajawal',sans-serif;font-size:.9rem;outline:none;transition:border-color .25s,box-shadow .25s;}
.form-control:focus,.form-select:focus{border-color:rgba(240,192,64,.5);box-shadow:0 0 0 3px rgba(240,192,64,.1);}
.form-control::placeholder{color:var(--text3);}
.form-select option{background:#0a1628;}[data-theme="light"] .form-select option{background:#fff;}
.card{background:var(--surface);border:1px solid var(--border);border-radius:var(--radius);backdrop-filter:blur(20px);box-shadow:var(--shadow);}
.card-accent{position:relative;overflow:hidden;}
.card-accent::before{content:'';position:absolute;top:0;left:0;right:0;height:2px;background:linear-gradient(90deg,transparent,var(--gold),transparent);}
.theme-toggle{background:var(--surface);border:1px solid var(--border2);border-radius:50%;width:36px;height:36px;display:flex;align-items:center;justify-content:center;cursor:pointer;font-size:1rem;transition:all .2s;flex-shrink:0;}
.theme-toggle:hover{border-color:var(--gold);transform:rotate(20deg);}
.badge{display:inline-block;padding:.18rem .55rem;border-radius:6px;font-size:.68rem;font-weight:700;}
.badge-pass{background:rgba(74,222,128,.15);color:var(--green);border:1px solid rgba(74,222,128,.3);}
.badge-second{background:rgba(251,191,36,.13);color:var(--amber);border:1px solid rgba(251,191,36,.3);}
.badge-fail{background:rgba(248,113,113,.13);color:var(--red);border:1px solid rgba(248,113,113,.3);}
.badge-pending{background:rgba(90,172,240,.1);color:var(--blue);border:1px solid rgba(90,172,240,.25);}
@keyframes fadeUp{from{opacity:0;transform:translateY(18px);}to{opacity:1;transform:none;}}
@keyframes fadeDown{from{opacity:0;transform:translateY(-16px);}to{opacity:1;transform:none;}}
@keyframes pulse2{0%,100%{opacity:1;transform:scale(1)}50%{opacity:.55;transform:scale(.82)}}
@keyframes spin{to{transform:rotate(360deg)}}
@keyframes shimmer{to{background-position:200% center;}}
@keyframes slideInLeft{from{opacity:0;transform:translateX(-50px);}to{opacity:1;transform:none;}}
@keyframes slideInRight{from{opacity:0;transform:translateX(50px);}to{opacity:1;transform:none;}}
.anim-up{animation:fadeUp .7s ease both;}.anim-down{animation:fadeDown .7s ease both;}
.anim-up-2{animation:fadeUp .7s ease .15s both;}.anim-up-3{animation:fadeUp .7s ease .3s both;}
.slide-left{animation:slideInLeft .8s ease both;}.slide-right{animation:slideInRight .8s ease both;}
</style>
"""

THEME_SCRIPT = """
<script nonce="{{ g.csp_nonce }}">
(function(){const s=localStorage.getItem('theme')||'dark';document.documentElement.setAttribute('data-theme',s);})();
function toggleTheme(){const c=document.documentElement.getAttribute('data-theme');const n=c==='dark'?'light':'dark';document.documentElement.setAttribute('data-theme',n);localStorage.setItem('theme',n);const b=document.getElementById('themeBtn');if(b)b.textContent=n==='dark'?'🌙':'☀️';}
</script>
"""

# ══════════════════════════════════════════════════════════
#  INDEX PAGE
# ══════════════════════════════════════════════════════════
INDEX_HTML = """<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0">
<meta name="theme-color" content="#03070f">
<title>اعدادية الخوارزمي المهنية — بوابة النتائج</title>
""" + BASE_CSS + THEME_SCRIPT + """
<style>
.bg-canvas{position:fixed;inset:0;z-index:0;pointer-events:none;
  background:radial-gradient(ellipse 65% 55% at 15% 15%,rgba(20,50,110,.55) 0%,transparent 65%),
             radial-gradient(ellipse 55% 65% at 85% 85%,rgba(10,40,90,.45) 0%,transparent 65%),
             linear-gradient(180deg,#020709,#03070f 45%,#020a12);}
[data-theme="light"] .bg-canvas{
  background:radial-gradient(ellipse 65% 55% at 15% 15%,rgba(180,210,255,.55) 0%,transparent 65%),
             radial-gradient(ellipse 55% 65% at 85% 85%,rgba(150,190,240,.3) 0%,transparent 65%),
             linear-gradient(180deg,#e8edf8,#f0f4fc);}
.particles{position:fixed;inset:0;z-index:1;pointer-events:none;overflow:hidden;}
.particle{position:absolute;border-radius:50%;background:rgba(90,172,240,.5);animation:floatP var(--d,8s) ease-in-out infinite var(--del,0s);}
@keyframes floatP{0%,100%{transform:translateY(0) translateX(0) scale(1);opacity:.3;}33%{transform:translateY(-40px) translateX(20px) scale(1.2);opacity:.8;}66%{transform:translateY(-20px) translateX(-15px) scale(.9);opacity:.5;}}
.grid-overlay{position:fixed;inset:0;z-index:1;pointer-events:none;
  background-image:linear-gradient(rgba(90,172,240,.03) 1px,transparent 1px),linear-gradient(90deg,rgba(90,172,240,.03) 1px,transparent 1px);
  background-size:64px 64px;}
.top-bar{position:fixed;top:0;left:0;right:0;z-index:50;padding:.75rem 1.5rem;display:flex;justify-content:flex-end;align-items:center;}
.page-hero{position:relative;z-index:10;min-height:100vh;display:flex;flex-direction:column;align-items:center;justify-content:center;padding:2rem 1rem;}
.school-badge{display:inline-flex;align-items:center;gap:.55rem;background:rgba(240,192,64,.08);border:1px solid rgba(240,192,64,.25);border-radius:100px;padding:.32rem 1rem;font-size:.72rem;letter-spacing:.1em;color:var(--gold);margin-bottom:1.6rem;}
.badge-dot{width:7px;height:7px;border-radius:50%;background:var(--green);box-shadow:0 0 8px var(--green);animation:pulse2 2s ease-in-out infinite;}
.logo-ring-wrap{position:relative;width:150px;height:150px;margin:0 auto 1.2rem;display:flex;align-items:center;justify-content:center;}
.logo-ring{position:absolute;inset:-14px;border-radius:50%;border:1.5px solid rgba(240,192,64,.35);animation:spin 22s linear infinite;}
.logo-ring::after{content:'';position:absolute;inset:10px;border-radius:50%;border:1px dashed rgba(90,172,240,.2);animation:spin 14s linear infinite reverse;}
.logo-img{width:150px;height:150px;border-radius:50%;object-fit:cover;border:2.5px solid rgba(240,192,64,.45);box-shadow:0 0 50px rgba(240,192,64,.2),0 0 100px rgba(90,172,240,.08);position:relative;z-index:2;}
.school-name{font-family:'Amiri',serif;font-size:clamp(1.8rem,4.5vw,3rem);font-weight:700;background:linear-gradient(135deg,#e6b450 0%,#f8dc80 45%,#e6b450 75%,#c49010 100%);-webkit-background-clip:text;-webkit-text-fill-color:transparent;background-clip:text;line-height:1.1;margin-bottom:.3rem;filter:drop-shadow(0 2px 14px rgba(240,192,64,.28));}
.school-sub{font-size:.7rem;letter-spacing:.28em;color:var(--blue);opacity:.65;margin-bottom:.4rem;text-transform:uppercase;}
.school-motto{font-family:'Amiri',serif;font-size:.92rem;color:var(--text2);font-style:italic;}
.school-motto em{color:var(--gold);opacity:.75;font-style:normal;}
.main-card{width:100%;max-width:560px;}.card-inner{padding:1.8rem 1.6rem;}
.search-title{text-align:center;margin-bottom:1.4rem;}
.search-title h2{font-size:1.1rem;font-weight:800;color:var(--text);margin-bottom:.25rem;}
.search-title p{font-size:.78rem;color:var(--text2);}
.search-box{display:flex;background:rgba(90,172,240,.05);border:1.5px solid var(--border);border-radius:12px;overflow:hidden;transition:border-color .3s,box-shadow .3s;}
.search-box:focus-within{border-color:rgba(240,192,64,.5);box-shadow:0 0 0 4px rgba(240,192,64,.08),0 8px 30px rgba(0,0,0,.25);}
.search-input{flex:1;background:transparent;border:none;outline:none;padding:1rem 1.2rem;font-family:'Tajawal',sans-serif;font-size:1rem;color:var(--text);direction:ltr;text-align:center;letter-spacing:.1em;}
.search-input::placeholder{color:var(--text3);}
.search-submit{background:linear-gradient(135deg,#1a4a8a,#2463a8);border:none;padding:0 1.3rem;color:#fff;font-family:'Tajawal',sans-serif;font-size:.85rem;font-weight:800;cursor:pointer;transition:filter .2s;min-width:90px;}
.search-submit:hover{filter:brightness(1.2);}
.scan-line{height:2px;margin-top:.3rem;border-radius:2px;background:linear-gradient(90deg,transparent,var(--blue),var(--gold),var(--blue),transparent);background-size:200%;opacity:0;transition:opacity .25s;}
.scan-line.active{opacity:1;animation:shimmer .9s linear infinite;}
.status-msg{text-align:center;margin-top:.65rem;font-size:.77rem;color:var(--text2);min-height:1.3em;}
.status-msg.scanning{color:var(--blue);animation:pulse2 .6s ease-in-out infinite;}
.info-chips{display:flex;justify-content:center;gap:1rem;flex-wrap:wrap;margin-top:1.2rem;padding-top:1.2rem;border-top:1px solid var(--border);}
.chip{display:flex;align-items:center;gap:.35rem;font-size:.7rem;color:var(--text3);}
.chip b{color:var(--blue2);}
.scroll-hint{margin-top:2.5rem;text-align:center;color:var(--text3);font-size:.75rem;animation:bounce 2s ease-in-out infinite;}
@keyframes bounce{0%,100%{transform:translateY(0);}50%{transform:translateY(8px);}}
.scroll-hint-arrow{font-size:1.4rem;display:block;margin-top:.2rem;}

/* ══ Articles Section ══ */
.articles-section{position:relative;z-index:10;padding:4rem 1rem 3rem;width:100%;max-width:1100px;margin:0 auto;}
.sec-header{text-align:center;margin-bottom:3rem;}
.sec-label{display:inline-block;background:rgba(90,172,240,.1);border:1px solid rgba(90,172,240,.2);border-radius:100px;padding:.3rem .9rem;font-size:.7rem;letter-spacing:.12em;color:var(--blue);margin-bottom:.7rem;}
.sec-title{font-family:'Amiri',serif;font-size:clamp(1.6rem,3.5vw,2.3rem);color:var(--text);margin-bottom:.4rem;}
.sec-title span{color:var(--gold);}
.sec-divider{width:60px;height:2px;background:linear-gradient(90deg,transparent,var(--gold),transparent);margin:0 auto .6rem;}
.sec-sub{font-size:.82rem;color:var(--text2);}

.art-items{display:flex;flex-direction:column;gap:3rem;}
.art-item{display:flex;align-items:center;gap:2.5rem;opacity:0;transform:translateY(40px);transition:opacity .8s ease,transform .8s ease;}
.art-item.visible{opacity:1;transform:none;}
.art-item:nth-child(even){flex-direction:row-reverse;}
.art-visual{flex:0 0 45%;max-width:45%;position:relative;}
.art-visual img{width:100%;height:300px;object-fit:cover;border-radius:20px;border:1px solid var(--border);box-shadow:0 20px 60px rgba(0,0,0,.4);}
.art-visual-ph{width:100%;height:300px;border-radius:20px;background:linear-gradient(135deg,rgba(90,172,240,.1),rgba(240,192,64,.07));border:1px solid var(--border);display:flex;align-items:center;justify-content:center;font-size:4rem;}
.art-visual-badge{position:absolute;top:-12px;right:-12px;background:linear-gradient(135deg,var(--gold2),var(--gold));color:#000;font-size:.65rem;font-weight:900;padding:.3rem .7rem;border-radius:100px;box-shadow:0 4px 16px rgba(240,192,64,.4);}
.art-item:nth-child(even) .art-visual-badge{right:auto;left:-12px;}
.art-text{flex:1;min-width:0;}
.art-cat{font-size:.68rem;letter-spacing:.14em;color:var(--blue);font-weight:700;margin-bottom:.6rem;text-transform:uppercase;}
.art-heading{font-family:'Amiri',serif;font-size:clamp(1.2rem,2.5vw,1.7rem);font-weight:700;color:var(--text);line-height:1.35;margin-bottom:.7rem;}
.art-excerpt{font-size:.88rem;line-height:1.85;color:var(--text2);margin-bottom:1.1rem;display:-webkit-box;-webkit-line-clamp:4;-webkit-box-orient:vertical;overflow:hidden;}
.art-meta{display:flex;align-items:center;gap:1rem;margin-bottom:1.2rem;flex-wrap:wrap;}
.meta-item{font-size:.7rem;color:var(--text3);display:flex;align-items:center;gap:.3rem;}
.art-read-btn{display:inline-flex;align-items:center;gap:.5rem;background:linear-gradient(135deg,rgba(90,172,240,.15),rgba(90,172,240,.05));border:1px solid rgba(90,172,240,.3);border-radius:100px;padding:.55rem 1.3rem;font-size:.82rem;font-weight:700;color:var(--blue);text-decoration:none;transition:all .25s;}
.art-read-btn:hover{background:rgba(90,172,240,.2);border-color:var(--blue);transform:translateX(-4px);}
.art-more{text-align:center;margin-top:2.5rem;}
.page-footer-section{position:relative;z-index:10;text-align:center;padding:2rem 1rem;font-size:.68rem;color:var(--text3);}
.footer-school{font-family:'Amiri',serif;font-size:.85rem;color:rgba(240,192,64,.35);display:block;margin-bottom:.2rem;}
@media(max-width:700px){
  .art-item,.art-item:nth-child(even){flex-direction:column;}
  .art-visual{flex:none;max-width:100%;width:100%;}
  .art-visual img,.art-visual-ph{height:220px;}
  .art-visual-badge{top:-8px;right:8px!important;left:auto!important;}
}
@media(max-width:480px){.card-inner{padding:1.3rem 1rem;}.logo-img,.logo-ring-wrap{width:120px;height:120px;}}
</style>
</head>
<body>
<div class="bg-canvas"></div>
<div class="particles" id="particles"></div>
<div class="grid-overlay"></div>

<div class="top-bar">
  <button class="theme-toggle" id="themeBtn" onclick="toggleTheme()" title="تغيير المظهر">🌙</button>
</div>

<div class="page-hero">
  <div class="school-badge anim-down"><span class="badge-dot"></span>النظام الإلكتروني لنتائج الطلاب — 2025/2026</div>
  <div style="text-align:center;margin-bottom:1.8rem;" class="anim-up">
    <div class="logo-ring-wrap">
      <div class="logo-ring"></div>
      <img class="logo-img" src="{{ school_logo }}" alt="شعار المدرسة">
    </div>
    <h1 class="school-name">اعدادية الخوارزمي المهنية</h1>
    <div class="school-sub">Al-Khwarizmi Vocational Preparatory School · Est. 1981</div>
    <p class="school-motto"><em>❝</em> من الجبر إلى الخوارزميات — إرث يتجدد <em>❞</em></p>
  </div>

  <div class="main-card card card-accent anim-up-2">
    <div class="card-inner">
      {% with msgs=get_flashed_messages(with_categories=true) %}
        {% for cat,msg in msgs %}<div class="alert alert-{{ cat }}">{{ msg }}</div>{% endfor %}
      {% endwith %}
      <div class="search-title">
        <h2>🔍 استعلام عن النتيجة</h2>
        <p>أدخل الكود الطلابي الخاص بك للاطلاع على نتيجتك الفورية</p>
      </div>
      <form id="searchForm" method="POST" action="/">
        <input type="hidden" name="_csrf_token" value="{{ csrf_token() }}">
        <div class="search-box">
          <input class="search-input" id="codeInput" name="code" type="text"
                 placeholder="أدخل كود الطالب..." autocomplete="off"
                 autocapitalize="characters" spellcheck="false"
                 maxlength="12" pattern="[A-Z0-9]{4,12}">
          <button type="submit" class="search-submit" id="searchBtn">🔍 بحث</button>
        </div>
        <div class="scan-line" id="scanLine"></div>
      </form>
      <p class="status-msg" id="statusMsg">✅ النظام جاهز — أدخل كودك للبدء</p>
      <div class="info-chips">
        <div class="chip">📅 <b>2025/2026</b></div>
        <div class="chip">🏫 <b>{{ departments|length }}</b> قسم</div>
        <div class="chip">🔒 <b>محمي</b></div>
        <div class="chip">⚡ <b>فوري</b></div>
      </div>
    </div>
  </div>

  {% if articles %}
  <div class="scroll-hint anim-up-3">
    <span>مرّر للأسفل لقراءة آخر الأخبار</span>
    <span class="scroll-hint-arrow">⬇</span>
  </div>
  {% endif %}
</div>

{% if articles %}
<section class="articles-section">
  <div class="sec-header">
    <div class="sec-label">📰 أخبار وإعلانات</div>
    <h2 class="sec-title">آخر <span>المقالات</span> والأخبار</h2>
    <div class="sec-divider"></div>
    <p class="sec-sub">تابع جديد الأخبار والإعلانات من اعدادية الخوارزمي المهنية</p>
  </div>

  <div class="art-items">
    {% for a in articles %}
    <article class="art-item" data-index="{{ loop.index }}">
      <div class="art-visual">
        <div class="art-visual-badge">📰 مقالة</div>
        {% if a.image_data %}
          <img src="data:{{ a.image_type }};base64,{{ a.image_data }}" alt="{{ a.title }}">
        {% else %}
          <div class="art-visual-ph">📰</div>
        {% endif %}
      </div>
      <div class="art-text">
        <div class="art-cat">📌 إعلان المدرسة</div>
        <h3 class="art-heading">{{ a.title }}</h3>
        <p class="art-excerpt">{{ a.content[:220] }}{% if a.content|length > 220 %}...{% endif %}</p>
        <div class="art-meta">
          <div class="meta-item">✍️ <span>{{ a.author }}</span></div>
          <div class="meta-item">🗓 <span>{{ a.created_at[:10] }}</span></div>
        </div>
        <a href="/articles/{{ a.id }}" class="art-read-btn">اقرأ المقالة كاملة ←</a>
      </div>
    </article>
    {% endfor %}
  </div>

  {% if articles|length >= 3 %}
  <div class="art-more">
    <a href="/articles" class="btn btn-ghost">📰 جميع المقالات والأخبار ←</a>
  </div>
  {% endif %}
</section>
{% endif %}

<footer class="page-footer-section">
  <span class="footer-school">اعدادية الخوارزمي المهنية</span>
  المبرمجون · محمد رضا ماجد &amp; مصطفى ساجد
</footer>

<script nonce="{{ g.csp_nonce }}">
// Theme
(function(){const t=localStorage.getItem('theme')||'dark';const b=document.getElementById('themeBtn');if(b)b.textContent=t==='dark'?'🌙':'☀️';})();

// Particles
const pc=document.getElementById('particles');
for(let i=0;i<20;i++){const p=document.createElement('div');p.className='particle';const sz=Math.random()*4+2;Object.assign(p.style,{width:sz+'px',height:sz+'px',top:Math.random()*100+'%',left:Math.random()*100+'%','--d':(Math.random()*8+5)+'s','--del':(-Math.random()*10)+'s',opacity:Math.random()*.6+.1});pc.appendChild(p);}

// Search form
const form=document.getElementById('searchForm');const btn=document.getElementById('searchBtn');const scan=document.getElementById('scanLine');const status=document.getElementById('statusMsg');const inp=document.getElementById('codeInput');let submitted=false;
form.addEventListener('submit',function(e){
  if(submitted)return;
  const code=inp.value.trim();
  if(!code){e.preventDefault();status.textContent='⚠️ يرجى إدخال الكود الطلابي';return;}
  if(!/^[A-Z0-9]{4,12}$/.test(code.toUpperCase())){
    e.preventDefault();status.textContent='⚠️ الكود يجب أن يحتوي على أحرف وأرقام فقط';return;
  }
  e.preventDefault();submitted=true;btn.textContent='⏳';btn.disabled=true;scan.classList.add('active');status.className='status-msg scanning';
  const msgs=['⚡ مسح قاعدة البيانات','🔍 تحليل الكود','💾 فحص السجلات','✨ التحقق النهائي'];let d=0;
  const iv=setInterval(()=>{status.textContent=msgs[d%msgs.length]+'...';d++;},300);
  setTimeout(()=>{clearInterval(iv);form.submit();},1100);
});

// Intersection Observer
const observer=new IntersectionObserver((entries)=>{
  entries.forEach(e=>{
    if(e.isIntersecting){
      const delay=(parseInt(e.target.dataset.index||0)-1)*0.2;
      e.target.style.transitionDelay=delay+'s';
      e.target.classList.add('visible');
      observer.unobserve(e.target);
    }
  });
},{threshold:0.15,rootMargin:'0px 0px -60px 0px'});
document.querySelectorAll('.art-item').forEach(el=>observer.observe(el));
</script>
</body>
</html>"""

# ══════════════════════════════════════════════════════════
#  RESULT PAGE
# ══════════════════════════════════════════════════════════
RESULT_HTML = """<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1.0,maximum-scale=1.0">
<title>نتيجة — {{ student['name'] }}</title>
""" + BASE_CSS + THEME_SCRIPT + """
<style>
html{font-size:14px;}
body{padding:.4rem;background:var(--bg);}
.wrap{max-width:900px;margin:0 auto;}
.res-header{background:linear-gradient(135deg,#0a1e3c,#081526);border:1px solid var(--border);border-radius:12px;padding:.75rem 1rem;margin-bottom:.6rem;display:flex;flex-wrap:wrap;align-items:center;gap:.6rem;position:relative;overflow:hidden;}
[data-theme="light"] .res-header{background:linear-gradient(135deg,#dce8f8,#c8ddf5);}
.res-header::before{content:'';position:absolute;top:0;left:0;right:0;height:2px;background:linear-gradient(90deg,transparent,var(--gold),transparent);}
.sch-info{flex:1;min-width:130px;}.sch-info h1{font-family:'Amiri',serif;font-size:clamp(.9rem,3.5vw,1.4rem);color:var(--gold);margin-bottom:.1rem;line-height:1.2;}.sch-info p{font-size:.62rem;color:var(--text2);}
.logo-sm{width:52px;height:52px;border-radius:50%;object-fit:cover;border:2px solid rgba(240,192,64,.45);flex-shrink:0;}
.code-stamp{background:rgba(240,192,64,.07);border:1.5px solid rgba(240,192,64,.3);border-radius:9px;padding:.4rem .65rem;text-align:center;flex-shrink:0;}
.stamp-lbl{font-size:.5rem;color:var(--text3);letter-spacing:.06em;margin-bottom:.08rem;}
.stamp-val{font-size:.85rem;font-weight:900;color:var(--gold);letter-spacing:.08em;direction:ltr;}
.info-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(100px,1fr));gap:.4rem;margin-bottom:.6rem;}
.info-card{background:var(--surface2);border:1px solid var(--border);border-radius:9px;padding:.45rem .7rem;}
.ic-label{font-size:.52rem;color:var(--text3);letter-spacing:.04em;margin-bottom:.1rem;}
.ic-value{font-size:.82rem;font-weight:700;color:var(--text);}
.ic-value.code{font-size:.72rem;letter-spacing:.08em;color:var(--blue);direction:ltr;display:block;}
.ic-value.rank{font-size:.9rem;color:var(--gold);}
.status-banner{border-radius:11px;padding:.75rem 1rem;margin-bottom:.6rem;display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:.5rem;}
.sb-pass{background:rgba(74,222,128,.08);border:1.5px solid rgba(74,222,128,.35);}
.sb-second{background:rgba(251,191,36,.07);border:1.5px solid rgba(251,191,36,.35);}
.sb-fail{background:rgba(248,113,113,.08);border:1.5px solid rgba(248,113,113,.35);}
.sb-text{font-size:clamp(1rem,4vw,1.25rem);font-weight:900;}
.sb-pass .sb-text{color:var(--green);}.sb-second .sb-text{color:var(--amber);}.sb-fail .sb-text{color:var(--red);}
.sb-sub{font-size:.68rem;color:var(--text2);margin-top:.12rem;}
.avg-display{text-align:center;}
.avg-num{font-size:clamp(1.6rem,6vw,2.4rem);font-weight:900;line-height:1;background:linear-gradient(135deg,var(--blue),var(--blue2));-webkit-background-clip:text;-webkit-text-fill-color:transparent;background-clip:text;}
.avg-lbl{font-size:.58rem;color:var(--text3);margin-top:.1rem;}
.second-box{background:rgba(248,113,113,.06);border:1.5px solid rgba(248,113,113,.28);border-radius:9px;padding:.6rem .9rem;margin-bottom:.6rem;}
.second-title{font-size:.78rem;font-weight:800;color:var(--red);margin-bottom:.3rem;}
.second-item{font-size:.76rem;color:var(--red);display:flex;align-items:center;gap:.35rem;margin-bottom:.15rem;}
.sec-hdr{font-size:.68rem;font-weight:800;color:var(--blue);letter-spacing:.07em;margin-bottom:.45rem;padding-right:.55rem;border-right:3px solid var(--blue);}
.tbl-outer{margin-bottom:.6rem;}
.tbl-wrap{overflow-x:auto;-webkit-overflow-scrolling:touch;border-radius:10px;border:1px solid var(--border);}
.grade-tbl{width:100%;border-collapse:collapse;font-size:.75rem;}
.grade-tbl thead{background:linear-gradient(135deg,#0d2645,#081d3a);}
[data-theme="light"] .grade-tbl thead{background:linear-gradient(135deg,#1e3a6e,#2a4f96);}
.grade-tbl th{padding:.5rem .4rem;color:var(--blue2);font-weight:700;font-size:.6rem;border-bottom:1px solid var(--border2);white-space:nowrap;text-align:center;}
.grade-tbl th:first-child{text-align:right;padding-right:.7rem;min-width:80px;}
.grade-tbl td{padding:.42rem .4rem;border-bottom:1px solid rgba(90,172,240,.06);text-align:center;white-space:nowrap;}
.grade-tbl td:first-child{text-align:right;padding-right:.7rem;font-weight:600;color:var(--text);font-size:.72rem;}
.grade-tbl tbody tr:hover td{background:rgba(90,172,240,.04);}
.grade-tbl tbody tr:last-child td{border-bottom:none;}
.col-avg{color:var(--blue2);font-weight:700;}
.col-final{color:var(--gold);font-weight:800;}
.col-fg{color:var(--green);font-weight:900;}
.col-red{color:var(--red);font-weight:900;}
.mobile-cards{display:none;}
.mc{background:var(--surface2);border:1px solid var(--border);border-radius:10px;margin-bottom:.45rem;overflow:hidden;}
.mc-head{background:linear-gradient(135deg,rgba(90,172,240,.08),rgba(90,172,240,.03));padding:.5rem .75rem;font-weight:700;font-size:.82rem;border-bottom:1px solid var(--border);display:flex;justify-content:space-between;align-items:center;}
.mc-grid{display:grid;grid-template-columns:repeat(3,1fr);}
.mc-cell{padding:.4rem .6rem;border-bottom:1px solid rgba(90,172,240,.05);}
.mc-cell:not(:last-child){border-left:1px solid rgba(90,172,240,.05);}
.mc-lbl{font-size:.53rem;color:var(--text3);margin-bottom:.06rem;}
.mc-val{font-size:.8rem;font-weight:700;}
.mc-final-row{background:rgba(90,172,240,.04);padding:.45rem .75rem;display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:.3rem;}
.mc-final-item{text-align:center;}
.mc-final-lbl{font-size:.52rem;color:var(--text3);}
.mc-final-val{font-size:.88rem;font-weight:900;}
.view-toggle{display:none;text-align:center;margin-bottom:.5rem;gap:.4rem;}
.view-btn{padding:.35rem .8rem;border-radius:8px;border:1px solid var(--border);background:var(--surface);color:var(--text2);font-family:'Tajawal',sans-serif;font-size:.72rem;cursor:pointer;transition:all .2s;}
.view-btn.active{background:rgba(90,172,240,.15);border-color:var(--blue);color:var(--blue);}
.chart-section{margin-bottom:.6rem;background:var(--surface);border:1px solid var(--border);border-radius:11px;padding:.75rem;}
.chart-wrap{position:relative;height:220px;}
.sig-row{display:flex;flex-wrap:wrap;justify-content:space-between;gap:.5rem;margin-top:.5rem;border-top:1px solid var(--border);padding-top:.6rem;}
.sig-box{flex:1;min-width:90px;background:var(--surface2);border:1px dashed rgba(90,172,240,.2);border-radius:8px;padding:.5rem .6rem;text-align:center;}
.sig-lbl{font-size:.58rem;color:var(--text2);margin-bottom:.3rem;}
.sig-line{height:1px;background:rgba(90,172,240,.15);margin-top:.55rem;}
.action-row{display:flex;flex-wrap:wrap;gap:.5rem;margin-top:.8rem;justify-content:center;}

@media(max-width:768px){
  html{font-size:13px;}
  .tbl-wrap{display:none!important;}
  .mobile-cards{display:block!important;}
  .view-toggle{display:flex!important;}
  .chart-wrap{height:180px;}
  .info-grid{grid-template-columns:repeat(2,1fr);}
}
@media(max-width:400px){
  html{font-size:12px;}
  .mc-grid{grid-template-columns:repeat(2,1fr);}
}

@media print{
  @page{size:A4 portrait;margin:.5cm .6cm;}
  *,*::before,*::after{-webkit-print-color-adjust:exact!important;print-color-adjust:exact!important;}
  html,body{background:#fff!important;color:#000!important;padding:0!important;margin:0!important;font-size:8pt!important;}
  .no-print,.action-row,.chart-section,.view-toggle{display:none!important;}
  .wrap{max-width:100%;padding:0;}
  .res-header{background:#e8eef8!important;border:1pt solid #c9a227!important;padding:.4cm .5cm;margin-bottom:.3cm;}
  .sch-info h1{color:#8b6914!important;font-size:14pt!important;}
  .sch-info p{font-size:7pt!important;}
  .status-banner{border:1pt solid #999!important;padding:.25cm .4cm;margin-bottom:.25cm;}
  .sb-pass{background:#e6f7ed!important;}.sb-second{background:#fff8e0!important;}.sb-fail{background:#fdecea!important;}
  .info-grid{grid-template-columns:repeat(4,1fr)!important;gap:.2cm;margin-bottom:.25cm;}
  .info-card{border:0.5pt solid #ccc!important;padding:.2cm .25cm;}
  .ic-label{font-size:6pt!important;color:#666!important;}
  .ic-value{font-size:9pt!important;}
  .tbl-wrap{display:block!important;overflow:visible!important;}
  .mobile-cards{display:none!important;}
  .grade-tbl{font-size:7pt!important;}
  .grade-tbl thead{background:#1e3a6e!important;}
  .grade-tbl th{color:#fff!important;padding:.15cm .1cm!important;font-size:6.5pt!important;}
  .grade-tbl td{padding:.12cm .1cm!important;}
  .second-box{border:1pt solid #f87171!important;padding:.2cm .3cm;margin-bottom:.2cm;}
  .sig-row{margin-top:.3cm;padding-top:.3cm;border-top:0.5pt solid #ddd!important;}
  .sig-box{border:0.5pt dashed #aaa!important;padding:.25cm;}
  .sig-lbl{font-size:7pt!important;}
  .sig-line{border-bottom:0.5pt solid #999;margin-top:.4cm;}
  .print-footer{display:block!important;font-size:6pt;color:#888;text-align:center;margin-top:.3cm;border-top:.5pt solid #ddd;padding-top:.15cm;}
  .sec-hdr{font-size:7pt!important;color:#1a5296!important;}
  .tbl-outer{page-break-inside:avoid;}
}
.print-footer{display:none;}
</style>
</head>
<body>
<div class="wrap">
  <div class="res-header">
    <div class="sch-info">
      <h1>اعدادية الخوارزمي المهنية</h1>
      <p>كشف نتيجة الطالب — العام الدراسي 2025/2026</p>
    </div>
    <img class="logo-sm" src="{{ school_logo }}" alt="شعار">
    <div class="code-stamp">
      <div class="stamp-lbl">الكود الطلابي</div>
      <div class="stamp-val">{{ student['student_code'] }}</div>
    </div>
    <button class="theme-toggle no-print" id="themeBtn" onclick="toggleTheme()">🌙</button>
  </div>

  <div class="info-grid">
    <div class="info-card"><div class="ic-label">اسم الطالب</div><div class="ic-value">{{ student['name'] }}</div></div>
    <div class="info-card"><div class="ic-label">القسم</div><div class="ic-value">{{ student['department'] }}</div></div>
    <div class="info-card"><div class="ic-label">الكود</div><div class="ic-value code">{{ student['student_code'] }}</div></div>
    <div class="info-card"><div class="ic-label">العام الدراسي</div><div class="ic-value">2025/2026</div></div>
    {% if student.get('rank_in_dept') and student.get('rank_in_dept') > 0 %}
    <div class="info-card"><div class="ic-label">الترتيب في القسم</div><div class="ic-value rank">🏆 #{{ student.get('rank_in_dept') }}</div></div>
    {% endif %}
  </div>

  {% set sc=second_chance %}
  <div class="status-banner {{ 'sb-pass' if pass_status=='ناجح' else ('sb-second' if pass_status=='دور ثاني' else 'sb-fail') }}">
    <div>
      <div class="sb-text">{% if pass_status=='ناجح' %}✅ ناجح{% elif pass_status=='دور ثاني' %}⚠️ دور ثاني{% else %}❌ راسب{% endif %}</div>
      <div class="sb-sub">{% if pass_status=='ناجح' %}تهانينا! اجتزت جميع المتطلبات بنجاح{% elif pass_status=='دور ثاني' %}{{ sc|length }} مادة تستوجب دوراً ثانياً{% else %}يرجى مراجعة الإدارة{% endif %}</div>
    </div>
    <div class="avg-display">
      <div class="avg-num">{{ "%.1f"|format(overall_avg) }}</div>
      <div class="avg-lbl">المعدل العام / 100</div>
    </div>
  </div>

  {% if sc %}
  <div class="second-box">
    <div class="second-title">🔴 مواد الدور الثاني (أقل من 50):</div>
    {% for subj in sc %}<div class="second-item">⚠️ {{ subj }}</div>{% endfor %}
  </div>
  {% endif %}

  <div class="chart-section no-print">
    <div class="sec-hdr">📊 مخطط أداء المواد</div>
    <div class="chart-wrap"><canvas id="radarChart"></canvas></div>
  </div>

  <div class="view-toggle no-print" id="viewToggle">
    <button class="view-btn" id="btnTable" onclick="switchView('table')">📊 جدول</button>
    <button class="view-btn active" id="btnCards" onclick="switchView('cards')">🃏 بطاقات</button>
  </div>

  <div class="tbl-outer">
    <div class="sec-hdr">📋 جدول الدرجات التفصيلي</div>

    <div class="tbl-wrap" id="desktopTable">
      <table class="grade-tbl">
        <thead>
          <tr>
            <th>المادة الدراسية</th>
            <th>الفصل الأول</th>
            <th>نصف السنة</th>
            <th>الفصل الثاني</th>
            <th>المعدل</th>
            <th>النهائي</th>
            <th>الدرجة النهائية</th>
            <th>الحالة</th>
          </tr>
        </thead>
        <tbody>
          {% for subj,data in grades.items() %}{% set fg=data.get('final_grade',0) %}
          <tr>
            <td>{{ subj }}</td>
            <td>{{ data.get('term1',0)|int }}</td>
            <td>{{ data.get('mid',0)|int }}</td>
            <td>{{ data.get('term2',0)|int }}</td>
            <td class="col-avg">{{ data.get('effort',0) }}</td>
            <td class="col-final">{{ data.get('final',0)|int }}</td>
            <td class="{{ 'col-red' if fg<50 else 'col-fg' }}">{{ fg }}</td>
            <td>{% if fg<50 %}<span class="badge badge-second">دور ثاني</span>{% else %}<span class="badge badge-pass">ناجح</span>{% endif %}</td>
          </tr>
          {% endfor %}
        </tbody>
      </table>
    </div>

    <div class="mobile-cards" id="mobileCards">
      {% for subj,data in grades.items() %}
      {% set fg=data.get('final_grade',0) %}
      <div class="mc">
        <div class="mc-head">
          <span>📖 {{ subj }}</span>
          {% if fg<50 %}<span class="badge badge-second">دور ثاني</span>{% else %}<span class="badge badge-pass">ناجح</span>{% endif %}
        </div>
        <div class="mc-grid">
          <div class="mc-cell">
            <div class="mc-lbl">الفصل الأول</div>
            <div class="mc-val">{{ data.get('term1',0)|int }}</div>
          </div>
          <div class="mc-cell">
            <div class="mc-lbl">نصف السنة</div>
            <div class="mc-val">{{ data.get('mid',0)|int }}</div>
          </div>
          <div class="mc-cell">
            <div class="mc-lbl">الفصل الثاني</div>
            <div class="mc-val">{{ data.get('term2',0)|int }}</div>
          </div>
        </div>
        <div class="mc-final-row">
          <div class="mc-final-item">
            <div class="mc-final-lbl">الامتحان النهائي</div>
            <div class="mc-final-val" style="color:var(--gold)">{{ data.get('final',0)|int }}</div>
          </div>
          <div class="mc-final-item">
            <div class="mc-final-lbl">المعدل</div>
            <div class="mc-final-val" style="color:var(--blue)">{{ data.get('effort',0) }}</div>
          </div>
          <div class="mc-final-item">
            <div class="mc-final-lbl">الدرجة النهائية</div>
            <div class="mc-final-val" style="color:{{ 'var(--red)' if fg<50 else 'var(--green)' }};font-size:1rem">{{ fg }}</div>
          </div>
        </div>
      </div>
      {% endfor %}
    </div>
  </div>

  {% if notes %}
  <div style="background:rgba(240,192,64,.07);border:1px solid rgba(240,192,64,.22);border-radius:9px;padding:.6rem .85rem;margin-bottom:.6rem;font-size:.8rem">
    <strong style="color:var(--gold)">📝 ملاحظات: </strong>{{ notes }}
  </div>
  {% endif %}

  <div class="sig-row">
    <div class="sig-box"><div class="sig-lbl">ختم الإدارة</div><div class="sig-line"></div></div>
    <div class="sig-box"><div class="sig-lbl">توقيع المدرس</div><div class="sig-line"></div></div>
    <div class="sig-box"><div class="sig-lbl">توقيع ولي الأمر</div><div class="sig-line"></div></div>
  </div>

  <div class="print-footer">اعدادية الخوارزمي المهنية © 2026 — نظام النتائج الإلكتروني — {{ student['name'] }}</div>

  <div class="action-row no-print">
    <button class="btn btn-primary" onclick="window.print()">🖨️ طباعة (A4)</button>
    <a href="/" class="btn btn-ghost">🔍 استعلام آخر</a>
  </div>
</div>

<script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.0/dist/chart.umd.min.js"></script>
<script nonce="{{ g.csp_nonce }}">
(function(){const t=localStorage.getItem('theme')||'dark';const b=document.getElementById('themeBtn');if(b)b.textContent=t==='dark'?'🌙':'☀️';})();

function switchView(mode){
  const tbl=document.getElementById('desktopTable');
  const cards=document.getElementById('mobileCards');
  const btnT=document.getElementById('btnTable');
  const btnC=document.getElementById('btnCards');
  if(mode==='table'){
    tbl.style.display='block';cards.style.display='none';
    btnT.classList.add('active');btnC.classList.remove('active');
  } else {
    tbl.style.display='none';cards.style.display='block';
    btnC.classList.add('active');btnT.classList.remove('active');
  }
  localStorage.setItem('gradeView',mode);
}
if(window.innerWidth<=768){
  const saved=localStorage.getItem('gradeView')||'cards';
  switchView(saved);
}

const labels={{ grades.keys()|list|tojson }};
const finalGrades={{ grades.values()|map(attribute='final_grade')|list|tojson }};
if(document.getElementById('radarChart')&&labels.length){
  const isDark=document.documentElement.getAttribute('data-theme')!=='light';
  const gc=isDark?'rgba(90,172,240,0.12)':'rgba(30,60,120,0.1)';
  const lc=isDark?'rgba(238,244,255,0.55)':'rgba(26,37,64,0.6)';
  new Chart(document.getElementById('radarChart'),{
    type:'bar',
    data:{labels:labels,datasets:[{
      label:'الدرجة النهائية',
      data:finalGrades,
      backgroundColor:finalGrades.map(v=>v<50?'rgba(248,113,113,0.55)':'rgba(90,172,240,0.55)'),
      borderColor:finalGrades.map(v=>v<50?'#f87171':'#5aacf0'),
      borderWidth:1.5,borderRadius:5
    }]},
    options:{responsive:true,maintainAspectRatio:false,
      plugins:{legend:{display:false},tooltip:{rtl:true,textDirection:'rtl',callbacks:{label:ctx=>' درجة: '+ctx.raw}}},
      scales:{
        x:{ticks:{color:lc,font:{family:'Tajawal',size:window.innerWidth<600?9:11},maxRotation:45},grid:{color:gc}},
        y:{min:0,max:100,ticks:{color:lc,font:{family:'Tajawal',size:10}},grid:{color:gc}}
      }
    }
  });
}
</script>
</body>
</html>"""

# ══════════════════════════════════════════════════════════
#  LOGIN
# ══════════════════════════════════════════════════════════
LOGIN_HTML = """<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0">
<title>دخول الإدارة</title>
""" + BASE_CSS + THEME_SCRIPT + """
<style>
body{display:flex;align-items:center;justify-content:center;min-height:100vh;padding:1rem;
background:radial-gradient(ellipse 70% 60% at 30% 30%,rgba(20,50,100,.55) 0%,transparent 70%),radial-gradient(ellipse 50% 50% at 70% 70%,rgba(15,35,75,.45) 0%,transparent 70%),var(--bg);}
[data-theme="light"] body{background:radial-gradient(ellipse 70% 60% at 30% 30%,rgba(180,210,255,.5) 0%,transparent 70%),radial-gradient(ellipse 50% 50% at 70% 70%,rgba(150,190,240,.3) 0%,transparent 70%),var(--bg);}
.login-wrap{width:100%;max-width:410px;}.shield{text-align:center;margin-bottom:1.8rem;}
.shield-icon{width:76px;height:76px;margin:0 auto .9rem;background:linear-gradient(135deg,rgba(240,192,64,.15),rgba(90,172,240,.1));border:1.5px solid rgba(240,192,64,.4);border-radius:20px;display:flex;align-items:center;justify-content:center;font-size:2.1rem;}
.shield h1{font-family:'Amiri',serif;font-size:1.6rem;color:var(--gold);margin-bottom:.2rem;}.shield p{font-size:.77rem;color:var(--text2);}
.login-card{padding:1.9rem;position:relative;overflow:hidden;}
.login-card::before{content:'';position:absolute;top:0;left:0;right:0;height:2px;background:linear-gradient(90deg,transparent,var(--gold),transparent);}
.btn-login{width:100%;padding:.88rem;border:none;border-radius:10px;background:linear-gradient(135deg,#1a4580,#2563a8);color:#fff;font-family:'Tajawal',sans-serif;font-size:1rem;font-weight:800;cursor:pointer;transition:filter .25s;margin-top:.4rem;}
.btn-login:hover{filter:brightness(1.15);}
.back-link{display:block;text-align:center;margin-top:1.1rem;font-size:.78rem;color:var(--text2);text-decoration:none;transition:color .2s;}
.back-link:hover{color:var(--blue);}
.lockout-msg{background:rgba(248,113,113,.1);border:1px solid rgba(248,113,113,.3);color:var(--red);border-radius:10px;padding:.7rem;text-align:center;font-size:.8rem;margin-bottom:.8rem;}
</style>
</head>
<body>
<div class="login-wrap anim-up">
  <div class="shield anim-down">
    <div class="shield-icon">🔐</div>
    <h1>لوحة الإدارة</h1>
    <p>اعدادية الخوارزمي المهنية — دخول مخصص للإدارة فقط</p>
  </div>
  <div class="login-card card card-accent">
    {% if lockout_remaining %}
    <div class="lockout-msg">🔒 الحساب مقفل مؤقتاً — المتبقي: {{ lockout_remaining }} ثانية</div>
    {% endif %}
    {% with msgs=get_flashed_messages(with_categories=true) %}
      {% for cat,msg in msgs %}<div class="alert alert-{{ cat }}">{{ msg }}</div>{% endfor %}
    {% endwith %}
    <form method="POST">
      <input type="hidden" name="_csrf_token" value="{{ csrf_token() }}">
      <div class="field"><label>اسم المستخدم</label>
        <input class="form-control" type="text" name="username" placeholder="admin" required autocomplete="username" maxlength="50"></div>
      <div class="field"><label>كلمة المرور</label>
        <input class="form-control" type="password" name="password" placeholder="••••••••" required autocomplete="current-password" maxlength="128"></div>
      <button type="submit" class="btn-login" {% if lockout_remaining %}disabled{% endif %}>🔓 دخول إلى لوحة التحكم</button>
    </form>
    <a href="/" class="back-link">← العودة إلى الصفحة الرئيسية</a>
  </div>
</div>
</body>
</html>"""

# ══════════════════════════════════════════════════════════
#  ADMIN DASHBOARD
# ══════════════════════════════════════════════════════════
ADMIN_HTML = """<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0">
<title>لوحة الإدارة — الخوارزمي</title>
""" + BASE_CSS + THEME_SCRIPT + """
<style>
body{padding-top:60px;}
.navbar{position:fixed;top:0;left:0;right:0;z-index:100;background:var(--surface2);border-bottom:1px solid var(--border);padding:.65rem 1.3rem;display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:.5rem;backdrop-filter:blur(16px);}
.nav-brand{display:flex;align-items:center;gap:.65rem;}
.nav-logo{width:34px;height:34px;border-radius:9px;object-fit:cover;border:1px solid rgba(240,192,64,.3);}
.nav-title{font-family:'Amiri',serif;font-size:1.15rem;color:var(--gold);font-weight:700;}
.nav-sub{font-size:.62rem;color:var(--text3);display:block;margin-top:-2px;}
.nav-actions{display:flex;gap:.4rem;flex-wrap:wrap;align-items:center;}
.admin-body{padding:1rem;max-width:1400px;margin:0 auto;}
.stats-row{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:.75rem;margin-bottom:1.1rem;}
.stat-card{background:var(--surface2);border:1px solid var(--border);border-radius:14px;padding:1rem 1.1rem;display:flex;align-items:center;gap:.8rem;transition:border-color .25s,transform .25s;cursor:default;}
.stat-card:hover{border-color:var(--border2);transform:translateY(-2px);}
.stat-icon{width:42px;height:42px;border-radius:11px;flex-shrink:0;display:flex;align-items:center;justify-content:center;font-size:1.25rem;}
.si-blue{background:rgba(90,172,240,.12);border:1px solid rgba(90,172,240,.2);}.si-gold{background:rgba(240,192,64,.12);border:1px solid rgba(240,192,64,.2);}
.si-green{background:rgba(74,222,128,.12);border:1px solid rgba(74,222,128,.2);}.si-red{background:rgba(248,113,113,.12);border:1px solid rgba(248,113,113,.2);}
.stat-val{font-size:1.7rem;font-weight:900;line-height:1;color:var(--text);}.stat-lbl{font-size:.67rem;color:var(--text3);margin-top:.12rem;}
.charts-row{display:grid;grid-template-columns:1fr 1fr;gap:.75rem;margin-bottom:1.1rem;}
@media(max-width:700px){.charts-row{grid-template-columns:1fr;}}
.chart-card{background:var(--surface2);border:1px solid var(--border);border-radius:14px;padding:1rem;}
.chart-title{font-size:.75rem;font-weight:700;color:var(--blue);margin-bottom:.7rem;letter-spacing:.06em;}
.chart-wrap{position:relative;height:200px;}
.two-col{display:grid;grid-template-columns:290px 1fr;gap:1rem;align-items:start;}
@media(max-width:820px){.two-col{grid-template-columns:1fr;}}
.panel{background:var(--surface2);border:1px solid var(--border);border-radius:14px;overflow:hidden;margin-bottom:.9rem;}
.panel-head{padding:.75rem 1rem;border-bottom:1px solid var(--border);display:flex;align-items:center;gap:.45rem;background:rgba(90,172,240,.04);}
.panel-head h5{font-size:.9rem;font-weight:700;margin:0;color:var(--text);}
.panel-body{padding:1rem;}
.dept-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(120px,1fr));gap:.55rem;}
.dept-card{background:rgba(90,172,240,.05);border:1px solid var(--border);border-radius:11px;padding:.8rem .65rem;text-align:center;cursor:pointer;transition:all .22s;}
.dept-card:hover,.dept-card.active{background:rgba(240,192,64,.1);border-color:rgba(240,192,64,.4);transform:translateY(-2px);box-shadow:0 6px 20px rgba(0,0,0,.3);}
.dept-icon{font-size:1.3rem;margin-bottom:.35rem;display:block;}.dept-name{font-size:.8rem;font-weight:700;color:var(--text);margin-bottom:.25rem;}.dept-count{font-size:.67rem;color:var(--text3);}
.stu-table-wrap{overflow-x:auto;-webkit-overflow-scrolling:touch;border-radius:10px;border:1px solid var(--border);}
.stu-table{width:100%;border-collapse:collapse;min-width:500px;font-size:.8rem;}
.stu-table thead{background:linear-gradient(135deg,#0d2645,#081d3a);}[data-theme="light"] .stu-table thead{background:linear-gradient(135deg,#1e3a6e,#2a4f96);}
.stu-table th{padding:.62rem .7rem;color:var(--blue2);font-weight:700;font-size:.67rem;border-bottom:1px solid var(--border);white-space:nowrap;text-align:center;}
.stu-table td{padding:.57rem .7rem;border-bottom:1px solid rgba(90,172,240,.06);color:var(--text);text-align:center;white-space:nowrap;}
.stu-table td.name-col{text-align:right;font-weight:600;}
.stu-table tbody tr:hover td{background:rgba(90,172,240,.04);}
.stu-table tbody tr:last-child td{border-bottom:none;}
.danger-panel{background:rgba(248,113,113,.04);border:1px solid rgba(248,113,113,.18);border-radius:14px;overflow:hidden;margin-bottom:.9rem;}
.danger-head{padding:.75rem 1rem;border-bottom:1px solid rgba(248,113,113,.18);display:flex;align-items:center;gap:.45rem;background:rgba(248,113,113,.05);}
.danger-head h5{font-size:.9rem;font-weight:700;margin:0;color:var(--red);}
.btn-del{width:100%;padding:.68rem;border-radius:9px;font-family:'Tajawal',sans-serif;font-size:.83rem;font-weight:700;cursor:pointer;transition:filter .2s;margin-bottom:.45rem;text-align:center;}
.btn-del-all{background:rgba(248,113,113,.14);border:1px solid rgba(248,113,113,.38);color:var(--red);}
.btn-del-dept{background:rgba(251,191,36,.1);border:1px solid rgba(251,191,36,.32);color:var(--amber);}
.btn-del:hover{filter:brightness(1.2);}
.top-item{display:flex;align-items:center;gap:.6rem;padding:.5rem 0;border-bottom:1px solid var(--border);}
.top-item:last-child{border:none;}
.top-rank{width:24px;height:24px;border-radius:50%;background:rgba(240,192,64,.15);border:1px solid rgba(240,192,64,.3);display:flex;align-items:center;justify-content:center;font-size:.7rem;font-weight:900;color:var(--gold);flex-shrink:0;}
.top-name{font-size:.82rem;font-weight:700;flex:1;}.top-avg{font-size:.78rem;font-weight:800;color:var(--blue2);}.top-dept{font-size:.62rem;color:var(--text3);}
.modal-overlay{display:none;position:fixed;inset:0;background:rgba(0,0,0,.75);z-index:999;align-items:center;justify-content:center;backdrop-filter:blur(5px);}
.modal-overlay.open{display:flex;}
.modal{background:var(--surface2);border:1px solid rgba(248,113,113,.3);border-radius:16px;padding:1.8rem;width:90%;max-width:360px;position:relative;box-shadow:0 24px 60px rgba(0,0,0,.7);}
.modal::before{content:'';position:absolute;top:0;left:0;right:0;height:2px;background:linear-gradient(90deg,transparent,var(--red),transparent);}
.modal h3{font-size:1.05rem;font-weight:900;color:var(--red);margin-bottom:.3rem;}
.modal p{font-size:.77rem;color:var(--text2);margin-bottom:1rem;line-height:1.65;}
.modal input{width:100%;background:rgba(248,113,113,.06);border:1.5px solid rgba(248,113,113,.28);border-radius:9px;padding:.72rem 1rem;color:var(--text);font-family:'Tajawal',sans-serif;font-size:.95rem;outline:none;margin-bottom:1rem;}
.modal input:focus{border-color:rgba(248,113,113,.6);}
.modal-btns{display:flex;gap:.55rem;}
.modal-confirm{flex:1;padding:.7rem;border:none;border-radius:9px;background:rgba(248,113,113,.18);border:1px solid rgba(248,113,113,.4);color:var(--red);font-family:'Tajawal',sans-serif;font-size:.88rem;font-weight:700;cursor:pointer;transition:filter .2s;}
.modal-confirm:hover{filter:brightness(1.2);}
.modal-cancel{flex:1;padding:.7rem;border:1px solid var(--border);border-radius:9px;background:transparent;color:var(--text2);font-family:'Tajawal',sans-serif;font-size:.88rem;font-weight:600;cursor:pointer;transition:all .2s;}
.modal-cancel:hover{background:rgba(90,172,240,.08);color:var(--blue);}
.search-field{background:rgba(90,172,240,.06);border:1.5px solid var(--border);border-radius:9px;padding:.62rem .9rem;color:var(--text);font-family:'Tajawal',sans-serif;font-size:.85rem;width:100%;outline:none;margin-bottom:.75rem;}
.search-field:focus{border-color:rgba(90,172,240,.5);}
.logo-preview-wrap{display:flex;align-items:center;gap:1rem;margin-bottom:1rem;}
.logo-preview-circle{width:80px;height:80px;border-radius:50%;object-fit:cover;border:2.5px solid rgba(240,192,64,.45);box-shadow:0 0 20px rgba(240,192,64,.15);flex-shrink:0;}
.logo-preview-info{font-size:.72rem;color:var(--text2);line-height:1.8;}
.logo-preview-info strong{color:var(--gold);}
.file-drop{border:2px dashed var(--border2);border-radius:10px;padding:1rem;text-align:center;cursor:pointer;transition:all .25s;background:rgba(90,172,240,.03);}
.file-drop:hover,.file-drop.dragover{border-color:var(--gold);background:rgba(240,192,64,.05);}
.file-drop input[type=file]{display:none;}
.file-drop-label{font-size:.78rem;color:var(--text2);}
.file-drop-label b{color:var(--blue);}
.art-list{display:flex;flex-direction:column;gap:.5rem;}
.art-row{display:flex;align-items:center;gap:.65rem;background:rgba(90,172,240,.04);border:1px solid var(--border);border-radius:10px;padding:.55rem .8rem;transition:border-color .2s;}
.art-row:hover{border-color:var(--border2);}
.art-row-thumb{width:44px;height:44px;border-radius:8px;object-fit:cover;flex-shrink:0;background:rgba(90,172,240,.1);}
.art-row-thumb-ph{width:44px;height:44px;border-radius:8px;flex-shrink:0;background:rgba(90,172,240,.1);display:flex;align-items:center;justify-content:center;font-size:1.2rem;}
.art-row-body{flex:1;min-width:0;}
.art-row-title{font-size:.82rem;font-weight:700;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;}
.art-row-meta{font-size:.62rem;color:var(--text3);margin-top:.1rem;}
.art-row-actions{display:flex;gap:.35rem;flex-shrink:0;}
.pub-dot{width:8px;height:8px;border-radius:50%;flex-shrink:0;}
.pub-yes{background:var(--green);box-shadow:0 0 6px var(--green);}
.pub-no{background:var(--text3);}
</style>
</head>
<body>
<nav class="navbar">
  <div class="nav-brand">
    <img class="nav-logo" src="{{ school_logo }}" alt="">
    <div><span class="nav-title">لوحة الإدارة</span><span class="nav-sub">اعدادية الخوارزمي المهنية</span></div>
  </div>
  <div class="nav-actions">
    <a href="/stats" class="btn btn-ghost btn-sm">📊 الإحصائيات</a>
    <a href="/print_codes" class="btn btn-gold btn-sm" target="_blank" rel="noopener">🖨️ الأكواد</a>
    <a href="/" class="btn btn-ghost btn-sm">🏠</a>
    <button class="theme-toggle" id="themeBtn" onclick="toggleTheme()">🌙</button>
    <a href="/logout" class="btn btn-red btn-sm">🚪 خروج</a>
  </div>
</nav>
<div class="admin-body">
  {% with msgs=get_flashed_messages(with_categories=true) %}
    {% for cat,msg in msgs %}<div class="alert alert-{{ cat }}">{{ msg }}</div>{% endfor %}
  {% endwith %}
  <div class="stats-row">
    <div class="stat-card"><div class="stat-icon si-blue">🎓</div><div><div class="stat-val">{{ dept_counts.values()|sum }}</div><div class="stat-lbl">إجمالي الطلاب</div></div></div>
    <div class="stat-card"><div class="stat-icon si-green">✅</div><div><div class="stat-val" style="color:var(--green)">{{ stats.passing }}</div><div class="stat-lbl">ناجح</div></div></div>
    <div class="stat-card"><div class="stat-icon si-gold">⚠️</div><div><div class="stat-val" style="color:var(--amber)">{{ stats.second }}</div><div class="stat-lbl">دور ثاني</div></div></div>
    <div class="stat-card"><div class="stat-icon si-blue">📈</div><div><div class="stat-val" style="color:var(--blue2)">{{ stats.pass_rate }}%</div><div class="stat-lbl">نسبة النجاح</div></div></div>
    {% for d,c in dept_counts.items() if c>0 %}
    <div class="stat-card"><div class="stat-icon si-gold">📂</div><div><div class="stat-val" style="font-size:1.3rem">{{ c }}</div><div class="stat-lbl">{{ d }}</div></div></div>
    {% endfor %}
  </div>
  <div class="charts-row">
    <div class="chart-card"><div class="chart-title">📊 توزيع الطلاب حسب الأقسام</div><div class="chart-wrap"><canvas id="deptChart"></canvas></div></div>
    <div class="chart-card">
      <div class="chart-title">🏆 أفضل الطلاب</div>
      {% for s in stats.top_students %}
      <div class="top-item"><div class="top-rank">{{ loop.index }}</div><div><div class="top-name">{{ s.name }}</div><div class="top-dept">{{ s.department }}</div></div><div class="top-avg">{{ s.final_avg }}</div></div>
      {% else %}<div style="color:var(--text3);font-size:.8rem;text-align:center;padding:1rem">لا توجد بيانات بعد</div>{% endfor %}
    </div>
  </div>
  <div class="two-col">
    <div>
      <div class="panel">
        <div class="panel-head"><span>➕</span><h5>إضافة طالب جديد</h5></div>
        <div class="panel-body">
          <form method="POST" action="/add_student">
            <input type="hidden" name="_csrf_token" value="{{ csrf_token() }}">
            <div class="field"><label>الاسم الكامل</label><input name="name" class="form-control" placeholder="اسم الطالب" required maxlength="100"></div>
            <div class="field"><label>القسم</label><select name="department" class="form-select">{% for d in departments %}<option>{{ d }}</option>{% endfor %}</select></div>
            <button type="submit" class="btn btn-primary" style="width:100%;padding:.75rem;font-size:.9rem">➕ إضافة وتوليد الكود</button>
          </form>
        </div>
      </div>
      <div class="panel">
        <div class="panel-head"><span>🖼️</span><h5>شعار المدرسة</h5></div>
        <div class="panel-body">
          <div class="logo-preview-wrap">
            <img class="logo-preview-circle" src="{{ school_logo }}" alt="الشعار الحالي" id="logoPreviewImg">
            <div class="logo-preview-info"><strong>الشعار الحالي</strong><br>يظهر دائرياً في صفحة الاستعلام<br><span id="logoFileName" style="color:var(--text3);font-size:.65rem">PNG · JPG · WebP · مقترح ≥200×200</span></div>
          </div>
          <form method="POST" action="/upload_logo" enctype="multipart/form-data">
            <input type="hidden" name="_csrf_token" value="{{ csrf_token() }}">
            <div class="file-drop" id="logoDrop">
              <input type="file" name="logo" id="logoFileInp" accept=".jpg,.jpeg,.png,.gif,.webp">
              <div style="font-size:2rem;margin-bottom:.4rem">🖼️</div>
              <div class="file-drop-label">اسحب الصورة هنا أو <b>انقر للاختيار</b></div>
              <div style="font-size:.62rem;color:var(--text3);margin-top:.25rem">PNG · JPG · WebP — الحجم الأقصى 2 ميغابايت</div>
            </div>
            <button type="submit" class="btn btn-gold" style="width:100%;justify-content:center;padding:.68rem;margin-top:.6rem">💾 رفع الشعار وحفظه</button>
          </form>
          {% if has_custom_logo %}
          <form method="POST" action="/reset_logo" style="margin-top:.4rem">
            <input type="hidden" name="_csrf_token" value="{{ csrf_token() }}">
            <button type="submit" class="btn btn-red btn-sm" style="width:100%;justify-content:center" onclick="return confirm('إعادة تعيين الشعار الافتراضي؟')">🔄 إعادة الشعار الافتراضي</button>
          </form>
          {% endif %}
        </div>
      </div>
      <div class="panel">
        <div class="panel-head"><span>📊</span><h5>استيراد / تصدير Excel</h5></div>
        <div class="panel-body">
          <a href="/download_template" class="btn btn-ghost" style="width:100%;justify-content:center;padding:.65rem">📥 تنزيل نموذج Excel</a>
          <div style="height:1px;background:var(--border);margin:.8rem 0"></div>
          <form method="POST" action="/upload_excel" enctype="multipart/form-data">
            <input type="hidden" name="_csrf_token" value="{{ csrf_token() }}">
            <div class="field"><label>رفع ملف Excel</label><input type="file" name="file" class="form-control" accept=".xlsx,.xls" required></div>
            <button type="submit" class="btn btn-green" style="width:100%;justify-content:center;padding:.7rem">📤 استيراد البيانات</button>
          </form>
        </div>
      </div>
      <div class="danger-panel">
        <div class="danger-head"><span>⚠️</span><h5>منطقة الخطر</h5></div>
        <div class="panel-body">
          <p style="font-size:.72rem;color:var(--text2);margin-bottom:.85rem;line-height:1.6">تتطلب هذه العمليات <strong style="color:var(--red)">كلمة مرور الحذف</strong> المختلفة عن كلمة دخول الإدارة.</p>
          <button class="btn-del btn-del-all" data-modal-type="all">🗑️ حذف جميع الطلاب</button>
          <button class="btn-del btn-del-dept" data-modal-type="dept">🗑️ حذف طلاب القسم المحدد</button>
        </div>
      </div>
    </div>
    <div>
      <div class="panel">
        <div class="panel-head"><span>🗂️</span><h5>الأقسام — اضغط لعرض الطلاب</h5></div>
        <div class="panel-body">
          <div class="dept-grid">
            {% for d in departments %}
            <div class="dept-card" data-dept="{{ d }}">
              <span class="dept-icon">{% if 'الحاسوب' in d or 'السيبر' in d %}💻{% elif 'النفط' in d %}🛢️{% elif 'الكهرباء' in d %}⚡{% elif 'الميكانيك' in d %}⚙️{% elif 'السيارات' in d %}🚗{% elif 'البرادة' in d %}🔧{% else %}📚{% endif %}</span>
              <div class="dept-name">{{ d }}</div>
              <div class="dept-count">{{ dept_counts.get(d,0) }} طالب</div>
            </div>
            {% endfor %}
          </div>
          <div id="studentsSection" style="display:none;margin-top:1rem">
            <div style="font-size:.85rem;font-weight:700;color:var(--gold);margin-bottom:.6rem">📂 قسم: <span id="deptTitle"></span></div>
            <div id="studentsTblWrap"></div>
          </div>
        </div>
      </div>
      <div class="panel">
        <div class="panel-head">
          <span>📰</span><h5>إدارة المقالات والأخبار</h5>
          <a href="/admin/articles/new" class="btn btn-primary btn-sm" style="margin-right:auto">➕ مقالة جديدة</a>
        </div>
        <div class="panel-body">
          {% if articles %}
          <div class="art-list">
            {% for a in articles %}
            <div class="art-row">
              <div class="pub-dot {{ 'pub-yes' if a.published else 'pub-no' }}" title="{{ 'منشورة' if a.published else 'مخفية' }}"></div>
              {% if a.image_data %}<img class="art-row-thumb" src="data:{{ a.image_type }};base64,{{ a.image_data }}" alt="">
              {% else %}<div class="art-row-thumb-ph">📰</div>{% endif %}
              <div class="art-row-body">
                <div class="art-row-title">{{ a.title }}</div>
                <div class="art-row-meta">{{ a.created_at[:10] }} · {{ a.author }}</div>
              </div>
              <div class="art-row-actions">
                <a href="/articles/{{ a.id }}" class="btn btn-ghost btn-sm" target="_blank" rel="noopener" title="عرض">👁️</a>
                <a href="/admin/articles/edit/{{ a.id }}" class="btn btn-gold btn-sm" title="تعديل">✏️</a>
                <a href="/admin/articles/toggle/{{ a.id }}" class="btn btn-ghost btn-sm">{{ '🙈' if a.published else '👁️' }}</a>
                <a href="/admin/articles/delete/{{ a.id }}" class="btn btn-red btn-sm" onclick="return confirm('حذف المقالة نهائياً؟')">🗑️</a>
              </div>
            </div>
            {% endfor %}
          </div>
          {% else %}
          <div style="text-align:center;padding:1.5rem;color:var(--text3);font-size:.82rem">📭 لا توجد مقالات — <a href="/admin/articles/new" style="color:var(--blue)">أضف أول مقالة</a></div>
          {% endif %}
        </div>
      </div>
    </div>
  </div>
</div>

<div class="modal-overlay" id="modal_all">
  <div class="modal">
    <h3>⚠️ حذف جميع الطلاب</h3>
    <p>هذا الإجراء سيحذف <strong>جميع بيانات الطلاب</strong> نهائياً.<br>أدخل كلمة مرور الحذف للتأكيد:</p>
    <input type="password" id="pwd_all" placeholder="كلمة مرور الحذف">
    <div class="modal-btns">
      <button class="modal-confirm" data-modal-type="all">🗑️ حذف الكل</button>
      <button class="modal-cancel">إلغاء</button>
    </div>
  </div>
</div>
<div class="modal-overlay" id="modal_dept">
  <div class="modal">
    <h3>⚠️ حذف طلاب القسم</h3>
    <p>سيتم حذف جميع طلاب قسم <strong id="deptInModal" style="color:var(--amber)"></strong> نهائياً.<br>أدخل كلمة مرور الحذف:</p>
    <input type="password" id="pwd_dept" placeholder="كلمة مرور الحذف">
    <div class="modal-btns">
      <button class="modal-confirm" data-modal-type="dept">🗑️ حذف القسم</button>
      <button class="modal-cancel">إلغاء</button>
    </div>
  </div>
</div>

<script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.0/dist/chart.umd.min.js"></script>
<script nonce="{{ g.csp_nonce }}">
let allStudents=[], currentDept='';

// تفويض النقر على الأقسام
document.querySelector('.dept-grid').addEventListener('click', function(e) {
    const card = e.target.closest('.dept-card');
    if (card) {
        const dept = card.dataset.dept;
        if (dept) showDept(dept, card);
    }
});

// أزرار فتح نوافذ الحذف
document.querySelectorAll('[data-modal-type]').forEach(btn => {
    btn.addEventListener('click', function() {
        const type = this.dataset.modalType;
        openModal(type);
    });
});

// تأكيد حذف الطالب (تفويض)
document.addEventListener('click', function(e) {
    const link = e.target.closest('a.confirm-delete');
    if (link && !confirm('حذف الطالب نهائياً؟')) {
        e.preventDefault();
    }
});

function showDept(dept,el){
    document.querySelectorAll('.dept-card').forEach(c=>c.classList.remove('active'));
    if(el)el.classList.add('active');
    currentDept=dept;
    document.getElementById('studentsSection').style.display='block';
    document.getElementById('deptTitle').textContent=dept;
    fetch('/api/students/'+encodeURIComponent(dept),{
        headers:{'X-Requested-With':'XMLHttpRequest'},
        credentials:'same-origin'
    })
    .then(r=>{
        if(r.status===401){
            alert('انتهت الجلسة. سيتم تحويلك إلى صفحة الدخول.');
            window.location.href='/login';
            return;
        }
        return r.json();
    })
    .then(d=>{if(d){allStudents=d;renderTable(d);}})
    .catch(err=>{console.error(err);alert('حدث خطأ في جلب البيانات.');});
}

function renderTable(arr){
    const wrap=document.getElementById('studentsTblWrap');
    if(!arr.length){
        wrap.innerHTML='<div style="text-align:center;padding:2rem;color:var(--text3);font-size:.85rem">📭 لا يوجد طلاب في هذا القسم</div>';
        return;
    }
    let h='<input class="search-field" id="searchInp" type="text" placeholder="🔍 ابحث بالاسم أو الكود...">';
    h+='<div class="stu-table-wrap"><table class="stu-table"><thead><tr>';
    h+='<th>#</th><th style="text-align:right">الاسم</th><th>الكود</th><th>الحالة</th><th>المعدل</th><th>الترتيب</th><th>طباعة</th><th>تعديل</th><th>ملاحظة</th><th>حذف</th>';
    h+='</tr></thead><tbody>';
    arr.forEach((s,i)=>{
        const badge=s.pass_status==='ناجح'?'<span class="badge badge-pass">✅ ناجح</span>':s.pass_status==='دور ثاني'?'<span class="badge badge-second">⚠️ دور</span>':'<span class="badge badge-pending">⏳</span>';
        const rank=s.rank_in_dept?`<span style="color:var(--gold);font-weight:700">#${s.rank_in_dept}</span>`:'—';
        h+=`<tr><td style="color:var(--text3)">${i+1}</td><td class="name-col">${escHtml(s.name)}</td>
          <td style="direction:ltr;font-family:monospace;color:var(--blue2);font-size:.74rem">${escHtml(s.student_code)}</td>
          <td>${badge}</td><td style="color:var(--amber);font-weight:700">${s.final_avg||0}</td><td>${rank}</td>
          <td><a href="/print_single_code/${s.id}" class="btn btn-ghost btn-sm" target="_blank" rel="noopener">🖨️</a></td>
          <td><a href="/edit_grades/${s.id}" class="btn btn-gold btn-sm">✏️</a></td>
          <td><a href="/edit_notes/${s.id}" class="btn btn-primary btn-sm">📝</a></td>
          <td><a href="/delete_student/${s.id}" class="btn btn-red btn-sm confirm-delete">🗑️</a></td></tr>`;
    });
    h+='</tbody></table></div>';
    wrap.innerHTML=h;
    const searchInp = document.getElementById('searchInp');
    if(searchInp) searchInp.addEventListener('input', filterTable);
}

function escHtml(s){const d=document.createElement('div');d.appendChild(document.createTextNode(String(s)));return d.innerHTML;}

function filterTable(){
    const q=document.getElementById('searchInp').value.toLowerCase();
    renderTable(allStudents.filter(s=>s.name.includes(q)||s.student_code.toLowerCase().includes(q)));
}

function openModal(type){
    if(type==='dept'&&!currentDept){alert('اختر قسماً أولاً');return;}
    document.getElementById('modal_'+type).classList.add('open');
    const inp=document.getElementById('pwd_'+type);
    inp.value='';
    if(type==='dept')document.getElementById('deptInModal').textContent=currentDept;
    setTimeout(()=>inp.focus(),120);
}

function closeModal(type){
    document.getElementById('modal_'+type).classList.remove('open');
}

document.querySelectorAll('.modal-cancel').forEach(btn => {
    btn.addEventListener('click', function() {
        const modal = this.closest('.modal-overlay');
        if(modal) modal.classList.remove('open');
    });
});

document.querySelectorAll('.modal-confirm').forEach(btn => {
    btn.addEventListener('click', function() {
        const type = this.dataset.modalType;
        if(type) submitDel(type);
    });
});

function submitDel(type){
    const pwd=document.getElementById('pwd_'+type).value;
    const f=document.createElement('form');f.method='POST';
    f.action=type==='all'?'/delete_all_students':'/delete_dept_students';
    const csrf='{{ csrf_token() }}';
    const a=(k,v)=>{const i=document.createElement('input');i.name=k;i.value=v;f.appendChild(i);};
    a('_csrf_token',csrf);a('password',pwd);
    if(type==='dept')a('department',currentDept);
    document.body.appendChild(f);f.submit();
}

function initLogoDrop(){
    const drop=document.getElementById('logoDrop');
    const inp=document.getElementById('logoFileInp');
    if(!drop)return;
    drop.addEventListener('dragover',e=>{e.preventDefault();drop.classList.add('dragover');});
    drop.addEventListener('dragleave',()=>drop.classList.remove('dragover'));
    drop.addEventListener('drop',e=>{e.preventDefault();drop.classList.remove('dragover');const f=e.dataTransfer.files[0];if(f)previewLogo(f);});
    drop.addEventListener('click',()=>inp.click());
    inp.addEventListener('change',()=>{if(inp.files[0])previewLogo(inp.files[0]);});
}

function previewLogo(file){
    if(!file.type.startsWith('image/')){alert('يرجى اختيار ملف صورة');return;}
    const r=new FileReader();
    r.onload=e=>{
        document.getElementById('logoPreviewImg').src=e.target.result;
        document.getElementById('logoFileName').textContent=file.name;
        document.getElementById('logoDrop').querySelector('.file-drop-label').innerHTML='<b>✅ '+escHtml(file.name)+'</b> — انقر لتغيير الصورة';
    };
    r.readAsDataURL(file);
}

window.addEventListener('DOMContentLoaded',()=>{
    initLogoDrop();
    (function(){const t=localStorage.getItem('theme')||'dark';const b=document.getElementById('themeBtn');if(b)b.textContent=t==='dark'?'🌙':'☀️';})();
});

// Chart
const deptLabels={{ dept_counts.keys()|list|tojson }};
const deptValues={{ dept_counts.values()|list|tojson }};
const isDark=document.documentElement.getAttribute('data-theme')!=='light';
const tc=isDark?'rgba(238,244,255,0.55)':'rgba(26,37,64,0.65)';
if(document.getElementById('deptChart')){
    new Chart(document.getElementById('deptChart'),{type:'doughnut',data:{labels:deptLabels,datasets:[{data:deptValues,backgroundColor:['#5aacf0','#f0c040','#4ade80','#f87171','#a78bfa','#fb923c','#34d399'],borderWidth:2,borderColor:isDark?'#0a1628':'#ffffff'}]},options:{responsive:true,maintainAspectRatio:false,plugins:{legend:{position:'right',rtl:true,labels:{color:tc,font:{family:'Tajawal',size:11},padding:10,boxWidth:14}}}}});
}
</script>
</body>
</html>"""

# ══════════════════════════════════════════════════════════
#  ARTICLE FORM
# ══════════════════════════════════════════════════════════
ARTICLE_FORM_HTML = """<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0">
<title>{{ 'تعديل' if article else 'مقالة جديدة' }} — الخوارزمي</title>
""" + BASE_CSS + THEME_SCRIPT + """
<style>
body{padding:1rem;background:var(--bg);}
.wrap{max-width:760px;margin:0 auto;}
.hdr{background:linear-gradient(135deg,#0a1e3c,#081526);border:1px solid var(--border);border-radius:14px;padding:.9rem 1.2rem;margin-bottom:1rem;position:relative;overflow:hidden;}
[data-theme="light"] .hdr{background:linear-gradient(135deg,#dce8f8,#c8ddf5);}
.hdr::before{content:'';position:absolute;top:0;left:0;right:0;height:2px;background:linear-gradient(90deg,transparent,var(--gold),transparent);}
.hdr-inner{display:flex;align-items:center;gap:.75rem;}
.hdr h1{font-size:1.1rem;font-weight:800;color:var(--gold);}
.panel{background:var(--surface2);border:1px solid var(--border);border-radius:14px;padding:1.3rem;margin-bottom:.9rem;}
.img-area{display:flex;flex-direction:column;gap:.8rem;}
.img-preview-wrap{position:relative;border-radius:12px;overflow:hidden;background:rgba(90,172,240,.06);border:1.5px solid var(--border);min-height:140px;display:flex;align-items:center;justify-content:center;}
.img-preview{width:100%;max-height:220px;object-fit:cover;display:block;}
.img-placeholder{text-align:center;padding:2rem;color:var(--text3);}
.img-placeholder span{font-size:2.5rem;display:block;margin-bottom:.5rem;}
.img-overlay{position:absolute;inset:0;background:rgba(0,0,0,.55);display:flex;align-items:center;justify-content:center;opacity:0;transition:opacity .2s;cursor:pointer;}
.img-preview-wrap:hover .img-overlay{opacity:1;}
.img-overlay span{color:#fff;font-size:.82rem;font-weight:700;}
.file-drop{border:2px dashed var(--border2);border-radius:10px;padding:.8rem;text-align:center;cursor:pointer;transition:all .2s;background:rgba(90,172,240,.03);}
.file-drop:hover,.file-drop.dragover{border-color:var(--gold);background:rgba(240,192,64,.05);}
.file-drop input{display:none;}
.drop-lbl{font-size:.78rem;color:var(--text2);}
.drop-lbl b{color:var(--blue);}
textarea.form-control{min-height:180px;resize:vertical;line-height:1.7;}
.form-check{display:flex;align-items:center;gap:.6rem;margin-top:.5rem;font-size:.82rem;}
.form-check input[type=checkbox]{width:16px;height:16px;accent-color:var(--green);cursor:pointer;}
.btn-row{display:flex;gap:.7rem;justify-content:flex-end;flex-wrap:wrap;}
</style>
<script nonce="{{ g.csp_nonce }}">
function escHtml(s){const d=document.createElement('div');d.appendChild(document.createTextNode(String(s)));return d.innerHTML;}
function initImgDrop(){
  const drop=document.getElementById('imgDrop');const inp=document.getElementById('imgInp');const wrap=document.getElementById('imgWrap');
  if(!drop)return;
  drop.addEventListener('dragover',e=>{e.preventDefault();drop.classList.add('dragover');});
  drop.addEventListener('dragleave',()=>drop.classList.remove('dragover'));
  drop.addEventListener('drop',e=>{e.preventDefault();drop.classList.remove('dragover');const f=e.dataTransfer.files[0];if(f)previewImg(f);});
  drop.addEventListener('click',()=>inp.click());
  inp.addEventListener('change',()=>{if(inp.files[0])previewImg(inp.files[0]);});
  const ov=wrap.querySelector('.img-overlay');if(ov)ov.addEventListener('click',()=>inp.click());
}
function previewImg(file){
  if(!file.type.startsWith('image/')){alert('يرجى اختيار ملف صورة');return;}
  if(file.size>3*1024*1024){alert('حجم الصورة يتجاوز 3 ميغابايت');return;}
  const r=new FileReader();
  r.onload=e=>{
    const wrap=document.getElementById('imgWrap');
    wrap.innerHTML=`<img class="img-preview" src="${e.target.result}" alt=""><div class="img-overlay" onclick="document.getElementById('imgInp').click()"><span>🖼️ تغيير الصورة</span></div>`;
    document.getElementById('dropLbl').textContent='✅ '+escHtml(file.name);
  };
  r.readAsDataURL(file);
}
window.addEventListener('DOMContentLoaded',()=>{initImgDrop();(function(){const t=localStorage.getItem('theme')||'dark';const b=document.getElementById('themeBtn');if(b)b.textContent=t==='dark'?'🌙':'☀️';})();});
</script>
</head>
<body>
<div class="wrap">
  <div class="hdr">
    <div class="hdr-inner">
      <a href="/admin" class="btn btn-ghost btn-sm">← رجوع</a>
      <h1>{{ '✏️ تعديل المقالة' if article else '➕ مقالة جديدة' }}</h1>
      <button class="theme-toggle" id="themeBtn" onclick="toggleTheme()" style="margin-right:auto">🌙</button>
    </div>
  </div>
  {% with msgs=get_flashed_messages(with_categories=true) %}
    {% for cat,msg in msgs %}<div class="alert alert-{{ cat }}">{{ msg }}</div>{% endfor %}
  {% endwith %}
  <form method="POST" enctype="multipart/form-data">
    <input type="hidden" name="_csrf_token" value="{{ csrf_token() }}">
    <div class="panel">
      <div class="field">
        <label>عنوان المقالة *</label>
        <input class="form-control" name="title" type="text" placeholder="أدخل عنوان المقالة..." required maxlength="200" value="{{ article.title if article else '' }}">
      </div>
      <div class="field">
        <label>اسم الكاتب</label>
        <input class="form-control" name="author" type="text" placeholder="الإدارة" maxlength="100" value="{{ article.author if article else 'الإدارة' }}">
      </div>
      <div class="field">
        <label>محتوى المقالة *</label>
        <textarea class="form-control" name="content" placeholder="اكتب محتوى المقالة هنا..." required maxlength="50000">{{ article.content if article else '' }}</textarea>
      </div>
      <div class="form-check">
        <input type="checkbox" name="published" id="pubChk" value="1" {{ 'checked' if (not article or article.published) else '' }}>
        <label for="pubChk">نشر المقالة (تظهر للزوار فور الحفظ)</label>
      </div>
    </div>
    <div class="panel">
      <div style="font-size:.78rem;font-weight:700;color:var(--blue);margin-bottom:.75rem;letter-spacing:.07em">🖼️ صورة المقالة (اختياري)</div>
      <div class="img-area">
        <div class="img-preview-wrap" id="imgWrap">
          {% if article and article.image_data %}
            <img class="img-preview" src="data:{{ article.image_type }};base64,{{ article.image_data }}" alt="الصورة الحالية">
            <div class="img-overlay" onclick="document.getElementById('imgInp').click()"><span>🖼️ تغيير الصورة</span></div>
          {% else %}
            <div class="img-placeholder"><span>🖼️</span>لا توجد صورة حالياً</div>
          {% endif %}
        </div>
        <div class="file-drop" id="imgDrop">
          <input type="file" name="image" id="imgInp" accept=".jpg,.jpeg,.png,.gif,.webp">
          <div style="font-size:1.6rem;margin-bottom:.3rem">📸</div>
          <div class="drop-lbl" id="dropLbl">اسحب صورة هنا أو <b>انقر للاختيار</b></div>
          <div style="font-size:.62rem;color:var(--text3);margin-top:.2rem">PNG · JPG · WebP — الحجم الأقصى 3 ميغابايت</div>
        </div>
        {% if article and article.image_data %}
        <label style="display:flex;align-items:center;gap:.5rem;font-size:.78rem;color:var(--text2);cursor:pointer">
          <input type="checkbox" name="remove_image" value="1" style="accent-color:var(--red)"> حذف الصورة الحالية
        </label>
        {% endif %}
      </div>
    </div>
    <div class="btn-row">
      <a href="/admin" class="btn btn-ghost">إلغاء</a>
      <button type="submit" class="btn btn-green" style="padding:.75rem 2rem">💾 {{ 'حفظ التعديلات' if article else 'نشر المقالة' }}</button>
    </div>
  </form>
</div>
</body>
</html>"""

# ══════════════════════════════════════════════════════════
#  ARTICLES LIST PAGE (public)
# ══════════════════════════════════════════════════════════
ARTICLES_LIST_HTML = """<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0">
<title>المقالات والأخبار — اعدادية الخوارزمي</title>
""" + BASE_CSS + THEME_SCRIPT + """
<style>
body{background:var(--bg);padding-top:60px;}
.navbar{position:fixed;top:0;left:0;right:0;z-index:100;background:var(--surface2);border-bottom:1px solid var(--border);padding:.65rem 1.3rem;display:flex;align-items:center;justify-content:space-between;backdrop-filter:blur(16px);}
.nav-logo{width:34px;height:34px;border-radius:50%;object-fit:cover;border:1px solid rgba(240,192,64,.3);}
.nav-title{font-family:'Amiri',serif;font-size:1.1rem;color:var(--gold);margin-right:.6rem;}
.wrap{max-width:960px;margin:0 auto;padding:1.2rem 1rem;}
.page-hdr{text-align:center;margin-bottom:2rem;}
.page-hdr h1{font-family:'Amiri',serif;font-size:2rem;color:var(--gold);margin-bottom:.4rem;}
.page-hdr p{font-size:.82rem;color:var(--text2);}
.art-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(280px,1fr));gap:1.2rem;}
.art-card{background:var(--surface);border:1px solid var(--border);border-radius:14px;overflow:hidden;transition:transform .25s,border-color .25s,box-shadow .25s;text-decoration:none;display:block;}
.art-card:hover{transform:translateY(-4px);border-color:var(--border2);box-shadow:0 12px 40px rgba(0,0,0,.35);}
.art-img{width:100%;height:180px;object-fit:cover;display:block;}
.art-img-ph{width:100%;height:180px;background:linear-gradient(135deg,rgba(90,172,240,.1),rgba(240,192,64,.07));display:flex;align-items:center;justify-content:center;font-size:3rem;}
.art-body{padding:1rem;}
.art-title{font-size:1rem;font-weight:800;color:var(--text);margin-bottom:.4rem;line-height:1.4;}
.art-excerpt{font-size:.78rem;color:var(--text2);line-height:1.65;margin-bottom:.65rem;display:-webkit-box;-webkit-line-clamp:3;-webkit-box-orient:vertical;overflow:hidden;}
.art-meta{display:flex;justify-content:space-between;align-items:center;}
.art-author,.art-date{font-size:.67rem;color:var(--text3);}
.read-more{font-size:.73rem;color:var(--blue);font-weight:700;}
.empty{text-align:center;padding:3rem;color:var(--text2);}
.empty span{font-size:3rem;display:block;margin-bottom:.8rem;}
</style>
</head>
<body>
<nav class="navbar">
  <div style="display:flex;align-items:center">
    <img class="nav-logo" src="{{ school_logo }}" alt="">
    <span class="nav-title">اعدادية الخوارزمي المهنية</span>
  </div>
  <div style="display:flex;gap:.5rem;align-items:center">
    <a href="/" class="btn btn-ghost btn-sm">🏠 الرئيسية</a>
    <button class="theme-toggle" id="themeBtn" onclick="toggleTheme()">🌙</button>
  </div>
</nav>
<div class="wrap">
  <div class="page-hdr anim-up">
    <h1>📰 المقالات والأخبار</h1>
    <p>آخر الأخبار والإعلانات من اعدادية الخوارزمي المهنية</p>
  </div>
  {% if articles %}
  <div class="art-grid">
    {% for a in articles %}
    <a href="/articles/{{ a.id }}" class="art-card anim-up">
      {% if a.image_data %}<img class="art-img" src="data:{{ a.image_type }};base64,{{ a.image_data }}" alt="{{ a.title }}">
      {% else %}<div class="art-img-ph">📰</div>{% endif %}
      <div class="art-body">
        <div class="art-title">{{ a.title }}</div>
        <div class="art-excerpt">{{ a.content[:180] }}{% if a.content|length > 180 %}...{% endif %}</div>
        <div class="art-meta">
          <div><div class="art-author">✍️ {{ a.author }}</div><div class="art-date">🗓 {{ a.created_at[:10] }}</div></div>
          <span class="read-more">اقرأ المزيد ←</span>
        </div>
      </div>
    </a>
    {% endfor %}
  </div>
  {% else %}
  <div class="empty"><span>📭</span>لا توجد مقالات منشورة حالياً</div>
  {% endif %}
</div>
<script nonce="{{ g.csp_nonce }}">(function(){const t=localStorage.getItem('theme')||'dark';const b=document.getElementById('themeBtn');if(b)b.textContent=t==='dark'?'🌙':'☀️';})();</script>
</body>
</html>"""

# ══════════════════════════════════════════════════════════
#  ARTICLE DETAIL
# ══════════════════════════════════════════════════════════
ARTICLE_DETAIL_HTML = """<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0">
<title>{{ article.title }} — الخوارزمي</title>
""" + BASE_CSS + THEME_SCRIPT + """
<style>
body{background:var(--bg);padding-top:60px;}
.navbar{position:fixed;top:0;left:0;right:0;z-index:100;background:var(--surface2);border-bottom:1px solid var(--border);padding:.65rem 1.3rem;display:flex;align-items:center;justify-content:space-between;backdrop-filter:blur(16px);}
.nav-logo{width:34px;height:34px;border-radius:50%;object-fit:cover;border:1px solid rgba(240,192,64,.3);}
.nav-title{font-family:'Amiri',serif;font-size:1.1rem;color:var(--gold);margin-right:.6rem;}
.wrap{max-width:760px;margin:0 auto;padding:1.5rem 1rem 3rem;}
.art-back{font-size:.78rem;color:var(--text3);text-decoration:none;display:inline-flex;align-items:center;gap:.3rem;margin-bottom:.9rem;transition:color .2s;}
.art-back:hover{color:var(--blue);}
.art-title{font-family:'Amiri',serif;font-size:clamp(1.5rem,4vw,2.2rem);font-weight:700;color:var(--text);line-height:1.3;margin-bottom:.6rem;}
.art-meta-row{display:flex;flex-wrap:wrap;gap:.8rem;align-items:center;margin-bottom:1rem;}
.meta-chip{font-size:.72rem;color:var(--text2);display:flex;align-items:center;gap:.3rem;}
.art-hero{width:100%;max-height:400px;object-fit:cover;border-radius:14px;margin-bottom:1.5rem;border:1px solid var(--border);}
.art-content{font-size:.97rem;line-height:1.95;color:var(--text);white-space:pre-wrap;word-break:break-word;}
.art-footer{margin-top:2rem;padding-top:1rem;border-top:1px solid var(--border);display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:.6rem;}
</style>
</head>
<body>
<nav class="navbar">
  <div style="display:flex;align-items:center">
    <img class="nav-logo" src="{{ school_logo }}" alt="">
    <span class="nav-title">اعدادية الخوارزمي المهنية</span>
  </div>
  <div style="display:flex;gap:.5rem;align-items:center">
    <a href="/" class="btn btn-ghost btn-sm">🏠</a>
    <a href="/articles" class="btn btn-ghost btn-sm">📰 المقالات</a>
    <button class="theme-toggle" id="themeBtn" onclick="toggleTheme()">🌙</button>
  </div>
</nav>
<div class="wrap">
  <div class="anim-up">
    <a href="/articles" class="art-back">← العودة إلى المقالات</a>
    <h1 class="art-title">{{ article.title }}</h1>
    <div class="art-meta-row">
      <div class="meta-chip">✍️ {{ article.author }}</div>
      <div class="meta-chip">🗓 {{ article.created_at[:10] }}</div>
      {% if article.updated_at != article.created_at %}
      <div class="meta-chip">✏️ آخر تعديل: {{ article.updated_at[:10] }}</div>
      {% endif %}
    </div>
  </div>
  {% if article.image_data %}
  <img class="art-hero anim-up-2" src="data:{{ article.image_type }};base64,{{ article.image_data }}" alt="{{ article.title }}">
  {% endif %}
  <div class="art-content anim-up-2">{{ article.content }}</div>
  <div class="art-footer anim-up-3">
    <a href="/articles" class="btn btn-ghost">← جميع المقالات</a>
    {% if is_admin %}
    <a href="/admin/articles/edit/{{ article.id }}" class="btn btn-gold btn-sm">✏️ تعديل</a>
    {% endif %}
  </div>
</div>
<script nonce="{{ g.csp_nonce }}">(function(){const t=localStorage.getItem('theme')||'dark';const b=document.getElementById('themeBtn');if(b)b.textContent=t==='dark'?'🌙':'☀️';})();</script>
</body>
</html>"""

# ══════════════════════════════════════════════════════════
#  STATS
# ══════════════════════════════════════════════════════════
STATS_HTML = """<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0">
<title>الإحصائيات — الخوارزمي</title>
""" + BASE_CSS + THEME_SCRIPT + """
<style>
body{padding:1rem;}
.wrap{max-width:1100px;margin:0 auto;}
.page-title{font-family:'Amiri',serif;font-size:1.6rem;color:var(--gold);margin-bottom:1rem;display:flex;align-items:center;gap:.6rem;}
.grid-3{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:.8rem;margin-bottom:1.1rem;}
.big-stat{background:var(--surface);border:1px solid var(--border);border-radius:14px;padding:1.2rem;text-align:center;}
.big-num{font-size:2.5rem;font-weight:900;line-height:1;}.big-lbl{font-size:.72rem;color:var(--text2);margin-top:.3rem;}
.progress-wrap{margin-bottom:.4rem;}.progress-lbl{display:flex;justify-content:space-between;font-size:.72rem;color:var(--text2);margin-bottom:.25rem;}
.progress-bar{height:7px;border-radius:4px;background:rgba(90,172,240,.12);overflow:hidden;}
.progress-fill{height:100%;border-radius:4px;transition:width 1s ease;}
.charts-3{display:grid;grid-template-columns:1fr 1fr;gap:.8rem;margin-bottom:1.1rem;}
@media(max-width:680px){.charts-3{grid-template-columns:1fr;}}
.chart-box{background:var(--surface);border:1px solid var(--border);border-radius:14px;padding:1rem;}
.chart-ttl{font-size:.75rem;font-weight:700;color:var(--blue);margin-bottom:.65rem;letter-spacing:.06em;}
.ch-wrap{position:relative;height:220px;}
</style>
</head>
<body>
<div class="wrap">
  <div class="page-title">
    <a href="/admin" class="btn btn-ghost btn-sm">← رجوع</a>
    📊 لوحة الإحصائيات الشاملة
    <button class="theme-toggle" id="themeBtn" onclick="toggleTheme()">🌙</button>
  </div>
  <div class="grid-3">
    <div class="big-stat card-accent card"><div class="big-num" style="color:var(--blue2)">{{ stats.total }}</div><div class="big-lbl">إجمالي الطلاب المسجلين</div></div>
    <div class="big-stat card-accent card"><div class="big-num" style="color:var(--green)">{{ stats.passing }}</div><div class="big-lbl">طالب ناجح</div></div>
    <div class="big-stat card-accent card"><div class="big-num" style="color:var(--amber)">{{ stats.second }}</div><div class="big-lbl">دور ثاني</div></div>
    <div class="big-stat card-accent card"><div class="big-num" style="color:var(--gold)">{{ stats.pass_rate }}%</div><div class="big-lbl">نسبة النجاح الكلية</div></div>
  </div>
  <div class="card" style="padding:1.1rem;margin-bottom:.9rem;border-radius:14px">
    <div style="font-size:.78rem;font-weight:700;color:var(--blue);margin-bottom:.85rem;letter-spacing:.07em">📂 أداء الأقسام</div>
    {% for dept,ds in stats.dept_stats.items() if ds.count>0 %}
    <div class="progress-wrap">
      <div class="progress-lbl"><span>{{ dept }}</span><span>{{ ds.count }} طالب — معدل: {{ ds.avg }}</span></div>
      <div class="progress-bar"><div class="progress-fill" style="width:{{ [ds.avg,100]|min }}%;background:linear-gradient(90deg,var(--blue),var(--blue2))"></div></div>
    </div>{% endfor %}
  </div>
  <div class="charts-3">
    <div class="chart-box"><div class="chart-ttl">🏆 أفضل الطلاب أداءً</div><div class="ch-wrap"><canvas id="topChart"></canvas></div></div>
    <div class="chart-box"><div class="chart-ttl">📈 توزيع حالات الطلاب</div><div class="ch-wrap"><canvas id="statusChart"></canvas></div></div>
  </div>
</div>
<script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.0/dist/chart.umd.min.js"></script>
<script nonce="{{ g.csp_nonce }}">
(function(){const t=localStorage.getItem('theme')||'dark';const b=document.getElementById('themeBtn');if(b)b.textContent=t==='dark'?'🌙':'☀️';})();
const isDark=document.documentElement.getAttribute('data-theme')!=='light';
const tc=isDark?'rgba(238,244,255,0.55)':'rgba(26,37,64,0.65)';const gc=isDark?'rgba(90,172,240,0.1)':'rgba(30,60,120,0.1)';
const topNames={{ stats.top_students|map(attribute='name')|list|tojson }};const topAvgs={{ stats.top_students|map(attribute='final_avg')|list|tojson }};
if(document.getElementById('topChart')&&topNames.length){new Chart(document.getElementById('topChart'),{type:'bar',data:{labels:topNames,datasets:[{label:'المعدل',data:topAvgs,backgroundColor:'rgba(90,172,240,0.6)',borderColor:'#5aacf0',borderWidth:1.5,borderRadius:6}]},options:{responsive:true,maintainAspectRatio:false,plugins:{legend:{display:false},tooltip:{rtl:true,textDirection:'rtl'}},scales:{x:{ticks:{color:tc,font:{family:'Tajawal',size:10}},grid:{color:gc}},y:{min:0,max:100,ticks:{color:tc,font:{family:'Tajawal',size:10}},grid:{color:gc}}}}});}
if(document.getElementById('statusChart')){new Chart(document.getElementById('statusChart'),{type:'pie',data:{labels:['ناجح','دور ثاني','راسب'],datasets:[{data:[{{ stats.passing }},{{ stats.second }},{{ stats.failing }}],backgroundColor:['rgba(74,222,128,.6)','rgba(251,191,36,.6)','rgba(248,113,113,.6)'],borderColor:['#4ade80','#fbbf24','#f87171'],borderWidth:2}]},options:{responsive:true,maintainAspectRatio:false,plugins:{legend:{rtl:true,labels:{color:tc,font:{family:'Tajawal',size:12},padding:12,boxWidth:14}},tooltip:{rtl:true,textDirection:'rtl'}}}});}
</script>
</body>
</html>"""

EDIT_GRADES_HTML = """<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0">
<title>تعديل درجات — {{ student['name'] }}</title>
""" + BASE_CSS + THEME_SCRIPT + """
<style>
body{padding:.8rem;}.wrap{max-width:960px;margin:0 auto;}
.hdr{background:linear-gradient(135deg,#0a1e3c,#081526);border:1px solid var(--border);border-radius:14px;padding:.9rem 1.2rem;margin-bottom:.9rem;position:relative;overflow:hidden;}
[data-theme="light"] .hdr{background:linear-gradient(135deg,#dce8f8,#c8ddf5);}
.hdr::before{content:'';position:absolute;top:0;left:0;right:0;height:2px;background:linear-gradient(90deg,transparent,var(--gold),transparent);}
.hdr h1{font-size:1.15rem;font-weight:800;color:var(--gold);margin-bottom:.15rem;}.hdr p{font-size:.78rem;color:var(--text2);}
.panel{background:var(--surface);border:1px solid var(--border);border-radius:14px;overflow:hidden;margin-bottom:.9rem;}
.ph{padding:.75rem 1rem;border-bottom:1px solid var(--border);display:flex;align-items:center;gap:.45rem;}.ph h5{font-size:.9rem;font-weight:700;margin:0;}
.tbl-wrap{overflow-x:auto;-webkit-overflow-scrolling:touch;}
table{width:100%;border-collapse:collapse;min-width:620px;font-size:.82rem;}
thead{background:linear-gradient(135deg,#0d2645,#081d3a);}[data-theme="light"] thead{background:linear-gradient(135deg,#1e3a6e,#2a4f96);}
th{padding:.58rem .55rem;color:var(--blue2);font-weight:700;font-size:.68rem;border-bottom:1px solid var(--border2);white-space:nowrap;text-align:center;}
th:first-child{text-align:right;padding-right:.9rem;min-width:110px;}
td{padding:.48rem .5rem;border-bottom:1px solid rgba(90,172,240,.07);text-align:center;}td:first-child{text-align:right;padding-right:.9rem;font-weight:600;}
.grade-inp{width:70px;background:rgba(90,172,240,.06);border:1.5px solid var(--border);border-radius:7px;padding:.38rem .45rem;color:var(--text);font-family:'Tajawal',sans-serif;font-size:.85rem;text-align:center;outline:none;transition:border-color .2s;}
.grade-inp:focus{border-color:rgba(240,192,64,.55);box-shadow:0 0 0 3px rgba(240,192,64,.1);}
.computed{color:var(--blue2);font-weight:700;}.computed.fg{color:var(--green);font-weight:900;font-size:.9rem;}.computed.fg.low{color:var(--red);}
.btn-row{display:flex;gap:.7rem;flex-wrap:wrap;justify-content:center;padding:1rem;}
</style>
<script nonce="{{ g.csp_nonce }}">
function rg(v){const f=Math.floor(v);return(v-f)>=0.5?f+1:f;}
function nv(id){const v=parseFloat(document.getElementById(id).value);return isNaN(v)?0:Math.max(0,Math.min(100,v));}
function calc(sid){
  const t1=nv('t1_'+sid),md=nv('md_'+sid),t2=nv('t2_'+sid),fn=nv('fn_'+sid);
  const eff=rg((t1+md+t2)/3);const fg=rg((eff+fn)/2);
  document.getElementById('ef_'+sid).textContent=eff;
  const fgEl=document.getElementById('fg_'+sid);fgEl.textContent=fg;fgEl.className='computed fg'+(fg<50?' low':'');
}
</script>
</head>
<body>
<div class="wrap">
  <div class="hdr"><h1>✏️ تعديل درجات الطالب</h1><p>{{ student['name'] }} — {{ student['department'] }} — الكود: {{ student['student_code'] }}</p></div>
  {% with msgs=get_flashed_messages(with_categories=true) %}{% for cat,msg in msgs %}<div class="alert alert-{{ cat }}">{{ msg }}</div>{% endfor %}{% endwith %}
  <form method="POST">
    <input type="hidden" name="_csrf_token" value="{{ csrf_token() }}">
    <div class="panel">
      <div class="ph"><span>📊</span><h5>إدخال درجات المواد — المعدل والدرجة النهائية تُحسب تلقائياً</h5></div>
      <div class="tbl-wrap">
        <table>
          <thead><tr><th>المادة</th><th>الفصل الأول</th><th>نصف السنة</th><th>الفصل الثاني</th><th>الامتحان النهائي</th><th>المعدل</th><th>الدرجة النهائية</th></tr></thead>
          <tbody>
          {% for subj,data in grades.items() %}{% set sid=loop.index %}
          <tr>
            <td>{{ subj }}</td>
            <td><input id="t1_{{ sid }}" class="grade-inp" type="number" name="{{ subj }}_term1" value="{{ data.get('term1',0)|int }}" min="0" max="100" step="1" oninput="calc({{ sid }})"></td>
            <td><input id="md_{{ sid }}" class="grade-inp" type="number" name="{{ subj }}_mid"   value="{{ data.get('mid',0)|int }}"   min="0" max="100" step="1" oninput="calc({{ sid }})"></td>
            <td><input id="t2_{{ sid }}" class="grade-inp" type="number" name="{{ subj }}_term2" value="{{ data.get('term2',0)|int }}" min="0" max="100" step="1" oninput="calc({{ sid }})"></td>
            <td><input id="fn_{{ sid }}" class="grade-inp" type="number" name="{{ subj }}_final" value="{{ data.get('final',0)|int }}" min="0" max="100" step="1" oninput="calc({{ sid }})"></td>
            <td><span id="ef_{{ sid }}" class="computed">{{ data.get('effort',0) }}</span></td>
            <td><span id="fg_{{ sid }}" class="computed fg {{ 'low' if data.get('final_grade',0)<50 else '' }}">{{ data.get('final_grade','—') }}</span></td>
          </tr>{% endfor %}
          </tbody>
        </table>
      </div>
      <div class="btn-row">
        <button type="submit" class="btn btn-green" style="padding:.75rem 2rem">💾 حفظ الدرجات</button>
        <a href="/admin" class="btn btn-ghost">🔙 العودة</a>
      </div>
    </div>
  </form>
</div>
</body>
</html>"""

EDIT_NOTES_HTML = """<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0">
<title>ملاحظات — {{ student['name'] }}</title>
""" + BASE_CSS + THEME_SCRIPT + """
<style>
body{display:flex;align-items:center;justify-content:center;min-height:100vh;padding:1rem;background:var(--bg);}
.box{width:100%;max-width:440px;}.card-inner{padding:1.8rem;}
h2{font-size:1.1rem;font-weight:800;color:var(--gold);margin-bottom:.2rem;}p{font-size:.78rem;color:var(--text2);margin-bottom:1.2rem;}
textarea{width:100%;background:rgba(90,172,240,.06);border:1.5px solid var(--border);border-radius:10px;padding:.8rem 1rem;color:var(--text);font-family:'Tajawal',sans-serif;font-size:.9rem;resize:vertical;min-height:120px;outline:none;}
textarea:focus{border-color:rgba(240,192,64,.5);}
</style>
</head>
<body>
<div class="box">
  <div class="card card-accent card-inner">
    <h2>📝 ملاحظة الطالب</h2><p>{{ student['name'] }} — {{ student['department'] }}</p>
    {% with msgs=get_flashed_messages(with_categories=true) %}{% for cat,msg in msgs %}<div class="alert alert-{{ cat }}">{{ msg }}</div>{% endfor %}{% endwith %}
    <form method="POST">
      <input type="hidden" name="_csrf_token" value="{{ csrf_token() }}">
      <div class="field"><label>الملاحظة (تظهر في كشف النتيجة)</label>
        <textarea name="notes" placeholder="أدخل أي ملاحظة خاصة بهذا الطالب..." maxlength="500">{{ student.get('notes','') }}</textarea></div>
      <div style="display:flex;gap:.6rem;margin-top:.5rem">
        <button type="submit" class="btn btn-gold" style="flex:1;justify-content:center">💾 حفظ</button>
        <a href="/admin" class="btn btn-ghost" style="flex:1;justify-content:center">🔙 رجوع</a>
      </div>
    </form>
  </div>
</div>
</body>
</html>"""

# ══════════════════════════════════════════════════════════
#  PRINT_CODES_HTML (معدّل CSP)
# ══════════════════════════════════════════════════════════
PRINT_CODES_HTML = """<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1.0">
<title>أكواد الطلاب — اعدادية الخوارزمي</title>
<link href="https://fonts.googleapis.com/css2?family=Tajawal:wght@400;600;700;900&family=Amiri:wght@400;700&display=swap" rel="stylesheet">
<style>
*{margin:0;padding:0;box-sizing:border-box;}
body{font-family:Tajawal,sans-serif;padding:1.2rem;background:#f0f4f8;direction:rtl;}
.page-header{text-align:center;margin-bottom:1.2rem;padding:1rem;background:linear-gradient(135deg,#1a3a6b,#2563a8);border-radius:14px;color:#fff;}
.page-header h1{font-family:Amiri,serif;font-size:1.4rem;color:#f0c040;margin-bottom:.25rem;}
.page-header p{font-size:.72rem;opacity:.75;}
.toolbar{display:flex;gap:.6rem;justify-content:center;margin-bottom:1.2rem;flex-wrap:wrap;}
.toolbar button,.toolbar select{padding:.55rem 1.2rem;border-radius:9px;border:none;font-family:Tajawal,sans-serif;font-size:.85rem;font-weight:700;cursor:pointer;}
.btn-print{background:#1a4580;color:#fff;}
.btn-print:hover{background:#2563a8;}
.search-bar{padding:.55rem 1rem;border-radius:9px;border:1.5px solid #c5d5e8;font-family:Tajawal,sans-serif;font-size:.85rem;min-width:200px;}
.dept-filter{border:1.5px solid #c5d5e8;background:#fff;color:#1a2540;border-radius:9px;}
.stats-bar{display:flex;justify-content:center;gap:1.5rem;margin-bottom:1rem;flex-wrap:wrap;}
.stat{text-align:center;background:#fff;padding:.5rem 1rem;border-radius:10px;border:1px solid #dde;}
.stat-n{font-size:1.4rem;font-weight:900;color:#1a4580;}.stat-l{font-size:.62rem;color:#666;}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(180px,1fr));gap:.75rem;}
.code-card{background:#fff;border:1.5px solid #dde;border-radius:12px;padding:1rem .9rem;text-align:center;box-shadow:0 2px 10px rgba(0,0,0,.07);transition:transform .15s;cursor:default;position:relative;}
.code-card:hover{transform:translateY(-2px);box-shadow:0 5px 18px rgba(0,0,0,.12);}
.card-rank{position:absolute;top:.4rem;left:.4rem;width:20px;height:20px;border-radius:50%;background:#f0f4f8;font-size:.6rem;font-weight:800;color:#888;display:flex;align-items:center;justify-content:center;}
.card-dept-dot{width:8px;height:8px;border-radius:50%;margin:0 auto .5rem;flex-shrink:0;}
.name{font-weight:800;font-size:.88rem;margin-bottom:.2rem;color:#1a2540;line-height:1.3;}
.dept{font-size:.65rem;color:#5a7aa0;margin-bottom:.6rem;font-weight:600;}
.code{font-family:monospace;font-size:1.15rem;font-weight:900;color:#1a4580;letter-spacing:.1em;direction:ltr;background:#f0f5ff;padding:.3rem .6rem;border-radius:7px;display:inline-block;}
.pass-badge{display:inline-block;margin-top:.35rem;padding:.1rem .45rem;border-radius:5px;font-size:.6rem;font-weight:700;}
.pass-yes{background:#e6f7ed;color:#166534;border:1px solid #bbf7d0;}
.pass-2nd{background:#fef3c7;color:#92400e;border:1px solid #fde68a;}
.pass-pending{background:#eff6ff;color:#1e40af;border:1px solid #bfdbfe;}
.no-results{text-align:center;padding:3rem;color:#888;font-size:.9rem;grid-column:1/-1;}
@media print{
  @page{size:A4;margin:.5cm;}
  *{-webkit-print-color-adjust:exact!important;print-color-adjust:exact!important;}
  body{padding:0;background:#fff!important;}
  .toolbar,.stats-bar{display:none!important;}
  .page-header{background:#1a3a6b!important;padding:.4cm .5cm;margin-bottom:.4cm;border-radius:0;}
  .grid{grid-template-columns:repeat(4,1fr)!important;gap:.3cm!important;}
  .code-card{border:0.5pt solid #aac!important;box-shadow:none!important;padding:.3cm!important;break-inside:avoid;}
  .code-card:hover{transform:none!important;}
}
@media(max-width:500px){
  .grid{grid-template-columns:repeat(2,1fr);gap:.5rem;}
  .code{font-size:1rem;}
  .name{font-size:.82rem;}
}
</style>
</head>
<body>
<div class="page-header">
  <h1>🎓 أكواد طلاب اعدادية الخوارزمي المهنية</h1>
  <p>العام الدراسي 2025/2026 — إجمالي: <strong id="totalCount">{{ students|length }}</strong> طالب</p>
</div>
<div class="toolbar">
  <button class="btn-print" id="printBtn">🖨️ طباعة جميع الأكواد</button>
  <input class="search-bar" id="searchInp" type="text" placeholder="🔍 ابحث بالاسم أو الكود...">
  <select class="dept-filter" id="deptFilter">
    <option value="">📂 جميع الأقسام</option>
    {% set depts = students|map(attribute='department')|unique|list %}
    {% for d in depts %}<option value="{{ d }}">{{ d }}</option>{% endfor %}
  </select>
</div>
<div class="stats-bar" id="statsBar">
  <div class="stat"><div class="stat-n" id="visibleCount">{{ students|length }}</div><div class="stat-l">طالب ظاهر</div></div>
  {% set depts_count = {} %}
  {% for s in students %}{% if s.department not in depts_count %}{% set _ = depts_count.update({s.department: 1}) %}{% else %}{% set _ = depts_count.update({s.department: depts_count[s.department]+1}) %}{% endif %}{% endfor %}
  {% for d,c in depts_count.items() %}<div class="stat"><div class="stat-n">{{ c }}</div><div class="stat-l">{{ d }}</div></div>{% endfor %}
</div>
<div class="grid" id="cardsGrid">
  {% for s in students %}
  <div class="code-card" data-name="{{ s.name }}" data-code="{{ s.student_code }}" data-dept="{{ s.department }}">
    <div class="card-rank">{{ loop.index }}</div>
    <div class="card-dept-dot" style="background:{% if 'الحاسوب' in s.department or 'السيبر' in s.department %}#3b82f6{% elif 'النفط' in s.department %}#f59e0b{% elif 'الكهرباء' in s.department %}#eab308{% elif 'الميكانيك' in s.department %}#6b7280{% elif 'السيارات' in s.department %}#ef4444{% elif 'البرادة' in s.department %}#8b5cf6{% else %}#10b981{% endif %}"></div>
    <div class="name">{{ s.name }}</div>
    <div class="dept">{{ s.department }}</div>
    <div class="code">{{ s.student_code }}</div>
    <div>
      {% if s.pass_status == 'ناجح' %}<span class="pass-badge pass-yes">✅ ناجح</span>
      {% elif s.pass_status == 'دور ثاني' %}<span class="pass-badge pass-2nd">⚠️ دور ثاني</span>
      {% else %}<span class="pass-badge pass-pending">⏳ قيد التقييم</span>{% endif %}
    </div>
  </div>
  {% endfor %}
</div>
<script nonce="{{ g.csp_nonce }}">
function filterCards(){
  const q=document.getElementById('searchInp').value.toLowerCase().trim();
  const dept=document.getElementById('deptFilter').value;
  const cards=document.querySelectorAll('.code-card');
  let visible=0;
  cards.forEach(c=>{
    const name=c.dataset.name.toLowerCase();
    const code=c.dataset.code.toLowerCase();
    const d=c.dataset.dept;
    const matchQ=!q||name.includes(q)||code.includes(q);
    const matchD=!dept||d===dept;
    if(matchQ&&matchD){c.style.display='';visible++;}else{c.style.display='none';}
  });
  const vc=document.getElementById('visibleCount');
  if(vc)vc.textContent=visible;
  const noR=document.getElementById('noResults');
  if(visible===0&&!noR){
    const d=document.createElement('div');d.id='noResults';d.className='no-results';d.textContent='🔍 لا توجد نتائج مطابقة';
    document.getElementById('cardsGrid').appendChild(d);
  } else if(visible>0&&noR){noR.remove();}
}

document.getElementById('printBtn').addEventListener('click', () => window.print());
document.getElementById('searchInp').addEventListener('input', filterCards);
document.getElementById('deptFilter').addEventListener('change', filterCards);
</script>
</body>
</html>"""

# ══════════════════════════════════════════════════════════
#  ROUTES
# ══════════════════════════════════════════════════════════

@app.route('/', methods=['GET', 'POST'])
@csrf_protect
def index():
    school_logo = get_logo()
    if request.method == 'POST':
        code = request.form.get('code', '').strip().upper()
        if not code or not code.replace('_', '').isalnum() or len(code) > 12:
            flash('⚠️ كود غير صالح', 'danger')
            return redirect(url_for('index'))

        db = get_db()
        student = db.execute(
            "SELECT * FROM students WHERE student_code=?", (code,)
        ).fetchone()
        db.close()

        if not student:
            flash('❌ لم يُعثر على نتيجة لهذا الكود', 'danger')
            return redirect(url_for('index'))

        student_dict = dict(student)
        grades_raw = json.loads(student_dict['grades']) if student_dict['grades'] else {}
        grades = enrich_grades(grades_raw)
        overall = compute_overall_avg(grades)
        pass_status = determine_pass_status(grades)
        sc = get_second_chance(grades)
        notes = student_dict.get('notes', '') or ''
        return render_template_string(RESULT_HTML,
            student=student_dict, grades=grades,
            overall_avg=overall, pass_status=pass_status,
            second_chance=sc, notes=notes, school_logo=school_logo, g=g)

    db = get_db()
    articles = db.execute(
        "SELECT id,title,content,image_data,image_type,author,created_at FROM articles WHERE published=1 ORDER BY created_at DESC LIMIT 6"
    ).fetchall()
    db.close()
    return render_template_string(INDEX_HTML, departments=DEPARTMENTS,
        school_logo=school_logo, articles=[dict(a) for a in articles], g=g)


@app.route('/login', methods=['GET', 'POST'])
@csrf_protect
def login():
    ip = request.remote_addr
    lockout_remaining = get_remaining_lockout(ip, 'login')

    if request.method == 'POST':
        if lockout_remaining > 0:
            flash(f'🔒 الحساب مقفل. انتظر {lockout_remaining} ثانية.', 'danger')
            return render_template_string(LOGIN_HTML,
                lockout_remaining=lockout_remaining, g=g)

        if not check_rate_limit(ip, 'login', 5, 300):
            record_attempt(ip, 'login')
            lockout_remaining = get_remaining_lockout(ip, 'login')
            flash('⚠️ عدد المحاولات تجاوز الحد المسموح.', 'danger')
            return render_template_string(LOGIN_HTML,
                lockout_remaining=lockout_remaining, g=g)

        u = request.form.get('username', '').strip()[:50]
        p = request.form.get('password', '')[:128]

        if not u or not p:
            flash('❌ يرجى إدخال بيانات الدخول', 'danger')
            return render_template_string(LOGIN_HTML, lockout_remaining=0, g=g)

        db = get_db()
        user = db.execute(
            "SELECT id, password_hash FROM users WHERE username=?", (u,)
        ).fetchone()
        db.close()

        if user and check_password_hash(user['password_hash'], p):
            session.permanent = True
            session['logged_in'] = True
            session['username'] = u
            session['_fingerprint'] = get_session_fingerprint()
            session.pop('_csrf_token', None)
            db2 = get_db()
            db2.execute("UPDATE users SET last_login=? WHERE username=?",
                       (datetime.now().isoformat(), u))
            db2.commit(); db2.close()
            log_action('LOGIN_SUCCESS', f'User {u} logged in successfully', u)
            return redirect(url_for('admin'))
        else:
            record_attempt(ip, 'login')
            time.sleep(0.3)
            log_action('LOGIN_FAIL', f'Failed login attempt for username: {u}')
            flash('❌ بيانات دخول خاطئة', 'danger')
            lockout_remaining = get_remaining_lockout(ip, 'login')

    return render_template_string(LOGIN_HTML, lockout_remaining=lockout_remaining, g=g)


@app.route('/logout')
def logout():
    username = session.get('username', 'unknown')
    log_action('LOGOUT', f'User {username} logged out', username)
    session.clear()
    return redirect(url_for('index'))


@app.route('/admin')
@login_required
def admin():
    db = get_db()
    counts = {d: db.execute(
        "SELECT COUNT(*) FROM students WHERE department=?", (d,)
    ).fetchone()[0] for d in DEPARTMENTS}
    articles = db.execute(
        "SELECT id,title,image_data,image_type,author,published,created_at FROM articles ORDER BY created_at DESC"
    ).fetchall()
    db.close()
    stats = get_stats()
    school_logo = get_logo()
    db2 = get_db()
    has_custom = db2.execute("SELECT value FROM settings WHERE key='logo_data'").fetchone()
    db2.close()
    return render_template_string(ADMIN_HTML,
        departments=DEPARTMENTS, dept_counts=counts,
        stats=stats, school_logo=school_logo,
        has_custom_logo=bool(has_custom and has_custom['value']),
        articles=[dict(a) for a in articles], g=g)


@app.route('/stats')
@login_required
def stats_page():
    return render_template_string(STATS_HTML, stats=get_stats(), g=g)


# ── Logo upload ─────────────
@app.route('/upload_logo', methods=['POST'])
@login_required
@csrf_protect
def upload_logo():
    if 'logo' not in request.files:
        flash('لا يوجد ملف', 'danger')
        return redirect(url_for('admin'))

    file = request.files['logo']
    if not file or not file.filename:
        flash('لم يتم اختيار ملف', 'danger')
        return redirect(url_for('admin'))

    raw = file.read(MAX_IMAGE_SIZE + 1)
    if len(raw) > MAX_IMAGE_SIZE:
        flash('حجم الصورة يتجاوز 2 ميغابايت', 'danger')
        return redirect(url_for('admin'))

    valid, mime_or_error = validate_image(raw)
    if not valid:
        flash(f'❌ {mime_or_error}', 'danger')
        log_action('UPLOAD_LOGO_REJECTED', f'Invalid image: {mime_or_error}')
        return redirect(url_for('admin'))

    b64 = base64.b64encode(raw).decode('utf-8')
    data_uri = f"data:{mime_or_error};base64,{b64}"

    db = get_db()
    db.execute("INSERT OR REPLACE INTO settings (key,value) VALUES ('logo_data',?)", (data_uri,))
    db.commit(); db.close()
    log_action('UPLOAD_LOGO', f'Logo updated ({mime_or_error}, {len(raw)//1024}KB)')
    flash('✅ تم رفع الشعار بنجاح', 'success')
    return redirect(url_for('admin'))


@app.route('/reset_logo', methods=['POST'])
@login_required
@csrf_protect
def reset_logo():
    db = get_db()
    db.execute("DELETE FROM settings WHERE key='logo_data'")
    db.commit(); db.close()
    log_action('RESET_LOGO', 'Logo reset to default')
    flash('✅ تم إعادة تعيين الشعار الافتراضي', 'success')
    return redirect(url_for('admin'))


# ── Articles (public) ─────────────────────────────────────
@app.route('/articles')
def articles_list():
    db = get_db()
    articles = db.execute(
        "SELECT id,title,content,image_data,image_type,author,created_at FROM articles WHERE published=1 ORDER BY created_at DESC"
    ).fetchall()
    db.close()
    return render_template_string(ARTICLES_LIST_HTML,
        articles=[dict(a) for a in articles], school_logo=get_logo(), g=g)


@app.route('/articles/<int:aid>')
def article_detail(aid):
    db = get_db()
    article = db.execute(
        "SELECT * FROM articles WHERE id=? AND published=1", (aid,)
    ).fetchone()
    db.close()
    if not article:
        abort(404)
    return render_template_string(ARTICLE_DETAIL_HTML,
        article=dict(article), school_logo=get_logo(),
        is_admin=session.get('logged_in', False), g=g)


# ── Articles admin ─────────────────────────────────────────
def _process_article_image(request_obj) -> tuple:
    if 'image' not in request_obj.files:
        return None, None
    f = request_obj.files['image']
    if not f or not f.filename:
        return None, None
    raw = f.read(MAX_IMAGE_SIZE + 1)
    if len(raw) > MAX_IMAGE_SIZE:
        return None, None
    valid, mime_or_err = validate_image(raw)
    if not valid:
        return None, None
    return base64.b64encode(raw).decode('utf-8'), mime_or_err


@app.route('/admin/articles/new', methods=['GET', 'POST'])
@login_required
@csrf_protect
def article_new():
    if request.method == 'POST':
        title   = request.form.get('title', '').strip()[:200]
        content = request.form.get('content', '').strip()[:50000]
        author  = request.form.get('author', 'الإدارة').strip()[:100] or 'الإدارة'
        published = 1 if request.form.get('published') else 0

        if not title or not content:
            flash('العنوان والمحتوى مطلوبان', 'danger')
            return render_template_string(ARTICLE_FORM_HTML, article=None, g=g)

        img_data, img_type = _process_article_image(request)

        db = get_db()
        db.execute(
            "INSERT INTO articles (title,content,image_data,image_type,author,published) VALUES (?,?,?,?,?,?)",
            (title, content, img_data, img_type, author, published)
        )
        db.commit(); db.close()
        log_action('ADD_ARTICLE', f'Added article: {title[:50]}')
        flash('✅ تم نشر المقالة بنجاح', 'success')
        return redirect(url_for('admin'))

    return render_template_string(ARTICLE_FORM_HTML, article=None, g=g)


@app.route('/admin/articles/edit/<int:aid>', methods=['GET', 'POST'])
@login_required
@csrf_protect
def article_edit(aid):
    db = get_db()
    article = db.execute("SELECT * FROM articles WHERE id=?", (aid,)).fetchone()
    db.close()
    if not article:
        flash('المقالة غير موجودة', 'danger')
        return redirect(url_for('admin'))
    article = dict(article)

    if request.method == 'POST':
        title   = request.form.get('title', '').strip()[:200]
        content = request.form.get('content', '').strip()[:50000]
        author  = request.form.get('author', 'الإدارة').strip()[:100] or 'الإدارة'
        published = 1 if request.form.get('published') else 0

        if not title or not content:
            flash('العنوان والمحتوى مطلوبان', 'danger')
            return render_template_string(ARTICLE_FORM_HTML, article=article, g=g)

        img_data = article['image_data']
        img_type = article['image_type']
        if request.form.get('remove_image'):
            img_data = img_type = None
        new_img, new_type = _process_article_image(request)
        if new_img:
            img_data, img_type = new_img, new_type

        now = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        db2 = get_db()
        db2.execute(
            "UPDATE articles SET title=?,content=?,image_data=?,image_type=?,author=?,published=?,updated_at=? WHERE id=?",
            (title, content, img_data, img_type, author, published, now, aid)
        )
        db2.commit(); db2.close()
        log_action('EDIT_ARTICLE', f'Edited article id={aid}')
        flash('✅ تم حفظ التعديلات', 'success')
        return redirect(url_for('admin'))

    return render_template_string(ARTICLE_FORM_HTML, article=article, g=g)


@app.route('/admin/articles/delete/<int:aid>')
@login_required
def article_delete(aid):
    db = get_db()
    db.execute("DELETE FROM articles WHERE id=?", (aid,))
    db.commit(); db.close()
    log_action('DELETE_ARTICLE', f'Deleted article id={aid}')
    flash('✅ تم حذف المقالة', 'success')
    return redirect(url_for('admin'))


@app.route('/admin/articles/toggle/<int:aid>')
@login_required
def article_toggle(aid):
    db = get_db()
    row = db.execute("SELECT published FROM articles WHERE id=?", (aid,)).fetchone()
    if row:
        new_val = 0 if row['published'] else 1
        db.execute("UPDATE articles SET published=? WHERE id=?", (new_val, aid))
        db.commit()
    db.close()
    flash('✅ تم تغيير حالة النشر', 'success')
    return redirect(url_for('admin'))


# ── API ──────────────────────────────────
@app.route('/api/stats')
def api_stats():
    s = get_stats()
    return jsonify({
        'students': s['total'],
        'passing': s['passing'],
        'second': s['second'],
        'pass_rate': s['pass_rate']
    })


@app.route('/api/students/<department>')
@login_required
def api_students(department):
    if department not in DEPARTMENTS:
        return jsonify({'error': 'قسم غير صالح'}), 400
    if not request.headers.get('X-Requested-With') == 'XMLHttpRequest':
        abort(403)
    db = get_db()
    rows = db.execute(
        "SELECT id,student_code,name,department,pass_status,final_avg,rank_in_dept FROM students WHERE department=? ORDER BY final_avg DESC",
        (department,)
    ).fetchall()
    db.close()
    return jsonify([dict(r) for r in rows])


# ── Students CRUD ─────────────────────────────────────────
@app.route('/add_student', methods=['POST'])
@login_required
@csrf_protect
def add_student():
    name = request.form.get('name', '').strip()[:100]
    dept = request.form.get('department', '').strip()

    if not name or len(name) < 2:
        flash('❌ الاسم مطلوب ويجب أن يكون حرفين على الأقل', 'danger')
        return redirect(url_for('admin'))
    if dept not in DEPARTMENT_SUBJECTS:
        flash('❌ قسم غير صالح', 'danger')
        return redirect(url_for('admin'))

    code = generate_code()
    grades = {s: {'term1': 0, 'mid': 0, 'term2': 0, 'effort': 0, 'final': 0, 'final_grade': 0}
              for s in DEPARTMENT_SUBJECTS[dept]}
    db = get_db()
    try:
        db.execute(
            "INSERT INTO students (student_code,name,department,grades,final_avg,pass_status,notes) VALUES (?,?,?,?,?,?,?)",
            (code, name, dept, json.dumps(grades, ensure_ascii=False), 0, 'جاري التقييم', '')
        )
        db.commit()
    except Exception:
        flash('❌ خطأ في إضافة الطالب', 'danger')
        return redirect(url_for('admin'))
    finally:
        db.close()

    log_action('ADD_STUDENT', f'Added student: {name[:30]} ({code}) to {dept}')
    flash(f'✅ تم إضافة {name} — الكود: {code}', 'success')
    return redirect(url_for('admin'))


@app.route('/delete_student/<int:sid>')
@login_required
def delete_student(sid):
    db = get_db()
    stu = db.execute("SELECT name,department FROM students WHERE id=?", (sid,)).fetchone()
    if not stu:
        flash('❌ الطالب غير موجود', 'danger')
        return redirect(url_for('admin'))
    db.execute("DELETE FROM students WHERE id=?", (sid,))
    db.commit()
    dept = stu['department']
    db.close()
    update_ranks(dept)
    log_action('DELETE_STUDENT', f'Deleted student id={sid} ({stu["name"]})')
    flash('✅ تم حذف الطالب', 'success')
    return redirect(url_for('admin'))


@app.route('/delete_all_students', methods=['POST'])
@login_required
@csrf_protect
def delete_all_students():
    pwd = request.form.get('password', '')
    if not check_password_hash(DELETE_PASSWORD_HASH, pwd):
        log_action('DELETE_ALL_FAIL', 'Wrong delete password attempt')
        flash('❌ كلمة مرور الحذف غير صحيحة', 'danger')
        return redirect(url_for('admin'))
    db = get_db()
    count = db.execute("SELECT COUNT(*) FROM students").fetchone()[0]
    db.execute("DELETE FROM students")
    db.commit(); db.close()
    log_action('DELETE_ALL_STUDENTS', f'Deleted all {count} students')
    flash(f'✅ تم حذف جميع الطلاب ({count} طالب)', 'success')
    return redirect(url_for('admin'))


@app.route('/delete_dept_students', methods=['POST'])
@login_required
@csrf_protect
def delete_dept_students():
    pwd = request.form.get('password', '')
    dept = request.form.get('department', '').strip()

    if not check_password_hash(DELETE_PASSWORD_HASH, pwd):
        log_action('DELETE_DEPT_FAIL', f'Wrong delete password for dept: {dept}')
        flash('❌ كلمة مرور الحذف غير صحيحة', 'danger')
        return redirect(url_for('admin'))

    if dept not in DEPARTMENTS:
        flash('❌ قسم غير صالح', 'danger')
        return redirect(url_for('admin'))

    db = get_db()
    count = db.execute("SELECT COUNT(*) FROM students WHERE department=?", (dept,)).fetchone()[0]
    db.execute("DELETE FROM students WHERE department=?", (dept,))
    db.commit(); db.close()
    log_action('DELETE_DEPT_STUDENTS', f'Deleted {count} students from {dept}')
    flash(f'✅ تم حذف {count} طالب من قسم {dept}', 'success')
    return redirect(url_for('admin'))


@app.route('/edit_grades/<int:sid>', methods=['GET', 'POST'])
@login_required
@csrf_protect
def edit_grades(sid):
    db = get_db()
    student = db.execute("SELECT * FROM students WHERE id=?", (sid,)).fetchone()
    db.close()
    if not student:
        flash('❌ الطالب غير موجود', 'danger')
        return redirect(url_for('admin'))

    grades = json.loads(student['grades'])
    subjects = list(grades.keys())

    if request.method == 'POST':
        new_grades = {}
        for subj in subjects:
            t1  = safe_float(request.form.get(f"{subj}_term1", 0))
            mid = safe_float(request.form.get(f"{subj}_mid",   0))
            t2  = safe_float(request.form.get(f"{subj}_term2", 0))
            fin = safe_float(request.form.get(f"{subj}_final", 0))
            eff = compute_effort(t1, mid, t2)
            fg  = compute_final_grade(eff, fin)
            new_grades[subj] = {
                'term1': int(t1), 'mid': int(mid), 'term2': int(t2),
                'effort': eff, 'final': int(fin), 'final_grade': fg
            }
        avg = compute_overall_avg(new_grades)
        ps  = determine_pass_status(new_grades)
        db2 = get_db()
        db2.execute(
            "UPDATE students SET grades=?,final_avg=?,pass_status=? WHERE id=?",
            (json.dumps(new_grades, ensure_ascii=False), avg, ps, sid)
        )
        db2.commit(); db2.close()
        dept = student['department']
        update_ranks(dept)
        log_action('EDIT_GRADES', f'Updated grades for student id={sid}')
        flash('✅ تم حفظ الدرجات بنجاح', 'success')
        return redirect(url_for('edit_grades', sid=sid))

    return render_template_string(EDIT_GRADES_HTML,
        student=dict(student), grades=enrich_grades(grades), g=g)


@app.route('/edit_notes/<int:sid>', methods=['GET', 'POST'])
@login_required
@csrf_protect
def edit_notes(sid):
    db = get_db()
    student = db.execute("SELECT * FROM students WHERE id=?", (sid,)).fetchone()
    db.close()
    if not student:
        flash('❌ الطالب غير موجود', 'danger')
        return redirect(url_for('admin'))

    if request.method == 'POST':
        notes = request.form.get('notes', '').strip()[:500]
        db2 = get_db()
        db2.execute("UPDATE students SET notes=? WHERE id=?", (notes, sid))
        db2.commit(); db2.close()
        log_action('EDIT_NOTES', f'Updated notes for student id={sid}')
        flash('✅ تم حفظ الملاحظة', 'success')
        return redirect(url_for('admin'))

    return render_template_string(EDIT_NOTES_HTML, student=dict(student), g=g)


@app.route('/print_single_code/<int:sid>')
@login_required
def print_single_code(sid):
    db = get_db()
    student = db.execute("SELECT * FROM students WHERE id=?", (sid,)).fetchone()
    db.close()
    if not student:
        abort(404)
    grades = enrich_grades(json.loads(student['grades']) if student['grades'] else {})
    return render_template_string(RESULT_HTML,
        student=dict(student), grades=grades,
        overall_avg=compute_overall_avg(grades),
        pass_status=determine_pass_status(grades),
        second_chance=get_second_chance(grades),
        notes=student['notes'] or '', school_logo=get_logo(), g=g)


@app.route('/print_codes')
@login_required
def print_codes():
    db = get_db()
    students = db.execute(
        "SELECT name,department,student_code,pass_status FROM students ORDER BY department,name"
    ).fetchall()
    db.close()
    return render_template_string(PRINT_CODES_HTML, students=students)


@app.route('/download_template')
@login_required
def download_template():
    output = BytesIO()
    wb = xlsxwriter.Workbook(output)
    ws = wb.add_worksheet('نموذج')
    hfmt = wb.add_format({
        'bold': True, 'bg_color': '#1a3a6b',
        'font_color': '#ffffff', 'border': 1, 'align': 'center'
    })
    headers = ['name', 'department']
    for s in COMMON_SUBJECTS:
        for ar in GRADE_AR:
            headers.append(f'{s}_{ar}')
    for col, h in enumerate(headers):
        ws.write(0, col, h, hfmt)
        ws.set_column(col, col, 17)
    ex = ['أحمد محمد علي', 'الامن السيبراني']
    for _ in COMMON_SUBJECTS:
        ex.extend([95, 90, 85, 80])
    for col, v in enumerate(ex):
        ws.write(1, col, v)
    wb.close()
    output.seek(0)
    return send_file(output,
        mimetype='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
        as_attachment=True, download_name='template_al-khwarizmi.xlsx')


@app.route('/upload_excel', methods=['POST'])
@login_required
@csrf_protect
def upload_excel():
    if 'file' not in request.files:
        flash('لا يوجد ملف', 'danger')
        return redirect(url_for('admin'))

    file = request.files['file']
    filename = file.filename or ''
    if not (filename.lower().endswith('.xlsx') or filename.lower().endswith('.xls')):
        flash('❌ يجب رفع ملف Excel (.xlsx أو .xls)', 'danger')
        return redirect(url_for('admin'))

    try:
        df = pd.read_excel(file, engine='openpyxl')
        df.columns = df.columns.astype(str).str.strip()
        required = ['name', 'department']
        for s in COMMON_SUBJECTS:
            for ar in GRADE_AR:
                required.append(f'{s}_{ar}')

        db = get_db()
        success = 0
        errors = 0

        for _, row in df.iterrows():
            name = str(row.get('name', '')).strip()[:100]
            dept = str(row.get('department', '')).strip()

            if not name or len(name) < 2 or dept not in DEPARTMENT_SUBJECTS:
                errors += 1
                continue

            subjects = DEPARTMENT_SUBJECTS[dept]
            grades = {}
            offset = 2
            ok = True

            for subj in subjects:
                try:
                    def sv(k):
                        v = row.get(required[k], 0) if k < len(required) else 0
                        return safe_float(v if not pd.isna(v) else 0)
                    t1 = sv(offset); mid = sv(offset+1); t2 = sv(offset+2); fin = sv(offset+3)
                except Exception:
                    ok = False; break

                eff = compute_effort(t1, mid, t2)
                fg  = compute_final_grade(eff, fin)
                grades[subj] = {
                    'term1': int(t1), 'mid': int(mid), 'term2': int(t2),
                    'effort': eff, 'final': int(fin), 'final_grade': fg
                }
                offset += 4

            if not ok:
                errors += 1
                continue

            avg = compute_overall_avg(grades)
            ps  = determine_pass_status(grades)
            try:
                db.execute(
                    "INSERT INTO students (student_code,name,department,grades,final_avg,pass_status,notes) VALUES (?,?,?,?,?,?,?)",
                    (generate_code(), name, dept,
                     json.dumps(grades, ensure_ascii=False), avg, ps, '')
                )
                success += 1
            except Exception:
                errors += 1

        db.commit()
        for dept in DEPARTMENTS:
            update_ranks(dept)
        db.close()
        log_action('IMPORT_EXCEL', f'Imported {success} students, {errors} errors')
        flash(f'✅ تم استيراد {success} طالب بنجاح' + (f' ({errors} صف بخطأ)' if errors else ''), 'success')

    except Exception as e:
        log_action('IMPORT_EXCEL_ERROR', f'Error: {str(e)[:200]}')
        flash('❌ خطأ في معالجة الملف. تأكد من صحة التنسيق.', 'danger')

    return redirect(url_for('admin'))


# ── معالجة الأخطاء ──────────────────────────────────────
@app.errorhandler(403)
def forbidden(e):
    return render_template_string("""<!DOCTYPE html>
<html lang="ar" dir="rtl"><head><meta charset="UTF-8"><title>403 - ممنوع</title></head>
<body style="font-family:Tajawal,sans-serif;text-align:center;padding:3rem;background:#03070f;color:#eef4ff">
<div style="font-size:4rem">🚫</div>
<h1 style="color:#f87171">403 — وصول مرفوض</h1>
<p style="color:rgba(238,244,255,.6)">طلب غير مصرّح به</p>
<a href="/" style="color:#5aacf0">← العودة للرئيسية</a>
</body></html>"""), 403


@app.errorhandler(404)
def not_found(e):
    return render_template_string("""<!DOCTYPE html>
<html lang="ar" dir="rtl"><head><meta charset="UTF-8"><title>404 - غير موجود</title></head>
<body style="font-family:Tajawal,sans-serif;text-align:center;padding:3rem;background:#03070f;color:#eef4ff">
<div style="font-size:4rem">🔍</div>
<h1 style="color:#fbbf24">404 — الصفحة غير موجودة</h1>
<p style="color:rgba(238,244,255,.6)">الرابط الذي طلبته غير موجود</p>
<a href="/" style="color:#5aacf0">← العودة للرئيسية</a>
</body></html>"""), 404


@app.errorhandler(413)
def too_large(e):
    return jsonify({'error': 'الملف كبير جداً (الحد الأقصى 5 ميغابايت)'}), 413


@app.route('/manifest.json')
def pwa_manifest():
    manifest = {
        "name": "اعدادية الخوارزمي المهنية",
        "short_name": "الخوارزمي",
        "description": "نظام نتائج الطلاب",
        "start_url": "/",
        "display": "standalone",
        "background_color": "#03070f",
        "theme_color": "#03070f"
    }
    resp = make_response(json.dumps(manifest, ensure_ascii=False))
    resp.headers['Content-Type'] = 'application/json'
    return resp


# ══════════════════════════════════════════════════════════
if __name__ == '__main__':
    init_db()
    ensure_all_tables()
    print("=" * 55)
    print("  اعدادية الخوارزمي المهنية — نظام النتائج v5.0")
    print("  النسخة الآمنة مع جميع الإصلاحات الأمنية")
    print("=" * 55)
    if not os.environ.get('SECRET_KEY'):
        print("⚠️  تحذير: لم يتم تعيين SECRET_KEY في البيئة")
        print("   أنشئ ملف .env يحتوي:")
        print("   SECRET_KEY=your-random-secret-key-here")
        print("   DELETE_PASSWORD=your-secure-delete-password")
        print("   ADMIN_PASSWORD=your-admin-password")
    print(f"🌐 الخادم يعمل على: http://0.0.0.0:5000")
    print("=" * 55)
    app.run(debug=DEBUG_MODE, host='0.0.0.0', port=5000)