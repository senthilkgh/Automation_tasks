#!/usr/bin/env python3
"""
ITR Helper Backend Server — Security-hardened build
-----------------------------------------------------
Owner:          TBD
Change control: TBD
AI disclosure:  Drafted with Claude Enterprise; reviewed and hardened by human.
Purpose:        Local SQLite-backed ITR AY 2026-27 helper with Form 16 extraction.

Security fixes applied (see SECURITY.md for full audit):
  CRIT-1  CORS locked to localhost origins only
  CRIT-2  PDF magic-byte validation (%PDF header check)
  CRIT-3  Backup path confined inside BACKUP/ via resolve() check
  CRIT-4  Max request body size (512 KB JSON) + restore session cap (100)
  CRIT-5  /api/health no longer leaks DB filesystem path
  CRIT-6  Per-IP rate limiting on extract-form16 (10 req/min)
  CRIT-7  status field validated against allowlist on restore
  CRIT-8  Session data_json capped at 256 KB
  MEDIUM-1 DB path removed from health response
  MEDIUM-2 CSP + security headers added to all responses
  MEDIUM-3 Internal exception details stripped from API responses

DEPENDENCIES (install once):
  pip install flask flask-cors pdfplumber

RUN:
  python3 itr_server.py
  Then open: http://localhost:5050

DB FILE:   itr_data.db  (SQLite, same folder)
BACKUP:    GET  http://localhost:5050/api/backup
RESTORE:   POST http://localhost:5050/api/restore
"""

import os, sys, json, sqlite3, re, io, datetime, time
from pathlib import Path
from collections import defaultdict
from functools import wraps

# ── dependency check ──────────────────────────────────────────
missing = []
try:
    from flask import Flask, request, jsonify, send_file, send_from_directory, abort
    from flask_cors import CORS
except ImportError:
    missing.append("flask flask-cors")
try:
    import pdfplumber
except ImportError:
    missing.append("pdfplumber")

if missing:
    print("\n[ERROR] Missing packages. Install with:")
    print(f"  pip install {' '.join(missing)}\n")
    sys.exit(1)

# ── constants ─────────────────────────────────────────────────
BASE              = Path(__file__).parent
DB                = BASE / "itr_data.db"
BACKUP            = BASE / "backups"
BACKUP.mkdir(exist_ok=True)

MAX_PDF_BYTES     = 20 * 1024 * 1024   # 20 MB
MAX_JSON_BYTES    = 512 * 1024          # 512 KB for session data
MAX_DATA_JSON     = 256 * 1024          # 256 KB per stored session
MAX_RESTORE_ROWS  = 100                 # max sessions per restore
RATE_WINDOW       = 60                  # seconds
RATE_LIMIT        = 10                  # requests per window per IP

# CRIT-7: allowlist for status field
VALID_STATUSES    = {"draft", "submitted", "filed", "archived"}

# CRIT-1: allowed CORS origins — localhost only
ALLOWED_ORIGINS = [
    "http://localhost:5050",
    "http://127.0.0.1:5050",
    "null",          # file:// origin when HTML opened directly
]

# ── Flask app ─────────────────────────────────────────────────
app = Flask(__name__, static_folder=str(BASE), static_url_path='')

# CRIT-1: Lock CORS to localhost
CORS(app, origins=ALLOWED_ORIGINS, methods=["GET", "POST", "OPTIONS"],
     allow_headers=["Content-Type"])

# MEDIUM-2: Security response headers
@app.after_request
def add_security_headers(resp):
    resp.headers["X-Frame-Options"]           = "DENY"
    resp.headers["X-Content-Type-Options"]    = "nosniff"
    resp.headers["Referrer-Policy"]           = "no-referrer"
    resp.headers["Cache-Control"]             = "no-store"
    resp.headers["Content-Security-Policy"]   = (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline'; "   # inline JS required by single-file app
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "font-src https://fonts.gstatic.com; "
        "img-src 'self' data:; "
        "connect-src 'self' http://localhost:5050 http://127.0.0.1:5050"
    )
    return resp

# ── Rate limiter (in-memory, per IP) ─────────────────────────
_rate_buckets: dict = defaultdict(list)

def rate_limit(max_calls: int = RATE_LIMIT, window: int = RATE_WINDOW):
    """Simple token-bucket decorator. Does NOT replace a proper WAF."""
    def decorator(f):
        @wraps(f)
        def wrapped(*args, **kwargs):
            ip  = request.remote_addr or "unknown"
            now = time.monotonic()
            bucket = _rate_buckets[ip]
            # evict old entries
            _rate_buckets[ip] = [t for t in bucket if now - t < window]
            if len(_rate_buckets[ip]) >= max_calls:
                return jsonify({"error": "Too many requests — try again shortly"}), 429
            _rate_buckets[ip].append(now)
            return f(*args, **kwargs)
        return wrapped
    return decorator

# ── Database ──────────────────────────────────────────────────
def db_conn():
    conn = sqlite3.connect(str(DB))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")   # safer concurrent access
    conn.execute("PRAGMA foreign_keys=ON")
    return conn

def init_db():
    with db_conn() as conn:
        conn.executescript("""
        CREATE TABLE IF NOT EXISTS itr_sessions (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            pan         TEXT NOT NULL,
            full_name   TEXT,
            ay          TEXT DEFAULT '2026-27',
            created_at  TEXT DEFAULT (datetime('now')),
            updated_at  TEXT DEFAULT (datetime('now')),
            data_json   TEXT,
            status      TEXT DEFAULT 'draft'
        );
        CREATE INDEX IF NOT EXISTS idx_pan ON itr_sessions(pan);

        CREATE TABLE IF NOT EXISTS form16_extracts (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            session_id  INTEGER REFERENCES itr_sessions(id),
            pan         TEXT,
            extracted_json TEXT,
            filename    TEXT,
            uploaded_at TEXT DEFAULT (datetime('now'))
        );

        CREATE TABLE IF NOT EXISTS backups (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            filename    TEXT,
            created_at  TEXT DEFAULT (datetime('now')),
            size_bytes  INTEGER
        );
        """)
    print(f"[DB] Initialised at: {DB.name}")  # name only, not full path

# ── Input validators ──────────────────────────────────────────
_PAN_RE = re.compile(r'^[A-Z]{5}[0-9]{4}[A-Z]$')
_TAN_RE = re.compile(r'^[A-Z]{4}[0-9]{5}[A-Z]$')
_PDF_MAGIC = b'%PDF'

def valid_pan(s: str) -> bool:
    return bool(s) and bool(_PAN_RE.match(s.upper().strip()))

def sanitise_pan(s: str) -> str:
    """Uppercase and strip; raises ValueError if invalid."""
    p = (s or '').upper().strip()
    if not _PAN_RE.match(p):
        raise ValueError(f"Invalid PAN format")
    return p

def sanitise_str(s, max_len: int = 200) -> str:
    """Strip and truncate a string; no HTML."""
    return str(s or '')[:max_len].strip()

def is_pdf(data: bytes) -> bool:
    """CRIT-2: check magic bytes, not just extension."""
    return data[:4] == _PDF_MAGIC

# ── Form 16 PDF extractor ─────────────────────────────────────
def extract_form16(pdf_bytes: bytes, filename: str = "") -> dict:
    """
    Extracts known fields from Form 16.
    Returns a dict matching the HTML form field IDs.
    Internal errors are logged server-side; only a safe summary is returned.
    """
    result = {
        "empName": "", "empTAN": "", "empPAN": "",
        "tdsAmt": 0, "gross": 0, "basic": 0, "hraRec": 0, "ltaRec": 0,
        "specAllow": 0, "othAllow": 0, "profTax": 0, "perqs": 0,
        "hraExempt": 0, "ltaExempt": 0, "othExempt": 0,
        "lic": 0, "ppf": 0, "epf": 0, "elss": 0,
        "nps80c": 0, "nps1b": 0, "selfMed": 0, "parMed": 0,
        "fname": "", "pan": "", "_pages_read": 0,
    }

    num = lambda s: float(re.sub(r'[,\s]', '', s)) if s else 0

    def find(pattern, text, group=1, flags=re.IGNORECASE):
        m = re.search(pattern, text, flags)
        return m.group(group).strip() if m else ""

    try:
        with pdfplumber.open(io.BytesIO(pdf_bytes)) as pdf:
            full_text = ""
            for page in pdf.pages:
                t = page.extract_text() or ""
                full_text += t + "\n"
            result["_pages_read"] = len(pdf.pages)
    except Exception as e:
        # MEDIUM-3: log internally, never return raw exception to client
        print(f"[WARN] PDF extraction error for '{filename}': {type(e).__name__}")
        return {**result, "_error": "Could not read PDF — check it is a valid Form 16."}

    text = full_text

    tan = find(r'TAN\s*(?:of\s*employer|No\.?)[:\s]+([A-Z]{4}[0-9]{5}[A-Z])', text)
    if not tan:
        tan = find(r'\b([A-Z]{4}[0-9]{5}[A-Z])\b', text)
    # validate extracted TAN before returning
    result["empTAN"]  = tan if _TAN_RE.match(tan or '') else ""
    result["empPAN"]  = find(r'PAN\s*(?:of\s*(?:the\s*)?employer|No\.?)[:\s]+([A-Z]{5}[0-9]{4}[A-Z])', text)
    emp_name          = find(r'Name\s*(?:of\s*(?:the\s*)?employer)[:\s]+([^\n]+)', text)
    result["empName"] = sanitise_str(emp_name, 80)

    emp_pan_self      = find(r'PAN\s*(?:of\s*(?:the\s*)?employee)[:\s]+([A-Z]{5}[0-9]{4}[A-Z])', text)
    result["pan"]     = emp_pan_self if valid_pan(emp_pan_self) else ""
    emp_name_self     = find(r'Name\s*(?:of\s*(?:the\s*)?employee)[:\s]+([^\n]+)', text)
    result["fname"]   = sanitise_str(emp_name_self, 80)

    tds_m = re.search(r'(?:Total\s*tax\s*deducted|Tax\s*deducted\s*at\s*source)[:\s]+([\d,]+(?:\.\d+)?)', text, re.I)
    if tds_m:
        result["tdsAmt"] = num(tds_m.group(1))

    def amount_after(label, text):
        pat = label + r'[^\d\n]{0,60}([\d,]+(?:\.\d+)?)'
        m = re.search(pat, text, re.I)
        return num(m.group(1)) if m else 0

    result["gross"]     = amount_after(r'Gross\s*Salary', text) or amount_after(r'Total\s*Gross\s*Salary', text)
    result["basic"]     = amount_after(r'Basic\s*(?:Salary|Pay)', text)
    result["hraRec"]    = amount_after(r'HRA\s*(?:received|allowance)', text)
    result["ltaRec"]    = amount_after(r'LTA|Leave\s*Travel\s*(?:Allowance|Concession)', text)
    result["specAllow"] = amount_after(r'Special\s*Allowance', text)
    result["profTax"]   = amount_after(r'Professional\s*Tax', text)
    result["perqs"]     = amount_after(r'Perquisites|Bonus', text)
    result["epf"]       = amount_after(r'(?:Employee[\'s]?\s*)?(?:PF|Provident\s*Fund)\s*(?:Contribution)?', text)
    result["hraExempt"] = amount_after(r'HRA\s*(?:Exempt|Exemption)', text)
    result["ltaExempt"] = amount_after(r'LTA\s*(?:Exempt|Exemption)', text)
    result["lic"]       = amount_after(r'LIC|Life\s*Insurance', text)
    result["ppf"]       = amount_after(r'PPF|Public\s*Provident\s*Fund', text)
    result["nps80c"]    = amount_after(r'NPS.*80C|National\s*Pension.*Scheme', text)
    result["nps1b"]     = amount_after(r'80CCD.*1B|NPS.*additional', text)
    result["selfMed"]   = amount_after(r'Medical\s*(?:Insurance|Premium).*self|80D.*self', text)

    return result

# ── API routes ────────────────────────────────────────────────

@app.route('/')
def index():
    return send_from_directory(str(BASE), 'IncomeTax_Helper_AY2026-27_v2.html')

@app.route('/api/extract-form16', methods=['POST'])
@rate_limit(max_calls=10, window=60)   # CRIT-6
def extract_form16_api():
    if 'file' not in request.files:
        return jsonify({"error": "No file uploaded"}), 400

    f = request.files['file']

    # Extension check
    if not (f.filename or '').lower().endswith('.pdf'):
        return jsonify({"error": "Only PDF files are accepted"}), 400

    pdf_bytes = f.read()

    # Size check
    if len(pdf_bytes) > MAX_PDF_BYTES:
        return jsonify({"error": "File too large (max 20 MB)"}), 413

    # CRIT-2: magic-byte check
    if not is_pdf(pdf_bytes):
        return jsonify({"error": "File does not appear to be a valid PDF"}), 400

    data = extract_form16(pdf_bytes, f.filename)
    # Never echo back the original filename unsanitised
    safe_filename = re.sub(r'[^\w\-.]', '_', f.filename or 'upload')[:80]
    return jsonify({"ok": True, "fields": data, "filename": safe_filename})


@app.route('/api/sessions', methods=['GET'])
def list_sessions():
    pan_raw = request.args.get('pan', '').upper().strip()
    # If a PAN is supplied, validate it — prevents regex injection via LIKE
    if pan_raw and not valid_pan(pan_raw):
        return jsonify({"error": "Invalid PAN format"}), 400
    with db_conn() as conn:
        if pan_raw:
            rows = conn.execute(
                "SELECT id,pan,full_name,ay,created_at,updated_at,status "
                "FROM itr_sessions WHERE pan=? ORDER BY updated_at DESC",
                (pan_raw,)
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT id,pan,full_name,ay,created_at,updated_at,status "
                "FROM itr_sessions ORDER BY updated_at DESC LIMIT 50"
            ).fetchall()
    return jsonify([dict(r) for r in rows])


@app.route('/api/sessions', methods=['POST'])
def save_session():
    # CRIT-8: enforce body size limit
    if request.content_length and request.content_length > MAX_JSON_BYTES:
        return jsonify({"error": "Request body too large"}), 413

    body = request.get_json(force=True, silent=True)
    if not body or not isinstance(body, dict):
        return jsonify({"error": "Invalid JSON body"}), 400

    try:
        pan = sanitise_pan(body.get('pan', ''))
    except ValueError:
        return jsonify({"error": "Invalid or missing PAN"}), 400

    name = sanitise_str(body.get('fname') or body.get('full_name') or '', 200)

    # CRIT-8: cap serialised data size
    data_str = json.dumps(body)
    if len(data_str.encode()) > MAX_DATA_JSON:
        return jsonify({"error": "Session data too large"}), 413

    now = datetime.datetime.utcnow().isoformat()
    with db_conn() as conn:
        existing = conn.execute(
            "SELECT id FROM itr_sessions WHERE pan=? AND ay='2026-27'", (pan,)
        ).fetchone()
        if existing:
            conn.execute(
                "UPDATE itr_sessions SET full_name=?,data_json=?,updated_at=?,status='draft' WHERE id=?",
                (name, data_str, now, existing['id'])
            )
            sid = existing['id']
        else:
            cur = conn.execute(
                "INSERT INTO itr_sessions(pan,full_name,ay,data_json,created_at,updated_at) VALUES(?,?,?,?,?,?)",
                (pan, name, '2026-27', data_str, now, now)
            )
            sid = cur.lastrowid
    return jsonify({"ok": True, "session_id": sid})


@app.route('/api/sessions/<int:sid>', methods=['GET'])
def load_session(sid):
    if sid < 1:
        abort(400)
    with db_conn() as conn:
        row = conn.execute(
            "SELECT * FROM itr_sessions WHERE id=?", (sid,)
        ).fetchone()
    if not row:
        return jsonify({"error": "Not found"}), 404
    d = dict(row)
    try:
        d['data'] = json.loads(d['data_json'] or '{}')
    except (json.JSONDecodeError, TypeError):
        d['data'] = {}
    del d['data_json']   # don't return the raw blob twice
    return jsonify(d)


@app.route('/api/backup', methods=['GET'])
def backup():
    now_str = datetime.datetime.now().strftime('%Y%m%d_%H%M%S')
    # CRIT-3: sanitise filename, resolve inside BACKUP dir
    safe_name = f"itr_backup_{re.sub(r'[^0-9_]', '', now_str)}.json"
    backup_path = (BACKUP / safe_name).resolve()
    if not str(backup_path).startswith(str(BACKUP.resolve())):
        return jsonify({"error": "Invalid backup path"}), 500

    out = {"backup_at": now_str, "sessions": [], "form16": []}
    with db_conn() as conn:
        for row in conn.execute("SELECT * FROM itr_sessions").fetchall():
            r = dict(row)
            try:
                r['data'] = json.loads(r.get('data_json') or '{}')
            except (json.JSONDecodeError, TypeError):
                r['data'] = {}
            del r['data_json']
            out["sessions"].append(r)
        for row in conn.execute(
            "SELECT id,session_id,pan,filename,uploaded_at,extracted_json FROM form16_extracts"
        ).fetchall():
            r = dict(row)
            try:
                r['extracted'] = json.loads(r.get('extracted_json') or '{}')
            except (json.JSONDecodeError, TypeError):
                r['extracted'] = {}
            out["form16"].append(r)

    blob = json.dumps(out, indent=2).encode()
    backup_path.write_bytes(blob)
    with db_conn() as conn:
        conn.execute(
            "INSERT INTO backups(filename,size_bytes) VALUES(?,?)", (safe_name, len(blob))
        )
    buf = io.BytesIO(blob)
    buf.seek(0)
    return send_file(buf, mimetype='application/json',
                     as_attachment=True, download_name=safe_name)


@app.route('/api/restore', methods=['POST'])
def restore():
    # CRIT-4: enforce body size
    if request.content_length and request.content_length > 5 * 1024 * 1024:
        return jsonify({"error": "Backup file too large (max 5 MB)"}), 413

    try:
        if 'file' in request.files:
            raw = request.files['file'].read(5 * 1024 * 1024 + 1)
            if len(raw) > 5 * 1024 * 1024:
                return jsonify({"error": "Backup file too large (max 5 MB)"}), 413
            data = json.loads(raw)
        else:
            data = request.get_json(force=True, silent=True)
    except (json.JSONDecodeError, ValueError):
        return jsonify({"error": "Invalid JSON in backup file"}), 400

    if not data or 'sessions' not in data or not isinstance(data['sessions'], list):
        return jsonify({"error": "Invalid backup format — missing 'sessions' list"}), 400

    sessions = data['sessions']
    # CRIT-4: cap number of sessions
    if len(sessions) > MAX_RESTORE_ROWS:
        return jsonify({"error": f"Backup contains more than {MAX_RESTORE_ROWS} sessions — split and retry"}), 400

    restored = 0
    skipped  = 0
    with db_conn() as conn:
        for s in sessions:
            if not isinstance(s, dict):
                skipped += 1
                continue
            try:
                pan = sanitise_pan(s.get('pan', ''))
            except ValueError:
                skipped += 1
                continue

            # CRIT-7: allowlist status
            raw_status = s.get('status', 'draft')
            status = raw_status if raw_status in VALID_STATUSES else 'draft'

            name = sanitise_str(s.get('full_name') or s.get('fname') or '', 200)
            ay   = sanitise_str(s.get('ay', '2026-27'), 10)

            raw_data = s.get('data') or {}
            if not isinstance(raw_data, dict):
                raw_data = {}
            d_str = json.dumps(raw_data)
            if len(d_str.encode()) > MAX_DATA_JSON:
                skipped += 1
                continue

            now = datetime.datetime.utcnow().isoformat()
            existing = conn.execute(
                "SELECT id FROM itr_sessions WHERE pan=? AND ay=?", (pan, ay)
            ).fetchone()
            if existing:
                conn.execute(
                    "UPDATE itr_sessions SET full_name=?,data_json=?,updated_at=?,status=? WHERE id=?",
                    (name, d_str, now, status, existing['id'])
                )
            else:
                conn.execute(
                    "INSERT INTO itr_sessions(pan,full_name,ay,data_json,created_at,updated_at,status) VALUES(?,?,?,?,?,?,?)",
                    (pan, name, ay, d_str, now, now, status)
                )
            restored += 1

    return jsonify({"ok": True, "restored": restored, "skipped": skipped})


@app.route('/api/health', methods=['GET'])
def health():
    # CRIT-5 / MEDIUM-1: never expose filesystem paths
    return jsonify({"ok": True, "version": "AY2026-27", "status": "running"})


# ── startup ───────────────────────────────────────────────────
if __name__ == '__main__':
    init_db()
    print("""
╔══════════════════════════════════════════════════════════════╗
║    ITR Helper Backend (Security-hardened) — AY 2026-27      ║
╠══════════════════════════════════════════════════════════════╣
║  Open in browser:  http://localhost:5050                     ║
║  CORS:             localhost only (CRIT-1 fixed)             ║
║  Rate limit:       10 PDF uploads/min per IP (CRIT-6)        ║
║  Backup:           GET  http://localhost:5050/api/backup     ║
║  Restore:          POST http://localhost:5050/api/restore    ║
╚══════════════════════════════════════════════════════════════╝
""")
    # Never run with debug=True in any shared environment
    app.run(host='127.0.0.1', port=5050, debug=False)
