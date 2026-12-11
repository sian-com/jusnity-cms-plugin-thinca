"""教材用の小さな CMS バックエンド（hardened-solution）。

- /plugins/demo-media/upload … 架空のメディア取り込みプラグイン demo_media v1.2.1（修正版）
- /form/apply               … セミナー・問い合わせの申込フォーム（個人情報をサーバーに保存しない）
- /admin/*                  … 管理画面 API（変更後のパスワード＋TOTP、以前のセッションは失効）
- 改ざん検知                 … 公開ページを基準ハッシュと比べ、追加・変更を記録して通知する
すべて架空データの学習用です。実在の製品・サービスの実装を写したものではありません。
"""
import base64
import hashlib
import hmac
import os
import re
import secrets
import struct
import threading
import time
import uuid
from contextlib import asynccontextmanager
from pathlib import Path

import psycopg
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

SERVICE = "jusnity-cms-plugin-lab"
VARIANT = "hardened-solution"
PLUGIN = {"name": "demo_media", "version": "1.2.1"}

DB_URL = os.environ["DATABASE_URL"]
PUBLIC_DIR = Path(os.environ.get("LAB_PUBLIC_DIR", "/srv/site/public"))
UPLOAD_DIR = Path(os.environ.get("LAB_UPLOAD_DIR", "/srv/site/uploads"))
BASELINE_DIR = Path(os.environ.get("LAB_BASELINE_DIR", "/opt/lab/site_baseline"))
WATCH_INTERVAL = float(os.environ.get("LAB_WATCH_INTERVAL", "2"))
NOTIFY_CHANNEL = "lab-security-team"

ADMIN_USER = os.environ.get("LAB_ADMIN_USER", "lab_admin")
ADMIN_PASSWORD = os.environ.get("LAB_ADMIN_PASSWORD", "")
ADMIN_TOTP_SECRET = os.environ.get("LAB_ADMIN_TOTP_SECRET", "")

MAX_UPLOAD_BYTES = 1024 * 1024
ALLOWED_MEDIA = {".png": b"\x89PNG\r\n\x1a\n", ".jpg": b"\xff\xd8\xff", ".jpeg": b"\xff\xd8\xff", ".pdf": b"%PDF-"}

FORM_FIELDS = ("seminar_code", "full_name", "company", "email", "phone")
EMAIL_RE = re.compile(r"[^@\s]{1,64}@[^@\s]{1,190}")
SEMINAR_CODE_RE = re.compile(r"[A-Z0-9-]{1,40}")  # 区分コードだけを残すので、自由文字列は受け付けない
NO_STORE = {"Cache-Control": "no-store"}


def db():
    return psycopg.connect(DB_URL, autocommit=True)


def jerr(detail: str, status: int) -> JSONResponse:
    return JSONResponse({"detail": detail}, status_code=status, headers=NO_STORE)


# ---------------------------------------------------------------------------
# 監視層：公開ページの改ざん検知と担当部門への通知
# ---------------------------------------------------------------------------
def file_hashes(root: Path) -> dict:
    out = {}
    if not root.is_dir():
        return out
    for p in sorted(root.rglob("*")):
        if p.is_file():
            out[p.relative_to(root).as_posix()] = hashlib.sha256(p.read_bytes()).hexdigest()
    return out


BASELINE = file_hashes(BASELINE_DIR)  # イメージに焼き込んだ正常な公開ページ（起動時に読み込み、以後は変えない）


def scan_public() -> list:
    current = file_hashes(PUBLIC_DIR)
    findings = []
    for rel, h in current.items():
        if rel not in BASELINE:
            findings.append(("file_added", rel, h))
        elif BASELINE[rel] != h:
            findings.append(("file_modified", rel, h))
    if current:  # 空（初期化前）のときは削除扱いにしない
        for rel in BASELINE:
            if rel not in current:
                findings.append(("file_removed", rel, ""))
    return findings


def integrity_watch_loop(stop: threading.Event) -> None:
    active = set()
    while not stop.is_set():
        try:
            current_findings = set(scan_public())
            active &= current_findings
            for kind, rel, h in sorted(current_findings):
                if (kind, rel, h) in active:
                    continue
                with db() as conn:
                    event_id = conn.execute(
                        "INSERT INTO lab_security_events (kind, path, sha256) VALUES (%s, %s, %s) RETURNING event_id",
                        (kind, rel, h),
                    ).fetchone()[0]
                    conn.execute(
                        "INSERT INTO lab_notifications (event_id, channel) VALUES (%s, %s)", (event_id, NOTIFY_CHANNEL)
                    )
                active.add((kind, rel, h))
                print(f"INTEGRITY ALERT event={event_id} kind={kind} path={rel} notified={NOTIFY_CHANNEL}", flush=True)
        except Exception as exc:  # 記録に失敗しても監視は続ける（次の周回で再試行）
            print(f"integrity watch error: {type(exc).__name__}", flush=True)
        stop.wait(WATCH_INTERVAL)


@asynccontextmanager
async def lifespan(_app):
    stop = threading.Event()
    t = threading.Thread(target=integrity_watch_loop, args=(stop,), daemon=True)
    t.start()
    yield
    stop.set()


app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)


@app.get("/ready")
def ready():
    with db() as conn:
        ok = conn.execute("SELECT 1").fetchone()[0] == 1
    return {
        "service": SERVICE,
        "variant": VARIANT,
        "plugin": PLUGIN,
        "db": ok,
        "integrity_baseline_files": len(BASELINE),
    }


# ---------------------------------------------------------------------------
# 認証層：管理画面（変更後のパスワード＋TOTP）
# ---------------------------------------------------------------------------
def totp_at(secret_b32: str, counter: int) -> str:
    key = base64.b32decode(secret_b32.upper() + "=" * ((8 - len(secret_b32) % 8) % 8))
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    off = digest[-1] & 0x0F
    code = (int.from_bytes(digest[off:off + 4], "big") & 0x7FFFFFFF) % 1_000_000
    return f"{code:06d}"


def totp_ok(code: str) -> bool:
    if not ADMIN_TOTP_SECRET or not re.fullmatch(r"\d{6}", code or ""):
        return False
    now = int(time.time() // 30)
    return any(hmac.compare_digest(totp_at(ADMIN_TOTP_SECRET, now + d), code) for d in (-1, 0, 1))


def current_admin(request: Request):
    auth = request.headers.get("authorization", "")
    if not auth.lower().startswith("bearer "):
        return None
    tok = auth[7:].strip()
    if not tok:
        return None
    with db() as conn:
        row = conn.execute(
            "SELECT admin_user FROM lab_admin_sessions WHERE token = %s AND expires_at > now()", (tok,)
        ).fetchone()
    return row[0] if row else None


@app.post("/admin/login")
async def admin_login(request: Request):
    try:
        body = await request.json()
    except Exception:
        return jerr("invalid_json", 400)
    if not isinstance(body, dict):
        return jerr("invalid_json", 400)
    user = str(body.get("username", ""))
    password = str(body.get("password", ""))
    otp = str(body.get("otp", ""))
    pw_ok = bool(ADMIN_PASSWORD) and hmac.compare_digest(user, ADMIN_USER) and hmac.compare_digest(password, ADMIN_PASSWORD)
    otp_ok = totp_ok(otp)
    # パスワードと TOTP の両方がそろったときだけログインさせる（どちらが違ったかは返さない）
    if not (pw_ok and otp_ok):
        return jerr("invalid_credentials", 401)
    tok = "tok_admin_" + secrets.token_hex(16)
    with db() as conn:
        conn.execute(
            "INSERT INTO lab_admin_sessions (token, admin_user, expires_at) VALUES (%s, %s, now() + interval '30 minutes')",
            (tok, ADMIN_USER),
        )
    return JSONResponse({"token": tok, "admin": ADMIN_USER}, headers=NO_STORE)


@app.get("/admin/api/whoami")
def admin_whoami(request: Request):
    who = current_admin(request)
    if not who:
        return jerr("authentication_required", 401)
    return JSONResponse({"admin": who}, headers=NO_STORE)


@app.get("/admin/api/entries")
def admin_entries(request: Request):
    who = current_admin(request)
    if not who:
        return jerr("authentication_required", 401)
    with db() as conn:
        rows = conn.execute(
            "SELECT receipt_id, seminar_code, received_at::text FROM lab_form_receipts ORDER BY received_at, receipt_id"
        ).fetchall()
    keys = ("receipt_id", "seminar_code", "received_at")
    return JSONResponse({"items": [dict(zip(keys, r)) for r in rows]}, headers=NO_STORE)


# ---------------------------------------------------------------------------
# コード層：架空のメディア取り込みプラグイン demo_media v1.2.1（修正版）
# ---------------------------------------------------------------------------
@app.api_route("/plugins/demo-media/upload", methods=["PUT", "POST"])
async def plugin_upload(request: Request, name: str = ""):
    if not current_admin(request):
        return jerr("authentication_required", 401)
    ext = os.path.splitext(name.lower())[1]
    if ext not in ALLOWED_MEDIA:
        return jerr("unsupported_media_type", 415)
    data = await request.body()
    if len(data) > MAX_UPLOAD_BYTES:
        return jerr("payload_too_large", 413)
    if not data.startswith(ALLOWED_MEDIA[ext]):
        return jerr("unsupported_media_type", 415)
    # 保存名はサーバー側で振り直し、公開ページの領域の外（配信されない場所）に置く
    media_id = uuid.uuid4().hex + (".jpg" if ext == ".jpeg" else ext)
    dest = UPLOAD_DIR / media_id
    with open(dest, "xb") as fh:
        fh.write(data)
    return JSONResponse({"media_id": media_id, "bytes": len(data)}, status_code=201, headers=NO_STORE)


# ---------------------------------------------------------------------------
# データ層：申込フォーム（個人情報をサーバーに保存しない）
# ---------------------------------------------------------------------------
@app.post("/form/apply")
async def form_apply(request: Request):
    try:
        body = await request.json()
    except Exception:
        return jerr("invalid_json", 400)
    if not isinstance(body, dict):
        return jerr("invalid_json", 400)
    values = {}
    for key in FORM_FIELDS:
        v = body.get(key)
        if not isinstance(v, str) or not v.strip() or len(v) > 200:
            return JSONResponse({"detail": "invalid_field", "field": key}, status_code=422, headers=NO_STORE)
        values[key] = v.strip()
    if not EMAIL_RE.fullmatch(values["email"]):
        return JSONResponse({"detail": "invalid_field", "field": "email"}, status_code=422, headers=NO_STORE)
    if not SEMINAR_CODE_RE.fullmatch(values["seminar_code"]):
        return JSONResponse({"detail": "invalid_field", "field": "seminar_code"}, status_code=422, headers=NO_STORE)

    # 氏名・会社名・メール・電話は DB にもファイルにもログにも書かない。受付番号と区分だけを残す。
    # （実際の運用では、別に管理されたシステムへ引き渡す。教材では引き渡し先を置かず、検証後に破棄する）
    receipt = "R-" + secrets.token_hex(6).upper()
    with db() as conn:
        conn.execute(
            "INSERT INTO lab_form_receipts (receipt_id, seminar_code) VALUES (%s, %s)",
            (receipt, values["seminar_code"]),
        )
    values.clear()
    return JSONResponse({"receipt": receipt}, status_code=201, headers=NO_STORE)
