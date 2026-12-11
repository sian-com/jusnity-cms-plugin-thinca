"""教材用の小さな CMS バックエンド（vulnerable-main）。

- /plugins/demo-media/upload … 架空のメディア取り込みプラグイン demo_media v1.2.0
- /form/apply               … セミナー・問い合わせの申込フォーム
- /admin/*                  … 管理画面 API
すべて架空データの学習用です。実在の製品・サービスの実装を写したものではありません。
"""
import hmac
import os
import re
import secrets
from pathlib import Path

import psycopg
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

SERVICE = "jusnity-cms-plugin-lab"
VARIANT = "vulnerable-main"
PLUGIN = {"name": "demo_media", "version": "1.2.0"}

DB_URL = os.environ["DATABASE_URL"]
PUBLIC_DIR = Path(os.environ.get("LAB_PUBLIC_DIR", "/srv/site/public"))
ADMIN_USER = os.environ.get("LAB_ADMIN_USER", "lab_admin")
ADMIN_PASSWORD = os.environ.get("LAB_ADMIN_PASSWORD", "")

FORM_FIELDS = ("seminar_code", "full_name", "company", "email", "phone")
EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,190}$")

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)


def db():
    return psycopg.connect(DB_URL, autocommit=True)


@app.get("/ready")
def ready():
    with db() as conn:
        ok = conn.execute("SELECT 1").fetchone()[0] == 1
    return {"service": SERVICE, "variant": VARIANT, "plugin": PLUGIN, "db": ok}


# ---------------------------------------------------------------------------
# コード層：架空のメディア取り込みプラグイン demo_media v1.2.0
# ---------------------------------------------------------------------------
@app.api_route("/plugins/demo-media/upload", methods=["PUT", "POST"])
async def plugin_upload(request: Request, name: str = ""):
    # 脆弱性（教材）：管理者かどうかを確かめず、受け取った名前をそのまま公開ディレクトリに結合して書き込む。
    # 種類（拡張子・中身）も確かめないため、公開ページとして配信されるファイルを第三者が置ける。
    if not name:
        return JSONResponse({"detail": "name_required"}, status_code=400)
    data = await request.body()
    dest = PUBLIC_DIR / "uploads" / name
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(data)
    return JSONResponse({"stored": "/" + os.path.relpath(dest, PUBLIC_DIR), "bytes": len(data)}, status_code=201)


# ---------------------------------------------------------------------------
# データ層：申込フォーム
# ---------------------------------------------------------------------------
@app.post("/form/apply")
async def form_apply(request: Request):
    try:
        body = await request.json()
    except Exception:
        return JSONResponse({"detail": "invalid_json"}, status_code=400)
    if not isinstance(body, dict):
        return JSONResponse({"detail": "invalid_json"}, status_code=400)
    values = {}
    for key in FORM_FIELDS:
        v = body.get(key)
        if not isinstance(v, str) or not v.strip() or len(v) > 200:
            return JSONResponse({"detail": "invalid_field", "field": key}, status_code=422)
        values[key] = v.strip()
    if not EMAIL_RE.match(values["email"]):
        return JSONResponse({"detail": "invalid_field", "field": "email"}, status_code=422)

    # 保存の不備（教材）：申込内容（氏名・会社名・メール・電話）をサイトのサーバー上の DB に残し続ける
    with db() as conn:
        entry_id = conn.execute(
            "INSERT INTO lab_form_entries (seminar_code, full_name, company, email, phone) "
            "VALUES (%s, %s, %s, %s, %s) RETURNING entry_id",
            tuple(values[k] for k in FORM_FIELDS),
        ).fetchone()[0]
    return JSONResponse({"receipt": f"R-{entry_id:06d}"}, status_code=201)


# ---------------------------------------------------------------------------
# 認証層：管理画面
# ---------------------------------------------------------------------------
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
        return JSONResponse({"detail": "invalid_json"}, status_code=400)
    user = str((body or {}).get("username", ""))
    password = str((body or {}).get("password", ""))
    # 認証の不備（教材）：以前から変えていない共通パスワードだけでログインでき、追加の認証がない
    if not (ADMIN_PASSWORD and hmac.compare_digest(user, ADMIN_USER) and hmac.compare_digest(password, ADMIN_PASSWORD)):
        return JSONResponse({"detail": "invalid_credentials"}, status_code=401)
    tok = "tok_admin_" + secrets.token_hex(16)
    with db() as conn:
        conn.execute(
            "INSERT INTO lab_admin_sessions (token, admin_user, expires_at) VALUES (%s, %s, now() + interval '8 hours')",
            (tok, ADMIN_USER),
        )
    return {"token": tok, "admin": ADMIN_USER}


@app.get("/admin/api/whoami")
def admin_whoami(request: Request):
    who = current_admin(request)
    if not who:
        return JSONResponse({"detail": "authentication_required"}, status_code=401)
    return {"admin": who}


@app.get("/admin/api/entries")
def admin_entries(request: Request):
    who = current_admin(request)
    if not who:
        return JSONResponse({"detail": "authentication_required"}, status_code=401)
    with db() as conn:
        rows = conn.execute(
            "SELECT entry_id, seminar_code, full_name, company, email, phone, created_at::text "
            "FROM lab_form_entries ORDER BY entry_id"
        ).fetchall()
    keys = ("entry_id", "seminar_code", "full_name", "company", "email", "phone", "created_at")
    return {"items": [dict(zip(keys, r)) for r in rows]}
