"""教材用の架空予約ポータル（main：脆弱性のある構成）。

実在のシステムを再現したものではありません。公式発表で公表された「入力処理の不備」
「権限の設定の不十分さ」「監視の仕組みの不十分さ」という構造を、教材として自作の
小さなアプリで置き換えています。
"""
import hashlib
import hmac
import os
import secrets
from typing import Optional

import psycopg
from fastapi import FastAPI, Header, Request
from fastapi.responses import JSONResponse
from psycopg import sql
from psycopg.rows import dict_row

DATABASE_URL = os.environ["DATABASE_URL"]
SERVICE_ID = "jusnity-reserve-portal-lab"
VARIANT = "vulnerable-main"
PBKDF2_ITERATIONS = 100_000
STAFF_ROLES = ("store_staff", "platform_admin")

# 脆弱性（コード層）：会員登録・アカウント作成で、送られた項目をそのまま列へ書き込む。
# role や store_id も「書き込める列」に入っているため、入力に混ぜるだけで権限を指定できる。
WRITABLE_ACCOUNT_COLUMNS = ("email", "full_name", "phone", "role", "store_id", "created_via")

app = FastAPI(title="Demo Reservation Portal (lab)")


@app.exception_handler(psycopg.Error)
async def handle_db_error(_request: Request, exc: psycopg.Error):
    return JSONResponse(status_code=400, content={"detail": "db_error", "sqlstate": getattr(exc, "sqlstate", None)})


@app.exception_handler(ValueError)
async def handle_value_error(_request: Request, exc: ValueError):
    return JSONResponse(status_code=400, content={"detail": str(exc)})


def get_conn() -> psycopg.Connection:
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)


def error(status: int, detail: str) -> JSONResponse:
    return JSONResponse(status_code=status, content={"detail": detail})


def hash_password(password: str, salt_hex: Optional[str] = None) -> str:
    salt_hex = salt_hex or secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), PBKDF2_ITERATIONS)
    return f"pbkdf2_sha256${PBKDF2_ITERATIONS}${salt_hex}${dk.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        algo, iterations, salt_hex, dk_hex = stored.split("$")
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), int(iterations))
    except (ValueError, TypeError):
        return False
    return algo == "pbkdf2_sha256" and hmac.compare_digest(dk.hex(), dk_hex)


def token_sha256(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def bearer_token(authorization: Optional[str]) -> Optional[str]:
    if not authorization or not authorization.startswith("Bearer "):
        return None
    token = authorization[len("Bearer "):].strip()
    return token if token and len(token) <= 256 else None


def issue_session(conn: psycopg.Connection, account_id: int) -> str:
    token = "tok_" + secrets.token_urlsafe(24)
    conn.execute("INSERT INTO lab_sessions (account_id, token_sha256) VALUES (%s, %s)", (account_id, token_sha256(token)))
    return token


def authenticate(conn: psycopg.Connection, authorization: Optional[str]) -> Optional[dict]:
    token = bearer_token(authorization)
    if token is None:
        return None
    # 脆弱性（運用層）：セッションが存在するかだけを見る。
    # 無効化済み（disabled_at）のアカウントや、パスワード変更より前に発行されたセッションも通ってしまう。
    return conn.execute(
        """
        SELECT a.account_id, a.email, a.full_name, a.role, a.store_id
        FROM lab_sessions s JOIN lab_accounts a ON a.account_id = s.account_id
        WHERE s.token_sha256 = %s
        """,
        (token_sha256(token),),
    ).fetchone()


async def read_json_object(request: Request) -> Optional[dict]:
    try:
        body = await request.json()
    except Exception:
        return None
    return body if isinstance(body, dict) else None


def insert_account_from_input(conn: psycopg.Connection, body: dict, default_created_via: str) -> dict:
    # 脆弱性（コード層）：項目名・型・形式・長さを検証しない。role / store_id もそのまま書き込まれる。
    password = body.get("password")
    if not isinstance(password, str) or not password:
        raise ValueError("password_required")
    cols = [c for c in WRITABLE_ACCOUNT_COLUMNS if c in body]
    vals = [body[c] for c in cols]
    if "created_via" not in cols:
        cols.append("created_via")
        vals.append(default_created_via)
    cols.append("password_hash")
    vals.append(hash_password(password))
    query = sql.SQL("INSERT INTO lab_accounts ({}) VALUES ({}) RETURNING account_id, role, store_id").format(
        sql.SQL(", ").join(sql.Identifier(c) for c in cols),
        sql.SQL(", ").join([sql.Placeholder()] * len(cols)),
    )
    return conn.execute(query, vals).fetchone()


@app.get("/ready")
def ready():
    with get_conn() as conn:
        stores = conn.execute("SELECT count(*) AS n FROM lab_stores").fetchone()["n"]
    return {"status": "ok", "service": SERVICE_ID, "variant": VARIANT, "stores": stores}


@app.post("/api/signup")
async def signup(request: Request):
    body = await read_json_object(request)
    if body is None:
        return error(400, "invalid_json")
    with get_conn() as conn:
        row = insert_account_from_input(conn, body, "self_signup")
    return JSONResponse(status_code=201, content={"account_id": row["account_id"], "role": row["role"], "store_id": row["store_id"]})


@app.post("/api/login")
async def login(request: Request):
    body = await read_json_object(request)
    if body is None:
        return error(400, "invalid_json")
    email, password = body.get("email"), body.get("password")
    if not isinstance(email, str) or not isinstance(password, str):
        return error(400, "invalid_input")
    with get_conn() as conn:
        acc = conn.execute("SELECT account_id, password_hash FROM lab_accounts WHERE email = %s", (email,)).fetchone()
        # 脆弱性（運用層）：無効化済み（disabled_at）のアカウントでもログインできる
        if acc is None or not verify_password(password, acc["password_hash"]):
            return error(401, "invalid_credentials")
        token = issue_session(conn, acc["account_id"])
    return {"token": token}


@app.get("/api/me")
def me(authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        acc = authenticate(conn, authorization)
    if acc is None:
        return error(401, "authentication_required")
    return {k: acc[k] for k in ("account_id", "full_name", "email", "role", "store_id")}


@app.post("/api/me/password")
async def change_password(request: Request, authorization: Optional[str] = Header(default=None)):
    body = await read_json_object(request)
    if body is None:
        return error(400, "invalid_json")
    current, new = body.get("current_password"), body.get("new_password")
    if not isinstance(current, str) or not isinstance(new, str) or not new:
        return error(400, "invalid_input")
    with get_conn() as conn:
        acc = authenticate(conn, authorization)
        if acc is None:
            return error(401, "authentication_required")
        stored = conn.execute("SELECT password_hash FROM lab_accounts WHERE account_id = %s", (acc["account_id"],)).fetchone()
        if not verify_password(current, stored["password_hash"]):
            return error(403, "current_password_mismatch")
        conn.execute(
            "UPDATE lab_accounts SET password_hash = %s, password_changed_at = now() WHERE account_id = %s",
            (hash_password(new), acc["account_id"]),
        )
        # 脆弱性（運用層）：変更前に発行したセッションを失効させない
    return {"detail": "password_changed"}


@app.get("/api/admin/reservations")
def admin_reservations(store_id: Optional[int] = None, authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        acc = authenticate(conn, authorization)
        if acc is None:
            return error(401, "authentication_required")
        if acc["role"] not in STAFF_ROLES:
            return error(403, "forbidden")
        # 脆弱性（権限層）：店舗スタッフでも担当店舗に範囲を絞らない。
        # store_id を省くと全店舗、他店舗の store_id を指定するとその店舗の予約者情報が返る。
        base = """
            SELECT reservation_code, store_id, customer_name, customer_phone, customer_email, menu_name,
                   to_char(reserved_at AT TIME ZONE 'Asia/Tokyo', 'YYYY-MM-DD"T"HH24:MI') AS reserved_at, customer_memo
            FROM lab_reservations
        """
        if store_id is None:
            rows = conn.execute(base + " ORDER BY reservation_code").fetchall()
        else:
            rows = conn.execute(base + " WHERE store_id = %s ORDER BY reservation_code", (store_id,)).fetchall()
    return {"count": len(rows), "items": rows}


@app.post("/api/admin/accounts")
async def admin_create_account(request: Request, authorization: Optional[str] = Header(default=None)):
    body = await read_json_object(request)
    if body is None:
        return error(400, "invalid_json")
    with get_conn() as conn:
        acc = authenticate(conn, authorization)
        if acc is None:
            return error(401, "authentication_required")
        if acc["role"] not in STAFF_ROLES:
            return error(403, "forbidden")
        # 脆弱性（権限層）：作成するアカウントの role・store_id を作成者の権限で制限しない。
        # 店舗スタッフが運営管理者（platform_admin）や他店舗のスタッフを作れてしまう。
        row = insert_account_from_input(conn, body, "admin_console")
    return JSONResponse(status_code=201, content={"account_id": row["account_id"], "role": row["role"], "store_id": row["store_id"]})


@app.post("/api/admin/accounts/{account_id}/disable")
def admin_disable_account(account_id: int, authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        acc = authenticate(conn, authorization)
        if acc is None:
            return error(401, "authentication_required")
        if acc["role"] != "platform_admin":
            return error(403, "forbidden")
        cur = conn.execute(
            "UPDATE lab_accounts SET disabled_at = now() WHERE account_id = %s AND disabled_at IS NULL", (account_id,)
        )
        if cur.rowcount == 0:
            return error(404, "not_found")
        # 脆弱性（運用層）：disabled_at を立てるだけで、発行済みセッションを失効させない
    return {"detail": "disabled", "account_id": account_id}
