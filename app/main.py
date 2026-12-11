"""教材用の架空予約ポータル（solution：多層修正済みの構成）。

実在のシステムを再現したものではありません。main の4つの層の弱点を次のように直しています。
  1. コード層：入力の許可リストと形式の検証。role はサーバー側で決める。
  2. 権限層：店舗スタッフは担当店舗だけ。アカウント作成は作成者の権限の範囲だけ。
  3. 監視層：セキュリティイベントを個人情報なしで記録し、危険な操作に alert を立てる。
  4. 運用層：パスワード変更・無効化で発行済みセッションを失効させる。
"""
import hashlib
import hmac
import logging
import os
import re
import secrets
from typing import Optional

import psycopg
from fastapi import FastAPI, Header, Request
from fastapi.responses import JSONResponse
from psycopg.rows import dict_row

DATABASE_URL = os.environ["DATABASE_URL"]
SERVICE_ID = "jusnity-reserve-portal-lab"
VARIANT = "hardened-solution"
PBKDF2_ITERATIONS = 100_000
STAFF_ROLES = ("store_staff", "platform_admin")
BULK_READ_ALERT_THRESHOLD = 5

# [1] コード層：受け付ける項目の許可リスト。これ以外の項目が来たら拒否する。
SIGNUP_FIELDS = frozenset({"full_name", "email", "phone", "password"})
ADMIN_CREATE_FIELDS = frozenset({"full_name", "email", "phone", "password", "role", "store_id"})
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63})+")
PHONE_RE = re.compile(r"0\d{1,4}-\d{1,4}-\d{3,4}")
FIELD_NAME_RE = re.compile(r"[a-z_]{1,32}")
CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")

logger = logging.getLogger("lab_app")
app = FastAPI(title="Demo Reservation Portal (lab)", docs_url=None, redoc_url=None, openapi_url=None)


@app.exception_handler(psycopg.Error)
async def handle_db_error(_request: Request, exc: psycopg.Error):
    logger.error("database error sqlstate=%s", getattr(exc, "sqlstate", "unknown"))
    return JSONResponse(status_code=500, content={"detail": "internal_server_error"})


@app.middleware("http")
async def no_store_for_api(request: Request, call_next):
    response = await call_next(request)
    if request.url.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"
    return response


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


# [3] 監視層：記録は本処理とは別の接続で即時に確定させる（本処理が失敗・拒否でも残る）。
# target_ref には ID・ロール・店舗番号・項目名だけを入れ、氏名・連絡先・パスワード・トークンは入れない。
def record_event(
    actor_account_id: Optional[int],
    event_type: str,
    target_ref: str,
    decision: str,
    returned_count: int = 0,
    alert: bool = False,
) -> None:
    with psycopg.connect(DATABASE_URL, autocommit=True) as conn:
        conn.execute(
            """
            INSERT INTO lab_security_events (actor_account_id, event_type, target_ref, decision, returned_count, alert)
            VALUES (%s, %s, %s, %s, %s, %s)
            """,
            (actor_account_id, event_type, target_ref[:160], decision, returned_count, alert),
        )


def safe_field_names(names) -> str:
    cleaned = sorted({n if isinstance(n, str) and FIELD_NAME_RE.fullmatch(n) else "other" for n in names})
    return ",".join(cleaned)[:120]


def issue_session(conn: psycopg.Connection, account_id: int) -> str:
    token = "tok_" + secrets.token_urlsafe(24)
    conn.execute("INSERT INTO lab_sessions (account_id, token_sha256) VALUES (%s, %s)", (account_id, token_sha256(token)))
    return token


# [4] 運用層：無効化されたアカウントと、パスワード変更より前に発行されたセッションを認証で拒否する。
def authenticate(conn: psycopg.Connection, authorization: Optional[str], endpoint: str) -> Optional[dict]:
    token = bearer_token(authorization)
    row = None
    if token is not None:
        row = conn.execute(
            """
            SELECT a.account_id, a.email, a.full_name, a.role, a.store_id,
                   (a.disabled_at IS NULL AND s.issued_at >= a.password_changed_at) AS session_valid
            FROM lab_sessions s JOIN lab_accounts a ON a.account_id = s.account_id
            WHERE s.token_sha256 = %s
            """,
            (token_sha256(token),),
        ).fetchone()
    if row is None:
        record_event(None, "auth_rejected", f"endpoint:{endpoint}", "denied_unauthenticated")
        return None
    if not row["session_valid"]:
        # 失効したはずのセッションの再利用は不正利用の兆候として通知対象にする
        record_event(row["account_id"], "auth_rejected", f"endpoint:{endpoint}", "denied_revoked_session", alert=True)
        return None
    return row


async def read_json_object(request: Request) -> Optional[dict]:
    try:
        body = await request.json()
    except Exception:
        return None
    return body if isinstance(body, dict) else None


def validate_profile(body: dict) -> tuple[Optional[dict], Optional[str]]:
    full_name, email, phone, password = (body.get(k) for k in ("full_name", "email", "phone", "password"))
    if not isinstance(full_name, str) or not (1 <= len(full_name.strip()) <= 50) or CONTROL_RE.search(full_name):
        return None, "invalid_full_name"
    if not isinstance(email, str) or len(email) > 254 or not EMAIL_RE.fullmatch(email):
        return None, "invalid_email"
    if not isinstance(phone, str) or not PHONE_RE.fullmatch(phone):
        return None, "invalid_phone"
    if not isinstance(password, str) or not (10 <= len(password) <= 128):
        return None, "invalid_password"
    return {"full_name": full_name.strip(), "email": email.lower(), "phone": phone, "password": password}, None


def insert_account(conn: psycopg.Connection, profile: dict, role: str, store_id: Optional[int], created_via: str) -> Optional[int]:
    try:
        with conn.transaction():
            row = conn.execute(
                """
                INSERT INTO lab_accounts (email, full_name, phone, role, store_id, password_hash, created_via)
                VALUES (%s, %s, %s, %s, %s, %s, %s) RETURNING account_id
                """,
                (profile["email"], profile["full_name"], profile["phone"], role, store_id,
                 hash_password(profile["password"]), created_via),
            ).fetchone()
    except psycopg.errors.UniqueViolation:
        return None
    return row["account_id"]


@app.get("/ready")
def ready():
    with get_conn() as conn:
        stores = conn.execute("SELECT count(*) AS n FROM lab_stores").fetchone()["n"]
    return {"status": "ok", "service": SERVICE_ID, "variant": VARIANT, "stores": stores}


@app.post("/api/signup")
async def signup(request: Request):
    body = await read_json_object(request)
    if body is None:
        record_event(None, "signup", "input:invalid_json", "denied_invalid_input")
        return error(400, "invalid_json")
    unexpected = [k for k in body if k not in SIGNUP_FIELDS]
    if unexpected:
        # role / store_id などを混ぜた登録は、権限の取得を狙った入力として通知対象にする
        record_event(None, "signup", f"fields:{safe_field_names(unexpected)}", "denied_unexpected_fields", alert=True)
        return error(422, "unexpected_fields")
    profile, problem = validate_profile(body)
    if profile is None:
        record_event(None, "signup", f"input:{problem}", "denied_invalid_input")
        return error(422, problem)
    with get_conn() as conn:
        # [1] コード層：role と store_id はサーバー側で固定する
        account_id = insert_account(conn, profile, "customer", None, "self_signup")
    if account_id is None:
        record_event(None, "signup", "input:email_unavailable", "denied_conflict")
        return error(409, "email_unavailable")
    record_event(account_id, "signup", f"account:{account_id}:role:customer", "allowed")
    return JSONResponse(status_code=201, content={"account_id": account_id, "role": "customer", "store_id": None})


@app.post("/api/login")
async def login(request: Request):
    body = await read_json_object(request)
    if body is None:
        record_event(None, "login", "input:invalid_json", "denied_invalid_input")
        return error(400, "invalid_json")
    email, password = body.get("email"), body.get("password")
    if not isinstance(email, str) or not isinstance(password, str) or len(email) > 254 or len(password) > 128:
        record_event(None, "login", "input:invalid_input", "denied_invalid_input")
        return error(400, "invalid_input")
    with get_conn() as conn:
        acc = conn.execute(
            "SELECT account_id, password_hash, disabled_at FROM lab_accounts WHERE email = %s", (email.lower(),)
        ).fetchone()
        if acc is None or not verify_password(password, acc["password_hash"]):
            record_event(acc["account_id"] if acc else None, "login",
                         f"account:{acc['account_id']}" if acc else "account:unknown", "denied_invalid_credentials")
            return error(401, "invalid_credentials")
        # [4] 運用層：無効化されたアカウントはログインさせない（応答は資格情報の誤りと同じにする）
        if acc["disabled_at"] is not None:
            record_event(acc["account_id"], "login", f"account:{acc['account_id']}", "denied_disabled_account", alert=True)
            return error(401, "invalid_credentials")
        token = issue_session(conn, acc["account_id"])
    record_event(acc["account_id"], "login", f"account:{acc['account_id']}", "allowed")
    return {"token": token}


@app.get("/api/me")
def me(authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        acc = authenticate(conn, authorization, "me")
    if acc is None:
        return error(401, "authentication_required")
    return {k: acc[k] for k in ("account_id", "full_name", "email", "role", "store_id")}


@app.post("/api/me/password")
async def change_password(request: Request, authorization: Optional[str] = Header(default=None)):
    body = await read_json_object(request)
    with get_conn() as conn:
        acc = authenticate(conn, authorization, "me_password")
        if acc is None:
            return error(401, "authentication_required")
        actor = acc["account_id"]
        if body is None:
            record_event(actor, "password_change", f"account:{actor}", "denied_invalid_input")
            return error(400, "invalid_json")
        current, new = body.get("current_password"), body.get("new_password")
        if not isinstance(current, str) or not isinstance(new, str):
            record_event(actor, "password_change", f"account:{actor}", "denied_invalid_input")
            return error(400, "invalid_input")
        if not (10 <= len(new) <= 128) or new == current:
            record_event(actor, "password_change", f"account:{actor}", "denied_invalid_password")
            return error(422, "invalid_password")
        stored = conn.execute("SELECT password_hash FROM lab_accounts WHERE account_id = %s", (acc["account_id"],)).fetchone()
        if not verify_password(current, stored["password_hash"]):
            record_event(acc["account_id"], "password_change", f"account:{acc['account_id']}", "denied_invalid_credentials")
            return error(403, "current_password_mismatch")
        conn.execute(
            "UPDATE lab_accounts SET password_hash = %s, password_changed_at = now() WHERE account_id = %s",
            (hash_password(new), acc["account_id"]),
        )
        # [4] 運用層：変更前に発行したセッションをすべて失効させる（認証側でも発行時刻で拒否する）
        conn.execute("DELETE FROM lab_sessions WHERE account_id = %s", (acc["account_id"],))
    record_event(acc["account_id"], "password_change", f"account:{acc['account_id']}", "allowed")
    return {"detail": "password_changed", "reauth_required": True}


@app.get("/api/admin/reservations")
def admin_reservations(store_id: Optional[int] = None, authorization: Optional[str] = Header(default=None)):
    requested = "all" if store_id is None else str(store_id)
    with get_conn() as conn:
        acc = authenticate(conn, authorization, "admin_reservations")
        if acc is None:
            return error(401, "authentication_required")
        if acc["role"] not in STAFF_ROLES:
            record_event(acc["account_id"], "admin_reservations_read", f"store:{requested}", "denied_forbidden", alert=True)
            return error(403, "forbidden")
        # [2] 権限層：店舗スタッフは担当店舗だけ。他店舗の指定は拒否する
        if acc["role"] == "store_staff":
            if acc["store_id"] is None or (store_id is not None and store_id != acc["store_id"]):
                record_event(acc["account_id"], "admin_reservations_read", f"store:{requested}", "denied_forbidden", alert=True)
                return error(403, "forbidden")
            effective = acc["store_id"]
        else:
            effective = store_id
        base = """
            SELECT reservation_code, store_id, customer_name, customer_phone, customer_email, menu_name,
                   to_char(reserved_at AT TIME ZONE 'Asia/Tokyo', 'YYYY-MM-DD"T"HH24:MI') AS reserved_at, customer_memo
            FROM lab_reservations
        """
        if effective is None:
            rows = conn.execute(base + " ORDER BY reservation_code").fetchall()
        else:
            rows = conn.execute(base + " WHERE store_id = %s ORDER BY reservation_code", (effective,)).fetchall()
    scope = "all" if effective is None else str(effective)
    # [3] 監視層：取得件数を記録し、一括取得（5件以上）は通知対象にする
    record_event(acc["account_id"], "admin_reservations_read", f"store:{scope}", "allowed",
                 len(rows), len(rows) >= BULK_READ_ALERT_THRESHOLD)
    return {"count": len(rows), "items": rows}


@app.post("/api/admin/accounts")
async def admin_create_account(request: Request, authorization: Optional[str] = Header(default=None)):
    body = await read_json_object(request)
    with get_conn() as conn:
        acc = authenticate(conn, authorization, "admin_accounts")
        if acc is None:
            return error(401, "authentication_required")
        actor = acc["account_id"]
        if acc["role"] not in STAFF_ROLES:
            record_event(actor, "admin_account_create", "role:unknown", "denied_forbidden", alert=True)
            return error(403, "forbidden")
        if body is None:
            record_event(actor, "admin_account_create", "input:invalid_json", "denied_invalid_input")
            return error(400, "invalid_json")
        role, store_id = body.get("role"), body.get("store_id")
        # 記録には入力をそのまま入れず、既知のロール・店舗番号だけを書く
        safe_role = role if role in ("customer",) + STAFF_ROLES else "other"
        safe_store = "none" if store_id is None else (str(store_id) if type(store_id) is int else "other")
        target = f"role:{safe_role}:store:{safe_store}"
        # 権限のあるアカウント（運営管理者）の作成要求は、形式の誤りで拒否するときも通知対象にする
        privileged = role == "platform_admin"
        # [2] 権限層：形式の検証より先に作成権限を判定する。店舗スタッフが作れるのは自店舗の店舗スタッフだけ
        if acc["role"] == "store_staff" and (role != "store_staff" or type(store_id) is not int or store_id != acc["store_id"]):
            record_event(actor, "admin_account_create", target, "denied_forbidden", alert=True)
            return error(403, "forbidden")
        unexpected = [k for k in body if k not in ADMIN_CREATE_FIELDS]
        if unexpected:
            record_event(actor, "admin_account_create", f"fields:{safe_field_names(unexpected)}", "denied_unexpected_fields", alert=True)
            return error(422, "unexpected_fields")
        profile, problem = validate_profile(body)
        if profile is None:
            record_event(actor, "admin_account_create", f"input:{problem}", "denied_invalid_input", alert=privileged)
            return error(422, problem)
        if role not in STAFF_ROLES:
            record_event(actor, "admin_account_create", "input:invalid_role", "denied_invalid_input")
            return error(422, "invalid_role")
        if role == "store_staff":
            if type(store_id) is not int:
                record_event(actor, "admin_account_create", "input:invalid_store_id", "denied_invalid_input")
                return error(422, "invalid_store_id")
            if conn.execute("SELECT 1 FROM lab_stores WHERE store_id = %s", (store_id,)).fetchone() is None:
                record_event(actor, "admin_account_create", "input:unknown_store", "denied_invalid_input")
                return error(422, "invalid_store_id")
        elif store_id is not None:
            record_event(actor, "admin_account_create", "input:invalid_store_id", "denied_invalid_input", alert=privileged)
            return error(422, "invalid_store_id")
        account_id = insert_account(conn, profile, role, store_id, "admin_console")
    if account_id is None:
        record_event(actor, "admin_account_create", target, "denied_conflict", alert=True)
        return error(409, "email_unavailable")
    # [3] 監視層：権限のあるアカウントの作成は成功でも通知対象にする
    record_event(actor, "admin_account_create", f"account:{account_id}:{target}", "allowed", alert=True)
    return JSONResponse(status_code=201, content={"account_id": account_id, "role": role, "store_id": store_id})


@app.post("/api/admin/accounts/{account_id}/disable")
def admin_disable_account(account_id: int, authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        acc = authenticate(conn, authorization, "admin_disable")
        if acc is None:
            return error(401, "authentication_required")
        if acc["role"] != "platform_admin":
            record_event(acc["account_id"], "admin_account_disable", f"account:{account_id}", "denied_forbidden", alert=True)
            return error(403, "forbidden")
        cur = conn.execute(
            "UPDATE lab_accounts SET disabled_at = now() WHERE account_id = %s AND disabled_at IS NULL", (account_id,)
        )
        if cur.rowcount == 0:
            record_event(acc["account_id"], "admin_account_disable", f"account:{account_id}", "denied_not_found")
            return error(404, "not_found")
        # [4] 運用層：無効化と同時に発行済みセッションを失効させる
        conn.execute("DELETE FROM lab_sessions WHERE account_id = %s", (account_id,))
    record_event(acc["account_id"], "admin_account_disable", f"account:{account_id}", "allowed", alert=True)
    return {"detail": "disabled", "account_id": account_id}
