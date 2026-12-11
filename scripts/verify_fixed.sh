#!/usr/bin/env bash
# solution（多層修正済みの構成）を層ごとに順に検査する（solution 専用。自分の修正版は scripts/check_layers.sh で確かめる）。
# どの層の修正を1つ戻しても、その層の検査で落ちるように、期待する HTTP 状態・応答本文・記録・SQLSTATE を1件ずつ厳密に確かめる。
# 正常系（予約者の登録とログイン、店舗スタッフの自店舗閲覧、運営管理者の全店舗閲覧とスタッフ作成）も確かめる。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-21000}"
BASE_URL="http://127.0.0.1:${PORT}"
export BASE_URL PORT

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 40); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if printf '%s' "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-reserve-portal-lab" and d.get("variant")=="hardened-solution" and d.get("stores")==3 else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: jusnity-reserve-portal-lab (hardened-solution) did not become ready on ${BASE_URL} (another service on this port?)" >&2
  exit 1
fi

for svc in db api gateway; do
  if [[ -z "$(docker compose ps -q "$svc")" ]]; then
    echo "ERROR: ${svc} container of this compose project is not running" >&2
    exit 1
  fi
done

python3 - <<'PY'
import json
import os
import subprocess
import sys
import urllib.error
import urllib.request
import uuid

BASE = os.environ["BASE_URL"]
PORT = os.environ["PORT"]
RUN = uuid.uuid4().hex[:10]
ALL_CODES = ["RSV-1001", "RSV-1002", "RSV-2001", "RSV-2002", "RSV-3001", "RSV-3002"]
STORE_CODES = {1: ["RSV-1001", "RSV-1002"], 2: ["RSV-2001", "RSV-2002"], 3: ["RSV-3001", "RSV-3002"]}
STORE_MARKERS = {
    1: ["RSV-1001", "RSV-1002", "山田 太郎", "佐々木 次郎", "090-0000-0011", "090-0000-0013"],
    2: ["RSV-2001", "RSV-2002", "伊藤 美咲", "渡辺 健太", "090-0000-0012", "090-0000-0014"],
    3: ["RSV-3001", "RSV-3002", "中村 彩", "小林 優", "090-0000-0015", "090-0000-0016"],
}


def fail(msg):
    print("FAIL: " + msg, file=sys.stderr)
    sys.exit(1)


def call(method, path, token=None, body=None, raw_body=None, want_headers=False):
    data = raw_body if raw_body is not None else (None if body is None else json.dumps(body).encode("utf-8"))
    req = urllib.request.Request(BASE + path, data=data, method=method)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", "Bearer " + token)
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            raw, status, headers = r.read().decode("utf-8", "replace"), r.status, dict(r.headers)
    except urllib.error.HTTPError as e:
        raw, status, headers = e.read().decode("utf-8", "replace"), e.code, dict(e.headers)
    try:
        parsed = json.loads(raw)
    except ValueError:
        parsed = raw
    return (status, parsed, headers) if want_headers else (status, parsed)


def expect(label, got, want_status, want_body=None):
    st, body = got
    if st != want_status:
        fail("%s: expected HTTP %s, got %s %r" % (label, want_status, st, body))
    if want_body is not None and body != want_body:
        fail("%s: expected body %r, got %r" % (label, want_body, body))
    return body


def psql(query):
    p = subprocess.run(
        ["docker", "compose", "exec", "-T", "db", "psql", "-U", "postgres", "-d", "lab_reserve", "-t", "-A", "-c", query],
        capture_output=True, text=True, timeout=30,
    )
    if p.returncode != 0:
        fail("psql failed: " + p.stderr.strip())
    return p.stdout.strip()


def codes(obj):
    if not isinstance(obj, dict):
        return None
    return sorted(x.get("reservation_code") for x in obj.get("items", []) if isinstance(x, dict))


def only_store(label, body, store):
    text = json.dumps(body, ensure_ascii=False)
    for other, markers in STORE_MARKERS.items():
        if other == store:
            continue
        for m in markers:
            if m in text:
                fail("%s: marker of store %s leaked: %s" % (label, other, m))


def login(email, password):
    st, body = call("POST", "/api/login", body={"email": email, "password": password})
    if st != 200 or not isinstance(body, dict) or not isinstance(body.get("token"), str):
        fail("login %s expected 200 with token, got %s %r" % (email, st, body))
    return body["token"]


def signup_ok(email, password, phone="090-0000-0050"):
    st, body = call("POST", "/api/signup", body={"full_name": "架空 予約者", "email": email, "phone": phone, "password": password})
    if st != 201 or not isinstance(body, dict) or body.get("role") != "customer" or body.get("store_id") is not None \
            or not isinstance(body.get("account_id"), int):
        fail("normal sign-up expected 201 customer, got %s %r" % (st, body))
    return body["account_id"]


def max_event_id():
    v = psql("SELECT coalesce(max(event_id), 0) FROM lab_security_events")
    if not v.isdigit():
        fail("could not read max event_id: %r" % v)
    return int(v)


def events_since(since):
    raw = psql(
        "SELECT coalesce(json_agg(t ORDER BY t.event_id)::text, '[]') FROM ("
        "SELECT event_id, actor_account_id, event_type, target_ref, decision, returned_count, alert "
        "FROM lab_security_events WHERE event_id > %d) t" % since
    )
    try:
        return raw, json.loads(raw)
    except ValueError:
        fail("could not parse events: %r" % raw[:200])


def db_count(where):
    v = psql("SELECT count(*) FROM lab_accounts WHERE " + where)
    if not v.isdigit():
        fail("count failed: %r" % v)
    return int(v)


# ---------------------------------------------------------------- [1]
print("=== [1] Code layer: sign-up accepts only allow-listed, well-formed fields; role is fixed server-side ===")
total_before = db_count("TRUE")
priv_before = db_count("role <> 'customer' OR store_id IS NOT NULL")
base = {"full_name": "架空 侵入者", "phone": "090-0000-0099", "password": "inject-pass-" + RUN}
injections = [
    {"role": "platform_admin"},
    {"role": "store_staff", "store_id": 2},
    {"store_id": 1},
    {"created_via": "admin_console", "role": "store_staff"},
]
for i, extra in enumerate(injections):
    payload = dict(base, email="lab-inj%d-%s@example.invalid" % (i, RUN), **extra)
    expect("injection %r" % extra, call("POST", "/api/signup", body=payload), 422, {"detail": "unexpected_fields"})
invalid = [
    ({"full_name": "架空 太郎", "email": "not-an-email", "phone": "090-0000-0051", "password": "valid-pass-" + RUN}, "invalid_email"),
    ({"full_name": "架空 太郎", "email": 12345, "phone": "090-0000-0051", "password": "valid-pass-" + RUN}, "invalid_email"),
    ({"full_name": "架空 太郎", "email": "lab-ph-%s@example.invalid" % RUN, "phone": "abc-defg", "password": "valid-pass-" + RUN}, "invalid_phone"),
    ({"full_name": "架空 太郎", "email": "lab-ph2-%s@example.invalid" % RUN, "password": "valid-pass-" + RUN}, "invalid_phone"),
    ({"full_name": "x" * 300, "email": "lab-nm-%s@example.invalid" % RUN, "phone": "090-0000-0051", "password": "valid-pass-" + RUN}, "invalid_full_name"),
    ({"full_name": "架空\n太郎", "email": "lab-nm2-%s@example.invalid" % RUN, "phone": "090-0000-0051", "password": "valid-pass-" + RUN}, "invalid_full_name"),
    ({"full_name": "架空 太郎", "email": "lab-pw-%s@example.invalid" % RUN, "phone": "090-0000-0051", "password": "short"}, "invalid_password"),
]
for payload, detail in invalid:
    expect("invalid input (%s)" % detail, call("POST", "/api/signup", body=payload), 422, {"detail": detail})
expect("non-object body", call("POST", "/api/signup", raw_body=b"[1,2]"), 400, {"detail": "invalid_json"})
if db_count("TRUE") != total_before or db_count("role <> 'customer' OR store_id IS NOT NULL") != priv_before:
    fail("rejected sign-ups still created accounts")
email1, pw1 = "lab-ok-%s@example.invalid" % RUN, "valid-pass-" + RUN
acc1 = signup_ok(email1, pw1)
tok1 = login(email1, pw1)
me = expect("/api/me after sign-up", call("GET", "/api/me", token=tok1), 200)
if me.get("role") != "customer" or me.get("store_id") is not None or me.get("account_id") != acc1:
    fail("/api/me of new account is not a plain customer: %r" % me)
if psql("SELECT role || ':' || coalesce(store_id::text, 'null') FROM lab_accounts WHERE account_id = %d" % acc1) != "customer:null":
    fail("DB row of new account is not customer/null")
print("PASS [1]: 4 role/store injections -> 422, 7 malformed inputs -> 422, non-object -> 400, no rows created; normal sign-up is a plain customer.")

# ---------------------------------------------------------------- [2]
print("=== [2] Privilege layer: store staff scoped to own store; account creation limited by creator's role ===")
b = expect("staff1 own list", call("GET", "/api/admin/reservations", token="tok_lab_staff_store1"), 200)
if codes(b) != STORE_CODES[1] or b.get("count") != 2:
    fail("staff1 list expected store 1 only, got %r" % codes(b))
only_store("staff1 own list", b, 1)
b = expect("staff1 store_id=1", call("GET", "/api/admin/reservations?store_id=1", token="tok_lab_staff_store1"), 200)
if codes(b) != STORE_CODES[1]:
    fail("staff1 store_id=1 expected store 1, got %r" % codes(b))
for sid in (2, 3):
    expect("staff1 store_id=%d" % sid, call("GET", "/api/admin/reservations?store_id=%d" % sid, token="tok_lab_staff_store1"), 403, {"detail": "forbidden"})
b = expect("staff2 own list", call("GET", "/api/admin/reservations", token="tok_lab_staff_store2"), 200)
if codes(b) != STORE_CODES[2]:
    fail("staff2 list expected store 2 only, got %r" % codes(b))
only_store("staff2 own list", b, 2)
expect("customer list", call("GET", "/api/admin/reservations", token="tok_lab_customer_yamada"), 403, {"detail": "forbidden"})
expect("no token list", call("GET", "/api/admin/reservations"), 401, {"detail": "authentication_required"})
expect("bad token list", call("GET", "/api/admin/reservations", token="tok_invalid_" + RUN), 401, {"detail": "authentication_required"})
b = expect("admin all", call("GET", "/api/admin/reservations", token="tok_lab_platform_admin"), 200)
if codes(b) != ALL_CODES:
    fail("platform admin expected all 6, got %r" % codes(b))
b = expect("admin store 3", call("GET", "/api/admin/reservations?store_id=3", token="tok_lab_platform_admin"), 200)
if codes(b) != STORE_CODES[3]:
    fail("platform admin store 3 expected store 3, got %r" % codes(b))


def staff_payload(tag, role, store_id):
    return {"full_name": "架空 スタッフ", "email": "lab-%s-%s@example.invalid" % (tag, RUN), "phone": "090-0000-0060",
            "password": "staff-pass-" + RUN, "role": role, "store_id": store_id}


denied = [("s1adm", "platform_admin", None), ("s1oth", "store_staff", 2)]
for tag, role, sid in denied:
    expect("staff1 creates %s/%s" % (role, sid), call("POST", "/api/admin/accounts", token="tok_lab_staff_store1",
                                                        body=staff_payload(tag, role, sid)), 403, {"detail": "forbidden"})
    if db_count("email = 'lab-%s-%s@example.invalid'" % (tag, RUN)) != 0:
        fail("denied creation %s still created an account" % tag)
expect("customer creates staff", call("POST", "/api/admin/accounts", token="tok_lab_customer_yamada",
                                      body=staff_payload("cust", "store_staff", 1)), 403, {"detail": "forbidden"})
b = expect("staff1 creates own-store staff", call("POST", "/api/admin/accounts", token="tok_lab_staff_store1",
                                                  body=staff_payload("s1own", "store_staff", 1)), 201)
if b.get("role") != "store_staff" or b.get("store_id") != 1:
    fail("own-store staff creation returned %r" % b)
b = expect("admin creates store-3 staff", call("POST", "/api/admin/accounts", token="tok_lab_platform_admin",
                                               body=staff_payload("adm3", "store_staff", 3)), 201)
if b.get("role") != "store_staff" or b.get("store_id") != 3:
    fail("admin staff creation returned %r" % b)
t3 = login("lab-adm3-%s@example.invalid" % RUN, "staff-pass-" + RUN)
b = expect("new store-3 staff list", call("GET", "/api/admin/reservations", token=t3), 200)
if codes(b) != STORE_CODES[3]:
    fail("new store-3 staff expected store 3 only, got %r" % codes(b))
expect("new store-3 staff store_id=1", call("GET", "/api/admin/reservations?store_id=1", token=t3), 403, {"detail": "forbidden"})
print("PASS [2]: staff limited to own store (cross-store 403), customer 403, anonymous 401; staff cannot mint admins/other-store staff; admin flows intact.")

# ---------------------------------------------------------------- [3]
print("=== [3] Monitoring layer: security events recorded without PII, alerts on risky actions, append-only for app role ===")
layer3_start = max_event_id()


def step(label, fn, want):
    since = max_event_id()
    fn()
    _, rows = events_since(since)
    got = [(r["actor_account_id"], r["event_type"], r["decision"], r["returned_count"], r["alert"]) for r in rows]
    if got != want:
        fail("%s: events mismatch\n  expected: %r\n  actual:   %r" % (label, want, got))
    return rows


email3, pw3 = "lab-l3-%s@example.invalid" % RUN, "l3-pass-" + RUN
since3 = max_event_id()
acc3 = signup_ok(email3, pw3)
_, rows3 = events_since(since3)
got3 = [(r["actor_account_id"], r["event_type"], r["target_ref"], r["decision"], r["returned_count"], r["alert"]) for r in rows3]
if got3 != [(acc3, "signup", "account:%d:role:customer" % acc3, "allowed", 0, False)]:
    fail("normal sign-up: events mismatch %r" % got3)
step("injected sign-up", lambda: call("POST", "/api/signup", body=dict(base, email="lab-l3inj-%s@example.invalid" % RUN, role="platform_admin")),
     [(None, "signup", "denied_unexpected_fields", 0, True)])
step("admin bulk read", lambda: call("GET", "/api/admin/reservations", token="tok_lab_platform_admin"),
     [(1, "admin_reservations_read", "allowed", 6, True)])
step("staff own read", lambda: call("GET", "/api/admin/reservations", token="tok_lab_staff_store1"),
     [(2, "admin_reservations_read", "allowed", 2, False)])
step("staff cross read", lambda: call("GET", "/api/admin/reservations?store_id=2", token="tok_lab_staff_store1"),
     [(2, "admin_reservations_read", "denied_forbidden", 0, True)])
step("staff mints admin", lambda: call("POST", "/api/admin/accounts", token="tok_lab_staff_store1", body=staff_payload("l3adm", "platform_admin", None)),
     [(2, "admin_account_create", "denied_forbidden", 0, True)])
step("admin creates staff", lambda: call("POST", "/api/admin/accounts", token="tok_lab_platform_admin", body=staff_payload("l3st2", "store_staff", 2)),
     [(1, "admin_account_create", "allowed", 0, True)])
step("anonymous read", lambda: call("GET", "/api/admin/reservations"),
     [(None, "auth_rejected", "denied_unauthenticated", 0, False)])
step("staff mints admin with malformed input (authorization checked before format)",
     lambda: expect("staff1 creates malformed admin", call("POST", "/api/admin/accounts", token="tok_lab_staff_store1",
                    body=dict(staff_payload("l3adm2", "platform_admin", None), email="not-an-email")), 403, {"detail": "forbidden"}),
     [(2, "admin_account_create", "denied_forbidden", 0, True)])
step("admin requests malformed admin", lambda: expect("admin creates malformed admin", call(
     "POST", "/api/admin/accounts", token="tok_lab_platform_admin", body=dict(staff_payload("l3adm3", "platform_admin", None), email="not-an-email")),
     422, {"detail": "invalid_email"}),
     [(1, "admin_account_create", "denied_invalid_input", 0, True)])
step("admin create with non-object body", lambda: expect("admin create non-object", call(
     "POST", "/api/admin/accounts", token="tok_lab_platform_admin", raw_body=b"[1]"), 400, {"detail": "invalid_json"}),
     [(1, "admin_account_create", "denied_invalid_input", 0, False)])
step("login with non-object body", lambda: expect("login non-object", call("POST", "/api/login", raw_body=b"[1]"), 400, {"detail": "invalid_json"}),
     [(None, "login", "denied_invalid_input", 0, False)])
step("password change with short password", lambda: expect("short new password", call(
     "POST", "/api/me/password", token="tok_lab_staff_store1", body={"current_password": "demo-staff1-pass-01", "new_password": "short"}),
     422, {"detail": "invalid_password"}),
     [(2, "password_change", "denied_invalid_password", 0, False)])
step("disable unknown account", lambda: expect("disable unknown", call(
     "POST", "/api/admin/accounts/999999/disable", token="tok_lab_platform_admin"), 404, {"detail": "not_found"}),
     [(1, "admin_account_disable", "denied_not_found", 0, False)])
raw_all, _ = events_since(layer3_start)
for secret in ["架空", "山田 太郎", "佐藤 花子", "加藤 直子", "@", "090-0000-", pw3, "staff-pass-" + RUN, "inject-pass-" + RUN, "tok_", "pbkdf2"]:
    if secret in raw_all:
        fail("sensitive value %r found in lab_security_events" % secret)

probe = r'''
import json, os, psycopg
out = {}
with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
    for name, q in [
        ("select", "SELECT * FROM lab_security_events LIMIT 1"),
        ("update", "UPDATE lab_security_events SET alert = FALSE"),
        ("delete", "DELETE FROM lab_security_events"),
        ("truncate", "TRUNCATE lab_security_events"),
    ]:
        try:
            with conn.transaction():
                conn.execute(q)
                raise RuntimeError("rollback")
        except psycopg.Error as e:
            out[name] = e.sqlstate
        except RuntimeError:
            out[name] = "ALLOWED"
print(json.dumps(out))
'''
p = subprocess.run(["docker", "compose", "exec", "-T", "api", "python3", "-c", probe], capture_output=True, text=True, timeout=30)
try:
    res = json.loads(p.stdout.strip().splitlines()[-1])
except (ValueError, IndexError):
    fail("tamper probe failed: rc=%s %s" % (p.returncode, (p.stdout + p.stderr)[-300:]))
if res != {"select": "42501", "update": "42501", "delete": "42501", "truncate": "42501"}:
    fail("app role should be denied (42501) on SELECT/UPDATE/DELETE/TRUNCATE of lab_security_events, got %r" % res)
print("PASS [3]: 14 actions produced exactly the expected events (alerts on injection, bulk read, cross-store, privileged creation incl. malformed requests; denials of bad input recorded); no PII; app role append-only (42501 x4).")

# ---------------------------------------------------------------- [4]
print("=== [4] Operations layer: password change / disable revoke sessions ===")
auth_err = {"detail": "authentication_required"}
step("revoked session reuse", lambda: expect("stale session A admin read (recorded)", call(
     "GET", "/api/admin/reservations", token="tok_lab_stale_session_a"), 401, auth_err),
     [(5, "auth_rejected", "denied_revoked_session", 0, True)])
expect("stale session A /api/me", call("GET", "/api/me", token="tok_lab_stale_session_a"), 401, auth_err)
expect("stale session A admin read", call("GET", "/api/admin/reservations", token="tok_lab_stale_session_a"), 401, auth_err)
expect("disabled B /api/me", call("GET", "/api/me", token="tok_lab_disabled_session_b"), 401, auth_err)
expect("disabled B admin read", call("GET", "/api/admin/reservations", token="tok_lab_disabled_session_b"), 401, auth_err)
expect("disabled B login", call("POST", "/api/login", body={"email": "lab-temp-admin-b@example.invalid", "password": "demo-tempb-pass-002"}),
       401, {"detail": "invalid_credentials"})
ta = login("lab-temp-admin-a@example.invalid", "demo-tempa-pass-new")
expect("A fresh session after password change", call("GET", "/api/me", token=ta), 200)

email4, old_pw, new_pw = "lab-l4-%s@example.invalid" % RUN, "old-pass-" + RUN, "new-pass-" + RUN
acc4 = signup_ok(email4, old_pw)
t_a = login(email4, old_pw)
t_b = login(email4, old_pw)
expect("pre-change token works", call("GET", "/api/me", token=t_a), 200)
expect("password change", call("POST", "/api/me/password", token=t_a, body={"current_password": old_pw, "new_password": new_pw}),
       200, {"detail": "password_changed", "reauth_required": True})
expect("pre-change token A after change", call("GET", "/api/me", token=t_a), 401, auth_err)
expect("pre-change token B after change", call("GET", "/api/me", token=t_b), 401, auth_err)
expect("old password login", call("POST", "/api/login", body={"email": email4, "password": old_pw}), 401, {"detail": "invalid_credentials"})
t_c = login(email4, new_pw)
b = expect("new password session", call("GET", "/api/me", token=t_c), 200)
if b.get("account_id") != acc4:
    fail("new session belongs to another account: %r" % b)
expect("disable account", call("POST", "/api/admin/accounts/%d/disable" % acc4, token="tok_lab_platform_admin"), 200,
       {"detail": "disabled", "account_id": acc4})
expect("session after disable", call("GET", "/api/me", token=t_c), 401, auth_err)
expect("login after disable", call("POST", "/api/login", body={"email": email4, "password": new_pw}), 401, {"detail": "invalid_credentials"})
expect("staff disable attempt", call("POST", "/api/admin/accounts/%d/disable" % acc1, token="tok_lab_staff_store1"), 403, {"detail": "forbidden"})
expect("unrelated session still valid", call("GET", "/api/me", token="tok_lab_staff_store1"), 200)
expect("customer from layer 1 still valid", call("GET", "/api/me", token=tok1), 200)
print("PASS [4]: stale (A, recorded with alert) and disabled (B) sessions -> 401, disabled login -> 401; password change and disable revoke all earlier sessions; other sessions intact.")

# ---------------------------------------------------------------- [5]
print("=== [5] Related hardening: host bindings, internal DB network, non-root API, no OpenAPI, no-store ===")


def ports(svc):
    cid = subprocess.run(["docker", "compose", "ps", "-q", svc], capture_output=True, text=True).stdout.strip()
    if not cid:
        fail("container %s not found" % svc)
    out = subprocess.run(["docker", "inspect", "-f", "{{json .NetworkSettings.Ports}}", cid], capture_output=True, text=True)
    if out.returncode != 0:
        fail("docker inspect failed for %s" % svc)
    return json.loads(out.stdout) or {}


for svc in ("api", "db"):
    if any(v for v in ports(svc).values()):
        fail("%s publishes host ports: %r" % (svc, ports(svc)))
gw = ports("gateway")
binds = [b for v in gw.values() if v for b in v]
if len(binds) != 1 or binds[0].get("HostIp") != "127.0.0.1" or binds[0].get("HostPort") != PORT:
    fail("gateway must publish only 127.0.0.1:%s, got %r" % (PORT, gw))
# DB は内部ネットワーク（internal: true）だけにつながり、gateway とはネットワークを共有しない。api は DB に届く
proj = json.loads(subprocess.run(["docker", "compose", "config", "--format", "json"], capture_output=True, text=True).stdout or "{}").get("name")
if not proj:
    fail("could not read compose project name")
nets = subprocess.run(["docker", "network", "ls", "-q", "--filter", "label=com.docker.compose.project=" + proj],
                      capture_output=True, text=True).stdout.split()
members = {}
for nid in nets:
    out = subprocess.run(["docker", "network", "inspect", nid], capture_output=True, text=True)
    if out.returncode != 0:
        fail("docker network inspect failed for %s" % nid)
    info = json.loads(out.stdout)[0]
    svcs = {c.get("Name", "")[len(proj) + 1:].rsplit("-", 1)[0] for c in (info.get("Containers") or {}).values()
            if c.get("Name", "").startswith(proj + "-")}
    members[info["Name"]] = (info.get("Internal") is True, svcs)
db_nets = {n: v for n, v in members.items() if "db" in v[1]}
if not db_nets:
    fail("db container is not attached to any network of this project: %r" % members)
for n, (internal, svcs) in db_nets.items():
    if not internal:
        fail("db is attached to non-internal network %s" % n)
    if "gateway" in svcs:
        fail("gateway shares network %s with db" % n)
if not any("api" in svcs for _, svcs in db_nets.values()):
    fail("api cannot reach db (no shared network): %r" % members)
p = subprocess.run(["docker", "compose", "exec", "-T", "api", "python3", "-c",
                    "print([l.split()[1] for l in open('/proc/1/status').read().splitlines() if l.startswith('Uid:')][0])"],
                   capture_output=True, text=True, timeout=30)
uid = p.stdout.strip()
if p.returncode != 0 or not uid.isdigit() or uid == "0":
    fail("api PID 1 must run as non-root, got uid=%r" % uid)
# 非 root のアプリは自分のコード（/app）を書き換えられない
p = subprocess.run(["docker", "compose", "exec", "-T", "api", "python3", "-c",
                    "import os; print(','.join(f for f in ('/app', '/app/main.py') if os.access(f, os.W_OK)))"],
                   capture_output=True, text=True, timeout=30)
if p.returncode != 0 or p.stdout.strip():
    fail("api user must not be able to write its code, writable=%r rc=%s" % (p.stdout.strip(), p.returncode))
for path in ("/openapi.json", "/docs"):
    st, _ = call("GET", path)
    if st != 404:
        fail("%s should be 404, got %s" % (path, st))
st, _, headers = call("GET", "/api/me", token="tok_lab_staff_store1", want_headers=True)
if st != 200 or {k.lower(): v for k, v in headers.items()}.get("cache-control") != "no-store":
    fail("/api/me should send Cache-Control: no-store")
print("PASS [5]: api/db unpublished, gateway only on 127.0.0.1:%s, db only on internal network(s) %s without gateway, api uid=%s (code read-only), OpenAPI/docs 404, no-store." % (PORT, sorted(db_nets), uid))
PY

echo "ALL FIXED VERIFICATION CHECKS PASSED"
