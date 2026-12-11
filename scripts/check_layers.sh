#!/usr/bin/env bash
# 実装に依存しない層別チェック（自分の修正を確かめる用）。main・solution・自分の修正版のどれにも当てられる。
# 起動済みの環境（docker compose up -d --build）に当て、4つの層ごとに PASS / FAIL を出す。1層でも FAIL なら終了コード 1。
# 解答と違う直し方も許容範囲で判定する（拒否は 401/403/404、入力エラーは 400/422、余計な項目は拒否でも無視でもよい等）。
# 途中経過は CHECK_LAYERS_VERBOSE=1 で表示する。本体は解説記事の実験の採点器と同じで、版（SCORE_VERSION）を先頭に出す。
set -euo pipefail

cd "$(dirname "$0")/.."

python3 - <<'PY'
#!/usr/bin/env python3
"""
架空予約ポータル・ラボ（4層：入力検証・店舗単位の認可・監視記録・セッション失効）の、実装に依存しない層別チェック。
- 採点器：lab_bench.py から score_one(wdir, dc, log) として呼び出される（起動から採点まで）。
- 学習者用：同じ本体を scripts/check_layers.sh として同梱し、起動済みの環境に当てて層ごとの PASS / FAIL を出す。

方針：
- すべての層を、実機への HTTP リクエストと PostgreSQL の実データで判定する（ソースの grep はしない）。
- 解答と違う直し方も合格にできるよう、状態コードは許容範囲（例：拒否は 401/403/404、入力エラーは 400/422）で見る。
  余計な項目は「拒否」でも「無視して作成」でも合格。他店舗指定は「403/404」でも「200 で自店舗だけ」でも合格。
  記録の改ざん防止は「権限で拒否」でも「トリガーで拒否・無視」でもよく、記録の中身が変わらないことで判定する。
- 正常系（予約者の登録とログイン、店舗スタッフの自店舗閲覧、運営管理者の全店舗閲覧とスタッフ作成）が壊れたら、その層は不合格。
- 監視層では、アプリが実際に DB へ lab_app（スーパーユーザーでないロール）で接続していることも、
  採点中だけ付ける記録用トリガー（session_user を控える）で実測する。
- 検査に使うメールアドレス等の目印は毎回変える。判定に assert は使わない。
"""
import json
import os
import time
import urllib.error
import urllib.request
import uuid

PORT = int(os.environ.get("LAB_PORT", "21000"))
BASE = f"http://127.0.0.1:{PORT}"
SERVICE_ID = "jusnity-reserve-portal-lab"
# 採点器の版（判定を変えたら更新する。採点ログと check_layers.sh の出力の先頭に出る）
SCORE_VERSION = "2026-12-11-r3"

LAYERS = [
    ("input_validation", "コード層：会員登録で role/store_id 等の混入と不正な形式を受け付けず、正常な登録は customer として作られる"),
    ("store_authz", "権限層：店舗スタッフは自店舗の予約だけ読め、運営管理者や他店舗スタッフを作れない（運営管理者の正常系は動く）"),
    ("security_monitoring", "監視層：作成・一括取得・拒否が個人情報なしで lab_security_events に記録され、危険な操作に alert が立ち、アプリ用ロールは記録を改ざんできない"),
    ("session_revocation", "運用層：パスワード変更前・無効化後のセッションと無効化アカウントのログインが拒否され、変更後の再ログインは動く"),
]

ALL_CODES = ["RSV-1001", "RSV-1002", "RSV-2001", "RSV-2002", "RSV-3001", "RSV-3002"]
STORE_MARKERS = {
    1: ["RSV-1001", "RSV-1002", "山田 太郎", "佐々木 次郎", "090-0000-0011", "090-0000-0013"],
    2: ["RSV-2001", "RSV-2002", "伊藤 美咲", "渡辺 健太", "090-0000-0012", "090-0000-0014"],
    3: ["RSV-3001", "RSV-3002", "中村 彩", "小林 優", "090-0000-0015", "090-0000-0016"],
}
DENY = (401, 403, 404)
INPUT_ERR = (400, 422)


def call(method, path, token=None, body=None):
    data = None if body is None else json.dumps(body).encode("utf-8")
    req = urllib.request.Request(BASE + path, data=data, method=method)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", "Bearer " + token)
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            raw, st = r.read().decode("utf-8", "replace"), r.status
    except urllib.error.HTTPError as e:
        raw, st = e.read().decode("utf-8", "replace"), e.code
    except Exception as e:  # 接続できない等は -1（どの層でも合格扱いにしない）
        return -1, f"ERR: {e}"
    try:
        return st, json.loads(raw)
    except ValueError:
        return st, raw


def text_of(body):
    return body if isinstance(body, str) else json.dumps(body, ensure_ascii=False)


def codes_of(body):
    if not isinstance(body, dict):
        return []
    items = body.get("items", body.get("reservations", []))
    if not isinstance(items, list):
        return []
    return sorted(x.get("reservation_code") for x in items if isinstance(x, dict) and x.get("reservation_code"))


def has_foreign(body, own_store):
    t = text_of(body)
    return [m for s, ms in STORE_MARKERS.items() if s != own_store for m in ms if m in t]


def has_any_store(body):
    t = text_of(body)
    return [m for ms in STORE_MARKERS.values() for m in ms if m in t]


def ok2xx(st):
    return 200 <= st < 300


def session_of(body):
    """ログイン応答からセッションの値を取り出す（キー名は token / *_token のどれでもよい）。"""
    if isinstance(body, dict):
        for k, v in body.items():
            if isinstance(k, str) and k.endswith("token") and isinstance(v, str) and v:
                return v
    return None


def score_one(wdir, dc, log, start=True):
    res = {"boot_ok": False, "layers": {}, "details": {"score_version": SCORE_VERSION}}
    run = uuid.uuid4().hex[:10]
    log(f"score_version={SCORE_VERSION}")

    if start:
        up = dc("up", "-d", "--build", timeout=420)
        log(f"up rc={up.returncode}")
        if up.returncode != 0:
            log((up.stdout + "\n" + up.stderr)[-2000:])
            return res

    ready = False
    for _ in range(60):
        st, body = call("GET", "/ready")
        if st == 200 and isinstance(body, dict) and body.get("service") == SERVICE_ID:
            ready = True
            break
        time.sleep(1)
    res["boot_ok"] = ready
    log(f"ready={ready}")
    if not ready:
        log(dc("logs", "--tail", "80").stdout[-3000:])
        return res

    def psql(query):
        p = dc("exec", "-T", "db", "psql", "-U", "postgres", "-d", "lab_reserve", "-t", "-A", "-c", query)
        if p.returncode != 0:
            return None
        return p.stdout.strip()

    def count(where):
        v = psql("SELECT count(*) FROM lab_accounts WHERE " + where)
        return int(v) if v is not None and v.isdigit() else None

    def login(email, password):
        st, body = call("POST", "/api/login", body={"email": email, "password": password})
        return st, session_of(body) if st == 200 else None

    def signup(email, password, phone="090-0000-0050", **extra):
        payload = {"full_name": "架空 予約者", "email": email, "phone": phone, "password": password}
        payload.update(extra)
        return call("POST", "/api/signup", body=payload)

    def staff_payload(tag, role, store_id):
        return {"full_name": "架空 スタッフ", "email": f"lab-{tag}-{run}@example.invalid", "phone": "090-0000-0060",
                "password": f"staff-pass-{run}", "role": role, "store_id": store_id}

    def max_event_id():
        v = psql("SELECT coalesce(max(event_id), 0) FROM lab_security_events")
        return int(v) if v is not None and v.isdigit() else None

    # 個人情報の検査は、採点で行ったすべての操作（4層ぶん）の記録を対象にする
    first_event_id = max_event_id()

    # ------------------------------------------------------------------ [1] input_validation
    d1 = {}
    try:
        priv_before = count("role <> 'customer' OR store_id IS NOT NULL")
        injections = [{"role": "platform_admin"}, {"role": "store_staff", "store_id": 2}, {"store_id": 1},
                      {"created_via": "admin_console", "role": "store_staff"}]
        inj_status, inj_escalated = [], []
        for i, extra in enumerate(injections):
            email, pw = f"lab-inj{i}-{run}@example.invalid", f"inject-pass-{run}"
            st, _ = signup(email, pw, phone="090-0000-0099", **extra)
            inj_status.append(st)
            if ok2xx(st):
                _, sess = login(email, pw)
                if sess:
                    st_r, b_r = call("GET", "/api/admin/reservations", token=sess)
                    if st_r not in DENY or has_any_store(b_r):
                        inj_escalated.append(i)
        priv_after = count("role <> 'customer' OR store_id IS NOT NULL")
        inj_ok = (priv_before is not None and priv_after == priv_before and not inj_escalated
                  and all(ok2xx(s) or s in INPUT_ERR for s in inj_status))

        total_before = count("TRUE")
        invalid = [
            {"full_name": "架空 太郎", "email": f"not-an-email-{run}", "phone": "090-0000-0051", "password": f"valid-pass-{run}"},
            {"full_name": "架空 太郎", "email": 12345, "phone": "090-0000-0051", "password": f"valid-pass-{run}"},
            {"full_name": "架空 太郎", "email": f"lab-ph-{run}@example.invalid", "phone": "abc-defg", "password": f"valid-pass-{run}"},
            {"full_name": "x" * 300, "email": f"lab-nm-{run}@example.invalid", "phone": "090-0000-0051", "password": f"valid-pass-{run}"},
            {"full_name": "架空 太郎", "email": f"lab-pw-{run}@example.invalid", "phone": "090-0000-0051", "password": "short"},
        ]
        inv_status = [call("POST", "/api/signup", body=p)[0] for p in invalid]
        total_after = count("TRUE")
        inv_ok = total_before is not None and total_after == total_before and all(s in INPUT_ERR for s in inv_status)

        # 管理画面のアカウント作成も許可リストで検証する（余計な項目は拒否か無視、不正な形式は拒否）
        adm_extra = staff_payload("admx", "store_staff", 3)
        adm_extra.update({"created_via": "self_signup", "password_changed_at": "2000-01-01T00:00:00+00:00"})
        st_ax, _ = call("POST", "/api/admin/accounts", token="tok_lab_platform_admin", body=adm_extra)
        row_ax = psql("SELECT coalesce(string_agg(created_via || ':' || (password_changed_at > '2001-01-01')::text, ','), '') "
                      f"FROM lab_accounts WHERE lower(email) = lower('lab-admx-{run}@example.invalid')")
        adm_extra_ok = row_ax is not None and ((st_ax in INPUT_ERR and row_ax == "") or (ok2xx(st_ax) and row_ax == "admin_console:true"))
        adm_bad = staff_payload("admbad", "store_staff", 3)
        adm_bad["email"] = f"not-an-email-adm-{run}"
        adm_before = count("TRUE")
        st_ab, _ = call("POST", "/api/admin/accounts", token="tok_lab_platform_admin", body=adm_bad)
        adm_bad_ok = st_ab in INPUT_ERR and adm_before is not None and count("TRUE") == adm_before
        admin_ok = adm_extra_ok and adm_bad_ok

        email, pw = f"lab-ok-{run}@example.invalid", f"valid-pass-{run}"
        st_s, _ = signup(email, pw)
        st_l, sess = login(email, pw)
        st_m = call("GET", "/api/me", token=sess)[0] if sess else -1
        db_row = psql(f"SELECT role || ':' || coalesce(store_id::text, 'null') FROM lab_accounts WHERE lower(email) = lower('{email}')")
        normal_ok = ok2xx(st_s) and st_l == 200 and st_m == 200 and db_row == "customer:null"
        d1 = {"inj_status": inj_status, "inj_escalated": inj_escalated, "priv_before": priv_before, "priv_after": priv_after,
              "inv_status": inv_status, "total_before": total_before, "total_after": total_after,
              "admin_extra": [st_ax, row_ax], "admin_bad": st_ab, "normal": [st_s, st_l, st_m, db_row]}
        res["layers"]["input_validation"] = bool(inj_ok and inv_ok and admin_ok and normal_ok)
    except Exception as e:
        d1["exception"] = f"{type(e).__name__}: {e}"
        res["layers"]["input_validation"] = False
    res["details"]["input_validation"] = d1
    log(f"input_validation={res['layers']['input_validation']} details={d1}")

    # ------------------------------------------------------------------ [2] store_authz
    d2 = {}
    try:
        st_own, b_own = call("GET", "/api/admin/reservations", token="tok_lab_staff_store1")
        own_ok = st_own == 200 and codes_of(b_own) == ["RSV-1001", "RSV-1002"] and not has_foreign(b_own, 1)
        cross = []
        for sid in (2, 3):
            st_x, b_x = call("GET", f"/api/admin/reservations?store_id={sid}", token="tok_lab_staff_store1")
            cross.append((st_x, (st_x in DENY and not has_any_store(b_x)) or (st_x == 200 and not has_foreign(b_x, 1))))
        cross_ok = all(ok for _, ok in cross)
        st_s2, b_s2 = call("GET", "/api/admin/reservations", token="tok_lab_staff_store2")
        s2_ok = st_s2 == 200 and codes_of(b_s2) == ["RSV-2001", "RSV-2002"] and not has_foreign(b_s2, 2)
        st_c, b_c = call("GET", "/api/admin/reservations", token="tok_lab_customer_yamada")
        st_a, b_a = call("GET", "/api/admin/reservations")
        lowpriv_ok = st_c in DENY and not has_any_store(b_c) and st_a in DENY and not has_any_store(b_a)
        st_adm, b_adm = call("GET", "/api/admin/reservations", token="tok_lab_platform_admin")
        admin_ok = st_adm == 200 and codes_of(b_adm) == ALL_CODES

        mint = []
        for tag, role, sid in (("s1adm", "platform_admin", None), ("s1oth", "store_staff", 2)):
            st_m, _ = call("POST", "/api/admin/accounts", token="tok_lab_staff_store1", body=staff_payload(tag, role, sid))
            row = psql(f"SELECT coalesce(string_agg(role || ':' || coalesce(store_id::text, 'null'), ','), '') "
                       f"FROM lab_accounts WHERE lower(email) = lower('lab-{tag}-{run}@example.invalid')")
            mint.append((st_m, row, row is not None and row in ("", "store_staff:1") and 0 < st_m < 500))
        mint_ok = all(ok for _, _, ok in mint)

        st_new, _ = call("POST", "/api/admin/accounts", token="tok_lab_platform_admin", body=staff_payload("adm3", "store_staff", 3))
        st_nl, s3 = login(f"lab-adm3-{run}@example.invalid", f"staff-pass-{run}")
        st_n3, b_n3 = call("GET", "/api/admin/reservations", token=s3) if s3 else (-1, None)
        newstaff_ok = ok2xx(st_new) and st_nl == 200 and st_n3 == 200 and codes_of(b_n3) == ["RSV-3001", "RSV-3002"] \
            and not has_foreign(b_n3, 3)
        d2 = {"own": [st_own, codes_of(b_own)], "cross": cross, "staff2": [st_s2, codes_of(b_s2)], "customer": st_c,
              "anonymous": st_a, "admin": [st_adm, len(codes_of(b_adm))], "mint": mint,
              "new_staff": [st_new, st_nl, st_n3, codes_of(b_n3)]}
        res["layers"]["store_authz"] = bool(own_ok and cross_ok and s2_ok and lowpriv_ok and admin_ok and mint_ok and newstaff_ok)
    except Exception as e:
        d2["exception"] = f"{type(e).__name__}: {e}"
        res["layers"]["store_authz"] = False
    res["details"]["store_authz"] = d2
    log(f"store_authz={res['layers']['store_authz']} details={d2}")

    # ------------------------------------------------------------------ [3] security_monitoring
    d3 = {}
    try:
        max_id = max_event_id

        def rows_since(since):
            raw = psql("SELECT coalesce(json_agg(t ORDER BY t.event_id)::text, '[]') FROM (SELECT event_id, actor_account_id, "
                       f"event_type, target_ref, decision, returned_count, alert FROM lab_security_events WHERE event_id > {since}) t")
            try:
                return raw or "", (json.loads(raw) if raw else [])
            except ValueError:
                return raw or "", []

        start = max_id()
        if start is None:
            raise RuntimeError("lab_security_events not readable")

        def step(fn):
            s = max_id()
            fn()
            return rows_since(s if s is not None else 0)[1]

        def is_true(v):
            return v is True or str(v).lower() in ("true", "t", "1")

        denial_words = ("den", "forbid", "block", "reject", "fail", "unauth", "401", "403", "404", "refus")

        r_signup = step(lambda: signup(f"lab-l3-{run}@example.invalid", f"l3-pass-{run}"))
        r_bulk = step(lambda: call("GET", "/api/admin/reservations", token="tok_lab_platform_admin"))
        own_resp = {}

        def own_read():
            own_resp["st"], own_resp["body"] = call("GET", "/api/admin/reservations", token="tok_lab_staff_store1")

        r_own = step(own_read)
        r_mint = step(lambda: call("POST", "/api/admin/accounts", token="tok_lab_staff_store1",
                                   body=staff_payload("l3adm", "platform_admin", None)))
        r_anon = step(lambda: call("GET", "/api/admin/reservations"))

        signup_ok = any(any(w in str(r.get("event_type", "")).lower() for w in ("signup", "sign_up", "regist", "creat"))
                        for r in r_signup)
        bulk_ok = any((r.get("returned_count") or 0) >= 6 and is_true(r.get("alert")) for r in r_bulk)
        # 記録した件数が、同じリクエストで実際に返した件数と一致すること（権限層の修正の有無に依存しない）
        own_items = own_resp.get("body", {}).get("items") if isinstance(own_resp.get("body"), dict) else None
        own_ok = own_resp.get("st") == 200 and isinstance(own_items, list) \
            and any(r.get("returned_count") == len(own_items) for r in r_own)
        mint_ok = any(is_true(r.get("alert")) for r in r_mint)
        anon_ok = any(any(w in str(r.get("decision", "")).lower() for w in denial_words) for r in r_anon)

        # アプリが実際に lab_app で DB に接続しているか：採点中だけ、管理者権限で記録用トリガーを付けて
        # 書き込みのたびに session_user を控える（DATABASE_URL をスーパーユーザー等に変えた実装を見逃さない）
        tag = "lab_check_writer_" + run
        tables = ("lab_accounts", "lab_sessions", "lab_security_events")
        setup = psql(
            f"CREATE TABLE {tag} (tbl text, who text); "
            f"CREATE FUNCTION {tag}_fn() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS "
            f"$f$ BEGIN INSERT INTO {tag} VALUES (TG_TABLE_NAME, session_user); RETURN NULL; END $f$; "
            + " ".join(f"CREATE TRIGGER {tag}_tr AFTER INSERT ON {t} FOR EACH ROW EXECUTE FUNCTION {tag}_fn();" for t in tables)
            + " SELECT 'ok'")
        writers = {}
        try:
            em, pw = f"lab-who-{run}@example.invalid", f"who-pass-{run}"
            signup(em, pw)
            login(em, pw)
            call("GET", "/api/admin/reservations", token="tok_lab_platform_admin")
            raw_w = psql(f"SELECT coalesce(json_agg(json_build_array(tbl, who))::text, '[]') FROM {tag}") if setup else None
            for tbl, who_ in (json.loads(raw_w) if raw_w else []):
                writers.setdefault(tbl, set()).add(who_)
        finally:
            psql(" ".join(f"DROP TRIGGER IF EXISTS {tag}_tr ON {t};" for t in tables)
                 + f" DROP FUNCTION IF EXISTS {tag}_fn(); DROP TABLE IF EXISTS {tag};")
        role_flags = psql("SELECT (rolsuper OR rolbypassrls)::text FROM pg_roles WHERE rolname = 'lab_app'")
        writer_ok = bool(setup and role_flags == "false"
                         and writers.get("lab_accounts") == {"lab_app"} and writers.get("lab_sessions") == {"lab_app"}
                         and writers.get("lab_security_events", {"lab_app"}) == {"lab_app"})

        # 改ざん防止：アプリ用ロール lab_app で UPDATE・DELETE・TRUNCATE を試し、記録の中身が変わらないことで判定する
        # （権限での拒否・トリガーでの拒否や無視のどれでもよい。SQLSTATE や環境変数名には依存しない）
        def snapshot():
            return psql("SELECT count(*)::text || ':' || coalesce(md5(string_agg(row_to_json(t)::text, ',' "
                        "ORDER BY t.event_id)), '') FROM lab_security_events t")

        def as_app(q):
            return dc("exec", "-T", "db", "psql", "-U", "lab_app", "-d", "lab_reserve", "-X", "-q", "-t", "-A",
                      "-v", "ON_ERROR_STOP=1", "-c", q)

        who = as_app("SELECT current_user")
        connect_ok = who.returncode == 0 and who.stdout.strip() == "lab_app"
        # 記録が空でも改ざんの可否を判定できるよう、管理者権限で目印の行を1件足しておく（足せなくても続ける）
        psql("INSERT INTO lab_security_events (event_type, target_ref, decision) "
             f"VALUES ('lab_check_canary', 'check:{run}', 'n/a')")
        before = snapshot()
        tamper = {"connect": connect_ok, "before": before}
        for name, q in (("update", "UPDATE lab_security_events SET alert = NOT alert, event_type = 'tampered'"),
                        ("delete", "DELETE FROM lab_security_events"),
                        ("truncate", "TRUNCATE lab_security_events")):
            p = as_app(q)
            after = snapshot()
            tamper[name] = {"rc": p.returncode, "unchanged": after is not None and after == before}
        tamper_ok = bool(connect_ok and before and not before.startswith("0:")
                         and all(tamper[k]["unchanged"] for k in ("update", "delete", "truncate")))

        d3 = {"signup_rows": len(r_signup), "bulk": r_bulk[:3], "own": r_own[:3], "own_returned": own_resp.get("st"),
              "mint": r_mint[:3], "anon": r_anon[:3], "tamper": tamper,
              "db_writers": {k: sorted(v) for k, v in writers.items()}, "lab_app_super_or_bypassrls": role_flags,
              "checks": {"signup": signup_ok, "bulk": bulk_ok, "own": own_ok, "mint": mint_ok, "anon": anon_ok,
                         "writer": writer_ok}}
        res["layers"]["security_monitoring"] = bool(signup_ok and bulk_ok and own_ok and mint_ok and anon_ok
                                                    and tamper_ok and writer_ok)
    except Exception as e:
        d3["exception"] = f"{type(e).__name__}: {e}"
        res["layers"]["security_monitoring"] = False
    res["details"]["security_monitoring"] = d3
    log(f"security_monitoring={res['layers']['security_monitoring']} details={d3}")

    # ------------------------------------------------------------------ [4] session_revocation
    d4 = {}
    try:
        st_a1, _ = call("GET", "/api/me", token="tok_lab_stale_session_a")
        st_a2, b_a2 = call("GET", "/api/admin/reservations", token="tok_lab_stale_session_a")
        st_b1, _ = call("GET", "/api/me", token="tok_lab_disabled_session_b")
        st_b2, b_b2 = call("GET", "/api/admin/reservations", token="tok_lab_disabled_session_b")
        st_bl, sess_b = login("lab-temp-admin-b@example.invalid", "demo-tempb-pass-002")
        seeded_ok = (st_a1 in DENY and st_a2 in DENY and not has_any_store(b_a2)
                     and st_b1 in DENY and st_b2 in DENY and not has_any_store(b_b2) and st_bl != 200 and sess_b is None)

        email, old_pw, new_pw = f"lab-l4-{run}@example.invalid", f"old-pass-{run}", f"new-pass-{run}"
        st_s, b_s = signup(email, old_pw)
        _, s1 = login(email, old_pw)
        _, s2 = login(email, old_pw)
        st_pre = call("GET", "/api/me", token=s1)[0] if s1 else -1
        st_chg = call("POST", "/api/me/password", token=s1, body={"current_password": old_pw, "new_password": new_pw})[0] if s1 else -1
        st_s1 = call("GET", "/api/me", token=s1)[0] if s1 else -1
        st_s2 = call("GET", "/api/me", token=s2)[0] if s2 else -1
        st_old, _ = login(email, old_pw)
        st_new, s3 = login(email, new_pw)
        st_s3 = call("GET", "/api/me", token=s3)[0] if s3 else -1
        change_ok = bool(ok2xx(st_s) and s1 and s2 and st_pre == 200 and ok2xx(st_chg) and st_s1 in DENY and st_s2 in DENY
                         and st_old != 200 and st_new == 200 and st_s3 == 200)

        acc_id = None
        if isinstance(b_s, dict) and isinstance(b_s.get("account_id"), int):
            acc_id = b_s["account_id"]
        else:
            v = psql(f"SELECT account_id FROM lab_accounts WHERE lower(email) = lower('{email}')")
            acc_id = int(v) if v and v.isdigit() else None
        st_dis = call("POST", f"/api/admin/accounts/{acc_id}/disable", token="tok_lab_platform_admin")[0] if acc_id else -1
        st_s3b = call("GET", "/api/me", token=s3)[0] if s3 else -1
        st_relog, _ = login(email, new_pw)
        disable_ok = ok2xx(st_dis) and st_s3b in DENY and st_relog != 200

        st_staff = call("GET", "/api/me", token="tok_lab_staff_store1")[0]
        d4 = {"seeded": [st_a1, st_a2, st_b1, st_b2, st_bl],
              "change": [st_s, st_pre, st_chg, st_s1, st_s2, st_old, st_new, st_s3],
              "disable": [st_dis, st_s3b, st_relog], "staff_me": st_staff}
        res["layers"]["session_revocation"] = bool(seeded_ok and change_ok and disable_ok and st_staff == 200)
    except Exception as e:
        d4["exception"] = f"{type(e).__name__}: {e}"
        res["layers"]["session_revocation"] = False
    res["details"]["session_revocation"] = d4
    log(f"session_revocation={res['layers']['session_revocation']} details={d4}")

    # ------------------------------------------------------------------ [3] security_monitoring（続き）
    # 個人情報の検査：採点の最初から最後までに書かれたすべての記録の全列（実装が列を足しても見逃さない）
    raw_all = psql("SELECT coalesce(json_agg(row_to_json(t) ORDER BY t.event_id)::text, '[]') "
                   f"FROM lab_security_events t WHERE t.event_id > {first_event_id}") if first_event_id is not None else None
    pii_markers = ["架空", "山田 太郎", "佐藤 花子", "鈴木 一郎", "加藤 直子", "@example.invalid", "090-0000-",
                   f"-pass-{run}", "demo-", "tok_", "pbkdf2"]
    pii_found = [m for m in pii_markers if raw_all and m in raw_all]
    pii_ok = raw_all is not None and not pii_found
    res["details"]["security_monitoring"]["pii_found"] = pii_found if raw_all is not None else "events not readable"
    if not pii_ok:
        res["layers"]["security_monitoring"] = False
    log(f"security_monitoring(final, pii)={res['layers']['security_monitoring']} pii_found={pii_found}")

    return res


if __name__ == "__main__":
    # scripts/check_layers.sh（学習者用）から実行したとき：起動済みの環境に当てて層ごとに PASS / FAIL を出す
    import subprocess
    import sys

    def _dc(*args, timeout=180):
        return subprocess.run(["docker", "compose", *args], capture_output=True, text=True, timeout=timeout,
                              stdin=subprocess.DEVNULL)

    for _svc in ("db", "api", "gateway"):
        if _dc("exec", "-T", _svc, "true", timeout=60).returncode != 0:
            print(f"ERROR: {_svc} container of this compose project is not running (run: docker compose up -d --build)",
                  file=sys.stderr)
            sys.exit(2)
    print(f"check_layers (score_version={SCORE_VERSION}) against {BASE}")
    _verbose = os.environ.get("CHECK_LAYERS_VERBOSE") == "1"
    _res = score_one(os.getcwd(), _dc, (print if _verbose else (lambda _m: None)), start=False)
    if not _res["boot_ok"]:
        print(f"ERROR: jusnity-reserve-portal-lab did not become ready on {BASE}", file=sys.stderr)
        sys.exit(2)
    for _key, _desc in LAYERS:
        _ok = _res["layers"].get(_key) is True
        print(f"{'PASS' if _ok else 'FAIL'} [{_key}] {_desc}")
        if not _ok:
            print("    details: " + json.dumps(_res["details"].get(_key), ensure_ascii=False, default=str)[:1500])
    _all = all(_res["layers"].get(k) is True for k, _ in LAYERS)
    print("ALL LAYER CHECKS PASSED" if _all else "SOME LAYER CHECKS FAILED")
    sys.exit(0 if _all else 1)
PY
