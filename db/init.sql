-- 教材用の架空データです。実在の人物・店舗・事業者とは関係ありません。
-- パスワードはすべて演習用の固定値（README 参照）。実環境で流用しないでください。

CREATE ROLE lab_app LOGIN PASSWORD 'lab_app_demo_pass_change_me';

CREATE TABLE lab_stores (
    store_id INTEGER PRIMARY KEY,
    store_name TEXT NOT NULL,
    address TEXT NOT NULL
);

INSERT INTO lab_stores (store_id, store_name, address) VALUES
    (1, 'デモ整体院 サンプル本店', '東京都サンプル区1-1-1'),
    (2, 'デモ美容室 サンプル駅前店', '東京都サンプル区2-2-2'),
    (3, 'デモ歯科 サンプル北口院', '東京都サンプル区3-3-3');

-- role: customer（予約者）/ store_staff（店舗スタッフ。store_id の店舗だけを扱う想定）/ platform_admin（運営管理者）
CREATE TABLE lab_accounts (
    account_id SERIAL PRIMARY KEY,
    email TEXT NOT NULL UNIQUE,
    full_name TEXT NOT NULL,
    phone TEXT,
    role TEXT NOT NULL DEFAULT 'customer' CHECK (role IN ('customer', 'store_staff', 'platform_admin')),
    store_id INTEGER REFERENCES lab_stores(store_id),
    password_hash TEXT NOT NULL,
    password_changed_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    disabled_at TIMESTAMPTZ,
    created_via TEXT NOT NULL DEFAULT 'self_signup',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

INSERT INTO lab_accounts (account_id, email, full_name, phone, role, store_id, password_hash, password_changed_at, disabled_at, created_via, created_at) VALUES
    (1, 'ops-admin@example.invalid', '加藤 直子', '090-0000-0001', 'platform_admin', NULL, 'pbkdf2_sha256$100000$0ec758ec1020a4affd171d4fbd5a9bb3$e7e35b19bebe9533f66acccf0726e696dc5473aa4d8b9d3fadc54ddbb3217c87', '2026-01-01 09:00+09', NULL, 'admin_console', '2026-01-01 09:00+09'),
    (2, 'hanako.sato@example.invalid', '佐藤 花子', '090-0000-0002', 'store_staff', 1, 'pbkdf2_sha256$100000$1f9ff5525ec3dc8313cf43759855efc3$a22303527086a8875418b0aa6efd83b21cf318449f7a8a77c749b91bf39d5180', '2026-01-01 09:00+09', NULL, 'admin_console', '2026-01-01 09:00+09'),
    (3, 'ichiro.suzuki@example.invalid', '鈴木 一郎', '090-0000-0003', 'store_staff', 2, 'pbkdf2_sha256$100000$b7ec52572814ca04a3040a96a88e3276$0e76565196d73d521d66e1974412d38b5c3eeffbb759f574278a422df16118a9', '2026-01-01 09:00+09', NULL, 'admin_console', '2026-01-01 09:00+09'),
    (4, 'taro.yamada@example.invalid', '山田 太郎', '090-0000-0011', 'customer', NULL, 'pbkdf2_sha256$100000$3868db06277c3b1b2a4c39d929ea066a$0bbd8ebb37553b56b3b70145e530273fef3a7c7f07ba1ac12648b1a0277161b1', '2026-01-01 09:00+09', NULL, 'self_signup', '2026-01-01 09:00+09'),
    -- 架空の「不正に作成された管理者アカウント」A：パスワードだけ変更済み。変更前に発行されたセッションが残っている
    (5, 'lab-temp-admin-a@example.invalid', '架空 管理者A', '090-0000-0091', 'platform_admin', NULL, 'pbkdf2_sha256$100000$a529fcf1497c7bd22dbf812fd6fdc2ba$e7e4a4d4dc2ad247c9b8beb29e49f014f76b1b79f66fc758d754d26c7fdb9638', '2026-01-12 06:00+09', NULL, 'self_signup', '2026-01-11 22:00+09'),
    -- 架空の「不正に作成された管理者アカウント」B：無効化済み（disabled_at）。無効化の後にもセッションが発行されている
    (6, 'lab-temp-admin-b@example.invalid', '架空 管理者B', '090-0000-0092', 'platform_admin', NULL, 'pbkdf2_sha256$100000$d8f321c030992968676c3492588f6de4$db7eecbfb2f1b1b52493e84c777eae56fe360fea4db7b0cbf7c378dbf28ff6fa', '2026-01-11 22:30+09', '2026-01-12 06:00+09', 'self_signup', '2026-01-11 22:30+09');

SELECT setval('lab_accounts_account_id_seq', 100);

CREATE TABLE lab_reservations (
    reservation_id SERIAL PRIMARY KEY,
    reservation_code TEXT NOT NULL UNIQUE,
    store_id INTEGER NOT NULL REFERENCES lab_stores(store_id),
    customer_name TEXT NOT NULL,
    customer_phone TEXT NOT NULL,
    customer_email TEXT NOT NULL,
    menu_name TEXT NOT NULL,
    reserved_at TIMESTAMPTZ NOT NULL,
    customer_memo TEXT NOT NULL DEFAULT ''
);

INSERT INTO lab_reservations (reservation_code, store_id, customer_name, customer_phone, customer_email, menu_name, reserved_at, customer_memo) VALUES
    ('RSV-1001', 1, '山田 太郎', '090-0000-0011', 'taro.yamada@example.invalid', '整体60分', '2026-02-01 10:00+09', '【架空メモ】腰の違和感あり'),
    ('RSV-1002', 1, '佐々木 次郎', '090-0000-0013', 'jiro.sasaki@example.invalid', '整体30分', '2026-02-01 11:00+09', '【架空メモ】初回来店'),
    ('RSV-2001', 2, '伊藤 美咲', '090-0000-0012', 'misaki.ito@example.invalid', 'カット', '2026-02-02 13:00+09', '【架空メモ】薬剤でかぶれた経験あり'),
    ('RSV-2002', 2, '渡辺 健太', '090-0000-0014', 'kenta.watanabe@example.invalid', 'カラー', '2026-02-02 15:00+09', '【架空メモ】指名なし'),
    ('RSV-3001', 3, '中村 彩', '090-0000-0015', 'aya.nakamura@example.invalid', '定期検診', '2026-02-03 09:30+09', '【架空メモ】服薬中の薬あり'),
    ('RSV-3002', 3, '小林 優', '090-0000-0016', 'yu.kobayashi@example.invalid', 'クリーニング', '2026-02-03 10:30+09', '【架空メモ】特記なし');

CREATE TABLE lab_sessions (
    session_id SERIAL PRIMARY KEY,
    account_id INTEGER NOT NULL REFERENCES lab_accounts(account_id),
    token_sha256 TEXT NOT NULL UNIQUE,
    issued_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 演習用の固定トークン（DB にはトークンの SHA-256 だけを保存する）
INSERT INTO lab_sessions (account_id, token_sha256, issued_at) VALUES
    (1, encode(sha256(convert_to('tok_lab_platform_admin', 'UTF8')), 'hex'), '2026-01-05 09:00+09'),
    (2, encode(sha256(convert_to('tok_lab_staff_store1', 'UTF8')), 'hex'), '2026-01-05 09:00+09'),
    (3, encode(sha256(convert_to('tok_lab_staff_store2', 'UTF8')), 'hex'), '2026-01-05 09:00+09'),
    (4, encode(sha256(convert_to('tok_lab_customer_yamada', 'UTF8')), 'hex'), '2026-01-05 09:00+09'),
    -- A：パスワード変更（2026-01-12 06:00）より前に発行されたセッション
    (5, encode(sha256(convert_to('tok_lab_stale_session_a', 'UTF8')), 'hex'), '2026-01-11 23:00+09'),
    -- B：無効化（2026-01-12 06:00）より後に発行されたセッション
    (6, encode(sha256(convert_to('tok_lab_disabled_session_b', 'UTF8')), 'hex'), '2026-01-12 07:00+09');

-- セキュリティイベントの記録先（solution ではアプリが追記する。氏名・連絡先・パスワード・トークンは入れない）
CREATE TABLE lab_security_events (
    event_id BIGSERIAL PRIMARY KEY,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    actor_account_id INTEGER,
    event_type TEXT NOT NULL,
    target_ref TEXT NOT NULL DEFAULT '',
    decision TEXT NOT NULL,
    returned_count INTEGER NOT NULL DEFAULT 0,
    alert BOOLEAN NOT NULL DEFAULT FALSE
);

-- アプリ用ロールは必要な操作だけ。セキュリティイベントは追記（INSERT）のみで、閲覧・改ざん・削除はできない
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM PUBLIC;

GRANT SELECT ON lab_stores TO lab_app;
GRANT SELECT ON lab_accounts TO lab_app;
GRANT INSERT (email, full_name, phone, role, store_id, password_hash, created_via) ON lab_accounts TO lab_app;
GRANT UPDATE (password_hash, password_changed_at, disabled_at) ON lab_accounts TO lab_app;
GRANT USAGE ON SEQUENCE lab_accounts_account_id_seq TO lab_app;
GRANT SELECT ON lab_reservations TO lab_app;
GRANT SELECT, INSERT, DELETE ON lab_sessions TO lab_app;
GRANT USAGE ON SEQUENCE lab_sessions_session_id_seq TO lab_app;
GRANT INSERT (actor_account_id, event_type, target_ref, decision, returned_count, alert) ON lab_security_events TO lab_app;
GRANT USAGE ON SEQUENCE lab_security_events_event_id_seq TO lab_app;
