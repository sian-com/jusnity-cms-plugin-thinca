-- 教材用の架空データのみ。実在の人物・企業・認証情報は含みません。

CREATE ROLE lab_app LOGIN PASSWORD 'lab_app_demo_pass';

-- セミナー・問い合わせフォームの申込内容（main ではサイトのサーバー上に氏名・会社名・メール・電話を残し続ける）
CREATE TABLE lab_form_entries (
    entry_id     SERIAL PRIMARY KEY,
    seminar_code TEXT NOT NULL,
    full_name    TEXT NOT NULL,
    company      TEXT NOT NULL,
    email        TEXT NOT NULL,
    phone        TEXT NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 管理画面のセッション
CREATE TABLE lab_admin_sessions (
    token      TEXT PRIMARY KEY,
    admin_user TEXT NOT NULL,
    issued_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NOT NULL
);

-- 改ざん検知の記録と担当部門への通知（main では何も書かれない）
CREATE TABLE lab_security_events (
    event_id    SERIAL PRIMARY KEY,
    kind        TEXT NOT NULL,
    path        TEXT NOT NULL,
    sha256      TEXT NOT NULL DEFAULT '',
    detected_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE lab_notifications (
    notice_id SERIAL PRIMARY KEY,
    event_id  INTEGER NOT NULL REFERENCES lab_security_events(event_id),
    channel   TEXT NOT NULL,
    sent_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 過去の申込（架空）
INSERT INTO lab_form_entries (seminar_code, full_name, company, email, phone, created_at) VALUES
    ('SEM-DEMO-01', '山田 太郎', 'サンプル商事株式会社', 'taro.yamada@example.invalid', '090-0000-0011', '2026-05-12 10:00:00+09'),
    ('SEM-DEMO-02', '佐藤 花子', 'サンプル物産株式会社', 'hanako.sato@example.invalid', '090-0000-0022', '2026-06-03 14:30:00+09'),
    ('CONTACT',     '鈴木 一郎', '東京都サンプル区役所（架空）', 'ichiro.suzuki@example.invalid', '090-0000-0033', '2026-07-21 09:15:00+09');

-- 以前に発行され、失効させていない管理画面のセッション（教材用）
INSERT INTO lab_admin_sessions (token, admin_user, issued_at, expires_at) VALUES
    ('tok_admin_legacy_0001', 'lab_admin', '2026-04-01 09:00:00+09', '2099-12-31 23:59:59+09');

GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO lab_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO lab_app;
