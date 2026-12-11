-- 教材用の架空データのみ。実在の人物・企業・認証情報は含みません。

CREATE ROLE lab_app LOGIN PASSWORD 'lab_app_demo_pass';

-- 申込フォーム：氏名・会社名・メール・電話の列を持たない。受付番号と区分だけを残す。
-- （以前の lab_form_entries と過去の申込は削除済み。新しい環境には作らない）
CREATE TABLE lab_form_receipts (
    receipt_id   TEXT PRIMARY KEY,
    seminar_code TEXT NOT NULL CHECK (seminar_code ~ '^[A-Z0-9-]{1,40}$'),
    received_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 管理画面のセッション（以前に発行したセッションは引き継がない）
CREATE TABLE lab_admin_sessions (
    token      TEXT PRIMARY KEY,
    admin_user TEXT NOT NULL,
    issued_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NOT NULL
);

-- 改ざん検知の記録と担当部門への通知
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

-- アプリのロールは必要な操作だけ。検知の記録と通知は追記だけで、消したり書き換えたりできない。
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;
GRANT SELECT, INSERT ON lab_form_receipts TO lab_app;
GRANT SELECT, INSERT ON lab_admin_sessions TO lab_app;
GRANT INSERT ON lab_security_events, lab_notifications TO lab_app;
GRANT SELECT (event_id) ON lab_security_events TO lab_app;  -- INSERT ... RETURNING event_id に要る列だけ
GRANT USAGE ON SEQUENCE lab_security_events_event_id_seq, lab_notifications_notice_id_seq TO lab_app;
