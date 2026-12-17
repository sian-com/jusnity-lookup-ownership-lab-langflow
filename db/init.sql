-- 教材用の最小フロー基盤（非公式・架空データ・脆弱性のある構成）
-- 氏名・トークン・フローの中身はすべて架空の値です。

CREATE ROLE flow_app LOGIN PASSWORD 'flow_app_demo_pass';

CREATE TABLE lab_meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE users (
    id           UUID PRIMARY KEY,
    login        TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    token_sha256 TEXT NOT NULL UNIQUE
);

-- フロー：入力の前に echo_prefix を付けて返すだけのダミー処理（外部への呼び出しは無い）
CREATE TABLE flows (
    id            UUID PRIMARY KEY,
    owner_id      UUID NOT NULL REFERENCES users (id) ON UPDATE CASCADE,
    endpoint_name TEXT NOT NULL UNIQUE,
    title         TEXT NOT NULL,
    echo_prefix   TEXT NOT NULL,
    hook_enabled  BOOLEAN NOT NULL DEFAULT false  -- true のフローだけを公開フックで受け付ける
);

-- 実行の記録：caller_id が NULL の行は、公開フック（ログインなし）からの実行
CREATE TABLE flow_runs (
    run_id    BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    ran_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    flow_id   UUID NOT NULL REFERENCES flows (id) ON UPDATE CASCADE,
    caller_id UUID REFERENCES users (id) ON UPDATE CASCADE,
    route     TEXT NOT NULL
);

INSERT INTO lab_meta (key, value) VALUES ('seed', 'flow-owner-v1');

-- デモ用の固定トークン：tok_user_a / tok_user_b
INSERT INTO users (id, login, display_name, token_sha256) VALUES
    ('313fdd7b-d9ab-4865-a84f-0f4d3dd81bfe', 'user_a', '山田 太郎', encode(sha256('tok_user_a'), 'hex')),
    ('a38003be-a9b2-4c71-9f14-9fe2cdc7cbd1', 'user_b', '佐藤 花子', encode(sha256('tok_user_b'), 'hex'));

INSERT INTO flows (id, owner_id, endpoint_name, title, echo_prefix, hook_enabled) VALUES
    ('8087ee4c-39f2-49e8-b567-cc6916d9a13f', '313fdd7b-d9ab-4865-a84f-0f4d3dd81bfe',
     'weekly-echo-a', '利用者Aの週報エコー（架空）', '[A専用 DEMO-A-2207]', false),
    ('0c3a9ba2-b20f-42ca-a591-60b5162dbc37', 'a38003be-a9b2-4c71-9f14-9fe2cdc7cbd1',
     'private-echo-b', '利用者Bの非公開エコー（架空）', '[B専用 DEMO-B-5521]', false),
    ('70fd57c0-236a-4406-be53-d36b97fbdbbb', 'a38003be-a9b2-4c71-9f14-9fe2cdc7cbd1',
     'reception-hook-b', '利用者Bの公開受付エコー（架空）', '[公開受付 DEMO-HOOK-81]', true);

-- 設定漏れ（教材用）：アプリ用ロールが全テーブルの所有者で、行単位の制限（RLS）も無い。
-- そのため、アプリの検索に所有者の条件が抜けると、DB は他人のフローもそのまま返す。
ALTER TABLE lab_meta OWNER TO flow_app;
ALTER TABLE users OWNER TO flow_app;
ALTER TABLE flows OWNER TO flow_app;
ALTER TABLE flow_runs OWNER TO flow_app;
