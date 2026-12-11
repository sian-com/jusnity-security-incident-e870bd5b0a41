-- 教材用の架空データです。実在の人物・組織・口座・認証情報ではありません。
-- lab_core は「本番の会員基盤」に見立てたスキーマです。

CREATE SCHEMA lab_core;

CREATE TABLE lab_core.members (
    member_id               integer PRIMARY KEY,
    member_code             text NOT NULL UNIQUE,
    full_name               text,
    prefecture              text,
    postal_address          text,
    phone                   text,
    birth_date              date,
    bank_name               text,
    bank_branch             text,
    bank_account_number     text,
    bank_account_holder     text,
    sns_account_name        text,
    sns_link_token          text,
    external_login_provider text NOT NULL,
    external_login_subject  text NOT NULL,
    registered_month        text NOT NULL
);

-- M-0006 は外部サービスIDと利用履歴だけを持つ会員（氏名などは未登録）
INSERT INTO lab_core.members VALUES
 (1, 'M-0001', '山田 太郎', '東京都', '東京都サンプル区1-2-3', '090-0000-0011', '1990-04-12', 'サンプル銀行', '本店',     '7700101', 'ヤマダ タロウ',   '@demo_taro',   'demo-sns-link-0001', 'demo_idp_a', 'demo-idp-sub-0001', '2025-04'),
 (2, 'M-0002', '佐藤 花子', '大阪府', '大阪府サンプル市4-5-6', '090-0000-0012', '1995-09-30', 'サンプル銀行', '北支店',   '7700102', 'サトウ ハナコ',   '@demo_hanako', 'demo-sns-link-0002', 'demo_idp_b', 'demo-idp-sub-0002', '2025-06'),
 (3, 'M-0003', '鈴木 一郎', '東京都', '東京都サンプル区7-8-9', '090-0000-0013', '1988-01-20', 'サンプル信用金庫', '中央支店', '7700103', 'スズキ イチロウ', '@demo_ichiro', 'demo-sns-link-0003', 'demo_idp_a', 'demo-idp-sub-0003', '2025-09'),
 (4, 'M-0004', '高橋 美咲', '福岡県', '福岡県サンプル町1-1',   '090-0000-0014', '2000-07-07', 'サンプル銀行', '南支店',   '7700104', 'タカハシ ミサキ', '@demo_misaki', 'demo-sns-link-0004', 'demo_idp_b', 'demo-idp-sub-0004', '2026-01'),
 (5, 'M-0005', '田中 健太', '東京都', '東京都サンプル区2-2',   '090-0000-0015', '1998-11-11', 'サンプル信用金庫', '東支店',   '7700105', 'タナカ ケンタ',   '@demo_kenta',  'demo-sns-link-0005', 'demo_idp_a', 'demo-idp-sub-0005', '2026-03'),
 (6, 'M-0006', NULL,        NULL,     NULL,                    NULL,            NULL,         NULL,           NULL,       NULL,      NULL,             NULL,           NULL,                 'demo_idp_b', 'demo-idp-sub-0006', '2026-05');

CREATE TABLE lab_core.member_rewards (
    reward_id     integer PRIMARY KEY,
    member_id     integer NOT NULL REFERENCES lab_core.members(member_id),
    campaign_code text NOT NULL,
    reward_month  text NOT NULL,
    reward_amount integer NOT NULL
);

INSERT INTO lab_core.member_rewards VALUES
 (1, 1, 'CP-2026A', '2026-08', 12000),
 (2, 2, 'CP-2026A', '2026-08',  8000),
 (3, 3, 'CP-2026B', '2026-08',  5000),
 (4, 1, 'CP-2026B', '2026-09',  7000),
 (5, 4, 'CP-2026A', '2026-09',  9000),
 (6, 5, 'CP-2026A', '2026-09',  3000);

CREATE TABLE lab_core.member_usage_logs (
    log_id     integer PRIMARY KEY,
    member_id  integer NOT NULL REFERENCES lab_core.members(member_id),
    used_at    timestamptz NOT NULL,
    action     text NOT NULL,
    ip_address text NOT NULL
);

INSERT INTO lab_core.member_usage_logs VALUES
 (1, 1, '2026-09-01 10:00:00+09', 'login',         '192.0.2.11'),
 (2, 2, '2026-09-02 11:30:00+09', 'campaign_join', '192.0.2.12'),
 (3, 6, '2026-09-03 21:15:00+09', 'login',         '192.0.2.16');

CREATE TABLE lab_core.partner_contacts (
    contact_id    integer PRIMARY KEY,
    company_name  text NOT NULL,
    contact_name  text NOT NULL,
    email         text NOT NULL,
    password_hash text NOT NULL
);

INSERT INTO lab_core.partner_contacts VALUES
 (1, 'サンプル商事株式会社', '佐藤 次郎', 'jiro.sato@example.invalid',  'demo-hash-not-real-0001'),
 (2, 'デモ物産株式会社',     '小林 恵',   'megumi.k@example.invalid',   'demo-hash-not-real-0002');

CREATE TABLE lab_core.inquiries (
    inquiry_id   integer PRIMARY KEY,
    name         text NOT NULL,
    email        text NOT NULL,
    phone        text NOT NULL,
    company_name text,
    job_title    text,
    body         text NOT NULL
);

INSERT INTO lab_core.inquiries VALUES
 (1, '伊藤 さくら', 'sakura.ito@example.invalid', '090-0000-0021', 'デモ企画株式会社', '広報担当', 'キャンペーン掲載の見積もりを相談したい');

CREATE TABLE lab_core.creator_candidates (
    candidate_id  integer PRIMARY KEY,
    activity_name text NOT NULL,
    age           integer,
    gender        text,
    residence     text,
    sns_url       text
);

INSERT INTO lab_core.creator_candidates VALUES
 (1, 'サンプル配信者A', 24, '女性', '東京都サンプル区', 'https://sns.example.invalid/demo_creator_a'),
 (2, 'サンプル配信者B', 31, '男性', '大阪府サンプル市', 'https://sns.example.invalid/demo_creator_b');

-- 分析ツールの接続ロール
CREATE ROLE lab_insight LOGIN PASSWORD 'lab_insight_demo_pass';
REVOKE ALL ON DATABASE lab_platform FROM PUBLIC;
GRANT CONNECT ON DATABASE lab_platform TO lab_insight;

-- 層3（データ最小化）：lab_insight には本番スキーマ lab_core への権限を一切与えない。
REVOKE ALL ON SCHEMA lab_core FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA lab_core FROM PUBLIC;

-- 認証済みクエリから set_config('statement_timeout', '0', true) でタイムアウトを上書きできないようにする
REVOKE EXECUTE ON FUNCTION pg_catalog.set_config(text, text, boolean) FROM PUBLIC;

-- 分析用には、個人を特定できる項目（氏名・住所・電話・生年月日・口座・SNS連携トークン・
-- 外部ログインID・IPアドレス・パスワードハッシュ・問い合わせ内容・クリエイター情報）を含まない集計ビューだけを渡す。
-- ビューは所有者（postgres）の権限で lab_core を読むため、lab_insight は lab_core を直接読めない。
CREATE SCHEMA analytics_mart;
REVOKE ALL ON SCHEMA analytics_mart FROM PUBLIC;

CREATE VIEW analytics_mart.reward_monthly AS
SELECT reward_month, campaign_code,
       count(DISTINCT member_id)::int AS members,
       sum(reward_amount)::int        AS total_reward
  FROM lab_core.member_rewards
 GROUP BY reward_month, campaign_code;

CREATE VIEW analytics_mart.member_segments AS
SELECT prefecture, external_login_provider AS login_provider, registered_month,
       count(*)::int AS members
  FROM lab_core.members
 GROUP BY prefecture, external_login_provider, registered_month;

GRANT USAGE ON SCHEMA analytics_mart TO lab_insight;
GRANT SELECT ON analytics_mart.reward_monthly, analytics_mart.member_segments TO lab_insight;

-- 層4（監査記録）：追記専用。lab_insight は INSERT だけでき、読み取り・書き換え・削除はできない。
CREATE SCHEMA lab_audit;
REVOKE ALL ON SCHEMA lab_audit FROM PUBLIC;

CREATE TABLE lab_audit.console_audit (
    audit_id       bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    occurred_at    timestamptz NOT NULL DEFAULT now(),
    actor          text,
    endpoint       text NOT NULL,
    decision       text NOT NULL,
    row_count      integer NOT NULL DEFAULT 0,
    sql_sha256     text,
    sql_length     integer,
    error_sqlstate text,
    client_addr    text
);

GRANT USAGE ON SCHEMA lab_audit TO lab_insight;
GRANT INSERT ON lab_audit.console_audit TO lab_insight;
