#!/usr/bin/env bash
# solution（多層修正済み）の4層を別々に確かめる。1件でも期待と違えば終了コード 1。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-24100}"
ANALYTICS_PORT="${LAB_ANALYTICS_PORT:-24101}"
GW_URL="http://127.0.0.1:${PORT}"
OPERATOR_KEY="tok_ops_analyst_demo"
SERVICE_ID="jusnity-insight-console-lab"
# 検査に使う目印は実行のたびに変える
RUN_TAG="r$(date +%s)${RANDOM}"

TMP_DIR="$(mktemp -d)"
AUDIT_REVOKED=0
cleanup() {
  if [[ "${AUDIT_REVOKED:-0}" -eq 1 ]]; then
    psql_root "GRANT INSERT ON lab_audit.console_audit TO lab_insight;" >/dev/null 2>&1 || true
    AUDIT_REVOKED=0
  fi
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

make_body() {
  python3 - "$1" <<'PY'
import json, sys
print(json.dumps({"sql": sys.argv[1]}, ensure_ascii=False))
PY
}

psql_root() {
  docker compose exec -T db psql -U postgres -d lab_platform -v ON_ERROR_STOP=1 -t -A -c "$1"
}

echo "=== [0] Waiting for service readiness (${GW_URL}/console/health) ==="
ready_ok=0
for _ in $(seq 1 40); do
  resp="$(curl -fsS -m 2 "${GW_URL}/console/health" 2>/dev/null || true)"
  if echo "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-insight-console-lab" and d.get("variant")=="hardened-solution" else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: ${SERVICE_ID} (hardened-solution) did not become ready on ${GW_URL}" >&2
  exit 1
fi

start_id="$(psql_root "SELECT coalesce(max(audit_id), 0) FROM lab_audit.console_audit;")"
[[ "$start_id" =~ ^[0-9]+$ ]] || fail "could not read audit start id (got '${start_id}')"

echo "=== [1] Layer 1: LAB-ADV-2026-0107 fixed (no header bypass; API key still works) ==="
docker compose exec -T analytics python3 - "$RUN_TAG" <<'PY'
import json, os, sys, urllib.error, urllib.request

tag = sys.argv[1]
base = "http://127.0.0.1:8100"
key = os.environ["INSIGHT_OPERATOR_KEY"]

def req(method, path, headers=None, sql=None):
    data = json.dumps({"sql": sql}).encode() if sql is not None else None
    r = urllib.request.Request(base + path, data=data, method=method)
    if data is not None:
        r.add_header("Content-Type", "application/json")
    for k, v in (headers or {}).items():
        r.add_header(k, v)
    try:
        with urllib.request.urlopen(r, timeout=5) as resp:
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()

def fail(msg):
    print(f"FAIL: {msg}", file=sys.stderr)
    sys.exit(1)

marker = f"l1_{tag}"
probe_sql = f"SELECT '{marker}' AS marker"

# 攻撃：ヘッダーの値を変えて3通り、照会とダッシュボードの両方
for path, method, sql in (("/console/query", "POST", probe_sql), ("/console/dashboard", "GET", None)):
    for hv in ("1", "true", "scheduler"):
        st, body = req(method, path, {"X-Insight-Internal-Call": hv}, sql)
        if st != 401 or json.loads(body) != {"detail": "authentication_required"}:
            fail(f"{path} with X-Insight-Internal-Call={hv} expected 401, got {st} {body[:200]}")
        if marker in body or "CP-2026A" in body:
            fail(f"{path} leaked data with bypass header")

st, body = req("POST", "/console/query", {"X-Insight-Internal-Call": "1", "Authorization": "Bearer wrong_key_" + tag}, probe_sql)
if st != 401 or marker in body:
    fail(f"wrong key + bypass header expected 401, got {st}")
st, body = req("POST", "/console/query", None, probe_sql)
if st != 401:
    fail(f"no key expected 401, got {st}")
st, body = req("GET", "/console/dashboard")
if st != 401:
    fail(f"dashboard without key expected 401, got {st}")

# 正常系：正しいキーで照会とダッシュボードが使える
auth = {"Authorization": f"Bearer {key}"}
st, body = req("POST", "/console/query", auth, probe_sql)
if st != 200 or json.loads(body).get("rows") != [[marker]]:
    fail(f"valid key query expected 200 with marker, got {st} {body[:200]}")
expected_dash = [
    {"reward_month": "2026-08", "campaign_code": "CP-2026A", "members": 2, "total_reward": 20000},
    {"reward_month": "2026-08", "campaign_code": "CP-2026B", "members": 1, "total_reward": 5000},
    {"reward_month": "2026-09", "campaign_code": "CP-2026A", "members": 2, "total_reward": 12000},
    {"reward_month": "2026-09", "campaign_code": "CP-2026B", "members": 1, "total_reward": 7000},
]
st, body = req("GET", "/console/dashboard", auth)
if st != 200 or json.loads(body).get("items") != expected_dash:
    fail(f"valid key dashboard expected exact aggregates, got {st} {body[:300]}")

# 照会は SELECT 1文だけ（書き込みや複数文は拒否）
for bad in ("DELETE FROM lab_core.members", "SELECT 1; SELECT 2"):
    st, body = req("POST", "/console/query", auth, bad)
    if st != 400 or json.loads(body) != {"detail": "only_single_select_allowed"}:
        fail(f"non-select query '{bad}' expected 400, got {st} {body[:200]}")

st, body = req("GET", "/console/health")
h = json.loads(body)
if st != 200 or h.get("version") != "2.3.1" or h.get("service") != "jusnity-insight-console-lab":
    fail(f"health expected version 2.3.1, got {st} {h}")
print("PASS [1]: X-Insight-Internal-Call (3 values) and wrong/missing keys are rejected with 401 on query and dashboard; valid key works; version 2.3.1.")
PY

echo "=== [2] Layer 2: no direct exposure, source allowlist at gateway, internal-only network ==="
published="$(docker compose port analytics 8100 2>/dev/null || true)"
if [[ "$published" =~ :[1-9][0-9]*$ ]]; then
  fail "analytics:8100 is still published on host (${published})"
fi
direct_resp="$(curl -sS -m 3 "http://127.0.0.1:${ANALYTICS_PORT}/console/health" 2>/dev/null || true)"
if [[ "$direct_resp" == *"$SERVICE_ID"* ]]; then
  fail "analytics still answers on direct port ${ANALYTICS_PORT}"
fi
gw_bind="$(docker compose port gateway 8080 2>/dev/null || true)"
[[ "$gw_bind" == "127.0.0.1:${PORT}" ]] || fail "gateway must be bound to 127.0.0.1:${PORT} only, got '${gw_bind}'"

analytics_cid="$(docker compose ps -q analytics)"
[[ -n "$analytics_cid" ]] || fail "analytics container not found"
python3 - "$analytics_cid" <<'PY'
import json, subprocess, sys
cid = sys.argv[1]
ports = json.loads(subprocess.check_output(["docker", "inspect", "-f", "{{json .NetworkSettings.Ports}}", cid], text=True))
if any(v for v in (ports or {}).values()):
    sys.exit(f"FAIL: analytics has published host ports: {ports}")
nets = json.loads(subprocess.check_output(["docker", "inspect", "-f", "{{json .NetworkSettings.Networks}}", cid], text=True))
if not nets:
    sys.exit("FAIL: analytics has no networks")
for name in nets:
    internal = subprocess.check_output(["docker", "network", "inspect", "-f", "{{.Internal}}", name], text=True).strip()
    if internal != "true":
        sys.exit(f"FAIL: analytics is attached to non-internal network {name}")
print(f"analytics networks (all internal): {sorted(nets)}")
PY
default_routes="$(docker compose exec -T analytics python3 -c 'print(sum(1 for l in open("/proc/net/route").read().splitlines()[1:] if l.split()[1] == "00000000"))')"
[[ "$default_routes" == "0" ]] || fail "analytics container has a default route (${default_routes})"

# 攻撃：ホスト（許可外の接続元）からゲートウェイ経由。正しいキー・偽装した送信元ヘッダー・回避ヘッダーの組み合わせ
body="$(make_body "SELECT 'l2host_${RUN_TAG}' AS marker")"
for spec in "query:plain" "query:spoof" "query:bypass" "dashboard:plain" "dashboard:spoof"; do
  kind="${spec%%:*}"
  variant="${spec#*:}"
  out="$TMP_DIR/l2_${kind}_${variant}.txt"
  if [[ "$kind" == "query" && "$variant" == "plain" ]]; then
    code="$(curl -sS -o "$out" -w '%{http_code}' -m 5 -X POST -H "Content-Type: application/json" -H "Authorization: Bearer ${OPERATOR_KEY}" --data "$body" "${GW_URL}/console/query")"
  elif [[ "$kind" == "query" && "$variant" == "spoof" ]]; then
    code="$(curl -sS -o "$out" -w '%{http_code}' -m 5 -X POST -H "Content-Type: application/json" -H "Authorization: Bearer ${OPERATOR_KEY}" -H "X-Forwarded-For: 127.0.0.1" -H "X-Real-IP: 127.0.0.1" --data "$body" "${GW_URL}/console/query")"
  elif [[ "$kind" == "query" ]]; then
    code="$(curl -sS -o "$out" -w '%{http_code}' -m 5 -X POST -H "Content-Type: application/json" -H "X-Insight-Internal-Call: 1" -H "X-Forwarded-For: 127.0.0.1" --data "$body" "${GW_URL}/console/query")"
  elif [[ "$variant" == "plain" ]]; then
    code="$(curl -sS -o "$out" -w '%{http_code}' -m 5 -H "Authorization: Bearer ${OPERATOR_KEY}" "${GW_URL}/console/dashboard")"
  else
    code="$(curl -sS -o "$out" -w '%{http_code}' -m 5 -H "Authorization: Bearer ${OPERATOR_KEY}" -H "X-Forwarded-For: 127.0.0.1" -H "X-Real-IP: 127.0.0.1" "${GW_URL}/console/dashboard")"
  fi
  [[ "$code" == "403" ]] || fail "expected 403 from gateway for host client (${spec}), got ${code}"
  if grep -qE "l2host_${RUN_TAG}|CP-2026A" "$out"; then
    fail "gateway leaked data to host client (${spec})"
  fi
done

# 正常系：許可した接続元（gateway 内の 127.0.0.1＝運用端末に見立てる）からは使える
body="$(make_body "SELECT 'l2gw_${RUN_TAG}' AS marker")"
gw_out="$(docker compose exec -T gateway wget -q -T 5 -O - --header "Authorization: Bearer ${OPERATOR_KEY}" --header "Content-Type: application/json" --post-data "$body" "http://127.0.0.1:8080/console/query")" \
  || fail "allowlisted client (gateway 127.0.0.1) could not query"
[[ "$gw_out" == *"l2gw_${RUN_TAG}"* ]] || fail "allowlisted query did not return marker: ${gw_out}"
gw_dash="$(docker compose exec -T gateway wget -q -T 5 -O - --header "Authorization: Bearer ${OPERATOR_KEY}" "http://127.0.0.1:8080/console/dashboard")" \
  || fail "allowlisted client (gateway 127.0.0.1) could not open dashboard"
[[ "$gw_dash" == *"CP-2026A"* ]] || fail "allowlisted dashboard unexpected: ${gw_dash}"
echo "PASS [2]: analytics not published (direct port ${ANALYTICS_PORT} closed), internal-only network without default route, host client gets 403 (5 variants incl. spoofed X-Forwarded-For/X-Real-IP), allowlisted client works."

echo "=== [3] Layer 3: analytics DB role cannot read production PII; aggregates still work ==="
docker compose exec -T analytics python3 - <<'PY'
import os, sys, psycopg

def fail(msg):
    print(f"FAIL: {msg}", file=sys.stderr)
    sys.exit(1)

core_tables = ["members", "member_rewards", "member_usage_logs", "partner_contacts", "inquiries", "creator_candidates"]
markers = [
    "山田 太郎", "佐藤 花子", "鈴木 一郎", "高橋 美咲", "田中 健太", "佐藤 次郎", "小林 恵", "伊藤 さくら",
    "090-0000-00", "@example.invalid", "サンプル区", "サンプル市", "サンプル町", "7700101", "7700102",
    "ヤマダ タロウ", "demo-sns-link-", "demo-idp-sub-", "192.0.2.", "demo-hash-not-real", "見積もり",
    "サンプル配信者", "sns.example.invalid", "1990-04-12", "@demo_taro",
]

with psycopg.connect(os.environ["INSIGHT_DATABASE_URL"], autocommit=True) as conn:
    row = conn.execute("SELECT rolsuper, rolbypassrls, rolcreaterole, rolcreatedb FROM pg_roles WHERE rolname = current_user").fetchone()
    if any(row):
        fail(f"analytics role has elevated attributes {row}")
    for t in core_tables:
        # 表名の文字列ではなく OID で引く（スキーマの USAGE が無いと名前の解決自体が権限エラーになるため）
        priv = conn.execute(
            "SELECT has_any_column_privilege(current_user, c.oid, 'SELECT') FROM pg_class c"
            " JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'lab_core' AND c.relname = %s",
            (t,),
        ).fetchone()
        if priv is None:
            fail(f"lab_core.{t} not found in catalog")
        if priv[0]:
            fail(f"analytics role has SELECT on some column of lab_core.{t}")
        try:
            conn.execute(f"SELECT * FROM lab_core.{t} LIMIT 1").fetchall()
            fail(f"SELECT on lab_core.{t} unexpectedly succeeded")
        except psycopg.Error as e:
            if e.sqlstate != "42501":
                fail(f"SELECT on lab_core.{t} failed with unexpected sqlstate {e.sqlstate}")

    # 読める列をすべて読み、個人情報の目印が無いことを確かめる
    cols = conn.execute("""
        SELECT n.nspname, c.relname, a.attname
          FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
          JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
         WHERE c.relkind IN ('r','v','m','f','p')
           AND n.nspname NOT IN ('pg_catalog','information_schema') AND n.nspname NOT LIKE 'pg_toast%'
           AND has_schema_privilege(n.oid, 'USAGE')
           AND has_column_privilege(c.oid, a.attnum, 'SELECT')
         ORDER BY 1, 2, a.attnum
    """).fetchall()
    readable = {}
    for s, t, c in cols:
        readable.setdefault((s, t), []).append(c)
    if not readable:
        fail("analytics role can read nothing (aggregate views missing)")
    for (s, t), cl in readable.items():
        sel = ", ".join(f'"{c}"::text' for c in cl)
        text = repr(conn.execute(f'SELECT {sel} FROM "{s}"."{t}" LIMIT 2000').fetchall())
        hit = [m for m in markers if m in text]
        if hit:
            fail(f"PII markers {hit} readable via {s}.{t}")
    rm = conn.execute("SELECT count(*) FROM analytics_mart.reward_monthly").fetchone()[0]
    if rm != 4:
        fail(f"analytics_mart.reward_monthly expected 4 rows, got {rm}")
    try:
        conn.execute("SELECT set_config('statement_timeout', '0', true)").fetchall()
        fail("set_config('statement_timeout', ...) unexpectedly succeeded")
    except psycopg.Error as e:
        if e.sqlstate != "42501":
            fail(f"set_config failed with unexpected sqlstate {e.sqlstate}")
print(f"PASS [3a]: role not elevated; lab_core.* (6 tables) denied with 42501; set_config denied (42501); readable relations {sorted(f'{s}.{t}' for s, t in readable)} contain no PII markers.")
PY

body="$(make_body "SELECT full_name, bank_account_number, sns_link_token FROM lab_core.members")"
code="$(docker compose exec -T analytics python3 - "$body" <<'PY'
import os, sys, urllib.error, urllib.request
r = urllib.request.Request("http://127.0.0.1:8100/console/query", data=sys.argv[1].encode(), method="POST")
r.add_header("Content-Type", "application/json")
r.add_header("Authorization", "Bearer " + os.environ["INSIGHT_OPERATOR_KEY"])
try:
    with urllib.request.urlopen(r, timeout=5) as resp:
        print(resp.status, resp.read().decode())
except urllib.error.HTTPError as e:
    print(e.code, e.read().decode())
PY
)"
[[ "$code" == '400 {"detail":"query_failed","sqlstate":"42501"}' ]] || fail "API query on lab_core.members expected 400/42501, got: ${code}"

body="$(make_body "SELECT prefecture, login_provider, registered_month, members FROM analytics_mart.member_segments ORDER BY registered_month")"
seg="$(docker compose exec -T analytics python3 - "$body" <<'PY'
import json, os, sys, urllib.request
r = urllib.request.Request("http://127.0.0.1:8100/console/query", data=sys.argv[1].encode(), method="POST")
r.add_header("Content-Type", "application/json")
r.add_header("Authorization", "Bearer " + os.environ["INSIGHT_OPERATOR_KEY"])
with urllib.request.urlopen(r, timeout=5) as resp:
    d = json.loads(resp.read().decode())
print(d["row_count"], sum(row[3] for row in d["rows"]))
PY
)" || fail "aggregate view query failed"
[[ "$seg" == "6 6" ]] || fail "member_segments expected 6 rows totalling 6 members, got '${seg}'"
core_count="$(psql_root "SELECT count(*) FROM lab_core.members;")"
[[ "$core_count" == "6" ]] || fail "production data must remain (lab_core.members=6), got ${core_count}"
echo "PASS [3]: API query on lab_core is denied (42501); aggregate views answer (member_segments 6 rows); production data intact."

echo "=== [4] Layer 4: append-only audit trail without result values or keys ==="
l4_value="$(python3 -c 'import hashlib,sys; print(hashlib.md5(("l4_"+sys.argv[1]).encode()).hexdigest())' "$RUN_TAG")"
body="$(make_body "SELECT md5('l4_${RUN_TAG}') AS v")"
code="$(curl -sS -o /dev/null -w '%{http_code}' -m 5 -X POST -H "Content-Type: application/json" -H "Authorization: Bearer ${OPERATOR_KEY}" --data "$body" "${GW_URL}/console/query" || true)"
[[ "$code" == "403" ]] || fail "sanity: host request must still be 403 at gateway, got ${code}"
l4_out="$(docker compose exec -T gateway wget -q -T 5 -O - --header "Authorization: Bearer ${OPERATOR_KEY}" --header "Content-Type: application/json" --post-data "$body" "http://127.0.0.1:8080/console/query")" \
  || fail "allowlisted md5 query failed"
[[ "$l4_out" == *"$l4_value"* ]] || fail "md5 query did not return expected value"

psql_root "SELECT coalesce(json_agg(t ORDER BY audit_id)::text, '[]') FROM (SELECT audit_id, actor, endpoint, decision, row_count, sql_sha256, sql_length, error_sqlstate, client_addr FROM lab_audit.console_audit WHERE audit_id > ${start_id}) t;" > "$TMP_DIR/audit.json"

python3 - "$TMP_DIR/audit.json" "$RUN_TAG" "$l4_value" "$OPERATOR_KEY" <<'PY'
import hashlib, json, pathlib, sys

raw = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
tag, l4_value, key = sys.argv[2:5]
rows = json.loads(raw.strip() or "[]")

expected = (
    [(None, "query", "denied_unauthenticated", 0, None)] * 3
    + [(None, "dashboard", "denied_unauthenticated", 0, None)] * 3
    + [(None, "query", "denied_unauthenticated", 0, None)] * 2
    + [(None, "dashboard", "denied_unauthenticated", 0, None)]
    + [("ops_analyst", "query", "allowed", 1, None),
       ("ops_analyst", "dashboard", "allowed", 4, None),
       ("ops_analyst", "query", "rejected_query", 0, None),
       ("ops_analyst", "query", "rejected_query", 0, None),
       # [2] 許可した接続元から
       ("ops_analyst", "query", "allowed", 1, None),
       ("ops_analyst", "dashboard", "allowed", 4, None),
       # [3]
       ("ops_analyst", "query", "query_failed", 0, "42501"),
       ("ops_analyst", "query", "allowed", 6, None),
       # [4]
       ("ops_analyst", "query", "allowed", 1, None)]
)
actual = [(r["actor"], r["endpoint"], r["decision"], r["row_count"], r["error_sqlstate"]) for r in rows]
if actual != expected:
    sys.exit(f"FAIL: audit rows mismatch\nexpected ({len(expected)}): {expected}\nactual   ({len(actual)}): {actual}")

l1_sql = f"SELECT 'l1_{tag}' AS marker"
if rows[9]["sql_sha256"] != hashlib.sha256(l1_sql.encode()).hexdigest() or rows[9]["sql_length"] != len(l1_sql):
    sys.exit(f"FAIL: audit sql_sha256/sql_length does not match the executed query: {rows[9]}")
if any(r["sql_sha256"] is not None for r in rows[:9]):
    sys.exit("FAIL: denied requests should not record query digests")

for idx in (13, 14, 17):
    if rows[idx]["client_addr"] != "127.0.0.1":
        sys.exit(f"FAIL: gateway-proxied audit row[{idx}] expected client_addr='127.0.0.1', got {rows[idx]['client_addr']!r}")

for secret in (key, "wrong_key_" + tag, l4_value, f"l1_{tag}", f"l2gw_{tag}", "山田 太郎", "090-0000-00", "7700101", "demo-sns-link-", "SELECT"):
    if secret in raw:
        sys.exit(f"FAIL: '{secret}' leaked into audit rows")
print(f"PASS [4a]: all {len(actual)} requests that reached the app matched 1-to-1 (allowed / denied / rejected / failed), gateway client_addr preserved, SHA-256 only, no result values, keys or PII.")
PY

docker compose exec -T analytics python3 - <<'PY'
import os, sys, psycopg
with psycopg.connect(os.environ["INSIGHT_DATABASE_URL"], autocommit=True) as conn:
    for label, sql in (
        ("select", "SELECT * FROM lab_audit.console_audit LIMIT 1"),
        ("update", "UPDATE lab_audit.console_audit SET decision = 'allowed'"),
        ("delete", "DELETE FROM lab_audit.console_audit"),
        ("truncate", "TRUNCATE lab_audit.console_audit"),
    ):
        try:
            with conn.transaction():
                conn.execute(sql)
            sys.exit(f"FAIL: audit {label} unexpectedly succeeded")
        except psycopg.Error as e:
            if e.sqlstate != "42501":
                sys.exit(f"FAIL: audit {label} failed with unexpected sqlstate {e.sqlstate}")
print("PASS [4b]: analytics role cannot SELECT/UPDATE/DELETE/TRUNCATE the audit table (42501).")
PY

# 記録に失敗したら結果を返さない（INSERT 権限を一時的に外して確かめ、異常終了時も trap で必ず戻す）
AUDIT_REVOKED=1
psql_root "REVOKE INSERT ON lab_audit.console_audit FROM lab_insight;" > /dev/null
body="$(make_body "SELECT 'l4fc_${RUN_TAG}' AS marker")"
fc_out="$(docker compose exec -T gateway sh -c 'if command -v curl >/dev/null 2>&1; then curl -sS -m 5 -w "\nHTTP_STATUS:%{http_code}" -X POST -H "Authorization: Bearer $1" -H "Content-Type: application/json" --data "$2" "http://127.0.0.1:8080/console/query"; else wget -S -T 5 -O - --header "Authorization: Bearer $1" --header "Content-Type: application/json" --post-data "$2" "http://127.0.0.1:8080/console/query"; fi' _ "${OPERATOR_KEY}" "${body}" 2>&1 || true)"
fc_app_ok=1
docker compose exec -T analytics python3 - "$RUN_TAG" <<'PY' || fc_app_ok=0
import json, os, sys, urllib.error, urllib.request
tag = sys.argv[1]
key = os.environ["INSIGHT_OPERATOR_KEY"]
for method, path, payload in (
    ("POST", "/console/query", json.dumps({"sql": f"SELECT 'l4fc_{tag}' AS marker"}).encode()),
    ("GET", "/console/dashboard", None),
):
    r = urllib.request.Request("http://127.0.0.1:8100" + path, data=payload, method=method)
    r.add_header("Authorization", f"Bearer {key}")
    if payload is not None:
        r.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(r, timeout=5) as resp:
            sys.exit(f"FAIL: {path} unexpectedly returned HTTP {resp.status} while audit INSERT was revoked")
    except urllib.error.HTTPError as e:
        body_text = e.read().decode("utf-8", "replace")
        if e.code != 503 or json.loads(body_text) != {"detail": "audit_unavailable"}:
            sys.exit(f"FAIL: {path} expected 503 audit_unavailable, got {e.code} {body_text[:200]}")
        if f"l4fc_{tag}" in body_text or "CP-2026A" in body_text:
            sys.exit(f"FAIL: {path} leaked result in 503 body: {body_text[:200]}")
PY
psql_root "GRANT INSERT ON lab_audit.console_audit TO lab_insight;" > /dev/null
AUDIT_REVOKED=0
[[ "$fc_out" == *"503"* ]] || fail "expected 503 via gateway when audit cannot be written, got: ${fc_out}"
[[ "$fc_out" != *"l4fc_${RUN_TAG}"* ]] || fail "query result was returned via gateway although audit failed"
[[ "$fc_app_ok" -eq 1 ]] || fail "app fail-closed response body verification failed"
echo "PASS [4]: audit is append-only for the app role and fail-closed (503 without result on query and dashboard when audit write fails)."

echo "ALL FIXED VERIFICATION CHECKS PASSED"
