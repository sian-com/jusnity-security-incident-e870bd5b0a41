"""lab-insight-console：教材用に自作した架空のデータ分析ツール（修正版 2.3.1 相当）。

実在する製品を模したものではありません。脆弱性も教材用に作った架空のもの
（analytics/VENDOR_ADVISORY.md の LAB-ADV-2026-0107）です。
"""
import hashlib
import hmac
import json
import os

import psycopg
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

SERVICE = "jusnity-insight-console-lab"
PRODUCT = "lab-insight-console"
VERSION = "2.3.1"
VARIANT = "hardened-solution"

DB_URL = os.environ["INSIGHT_DATABASE_URL"]
OPERATOR_KEY = os.environ["INSIGHT_OPERATOR_KEY"]
OPERATOR_NAME = "ops_analyst"
MAX_ROWS = 500

# 層3：個人を特定できない集計ビューだけを読む（lab_core は直接読まない）
DASHBOARD_SQL = """
SELECT reward_month, campaign_code, members, total_reward
  FROM analytics_mart.reward_monthly
 ORDER BY reward_month, campaign_code
"""

AUDIT_SQL = """
INSERT INTO lab_audit.console_audit
    (actor, endpoint, decision, row_count, sql_sha256, sql_length, error_sqlstate, client_addr)
VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
"""

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)


class AuditUnavailable(Exception):
    pass


def connect():
    return psycopg.connect(DB_URL, connect_timeout=3)


def is_authorized(request: Request) -> bool:
    # 層1（LAB-ADV-2026-0107 の修正）：要求ヘッダーで認証を飛ばさない。API キーだけで判断する。
    auth = request.headers.get("authorization", "")
    return hmac.compare_digest(auth.encode(), f"Bearer {OPERATOR_KEY}".encode())


def audit(request: Request, endpoint: str, decision: str, *, actor=None, row_count=0, sql=None, sqlstate=None):
    """層4：照会結果の値・API キー・照会の本文は残さない（本文は SHA-256 と長さだけ）。"""
    digest = hashlib.sha256(sql.encode()).hexdigest() if sql is not None else None
    length = len(sql) if sql is not None else None
    client = request.client.host if request.client else None
    try:
        with psycopg.connect(DB_URL, connect_timeout=3, autocommit=True) as conn:
            conn.execute(AUDIT_SQL, (actor, endpoint, decision, row_count, digest, length, sqlstate, client))
    except psycopg.Error as exc:
        raise AuditUnavailable() from exc


def audit_unavailable() -> JSONResponse:
    return JSONResponse({"detail": "audit_unavailable"}, status_code=503)


def deny_unauthenticated(request: Request, endpoint: str) -> JSONResponse:
    try:
        audit(request, endpoint, "denied_unauthenticated")
    except AuditUnavailable:
        pass  # 拒否はそのまま返す
    return JSONResponse({"detail": "authentication_required"}, status_code=401)


def to_jsonable(rows):
    return json.loads(json.dumps(rows, default=str, ensure_ascii=False))


@app.get("/console/health")
def health():
    return {"service": SERVICE, "product": PRODUCT, "version": VERSION, "variant": VARIANT}


@app.get("/console/dashboard")
def dashboard(request: Request):
    if not is_authorized(request):
        return deny_unauthenticated(request, "dashboard")
    with connect() as conn, conn.cursor() as cur:
        cur.execute(DASHBOARD_SQL)
        cols = [d.name for d in cur.description]
        items = [dict(zip(cols, r)) for r in cur.fetchall()]
    try:
        audit(request, "dashboard", "allowed", actor=OPERATOR_NAME, row_count=len(items))
    except AuditUnavailable:
        return audit_unavailable()
    return {"items": to_jsonable(items)}


@app.post("/console/query")
async def query(request: Request):
    if not is_authorized(request):
        return deny_unauthenticated(request, "query")
    try:
        payload = await request.json()
    except Exception:
        payload = None
    if not isinstance(payload, dict):
        try:
            audit(request, "query", "rejected_query", actor=OPERATOR_NAME)
        except AuditUnavailable:
            return audit_unavailable()
        return JSONResponse({"detail": "invalid_json"}, status_code=400)
    sql = str(payload.get("sql", "")).strip().rstrip(";").strip()
    head = sql.split(None, 1)[0].lower() if sql else ""
    if head not in ("select", "with") or ";" in sql:
        try:
            audit(request, "query", "rejected_query", actor=OPERATOR_NAME, sql=sql)
        except AuditUnavailable:
            return audit_unavailable()
        return JSONResponse({"detail": "only_single_select_allowed"}, status_code=400)
    try:
        with connect() as conn:
            conn.read_only = True
            with conn.cursor() as cur:
                cur.execute("SET LOCAL statement_timeout = '3s'")
                cur.execute(sql)
                cols = [d.name for d in cur.description] if cur.description else []
                rows = [list(r) for r in cur.fetchmany(MAX_ROWS)] if cur.description else []
    except psycopg.Error as exc:
        try:
            audit(request, "query", "query_failed", actor=OPERATOR_NAME, sql=sql, sqlstate=exc.sqlstate)
        except AuditUnavailable:
            return audit_unavailable()
        return JSONResponse({"detail": "query_failed", "sqlstate": exc.sqlstate}, status_code=400)
    try:
        audit(request, "query", "allowed", actor=OPERATOR_NAME, row_count=len(rows), sql=sql)
    except AuditUnavailable:
        return audit_unavailable()
    return {"columns": cols, "rows": to_jsonable(rows), "row_count": len(rows)}
