"""lab-insight-console：教材用に自作した架空のデータ分析ツール。

実在する製品を模したものではありません。脆弱性も教材用に作った架空のもの
（analytics/VENDOR_ADVISORY.md の LAB-ADV-2026-0107）です。
"""
import hmac
import json
import os

import psycopg
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

SERVICE = "jusnity-insight-console-lab"
PRODUCT = "lab-insight-console"
VERSION = "2.3.0"
VARIANT = "vulnerable-main"

DB_URL = os.environ["INSIGHT_DATABASE_URL"]
OPERATOR_KEY = os.environ["INSIGHT_OPERATOR_KEY"]
MAX_ROWS = 500

DASHBOARD_SQL = """
SELECT reward_month, campaign_code,
       count(DISTINCT member_id)::int AS members,
       sum(reward_amount)::int        AS total_reward
  FROM lab_core.member_rewards
 GROUP BY reward_month, campaign_code
 ORDER BY reward_month, campaign_code
"""

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)


def connect():
    return psycopg.connect(DB_URL, connect_timeout=3)


def is_authorized(request: Request) -> bool:
    # LAB-ADV-2026-0107（2.3.0 まで）：社内スケジューラーからの呼び出しを見分けるヘッダーが付いていると、
    # API キーの確認を飛ばしてしまう。ヘッダーは誰でも付けられる。
    if request.headers.get("x-insight-internal-call"):
        return True
    auth = request.headers.get("authorization", "")
    return hmac.compare_digest(auth.encode(), f"Bearer {OPERATOR_KEY}".encode())


def unauthorized() -> JSONResponse:
    return JSONResponse({"detail": "authentication_required"}, status_code=401)


def to_jsonable(rows):
    return json.loads(json.dumps(rows, default=str, ensure_ascii=False))


@app.get("/console/health")
def health():
    return {"service": SERVICE, "product": PRODUCT, "version": VERSION, "variant": VARIANT}


@app.get("/console/dashboard")
def dashboard(request: Request):
    if not is_authorized(request):
        return unauthorized()
    with connect() as conn, conn.cursor() as cur:
        cur.execute(DASHBOARD_SQL)
        cols = [d.name for d in cur.description]
        items = [dict(zip(cols, r)) for r in cur.fetchall()]
    return {"items": to_jsonable(items)}


@app.post("/console/query")
async def query(request: Request):
    if not is_authorized(request):
        return unauthorized()
    try:
        payload = await request.json()
    except Exception:
        return JSONResponse({"detail": "invalid_json"}, status_code=400)
    if not isinstance(payload, dict):
        return JSONResponse({"detail": "invalid_json"}, status_code=400)
    sql = str(payload.get("sql", "")).strip().rstrip(";").strip()
    head = sql.split(None, 1)[0].lower() if sql else ""
    if head not in ("select", "with") or ";" in sql:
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
        return JSONResponse({"detail": "query_failed", "sqlstate": exc.sqlstate}, status_code=400)
    return {"columns": cols, "rows": to_jsonable(rows), "row_count": len(rows)}
