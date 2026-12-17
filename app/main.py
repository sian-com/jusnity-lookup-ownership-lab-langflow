"""
教材用の最小フロー基盤 API（非公式・架空データ・脆弱性のある構成）。

フローは「入力の前に決まった文字列を付けて返す」だけのダミー処理で、外部への呼び出しは無い。
利用者は Bearer トークンで認証し、自分が所有するフローを ID（UUID）か公開名（endpoint_name）で指定する。

この構成には、教材用に次の欠陥を意図的に残している。
  1. 共通の検索 load_flow() が、UUID で指定されたときに所有者を確かめない。
  2. /api/run* の3ルートが load_flow() を Depends にそのまま渡している。所有者を表す user_id が
     要求のクエリから来る値になり、後段の確認との差（403 と 404）と形式不正での 500 が残る。
  3. 所有者で絞らない検索を使ってよいルートが決まっていない。プレビューは確認を忘れ、
     公開フックは受付を有効にしていない（hook_enabled = false）フローまで動かす。
  4. アプリ用 DB ロールが全テーブルの所有者で、行単位の制限（RLS）も無い。
"""
import hashlib
import os
import re
from uuid import UUID

import psycopg
from fastapi import Depends, FastAPI, Header, HTTPException
from psycopg.rows import dict_row
from pydantic import BaseModel, ConfigDict, Field

SERVICE = "jusnity-flow-owner-lab"
DSN = os.environ["DATABASE_URL"]
REF_RE = re.compile(r"[A-Za-z0-9-]{1,64}")
FLOW_COLUMNS = "f.id, f.owner_id, f.endpoint_name, f.title, f.echo_prefix, f.hook_enabled"

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)


class RunIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    input: str = Field(max_length=500)


class RespondIn(RunIn):
    flow: str = Field(max_length=200)


def connect():
    return psycopg.connect(DSN, row_factory=dict_row)


def not_found() -> HTTPException:
    return HTTPException(status_code=404, detail="flow_not_found")


def current_user(authorization: str | None = Header(default=None)) -> dict:
    token = authorization[7:].strip() if authorization and authorization.startswith("Bearer ") else ""
    if not token:
        raise HTTPException(status_code=401, detail="authentication_required")
    digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
    with connect() as conn:
        user = conn.execute("SELECT id, login FROM users WHERE token_sha256 = %s", (digest,)).fetchone()
    if not user:
        raise HTTPException(status_code=401, detail="authentication_required")
    return user


def parse_uuid(value: str) -> UUID | None:
    try:
        return UUID(value)
    except ValueError:
        return None


def load_flow(flow_ref: str, user_id: str | None = None) -> dict:
    """フローを ID か公開名で探す共通の検索。見つからなければ 404。

    欠陥（教材用）：UUID の分岐は user_id を受け取っても使わない。公開名の分岐も、
    user_id が渡されたときだけ所有者で絞る。
    """
    if not REF_RE.fullmatch(flow_ref):
        raise not_found()
    flow_id = parse_uuid(flow_ref)
    with connect() as conn:
        if flow_id is not None:
            flow = conn.execute(f"SELECT {FLOW_COLUMNS} FROM flows f WHERE f.id = %s", (flow_id,)).fetchone()
        elif user_id:
            flow = conn.execute(
                f"SELECT {FLOW_COLUMNS} FROM flows f WHERE f.endpoint_name = %s AND f.owner_id = %s",
                (flow_ref, UUID(user_id)),
            ).fetchone()
        else:
            flow = conn.execute(f"SELECT {FLOW_COLUMNS} FROM flows f WHERE f.endpoint_name = %s", (flow_ref,)).fetchone()
    if flow is None:
        raise not_found()
    return flow


def check_flow_owner(flow: dict, user: dict) -> None:
    if flow["owner_id"] != user["id"]:
        raise HTTPException(status_code=403, detail="flow_access_denied")


def run_echo(flow: dict, caller_id: UUID | None, route: str, text: str) -> dict:
    """ダミーの処理：入力に echo_prefix を付けて返し、実行を記録する。"""
    with connect() as conn:
        conn.execute(
            "INSERT INTO flow_runs (flow_id, caller_id, route) VALUES (%s, %s, %s)", (flow["id"], caller_id, route)
        )
    return {"flow_id": str(flow["id"]), "flow_name": flow["endpoint_name"], "output": f"{flow['echo_prefix']} {text}"}


@app.get("/ready")
def ready():
    with connect() as conn:
        seed = conn.execute("SELECT value FROM lab_meta WHERE key = 'seed'").fetchone()
    return {"service": SERVICE, "seed": seed["value"] if seed else None}


@app.get("/api/flows")
def list_flows(user: dict = Depends(current_user)):
    with connect() as conn:
        rows = conn.execute(
            f"SELECT {FLOW_COLUMNS} FROM flows f WHERE f.owner_id = %s ORDER BY f.endpoint_name", (user["id"],)
        ).fetchall()
    return [{"id": str(r["id"]), "name": r["endpoint_name"], "title": r["title"]} for r in rows]


# --- 共通の検索に利用者を渡すルート ---------------------------------------------------------

@app.post("/api/respond")
def respond(payload: RespondIn, user: dict = Depends(current_user)):
    flow = load_flow(payload.flow, user_id=str(user["id"]))
    return run_echo(flow, user["id"], "respond", payload.input)


@app.post("/api/jobs/{flow_ref}")
def run_job(flow_ref: str, payload: RunIn, user: dict = Depends(current_user)):
    flow = load_flow(flow_ref, user_id=str(user["id"]))
    return run_echo(flow, user["id"], "job", payload.input)


# --- 共通の検索を Depends にそのまま渡すルート ----------------------------------------------

@app.post("/api/run/{flow_ref}")
def run_flow(payload: RunIn, user: dict = Depends(current_user), flow: dict = Depends(load_flow)):
    check_flow_owner(flow, user)
    return run_echo(flow, user["id"], "run", payload.input)


@app.post("/api/run/session/{flow_ref}")
def run_flow_session(payload: RunIn, user: dict = Depends(current_user), flow: dict = Depends(load_flow)):
    check_flow_owner(flow, user)
    return run_echo(flow, user["id"], "run_session", payload.input)


@app.post("/api/run/advanced/{flow_ref}")
def run_flow_advanced(payload: RunIn, user: dict = Depends(current_user), flow: dict = Depends(load_flow)):
    check_flow_owner(flow, user)
    return run_echo(flow, user["id"], "run_advanced", payload.input)


@app.get("/api/preview/{flow_ref}")
def preview_flow(user: dict = Depends(current_user), flow: dict = Depends(load_flow)):
    # 欠陥（教材用）：このルートには所有者の確認が無い
    return {"id": str(flow["id"]), "name": flow["endpoint_name"], "title": flow["title"], "echo_prefix": flow["echo_prefix"]}


# --- ログインなしで受け付ける公開フック ------------------------------------------------------

@app.post("/api/hooks/{flow_ref}")
def public_hook(payload: RunIn, flow: dict = Depends(load_flow)):
    # 欠陥（教材用）：公開の受付を有効にしたフローか（hook_enabled）を見ていない
    return run_echo(flow, None, "hook", payload.input)
