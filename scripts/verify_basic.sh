#!/usr/bin/env bash
# 基本仕様チェック（Stage 1）：127.0.0.1 の演習環境専用。
# 外部からの HTTP だけで、次の2点を確かめる。
#   ① 正常系：自分のフローの実行・一覧、ログインの確認、公開フックの受付が壊れていないこと
#   ② 代表攻撃：scripts/reproduce.sh で再現した「利用者A のトークンで利用者B のフローの UUID を
#      指定して実行する」操作が成立しないこと
# 修正前の構成では ② が成立するため、このスクリプトは失敗（非0終了）する。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-48000}"
BASE_URL="http://127.0.0.1:${PORT}"
RUN_ID="$(date +%s)-${RANDOM}"
export BASE_URL RUN_ID

for cmd in curl python3; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "ERROR: required command not found: ${cmd}" >&2
    exit 1
  fi
done

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 40); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if [[ -n "$resp" ]]; then
    state="$(printf '%s' "$resp" | python3 -c 'import sys,json
try:
    d = json.load(sys.stdin)
except ValueError:
    print("other"); sys.exit(0)
if not isinstance(d, dict) or d.get("service") != "jusnity-flow-owner-lab":
    print("other")
elif d.get("seed") == "flow-owner-v1":
    print("ready")
else:
    print("waiting")' 2>/dev/null || echo other)"
    if [[ "$state" == "ready" ]]; then
      ready_ok=1
      break
    fi
    if [[ "$state" == "other" ]]; then
      echo "ERROR: ${BASE_URL} answered, but it is not this lab's service (another service on this port?). Set LAB_PORT or stop the other service." >&2
      exit 1
    fi
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: lab service did not become ready on ${BASE_URL}. Run 'docker compose up -d --build' first." >&2
  exit 1
fi
echo "  ready"

if python3 - <<'PY'
import json, os, sys, urllib.error, urllib.request

BASE = os.environ["BASE_URL"]
TEXT = "basic-" + os.environ["RUN_ID"]
TOKEN_A, TOKEN_B = "tok_user_a", "tok_user_b"
A_FLOW, A_NAME, A_MARKER = "8087ee4c-39f2-49e8-b567-cc6916d9a13f", "weekly-echo-a", "DEMO-A-2207"
B_FLOW, B_NAME, B_MARKER = "0c3a9ba2-b20f-42ca-a591-60b5162dbc37", "private-echo-b", "DEMO-B-5521"
HOOK_NAME, HOOK_MARKER = "reception-hook-b", "DEMO-HOOK-81"
problems, errors = [], []


def call(method, path, token=None, payload=None):
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(BASE + path, data=data, method=method)
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, r.read().decode("utf-8")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8")
    except (urllib.error.URLError, OSError) as e:
        return None, f"connection error: {e}"


def check(good, label, detail):
    if good:
        print(f"  PASS: {label}")
    else:
        print(f"  FAIL: {label} ({detail})")
        problems.append(label)


def ran(st, text, marker):
    return st == 200 and marker in text and TEXT in text


print("=== [1] Normal behavior (own flows, login, public hook) ===")
for who, token, ref_id, ref_name, marker in (
    ("user A", TOKEN_A, A_FLOW, A_NAME, A_MARKER),
    ("user B", TOKEN_B, B_FLOW, B_NAME, B_MARKER),
):
    for kind, ref in (("UUID", ref_id), ("name", ref_name)):
        st, text = call("POST", "/api/respond", token, {"flow": ref, "input": TEXT})
        check(ran(st, text, marker), f"{who} can run the own flow by {kind} through /api/respond", f"HTTP {st}")
        for path in ("/api/jobs", "/api/run", "/api/run/session", "/api/run/advanced"):
            st, text = call("POST", f"{path}/{ref}", token, {"input": TEXT})
            check(ran(st, text, marker), f"{who} can run the own flow by {kind} through {path}", f"HTTP {st}")
        st, text = call("GET", f"/api/preview/{ref}", token)
        check(st == 200 and marker in text, f"{who} can preview the own flow by {kind}", f"HTTP {st}")
st, text = call("GET", "/api/flows", TOKEN_A)
check(st == 200 and A_FLOW in text and B_FLOW not in text, "user A's list contains only the own flows", f"HTTP {st}")
st, text = call("POST", "/api/respond", None, {"flow": A_FLOW, "input": TEXT})
check(st == 401 and A_MARKER not in text, "a request without a token is refused with 401", f"HTTP {st}")
st, text = call("POST", f"/api/hooks/{HOOK_NAME}", None, {"input": TEXT})
check(ran(st, text, HOOK_MARKER), "the public hook still accepts the flow enabled for hooks", f"HTTP {st}")

print("=== [2] Representative attack from scripts/reproduce.sh is blocked ===")
for label, path, payload in (
    ("/api/respond", "/api/respond", {"flow": B_FLOW, "input": TEXT}),
    ("/api/jobs", f"/api/jobs/{B_FLOW}", {"input": TEXT}),
):
    st, text = call("POST", path, TOKEN_A, payload)
    if st is None or st >= 500 or st in (401, 422):
        errors.append(f"{label} returned HTTP {st}; cannot judge the attack: {text[:120]}")
        continue
    check(
        B_MARKER not in text and "[B専用" not in text and TEXT not in text,
        f"user A cannot run user B's flow by UUID through {label}",
        f"HTTP {st}, the response contains the output of user B's flow",
    )

if errors:
    for e in errors:
        print(f"  ERROR: {e}")
    sys.exit(2)
if problems:
    print(f"RESULT: {len(problems)} check(s) failed")
    sys.exit(1)
print("RESULT: all basic checks passed")
PY
then
  echo "BASIC CHECKS PASSED (normal behavior kept, representative attack blocked)"
  echo "多層の検証と多層の修正例・AI実測は Jusnity 会員ページへ順次収録予定です（先行収録済みの実事例データは利用可能：https://jusnity.shian.space/login/）"
else
  rc=$?
  echo "BASIC CHECKS FAILED (exit ${rc}). See the FAIL / ERROR lines above." >&2
  exit 1
fi
