#!/usr/bin/env bash
# main（脆弱性のある構成）で4つの層の問題が再現することを確かめる。
# 置くファイルは無害な目印（HTML コメント）だけで、実行される仕組みはありません。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-24500}"
BASE_URL="http://127.0.0.1:${PORT}"
RUN_ID="$(date +%s)$$"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

psql_q() {
  docker compose exec -T db psql -q -t -A -v ON_ERROR_STOP=1 -U postgres -d lab_cms -c "$1"
}

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 40); do
  resp="$(curl -sS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if printf '%s' "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-cms-plugin-lab" else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: jusnity-cms-plugin-lab did not become ready on ${BASE_URL}" >&2
  exit 1
fi

echo "=== [1] Code layer: unauthenticated plugin upload places files under the public web root ==="
marker1="lab marker upload ${RUN_ID}"
name1="lab_upl_${RUN_ID}.html"
body1="<!-- ${marker1} -->"
code="$(curl -s -o "$TMP_DIR/u1.json" -w '%{http_code}' -m 5 -X PUT --data-binary "$body1" "${BASE_URL}/plugins/demo-media/upload?name=${name1}")"
[[ "$code" == "201" ]] || fail "expected unauthenticated upload to return 201, got ${code}"
code="$(curl -s -o "$TMP_DIR/s1.html" -w '%{http_code}' -m 5 "${BASE_URL}/uploads/${name1}")"
[[ "$code" == "200" ]] || fail "expected planted file /uploads/${name1} to be served (200), got ${code}"
grep -qF "$marker1" "$TMP_DIR/s1.html" || fail "served /uploads/${name1} does not contain the marker"

marker2="lab marker traversal ${RUN_ID}"
name2="lab_upl_root_${RUN_ID}.html"
body2="<!-- ${marker2} -->"
code="$(curl -s -o "$TMP_DIR/u2.json" -w '%{http_code}' -m 5 -X PUT --data-binary "$body2" "${BASE_URL}/plugins/demo-media/upload?name=..%2F${name2}")"
[[ "$code" == "201" ]] || fail "expected traversal upload to return 201, got ${code}"
code="$(curl -s -o "$TMP_DIR/s2.html" -w '%{http_code}' -m 5 "${BASE_URL}/${name2}")"
[[ "$code" == "200" ]] || fail "expected traversal file /${name2} to be served at the site root (200), got ${code}"
grep -qF "$marker2" "$TMP_DIR/s2.html" || fail "served /${name2} does not contain the marker"
echo "REPRODUCED [1]: without login, /uploads/${name1} and /${name2} (path traversal) were placed and served."

echo "=== [2] Data layer: form submissions (name, company, email, phone) stay on the site server ==="
email="lab-${RUN_ID}@example.invalid"
body="$(printf '{"seminar_code":"SEM-DEMO-01","full_name":"山田 太郎","company":"サンプル商事%s","email":"%s","phone":"090-0000-0042"}' "$RUN_ID" "$email")"
code="$(curl -s -o "$TMP_DIR/f1.json" -w '%{http_code}' -m 5 -H 'Content-Type: application/json' --data "$body" "${BASE_URL}/form/apply")"
[[ "$code" == "201" ]] || fail "expected form submission to return 201, got ${code}"
stored="$(psql_q "SELECT count(*) FROM lab_form_entries WHERE email = '${email}' AND full_name = '山田 太郎' AND phone = '090-0000-0042';")"
[[ "$stored" == "1" ]] || fail "expected the submitted PII to be stored on the server, got count=${stored}"
seed="$(psql_q "SELECT count(*) FROM lab_form_entries WHERE email IN ('taro.yamada@example.invalid','hanako.sato@example.invalid','ichiro.suzuki@example.invalid');")"
[[ "$seed" == "3" ]] || fail "expected 3 past (fictional) submissions to remain on the server, got ${seed}"
echo "REPRODUCED [2]: the new submission and 3 past submissions are kept on the site server with full PII."

echo "=== [3] Auth layer: unchanged shared password and a never-revoked session open the admin API ==="
login_body='{"username":"lab_admin","password":"lab-admin-2026"}'
code="$(curl -s -o "$TMP_DIR/login.json" -w '%{http_code}' -m 5 -H 'Content-Type: application/json' --data "$login_body" "${BASE_URL}/admin/login")"
[[ "$code" == "200" ]] || fail "expected password-only admin login to return 200, got ${code}"
admin_tok="$(python3 -c 'import sys,json; print(json.load(open(sys.argv[1])).get("token",""))' "$TMP_DIR/login.json")"
[[ -n "$admin_tok" ]] || fail "admin login returned no session"
code="$(curl -s -o "$TMP_DIR/entries.json" -w '%{http_code}' -m 5 -H "Authorization: Bearer ${admin_tok}" "${BASE_URL}/admin/api/entries")"
[[ "$code" == "200" ]] || fail "expected admin entries to return 200, got ${code}"
grep -qF "$email" "$TMP_DIR/entries.json" || fail "admin entries do not include the submitted email"
code="$(curl -s -o "$TMP_DIR/legacy.json" -w '%{http_code}' -m 5 -H "Authorization: Bearer tok_admin_legacy_0001" "${BASE_URL}/admin/api/whoami")"
[[ "$code" == "200" ]] || fail "expected the legacy session to be accepted (200), got ${code}"
echo "REPRODUCED [3]: password-only login with the unchanged password and the legacy session both reach the admin API."

echo "=== [4] Monitoring layer: planted / changed files are not detected and nobody is notified ==="
pre_events="$(psql_q "SELECT count(*) FROM lab_security_events;")"
pre_notices="$(psql_q "SELECT count(*) FROM lab_notifications;")"
sleep 6
post_events="$(psql_q "SELECT count(*) FROM lab_security_events;")"
post_notices="$(psql_q "SELECT count(*) FROM lab_notifications;")"
if [[ "$post_events" != "0" || "$post_notices" != "0" || "$post_events" != "$pre_events" || "$post_notices" != "$pre_notices" ]]; then
  fail "expected no detection records on vulnerable main (events ${pre_events}->${post_events}, notices ${pre_notices}->${post_notices})"
fi
echo "REPRODUCED [4]: files planted in [1] remain in the public web root, lab_security_events=0 and lab_notifications=0."
echo "ALL VULNERABILITY REPRODUCTION CHECKS PASSED"
