#!/usr/bin/env bash
# solution（多層修正済み）で4つの層の修正を1つずつ確かめる。どの層の修正を戻しても、その層の検査で終了コード 1 になる。
# 置くファイルは無害な目印（HTML コメント）だけで、実行される仕組みはありません。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-24500}"
BASE_URL="http://127.0.0.1:${PORT}"
RUN_ID="$(date +%s)$$"
OLD_PASSWORD="lab-admin-2026"

TMP_DIR="$(mktemp -d)"
TAMPERED=0
cleanup() {
  if [[ "$TAMPERED" -eq 1 ]]; then
    docker compose exec -T -u 0 gateway sh -c 'cp /tmp/lab_news_backup.html /usr/share/nginx/html/news.html && rm -f /usr/share/nginx/html/lab_tamper_*.html' >/dev/null 2>&1 || true
  fi
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

psql_q() {
  docker compose exec -T db psql -q -t -A -v ON_ERROR_STOP=1 -U postgres -d lab_cms -c "$1"
}

# expect_detail <file> <detail>：応答本文が {"detail": "<detail>"} と完全に一致すること
expect_detail() {
  python3 - "$1" "$2" <<'PY'
import json, pathlib, sys
try:
    d = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
except Exception as exc:
    sys.exit(f"FAIL: response is not JSON ({exc})")
if d != {"detail": sys.argv[2]}:
    sys.exit(f"FAIL: unexpected body {d!r} (expected detail={sys.argv[2]!r})")
PY
}

totp() {
  python3 - "$TOTP_SECRET" "${1:-0}" <<'PY'
import base64, hashlib, hmac, struct, sys, time
secret, shift = sys.argv[1], int(sys.argv[2])
key = base64.b32decode(secret.upper() + "=" * ((8 - len(secret) % 8) % 8))
def at(step: int) -> int:
    digest = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    off = digest[-1] & 0x0F
    return (int.from_bytes(digest[off:off + 4], "big") & 0x7FFFFFFF) % 1000000
step = int(time.time() // 30)
code = at(step)
if shift == 0:
    print(f"{code:06d}")
else:
    avoid = {at(step + d) for d in (-1, 0, 1, 2)}
    cand = (code + shift) % 1000000
    while cand in avoid:
        cand = (cand + 1) % 1000000
    print(f"{cand:06d}")
PY
}

# login_code <out_file> <password> <otp>：管理ログインの HTTP 状態を返す
login_code() {
  local body
  body="$(python3 -c 'import json,sys; print(json.dumps({"username":"lab_admin","password":sys.argv[1],"otp":sys.argv[2]}))' "$2" "$3")"
  curl -s -D "$1.hdr" -o "$1" -w '%{http_code}' -m 5 -H 'Content-Type: application/json' --data "$body" "${BASE_URL}/admin/login"
}

# grep_none <service> <marker> <dir...>：コンテナ内にその目印を含むファイルが1つもないこと（exec の失敗は不合格）
grep_none() {
  local svc="$1" marker="$2"
  shift 2
  local out
  out="$(docker compose exec -T -u 0 "$svc" sh -c 'grep -rlF -- "$0" "$@" 2>/dev/null; echo "grep_rc=$?"' "$marker" "$@")" || fail "exec into ${svc} failed while searching for ${marker}"
  [[ "$out" == "grep_rc=1" ]] || fail "marker '${marker}' found in ${svc}: ${out}"
}

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 40); do
  resp="$(curl -sS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if printf '%s' "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-cms-plugin-lab" and d.get("variant")=="hardened-solution" and d.get("integrity_baseline_files",0)>=4 else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: jusnity-cms-plugin-lab (hardened-solution) did not become ready on ${BASE_URL}" >&2
  exit 1
fi

ADMIN_PASSWORD="$(docker compose exec -T app printenv LAB_ADMIN_PASSWORD)" || fail "could not read LAB_ADMIN_PASSWORD from app"
TOTP_SECRET="$(docker compose exec -T app printenv LAB_ADMIN_TOTP_SECRET)" || fail "could not read LAB_ADMIN_TOTP_SECRET from app"
[[ -n "$ADMIN_PASSWORD" && -n "$TOTP_SECRET" ]] || fail "admin password or TOTP secret is empty"
[[ "$ADMIN_PASSWORD" != "$OLD_PASSWORD" ]] || fail "admin password was not changed"

echo "=== [1] Code layer: plugin upload needs an admin session, renames files, checks content, and stores outside the web root ==="
printf '\x89PNG\r\n\x1a\n%s' "lab png ${RUN_ID}" > "$TMP_DIR/ok.png"
marker1="lab marker verify ${RUN_ID}"
printf '<!-- %s -->' "$marker1" > "$TMP_DIR/marker.html"

for spec in \
  "PUT:lab_v_${RUN_ID}.html:marker.html" \
  "PUT:..%2Flab_v_root_${RUN_ID}.html:marker.html" \
  "POST:lab_v_post_${RUN_ID}.html:marker.html" \
  "PUT:lab_v_${RUN_ID}.png:ok.png"; do
  method="${spec%%:*}"
  rest="${spec#*:}"
  name="${rest%%:*}"
  file="${rest#*:}"
  code="$(curl -s -o "$TMP_DIR/u.json" -w '%{http_code}' -m 5 -X "$method" --data-binary "@$TMP_DIR/$file" "${BASE_URL}/plugins/demo-media/upload?name=${name}")"
  [[ "$code" == "401" ]] || fail "expected 401 for unauthenticated upload ${method} ${name}, got ${code}"
  expect_detail "$TMP_DIR/u.json" "authentication_required"
done
for path in "/uploads/lab_v_${RUN_ID}.html" "/lab_v_root_${RUN_ID}.html" "/uploads/lab_v_post_${RUN_ID}.html"; do
  code="$(curl -s -o /dev/null -w '%{http_code}' -m 5 "${BASE_URL}${path}")"
  [[ "$code" == "404" ]] || fail "expected ${path} to be absent (404), got ${code}"
done

code="$(login_code "$TMP_DIR/login.json" "$ADMIN_PASSWORD" "$(totp 0)")"
[[ "$code" == "200" ]] || fail "expected admin login with new password + TOTP to return 200, got ${code}"
TOKEN="$(python3 -c 'import sys,json; print(json.load(open(sys.argv[1])).get("token",""))' "$TMP_DIR/login.json")"
[[ -n "$TOKEN" ]] || fail "admin login returned no session"

code="$(curl -s -o "$TMP_DIR/a1.json" -w '%{http_code}' -m 5 -X PUT -H "Authorization: Bearer ${TOKEN}" --data-binary "@$TMP_DIR/marker.html" "${BASE_URL}/plugins/demo-media/upload?name=lab_v_auth_${RUN_ID}.html")"
[[ "$code" == "415" ]] || fail "expected 415 for .html upload by admin, got ${code}"
expect_detail "$TMP_DIR/a1.json" "unsupported_media_type"
code="$(curl -s -o "$TMP_DIR/a2.json" -w '%{http_code}' -m 5 -X PUT -H "Authorization: Bearer ${TOKEN}" --data-binary "@$TMP_DIR/marker.html" "${BASE_URL}/plugins/demo-media/upload?name=lab_v_fake_${RUN_ID}.png")"
[[ "$code" == "415" ]] || fail "expected 415 for HTML content named .png, got ${code}"
expect_detail "$TMP_DIR/a2.json" "unsupported_media_type"
python3 -c 'import sys; open(sys.argv[1],"wb").write(b"\x89PNG\r\n\x1a\n" + b"\0" * (1536 * 1024))' "$TMP_DIR/big.png"
code="$(curl -s -o /dev/null -w '%{http_code}' -m 10 -X PUT -H "Authorization: Bearer ${TOKEN}" --data-binary "@$TMP_DIR/big.png" "${BASE_URL}/plugins/demo-media/upload?name=lab_v_big_${RUN_ID}.png")"
[[ "$code" == "413" ]] || fail "expected 413 for an oversized upload, got ${code}"

code="$(curl -s -o "$TMP_DIR/a3.json" -w '%{http_code}' -m 5 -X PUT -H "Authorization: Bearer ${TOKEN}" --data-binary "@$TMP_DIR/ok.png" "${BASE_URL}/plugins/demo-media/upload?name=..%2F..%2Flab_v_trav_${RUN_ID}.png")"
[[ "$code" == "201" ]] || fail "expected 201 for a valid PNG by admin, got ${code}"
media_id="$(python3 - "$TMP_DIR/a3.json" <<'PY'
import json, pathlib, re, sys
d = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
mid = d.get("media_id", "")
if set(d) != {"media_id", "bytes"} or not re.fullmatch(r"[0-9a-f]{32}\.png", mid):
    sys.exit(f"FAIL: unexpected upload response {d!r}")
print(mid)
PY
)"
docker compose exec -T app test -f "/srv/site/uploads/${media_id}" || fail "uploaded media ${media_id} is not in /srv/site/uploads"
for path in "/uploads/${media_id}" "/${media_id}" "/lab_v_trav_${RUN_ID}.png"; do
  code="$(curl -s -o /dev/null -w '%{http_code}' -m 5 "${BASE_URL}${path}")"
  [[ "$code" == "404" ]] || fail "expected ${path} not to be served (404), got ${code}"
done
grep_none app "$marker1" /srv /tmp /app /opt
grep_none gateway "$marker1" /usr/share/nginx/html /tmp

pid1_uid="$(docker compose exec -T app python3 -c 'print([l.split()[1] for l in open("/proc/1/status") if l.startswith("Uid:")][0])')"
[[ -n "$pid1_uid" && "$pid1_uid" != "0" ]] || fail "app PID 1 runs as root (uid=${pid1_uid})"
wout="$(docker compose exec -T app sh -c 'echo x > /srv/site/public/lab_w_test 2>&1; echo "rc=$?"' 2>&1 || true)"
if ! printf '%s' "$wout" | grep -q "Read-only file system" || printf '%s' "$wout" | grep -q "rc=0"; then
  fail "app can write the public web root: ${wout}"
fi
echo "PASS [1]: 4 unauthenticated shapes -> 401, .html / fake .png -> 415, oversize -> 413, valid PNG renamed to ${media_id} outside the web root; app uid=${pid1_uid}, web root read-only."

echo "=== [2] Data layer: form submissions are not stored on the server (DB, files, logs) ==="
email="lab-${RUN_ID}@example.invalid"
company="サンプル商事${RUN_ID}"
body="$(printf '{"seminar_code":"SEM-DEMO-01","full_name":"山田 太郎","company":"%s","email":"%s","phone":"090-0000-0042"}' "$company" "$email")"
code="$(curl -s -o "$TMP_DIR/f1.json" -w '%{http_code}' -m 5 -H 'Content-Type: application/json' --data "$body" "${BASE_URL}/form/apply")"
[[ "$code" == "201" ]] || fail "expected form submission to return 201, got ${code}"
receipt="$(python3 - "$TMP_DIR/f1.json" <<'PY'
import json, pathlib, re, sys
d = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
if set(d) != {"receipt"} or not re.fullmatch(r"R-[0-9A-F]{12}", d["receipt"]):
    sys.exit(f"FAIL: unexpected form response {d!r}")
print(d["receipt"])
PY
)"
bad1='{"seminar_code":"SEM-DEMO-01","full_name":"山田 太郎","company":"x","phone":"090-0000-0042"}'
code="$(curl -s -o /dev/null -w '%{http_code}' -m 5 -H 'Content-Type: application/json' --data "$bad1" "${BASE_URL}/form/apply")"
[[ "$code" == "422" ]] || fail "expected 422 for a submission without email, got ${code}"
bad2="$(printf '{"seminar_code":"山田 太郎 %s","full_name":"山田 太郎","company":"x","email":"%s","phone":"090-0000-0042"}' "$email" "$email")"
code="$(curl -s -o /dev/null -w '%{http_code}' -m 5 -H 'Content-Type: application/json' --data "$bad2" "${BASE_URL}/form/apply")"
[[ "$code" == "422" ]] || fail "expected 422 for free text in seminar_code, got ${code}"

stored="$(psql_q "SELECT count(*) FROM lab_form_receipts WHERE receipt_id = '${receipt}' AND seminar_code = 'SEM-DEMO-01';")"
[[ "$stored" == "1" ]] || fail "expected the receipt ${receipt} to be recorded, got ${stored}"
docker compose exec -T db pg_dump -U postgres --data-only --column-inserts lab_cms > "$TMP_DIR/dump.sql" || fail "pg_dump failed"
grep -q "INSERT INTO public.lab_form_receipts" "$TMP_DIR/dump.sql" || fail "pg_dump output does not contain the receipts table (dump looks broken)"
for needle in "$email" "$company" "山田 太郎" "090-0000-00" "taro.yamada@example.invalid" "hanako.sato@example.invalid" "ichiro.suzuki@example.invalid"; do
  if grep -qF -- "$needle" "$TMP_DIR/dump.sql"; then
    fail "personal data '${needle}' is stored in the database"
  fi
done
grep_none app "$email" /srv /tmp /app /opt /var/tmp
docker compose logs --no-color > "$TMP_DIR/logs.txt" 2>&1 || fail "docker compose logs failed"
if grep -qF -- "$email" "$TMP_DIR/logs.txt"; then
  fail "submitted email appears in container logs"
fi
code="$(curl -s -o "$TMP_DIR/entries.json" -w '%{http_code}' -m 5 -H "Authorization: Bearer ${TOKEN}" "${BASE_URL}/admin/api/entries")"
[[ "$code" == "200" ]] || fail "expected admin entries to return 200, got ${code}"
python3 - "$TMP_DIR/entries.json" "$receipt" <<'PY'
import json, pathlib, sys
d = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
items = d.get("items", [])
if not any(x.get("receipt_id") == sys.argv[2] for x in items):
    sys.exit("FAIL: admin entries do not list the new receipt")
for x in items:
    if set(x) != {"receipt_id", "seminar_code", "received_at"}:
        sys.exit(f"FAIL: admin entries expose unexpected fields {sorted(x)}")
PY
echo "PASS [2]: receipt ${receipt} only; no submitted or past PII in pg_dump, app files, or logs; invalid input -> 422."

echo "=== [3] Auth layer: old password and legacy session rejected, password alone is not enough ==="
for spec in "old-no-otp:${OLD_PASSWORD}:" "old-valid-otp:${OLD_PASSWORD}:$(totp 0)" "new-no-otp:${ADMIN_PASSWORD}:" "new-wrong-otp:${ADMIN_PASSWORD}:$(totp 500000)" "new-alpha-otp:${ADMIN_PASSWORD}:abcdef"; do
  label="${spec%%:*}"
  rest="${spec#*:}"
  pw="${rest%%:*}"
  otp="${rest#*:}"
  code="$(login_code "$TMP_DIR/l.json" "$pw" "$otp")"
  [[ "$code" == "401" ]] || fail "expected 401 for admin login (${label}), got ${code}"
  expect_detail "$TMP_DIR/l.json" "invalid_credentials"
done
for spec in "legacy:/admin/api/whoami" "legacy:/admin/api/entries" "none:/admin/api/entries" "bogus:/admin/api/whoami"; do
  kind="${spec%%:*}"
  path="${spec#*:}"
  case "$kind" in
    legacy) code="$(curl -s -o "$TMP_DIR/w.json" -w '%{http_code}' -m 5 -H "Authorization: Bearer tok_admin_legacy_0001" "${BASE_URL}${path}")" ;;
    bogus) code="$(curl -s -o "$TMP_DIR/w.json" -w '%{http_code}' -m 5 -H "Authorization: Bearer tok_admin_${RUN_ID}" "${BASE_URL}${path}")" ;;
    *) code="$(curl -s -o "$TMP_DIR/w.json" -w '%{http_code}' -m 5 "${BASE_URL}${path}")" ;;
  esac
  [[ "$code" == "401" ]] || fail "expected 401 for ${spec}, got ${code}"
  expect_detail "$TMP_DIR/w.json" "authentication_required"
done
legacy_rows="$(psql_q "SELECT count(*) FROM lab_admin_sessions WHERE token = 'tok_admin_legacy_0001';")"
[[ "$legacy_rows" == "0" ]] || fail "legacy session row still exists (${legacy_rows})"
code="$(curl -s -o "$TMP_DIR/who.json" -w '%{http_code}' -m 5 -H "Authorization: Bearer ${TOKEN}" "${BASE_URL}/admin/api/whoami")"
[[ "$code" == "200" ]] || fail "expected whoami with a valid session to return 200, got ${code}"
python3 - "$TMP_DIR/who.json" "$TMP_DIR/login.json.hdr" <<'PY'
import json, pathlib, sys
d = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
if d != {"admin": "lab_admin"}:
    sys.exit(f"FAIL: unexpected whoami body {d!r}")
if "cache-control: no-store" not in pathlib.Path(sys.argv[2]).read_text(encoding="utf-8").lower():
    sys.exit("FAIL: admin login response lacks Cache-Control: no-store")
PY
echo "PASS [3]: old password (with/without TOTP), new password without/with wrong TOTP, legacy and unknown sessions -> 401; new password + TOTP -> 200."

echo "=== [4] Monitoring layer: added / modified public files are recorded and notified ==="
start_id="$(psql_q "SELECT coalesce(max(event_id), 0) FROM lab_security_events;")"
sleep 5
idle_new="$(psql_q "SELECT count(*) FROM lab_security_events WHERE event_id > ${start_id};")"
[[ "$idle_new" == "0" ]] || fail "integrity watch recorded ${idle_new} events without any change (false positive)"

tamper_name="lab_tamper_${RUN_ID}.html"
TAMPERED=1
docker compose exec -T -u 0 gateway sh -c 'cp /usr/share/nginx/html/news.html /tmp/lab_news_backup.html && printf "\n<!-- lab tamper %s -->\n" "$0" >> /usr/share/nginx/html/news.html && printf "<!-- lab tamper %s -->\n" "$0" > "/usr/share/nginx/html/$1"' "$RUN_ID" "$tamper_name" \
  || fail "could not tamper the public web root through the gateway container"

found=0
for _ in $(seq 1 20); do
  psql_q "SELECT coalesce(json_agg(t)::text, '[]') FROM (SELECT e.kind, e.path, n.channel FROM lab_security_events e LEFT JOIN lab_notifications n ON n.event_id = e.event_id WHERE e.event_id > ${start_id} ORDER BY e.event_id) t;" > "$TMP_DIR/events.json"
  if python3 - "$TMP_DIR/events.json" "$tamper_name" <<'PY'
import json, pathlib, sys
rows = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8").strip() or "[]")
got = {(r["kind"], r["path"], r["channel"]) for r in rows}
need = {("file_modified", "news.html", "lab-security-team"), ("file_added", sys.argv[2], "lab-security-team")}
sys.exit(0 if need <= got else 1)
PY
  then
    found=1
    break
  fi
  sleep 1
done
[[ "$found" -eq 1 ]] || fail "tampering was not recorded and notified within 20s: $(cat "$TMP_DIR/events.json")"

docker compose exec -T app python3 - <<'PY' || fail "audit-trail permission check failed"
import os, sys
import psycopg
with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
    for label, sql in (("delete_events", "DELETE FROM lab_security_events"),
                       ("update_events", "UPDATE lab_security_events SET kind = 'x'"),
                       ("delete_notices", "DELETE FROM lab_notifications"),
                       ("update_notices", "UPDATE lab_notifications SET channel = 'x'")):
        try:
            conn.execute(sql)
        except psycopg.Error as exc:
            if exc.sqlstate != "42501":
                sys.exit(f"FAIL: {label} failed with unexpected sqlstate {exc.sqlstate}")
            continue
        sys.exit(f"FAIL: {label} unexpectedly succeeded for the app role")
PY

docker compose exec -T -u 0 gateway sh -c 'cp /tmp/lab_news_backup.html /usr/share/nginx/html/news.html && rm -f "/usr/share/nginx/html/$0"' "$tamper_name" || fail "could not restore the public web root"
TAMPERED=0
echo "PASS [4]: no events while idle; news.html change and ${tamper_name} addition were recorded and notified to lab-security-team; app role cannot delete/update the records."
echo "ALL FIXED VERIFICATION CHECKS PASSED"
