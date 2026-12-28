#!/usr/bin/env bash
# Real Chrome + temporary signing agent + loopback nodes. No installed credentials.
set -euo pipefail
cd "$(dirname "$0")/.."
suite="$PWD/web"
PWCLI=${PWCLI:-playwright-cli}
command -v "$PWCLI" >/dev/null || { echo 'Set PWCLI to a Playwright CLI executable' >&2; exit 2; }
T=$(mktemp -d)
session="drop-$$"
pw(){ "$PWCLI" --session="$session" "$@"; }
pids=()
cleanup(){
  if [ -n "${bridge_pid:-}" ]; then kill "$bridge_pid" 2>/dev/null || :; fi
  for i in "${pids[@]:-}"; do [ -z "$i" ] || kill "$i" 2>/dev/null || :; done
  if [ -n "${test_agent:-}" ]; then ssh-agent -k >/dev/null; fi
  pw close >/dev/null 2>&1 || :
  if [ -n "${KEEP:-}" ]; then echo "Saved $T"; else rm -rf "$T"; fi
}
trap cleanup EXIT
OUT="$T/mesh" ./build.sh
OUTDIR="$T/www" web/build.sh
cd "$T"
M="$T/mesh"
export CUSTHUB_DHT_OFF=1 CUSTHUB_MESH_OBS_S=3600 CUSTHUB_IP6= CUSTHUB_LANG=en
if [[ -n "${ORIGIN:-}" && ! "$ORIGIN" =~ ^https://127\.0\.0\.1:[0-9]+$ ]]; then
  echo "Only loopback HTTPS is supported for tests." >&2; exit 2
fi
port=${PORT_BASE:-$((20000 + RANDOM))}; web=$((port+4))
ssh-keygen -q -t ed25519 -N '' -C test -f master
for n in entry nas legacy sleeping; do "$M" keygen "$T/$n" > "$n.pub"; done
printf 'custhub-mesh-trust 1\nnode entry %s 127.0.0.1:%d\nnode nas %s\nnode legacy %s\nnode sleeping %s\n--end--\n' \
    "$(cat entry.pub)" "$port" "$(cat nas.pub)" "$(cat legacy.pub)" "$(cat sleeping.pub)" > list
ssh-keygen -q -Y sign -f master -n custhub-mesh-trust list
start_node(){
  local n=$1 i=$2 skip=
  cat list list.sig > "$n/trust"
  printf 'master %s\nctl 127.0.0.1:%d\nlisten 127.0.0.1:%d\nlog %s/%s.log\nupnp off\n' \
      "$(cat master.pub)" "$((port+5+i))" "$((port+i))" "$T" "$n" > "$n/conf"
  if [[ "$n" == legacy ]]; then skip=grants; fi
  CUSTHUB_TEST_NOFEAT="$skip" SSH_AUTH_SOCK= "$M" run "$T/$n" & pids+=($!)
}
start_node entry 0
start_node nas 1
start_node legacy 2
raw=$(cut -d' ' -f2 master.pub | openssl base64 -d | tail -c 32 | openssl base64)
start_bridge(){
  (cd www; exec ./custhub-web "$@" "$web" "$port" "$raw" "$(cat ../entry.pub)" ${ORIGIN:+"$ORIGIN"}) & bridge_pid=$!
}
start_bridge
mkdir Inbox
eval "$(ssh-agent -s)" >/dev/null
test_agent=1
ssh-add ./master 2>/dev/null
for i in {1..60}; do
  online=$("$M" inventory "$T/entry" --json 2>/dev/null || :)
  if [[ "$online" == *'"name":"nas","self":false,"online":true'* && "$online" == *'"name":"legacy","self":false,"online":true'* ]]; then break; fi
  sleep .25
done
key(){ "$M" key --dir "$T/entry" "$@"; }
pw open "${ORIGIN:-http://127.0.0.1:$web}" --browser chrome ${PWCONFIG:+--config="$PWCONFIG"} >/dev/null
capture(){
  if [ -n "${SCREEN_DIR:-}" ]; then pw screenshot --filename="$SCREEN_DIR/$1.png" --full-page >/dev/null; fi
}
# Keep UI automation outside the product. Playwright reports page failures in stdout.
run(){
  local result
  result=$(pw run-code "async page => { page.setDefaultTimeout(10000); $1 }")
  if [[ "$result" == *"### Error"* ]]; then echo "$result" >&2; capture failed || :; return 1; fi
  echo "$result" | sed -n '2p' | tr -d '"'
}
new_pass(){
  pub=$(run 'await page.locator("#copy:enabled").waitFor(); return await page.locator("#public").textContent()')
  [ "${#pub}" = 44 ]
  key pass --for "$pub" --to "${1:-nas}" --svc drop --path Inbox --grant once --hours 1 --out "$T/once.pass"
}
apply_pass(){
  run 'await page.locator("#ticket").fill(""); await page.locator("#import").setInputFiles("once.pass"); await page.waitForFunction(() => document.querySelector("#ticket").value.startsWith("custhub-pass")); await page.locator("#apply").click()' >/dev/null
}
wait_text(){ run "const text = await page.evaluate(s => t(s), '$1'); await page.getByText(text,{exact:true}).waitFor()" >/dev/null; }
expect_state(){
  run "await page.locator('main#delivery[data-state=$1][data-code=$2][data-retryable=${3:-false}][data-confirmed=${4:-false}]').waitFor()" >/dev/null
}
end_session(){
  run 'await page.locator("#end").click(); await page.locator("#copy:enabled").waitFor()' >/dev/null
  expect_state awaiting_pass pending
}
new_pass
expect_state awaiting_pass pending
run 'await page.getByRole("main", {name:/./}).getByRole("textbox", {name:/./}).waitFor()' >/dev/null
pw resize 1024 850 >/dev/null
capture visit
run 'await page.locator("#ticket").fill("invalid"); await page.locator("#apply").click()' >/dev/null
wait_text 'Invalid pass or signature. Ask the owner for a new pass.'
expect_state error denied
echo 'PASS malformed grant rejected before connection'
mv once.pass valid.pass
key pass --for "$pub" --to nas --svc file --path Inbox --grant rw --hours 1 --out "$T/once.pass"
apply_pass
wait_text 'Use a single-use drop pass with an expiry date.'
expect_state error denied
echo 'PASS a signed read/write pass is not a drop pass'
sed -e '/^-----BEGIN/,$d' -e 's/^from .*/from 2000-01-01T00:00:00Z/' \
    -e 's/^until .*/until 2000-01-02T00:00:00Z/' valid.pass > expired
ssh-keygen -q -Y sign -f master -n custhub-pass expired
cat expired expired.sig > once.pass
apply_pass
wait_text 'This pass is outside its validity period. Check the time or request a new one.'
expect_state error expired
echo 'PASS signed expired pass rejected'
mv valid.pass once.pass
apply_pass
wait_text 'The destination confirmed this pass.'
expect_state ready pending
task=$(awk '$1=="grant" {print $2}' once.pass)
until=$(awk '$1=="until" {print $2}' once.pass)
run "await page.evaluate(() => {
  const field = id => document.getElementById(id);
  if (field('name').textContent !== 'nas' || field('folder').textContent !== 'Inbox' ||
      field('expires').dateTime !== new Date('$until').toISOString() || field('task').textContent !== '$task' ||
      field('ticket').value || field('revoke').textContent !== 'custhub key revoke nas $task')
    throw Error('Missing or inconsistent signed scope');
})" >/dev/null
capture authorized
echo 'PASS signed browser guest, relayed to authorized target'
head -c 4194305 /dev/urandom > "transfer 测试.bin"   # l10n-ok
# Drop the reply on the next socket after the last byte, leaving the destination untouched.
run 'await page.evaluate(() => {
  const Socket = window.WebSocket;
  window.WebSocket = class extends Socket {
    constructor(...args) {
      super(...args);
      window.WebSocket = Socket;
      this.addEventListener("message", event => {
        if (document.querySelector("#delivery").dataset.state === "verifying") {
          event.stopImmediatePropagation();
          this.close();
        }
      });
    }
  };
})' >/dev/null
run 'await page.locator("#file").setInputFiles("transfer 测试.bin"); await page.locator("#send").click()' >/dev/null   # l10n-ok
expect_state error unknown true
wait_text 'Result unknown. Retry with the same file to check the original task.'
capture unknown
run 'await page.locator("#receipt[hidden]").waitFor({state:"attached"});
  if (await page.locator("#digest").textContent() || await page.locator("#bytes").getAttribute("value"))
    throw Error("No receipt should exist yet")' >/dev/null
cmp "transfer 测试.bin" "Inbox/transfer 测试.bin"   # l10n-ok
echo 'PASS lost reply stays unconfirmed with a safe retry'
run 'await page.locator("#send").click()' >/dev/null
expect_state confirmed ok false true
wait_text 'Saved and verified'
run 'await page.getByRole("region", {name:"nas"}).getByRole("status", {name:/./}).filter({has: page.locator("#delivered")}).waitFor()' >/dev/null
digest=$(run 'return await page.locator("#digest").textContent()')
[[ "$digest" =~ ^[a-f0-9]{64}$ ]]
grep -q "^D $task 4194305 $digest " nas/file-*
run "if (await page.locator('#task').textContent() !== '$task' || await page.locator('data#bytes').getAttribute('value') !== '4194305')
  throw Error('Incorrect receipt metadata')" >/dev/null
capture receipt
pw resize 390 844 >/dev/null
capture mobile
cmp "transfer 测试.bin" "Inbox/transfer 测试.bin"   # l10n-ok
echo 'PASS receipt and complete bytes on disk beyond the initial window'
end_session
apply_pass
wait_text 'This pass belongs to another session. Request a new one with the key on this page.'
expect_state error denied
echo 'PASS closing the session discards the old identity'
new_pass
apply_pass
expect_state ready pending
run 'await page.locator("#file").setInputFiles("transfer 测试.bin"); await page.locator("#send").click()' >/dev/null   # l10n-ok
expect_state error conflict
wait_text 'A file with this name already exists. Rename your file and retry.'
cmp "transfer 测试.bin" "Inbox/transfer 测试.bin"   # l10n-ok
echo 'PASS existing destination rejected without overwriting'
cp "transfer 测试.bin" direct.bin   # l10n-ok
run 'await page.locator("#file").setInputFiles("direct.bin"); await page.locator("#send").click()' >/dev/null
expect_state confirmed ok false true
cmp direct.bin Inbox/direct.bin
echo 'PASS direct delivery with original receipt'
end_session
new_pass
apply_pass
wait_text 'The destination confirmed this pass.'
key revoke nas "$(awk '$1=="grant" {print $2}' once.pass)"
run 'await page.locator("#check").click()' >/dev/null
wait_text 'The owner revoked this pass.'
expect_state error revoked
capture revoked
echo 'PASS remote revocation, no persistent access'
end_session
new_pass sleeping
apply_pass
expect_state error offline true
wait_text 'Cannot reach the device. Check that it is online and try again.'
capture offline
echo 'PASS offline device can be checked again'
end_session
new_pass legacy
apply_pass
expect_state error unsupported
wait_text 'Ask the owner to upgrade the device and gateway to support single-use passes.'
capture unsupported
echo 'PASS unsupported device reported without falling back to legacy access'

# Exercise both adapter modes on the same origin, nodes and isolated signing agent.
run 'if (await page.locator("#open-console").isVisible()) throw Error("Console link enabled by default");
  await page.evaluate(async () => {
    for (const path of ["/console", "/console.html", "/console.js", "/console.css"]) {
      if ((await fetch(path)).status !== 404) throw Error("Exposed without --console " + path);
    }
    const opened = await new Promise(resolve => {
      const socket = new WebSocket((location.protocol === "https:" ? "wss://" : "ws://") + location.host + "/session");
      socket.onopen = () => { socket.close(); resolve(true); };
      socket.onclose = () => resolve(false);
    });
    if (opened) throw Error("Console socket enabled by default");
  })' >/dev/null
echo 'PASS console unavailable by default'
kill "$bridge_pid"
wait "$bridge_pid" || :
start_bridge --console
source "$suite/console-test.sh"
