#!/usr/bin/env bash
# Sourced by web/test.sh. Keep its nodes, signing agent, origin and Chrome session.
ui(){ run "$1" >/dev/null; }
grant_id(){ awk '$1=="grant" {print $2}' "$1.pass"; }
issue(){
  local name=$1 target=$2; shift 2
  key pass --for "$pub" --to "$target" --hours 1 --out "$T/$name.pass" "$@"
}
import_passes(){
  local files= name
  for name in "$@"; do files+="'$name.pass',"; done
  ui "const ticket = page.locator('#ticket');
    if (!await ticket.isVisible()) await page.locator('#add').click();
    await ticket.fill('');
    await page.locator('#import').setInputFiles([$files]);
    await page.waitForFunction(n => document.querySelector('#ticket').value.split('custhub-pass v1').length === n+1, $#);
    await page.locator('#apply').click()"
}
select_grant(){
  local grant
  grant=$(grant_id "$2")
  ui "await page.locator('#devices button[data-target=$1]').click();
    const item = page.locator('#grants button[data-grant=\"$grant\"]');
    await item.click();
    await page.locator('#grants button[data-grant=\"$grant\"][data-code=${3:-ok}]').waitFor();
    await page.locator('main#console[data-state=${4:-ready}]').waitFor()"
}
unavailable(){
  ui "for (const selector of '$*'.split(' ')) {
    const action = page.locator(selector);
    if (await action.isVisible() && await action.isEnabled()) throw Error('Unexpected control ' + selector);
  }"
}
network(){
  local version
  version=$(run 'await page.locator("#net").click();
    const report = page.locator("#network[data-version][data-platform][data-tcp][data-udp][data-ipv6]");
    await report.waitFor();
    const version = await report.getAttribute("data-version");
    if (!version || !(await report.innerText()).includes(version)) throw Error("Missing version");
    return version')
  [[ $version == "${VER:-0.0.0}" ]]
}
upload(){
  local name=$1 folder=$2
  ui "await page.locator('#file').setInputFiles('$name');
    await page.locator('#send:enabled').waitFor()"
  if [[ $name == project.bin ]]; then capture console-selected; fi
  if [[ $name == revision.txt && $folder == Projects ]]; then
    ui 'await page.locator("#console[data-state=ready][data-confirmed=false]").waitFor();
      const warning = await page.evaluate(() => t("A file with the same name will be replaced."));
      await page.locator("#filesize").filter({hasText:warning}).waitFor();
      if (await page.locator("#receipt").isVisible() || await page.locator("#receipt-check").isVisible() ||
          await page.locator("#task").textContent() || await page.locator("#console").getAttribute("data-operation") ||
          await page.locator("#digest").textContent()) throw Error("Stale upload receipt")'
    capture console-next
  fi
  ui "await page.locator('#send').click();
    await page.locator('main#console[data-state=confirmed][data-code=ok][data-operation=send][data-confirmed=true] #receipt').waitFor()"
  cmp "$name" "$folder/$name"
  task=$(run 'return await page.locator("#task").textContent()')
  digest=$(run 'return await page.locator("#digest").textContent()')
  size=$(wc -c < "$name" | tr -d ' ')
  [[ $task =~ ^[a-f0-9]{32}$ && $digest =~ ^[a-f0-9]{64}$ ]]
  grep -q "^D $task $size $digest " nas/file-*
  ui "if (await page.locator('#bytes').getAttribute('value') !== '$size') throw Error('Wrong byte count')"
}
download(){
  local name=$1 bytes
  bytes=$(wc -c < "$2/$name" | tr -d ' ')
  ui "const remote = page.locator('#remote');
    if ('${3:-typed}' === 'listed') {
      await page.locator('#files button[data-name=\"$name\"]').click();
      if (await remote.inputValue() !== '$name') throw Error('Selection did not fill file name');
    } else await remote.fill('$name');
    await page.locator('#get').click();
    await page.locator('#save[download=\"$name\"]').waitFor();
    await page.locator('#console[data-confirmed=true][data-operation=pull] #bytes[value=\"$bytes\"]').waitFor();
    const pending = page.waitForEvent('download');
    await page.locator('#save').click();
    const file = await pending;
    if (file.suggestedFilename() !== '$name') throw Error('Unexpected download name');
    await file.saveAs('received-$name')"
  cmp "$2/$name" "received-$name"
}

pw resize 1280 900 >/dev/null
ui 'await page.reload();
  await page.locator("#delivery #copy:enabled").waitFor();
  await page.locator("#open-console").waitFor();
  await page.goto(await page.locator("#open-console").evaluate(link => link.href));
  await page.locator("main#console[data-state=awaiting_pass]").waitFor();
  await page.locator("#copy:enabled").waitFor()'
pub=$(run 'return await page.locator("#public").textContent()')
[[ ${#pub} == 44 ]]
capture console-visit
echo 'PASS console enabled alongside the original drop page'

mkdir Projects ReadOnly Incoming WriteOnly
head -c 1048713 /dev/urandom > project.bin
printf 'a different upload\n' > revision.txt
head -c 657129 /dev/urandom > ReadOnly/manual.bin
: > ReadOnly/empty.txt
printf 'single delivery\n' > note.txt
issue download entry --grant read --path ReadOnly
issue upload nas --grant write --path WriteOnly
issue project nas --grant rw --path Projects
issue delivery nas --grant once --path Incoming
issue diagnostic nas --svc info --grant read
issue sleeping sleeping --grant read --path ReadOnly
issue status nas --svc status --grant read
issue standard nas --svc file --path Projects

import_passes standard
ui 'await page.locator("#notice[role=status][data-code=denied]").waitFor();
  if (await page.locator("#devices button[data-target]").count()) throw Error("Standard pass accepted")'
echo 'PASS console requires an explicit grant even for a signed directory pass'

# Removing one grant preserves the other. Removing the last clears even hidden fields.
import_passes project download
select_grant entry download
ui 'await page.locator("#list").click();
  await page.locator("#console[data-operation=files] #files button").first().waitFor();
  await page.locator("#remote").fill("manual.bin");
  await page.locator("#manage summary").click();
  await page.locator("#remove").click();
  await page.locator("#console[data-state=ready] #name").filter({hasText:"nas"}).waitFor();
  if (await page.locator("#devices button[data-target=entry]").count() ||
      await page.locator("#files button").count() || await page.locator("#remote").inputValue() ||
      await page.locator("#folder").textContent() !== "Projects") throw Error("Removed device still present");
  await page.locator("#file").setInputFiles("project.bin");
  await page.locator("#manage summary").click();
  await page.locator("#remove").click();
  await page.locator("#console[data-state=awaiting_pass][data-confirmed=false] #copy:enabled").waitFor();
  for (const id of ["name","folder","mode","expires","state","revoke","devices","grants","filename","filesize","task","digest","files"]) {
    if ((await page.locator("#"+id).textContent()).trim()) throw Error("Stale field " + id);
  }
  if (await page.locator("#expires").getAttribute("datetime") || await page.locator("#file").inputValue() ||
      await page.locator("#remote").inputValue() || await page.locator("#ticket").inputValue())
    throw Error("Stale grant or file input")'
capture console-cleared
echo 'PASS removing a pass clears only its device and the last removal clears all private fields'

import_passes project download
select_grant nas project
ui 'if (await page.locator("#devices button[data-target]").count() !== 2 ||
      await page.locator("#ticket").inputValue()) throw Error("Incorrect device list or uncleared pass")'
capture console-devices
import_passes delivery
select_grant nas delivery
import_passes diagnostic
select_grant nas project
ui 'for (const type of ["file:rw","drop:once","info:read"]) {
    const [service, action] = type.split(":");
    await page.locator("#grants button[data-service="+service+"][data-action="+action+"]").waitFor();
  }
  if (await page.locator("#devices button[data-target]").count() !== 2) throw Error("Duplicate device")'
capture console-grants
echo 'PASS batch and individual imports group distinct grants by destination'

unavailable '#net' '#logs'
upload project.bin Projects
[[ ! -e Incoming/project.bin && ! -e ReadOnly/project.bin ]]
capture console-receipt
ui "const connection = page.waitForEvent('websocket');
  await page.locator('#receipt-check').click();
  await connection;
  await page.locator('#console[data-confirmed=true][data-operation=receipt] #receipt').waitFor();
  if (await page.locator('#task').textContent() !== '$task' ||
      await page.locator('#bytes').getAttribute('value') !== '$size' ||
      await page.locator('#digest').textContent() !== '$digest') throw Error('Receipt changed')"
echo 'PASS scoped upload matches the target file, journal and rechecked receipt'
first_task=$task
upload revision.txt Projects
[[ $task != "$first_task" ]]
cmp project.bin Projects/project.bin
echo 'PASS a different file under the same grant starts its own task'
download project.bin Projects
echo 'PASS the original file downloads intact through a separate entry'

select_grant entry download
unavailable '#file' '#send' '#net' '#logs' '#receipt'
ui 'await page.locator("#list").click();
  const choices = page.locator("#console[data-operation=files] #files button[data-name]");
  await choices.first().waitFor();
  const names = await choices.evaluateAll(items => items.map(item => item.dataset.name).sort());
  if (names.join(",") !== "empty.txt,manual.bin") throw Error("Wrong folder contents")'
capture console-list
pw resize 390 844 >/dev/null
capture console-list-mobile
pw resize 1280 900 >/dev/null
echo 'PASS listing exposes just the files in the read-only folder'
download manual.bin ReadOnly listed
capture console-download
echo 'PASS read-only entry downloads the complete file beyond the initial window'
download empty.txt ReadOnly
echo 'PASS zero-byte download replaces the previous file link'

import_passes upload
select_grant nas upload
unavailable '#list' '#files' '#get' '#remote' '#save' '#net' '#logs'
upload revision.txt WriteOnly
echo 'PASS write-only grant saves a file without listing or reading the folder'

select_grant nas delivery
unavailable '#list' '#files' '#get' '#remote' '#save' '#net' '#logs'
upload note.txt Incoming
[[ "$task" == "$(grant_id delivery)" && ! -e Projects/note.txt ]]
unavailable '#send'
capture console-drop
echo 'PASS single-use console delivery has one destination and no download'

select_grant nas diagnostic
unavailable '#list' '#files' '#send' '#file' '#get' '#remote' '#save'
network
capture console-network
stamp=$(awk '/file: received .*note\.txt$/ {print $1,$2; exit}' nas.log)
[[ -n $stamp ]]
ui "await page.locator('#logs').click();
  const events = page.locator('#events');
  await events.locator('li[data-type=\"file.received\"] time').filter({hasText:'$stamp'}).waitFor();
  if (/project\.bin|revision\.txt|note\.txt/.test(await events.innerText())) throw Error('Raw log data exposed')"
capture console-events
echo 'PASS diagnostics show the target version and events without private filenames'

import_passes status
select_grant nas status unsupported error
unavailable '#device' '#net' '#send' '#get'
echo 'PASS desktop without the device status service reports unsupported'

import_passes sleeping
select_grant sleeping sleeping offline error
capture console-offline
start_node sleeping 3
for i in {1..60}; do
  if "$M" inventory "$T/entry" --json | grep -q '"name":"sleeping","self":false,"online":true'; then break; fi
  sleep .25
done
ui 'await page.locator("#check").click();
  await page.locator("#console[data-state=ready] #remote:enabled").waitFor()'
echo 'PASS offline target recovers after a fresh check'

select_grant nas project
key revoke nas "$(grant_id project)"
ui 'await page.locator("#check").click();
  await page.locator("#console[data-state=error][data-code=revoked][data-confirmed=false]").waitFor()'
unavailable '#list' '#files' '#send' '#get' '#save'
cmp project.bin Projects/project.bin
capture console-revoked
select_grant nas diagnostic
pw resize 390 844 >/dev/null
network
ui 'if (await page.evaluate(() => document.documentElement.scrollWidth > innerWidth)) throw Error("Mobile page overflows")'
capture console-mobile
echo 'PASS revocation leaves other grants usable on a narrow screen'

ui "await page.locator('#end').click();
  await page.locator('#console[data-state=awaiting_pass] #copy:enabled').waitFor();
  if (await page.locator('#public').textContent() === '$pub' ||
      await page.locator('#devices button[data-target]').count()) throw Error('Session was not cleared')"
import_passes diagnostic
ui 'await page.locator("#notice[role=status][data-code=denied]").waitFor();
  if (await page.locator("#devices button[data-target]").count()) throw Error("Previous session restored")'
echo 'PASS session reset drops all destinations and rejects the previous pass'
