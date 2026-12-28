'use strict';
let file, expiry, timer, busy = false, finished = false;
function state(phase, code = 'pending') {
  const data = el('delivery').dataset;
  if (data.state === phase && data.code === code) return;
  Object.assign(data, {state:phase, code, confirmed:phase === 'confirmed',
    retryable:code === 'offline' || code === 'unknown'});
}
function note(message, error = false) {
  el('status').className = error ? 'error' : '';
  el('status').textContent = message;
  if (message && (error || finished)) el('status').scrollIntoView({block: 'nearest'});
}
function controls(active) {
  busy = active;
  el('upload').setAttribute('aria-busy', String(active));
  el('file').disabled = el('check').disabled = active || finished;
  el('send').disabled = active || !file || finished;
}
function stop() {
  clearTimeout(timer);
  if (socket) socket.close();
  socket = null;
  controls(false);
}
function fail(rc) {
  const [code, message] = errors[-rc] || errors[6];
  if (!el('upload').hidden && (code === 'revoked' || code === 'expired')) {
    finished = true;
    el('drop').hidden = el('send').hidden = el('check').hidden = el('meter').hidden = true;
  }
  stop();
  state('error', code);
  note(t(message), true);
  el('state').textContent = t(({revoked:'Revoked',expired:'Expired',offline:'Unavailable',denied:'Denied',unsupported:'Update required'})[code] || 'Unconfirmed');
  if (file) el('send').textContent = t('Retry');
}
function deadline(ms, reason) {
  clearTimeout(timer);
  timer = setTimeout(() => fail(reason), ms);
}
function progress() {
  const n = guest.offset(), percent = file.size ? Math.floor(n * 100 / file.size) : 100;
  el('meter').value = percent;
  state(n === file.size ? 'verifying' : 'sending');
  note(n === file.size ? t('Sent. Waiting for verification…') : t('Sending · ') + percent + '%');
  deadline(120000, -13);
}
function connect(upload) {
  controls(true);
  state('checking');
  let sent = false, ready = false;
  const ws = socket = sessionSocket('/mesh');
  el('state').textContent = t('Connecting');
  note(t('Verifying identity and permissions…'));
  deadline(30000, -17);
  ws.onopen = () => {
    if (ws !== socket) return;
    deadline(30000, -8);
    guest.connect();
  };
  const pump = uploadPump(ws, file, progress, fail);
  ws.onmessage = e => {
    if (ws !== socket) return;
    const event = guest.receive(copy(new Uint8Array(e.data)));
    if (event < 0) return fail(event);
    if (event === 1) {
      ready = true;
      el('state').textContent = t('Just seen');
      if (!upload) { stop(); state('ready'); note(t('The destination confirmed this pass.')); return; }
      const rc = guest.put(text(file.name), file.size);
      if (rc < 0) return fail(rc);
      sent = true;
      state('sending');
      deadline(120000, -13);
    }
    if (event === 2) progress();
    if (event === 3) {
      finished = true;
      stop();
      el('drop').hidden = el('send').hidden = el('check').hidden = el('meter').hidden = true;
      el('delivered').textContent = file.name;
      el('state').textContent = t('Pass used');
      el('bytes').value = String(file.size);
      el('bytes').textContent = file.size.toLocaleString() + t(' bytes. The file size and checksum match your copy.');
      el('digest').textContent = str(guest.digest());
      el('receipt').hidden = false;
      state('confirmed', 'ok');
      note('');
      el('receipt').scrollIntoView({block:'nearest'});
    } else if (guest.chunk()) pump();
  };
  ws.onclose = () => { if (ws === socket) fail(sent ? -13 : ready ? -6 : -17); };
}
function select(next) {
  if (busy || finished || !next) return;
  file = next;
  el('filename').textContent = file.name;
  el('filesize').textContent = file.size.toLocaleString() + t(' bytes');
  el('meter').hidden = true;
  el('send').textContent = t('Send file');
  controls(false);
  if (el('delivery').dataset.state !== 'error') note('');
}
bindFileInput(select, note);
el('check').onclick = () => connect(false);
el('send').onclick = async () => {
  controls(true);
  state('hashing');
  el('meter').hidden = false; el('meter').value = 0;
  note(t('Computing file checksum…'));
  try {
    if (await hashFile(file, () => busy && Date.now() < expiry)) connect(true);
  } catch { if (guest) fail(-18); }
};
el('apply').onclick = () => {
  let rc;
  try { rc = guest.authorize(text(el('ticket').value.trim().replaceAll('\r\n', '\n') + '\n'), Date.now()/1000); }
  catch { rc = -1; }
  if (rc) return fail(rc);
  el('ticket').value = '';
  el('access').hidden = true;
  el('upload').hidden = false;
  el('intro').textContent = t('Closing or refreshing this page ends your temporary session.');
  el('name').textContent = el('revoke-target').textContent = str(guest.target());
  el('folder').textContent = str(guest.folder());
  el('task').textContent = str(guest.task());
  expiry = guest.expires() * 1000;
  el('expires').dateTime = new Date(expiry).toISOString();
  el('expires').textContent = new Date(expiry).toLocaleString(document.documentElement.lang);
  const clock = setInterval(() => {
    if (Date.now() >= expiry || finished) { clearInterval(clock); if (!finished) fail(-4); }
  }, 1000);
  connect(false);
};
el('import').onchange = async e => {
  const f = e.target.files[0];
  if (!f) return;
  try {
    if (f.size > guest.capacity()) throw new RangeError();
    el('ticket').value = await f.text();
    state('awaiting_pass');
    note('');
  } catch { fail(-1); }
  e.target.value = '';
};
function clear() {
  stop();
  wipe();
  file = null;
}
init().then(() => state('awaiting_pass')).catch(() => {
  state('error', 'unsupported');
  el('public').textContent = t('Identity unavailable');
  note(t('Check your secure connection and make sure this browser supports WebAssembly.'), true);
});
