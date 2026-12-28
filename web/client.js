// All protocol state, pass verification and hashing stay in the C guest.
'use strict';
const el = id => document.getElementById(id);
const enc = new TextEncoder(), dec = new TextDecoder();
let guest, socket;
const errors = [
  null,
  ['denied', 'Invalid pass or signature. Ask the owner for a new pass.'],
  ['denied', 'This pass belongs to another session. Request a new one with the key on this page.'],
  ['denied', 'Use a single-use drop pass with an expiry date.'],
  ['expired', 'This pass is outside its validity period. Check the time or request a new one.'],
  ['failed', 'Please choose a shorter file name without special characters.'],
  ['failed', 'Transfer failed. No valid receipt was received.'],
  ['revoked', 'The owner revoked this pass.'],
  ['offline', 'Cannot reach the device. Check that it is online and try again.'],
  ['unsupported', 'Ask the owner to upgrade the device and gateway to support single-use passes.'],
  ['conflict', 'This pass is already linked to a different file. Retry with the original file.'],
  ['conflict', 'A file with this name already exists. Rename your file and retry.'],
  ['denied', 'The destination denied this request. Ask the owner to check permissions.'],
  ['unknown', 'Result unknown. Retry with the same file to check the original task.'],
  ['failed', 'The destination could not save this file. Check available space.'],
  ['failed', 'The receipt does not match your file. Ask the owner to check the destination.'],
  ['denied', 'Could not verify the device identity. Check the gateway.'],
  ['offline', 'Cannot reach the gateway. Check that it is running.'],
  ['failed', 'Could not read the file. Choose it again.'],
  ['failed', 'File not found or unreadable. Check its name.'],
  ['failed', 'The reply is too large to display.']
];
function memory(p, n) { return new Uint8Array(guest.memory.buffer, p, n); }
function str(p) {
  const bytes = memory(p);
  return dec.decode(bytes.subarray(0, bytes.indexOf(0)));
}
function copy(bytes) {
  if (bytes.length > guest.capacity()) throw new RangeError();
  memory(guest.buffer(), bytes.length).set(bytes);
  return bytes.length;
}
function text(s) { return copy(enc.encode(s)); }
el('copy').onclick = async () => {
  try {
    await navigator.clipboard.writeText(el('public').textContent);
    el('copy').textContent = t('Copied');
    setTimeout(() => { el('copy').textContent = t('Copy'); }, 1800);
  } catch { note(t('Select and copy your public key manually.'), true); }
};
el('end').onclick = () => { clear(); location.reload(); };
addEventListener('pagehide', () => clear());
addEventListener('pageshow', e => { if (e.persisted) location.reload(); });
let dictionary = {};
function t(s) { return dictionary[s] || s; }
async function init() {
  if (/^zh/i.test(navigator.language)) {
    dictionary = await (await fetch('/zh-CN.json')).json();
    document.documentElement.lang = 'zh-CN';
    const nodes = document.createTreeWalker(document, NodeFilter.SHOW_TEXT);
    while (nodes.nextNode()) {
      const node = nodes.currentNode;
      if (dictionary[node.data]) node.data = t(node.data);
    }
    for (const field of document.querySelectorAll('[placeholder]')) field.placeholder = t(field.placeholder);
    for (const field of document.querySelectorAll('[aria-label]')) field.setAttribute('aria-label',t(field.getAttribute('aria-label')));
    el('public').setAttribute('aria-label', t('Temporary public key'));
  }
  if (!isSecureContext || !window.WebAssembly || !window.WebSocket) throw new Error();
  const response = await fetch('/config');
  if (el('open-console')) el('open-console').hidden = !response.headers.has('X-CustHub-Console');
  const config = await response.text();
  const { instance } = await WebAssembly.instantiateStreaming(fetch('/guest.wasm'), {browser: {
    random: (p, n) => crypto.getRandomValues(memory(p, n)),
    send: (p, n) => socket.send(memory(p, n))
  }});
  guest = instance.exports; guest._initialize();
  const pub = guest.start(text(config));
  if (!pub) throw new Error();
  el('public').textContent = str(pub);
  el('apply').disabled = el('copy').disabled = false;
}

// Browser file IO is incremental. The guest computes and verifies BLAKE2b.
async function hashFile(file, active) {
  guest.hashBegin();
  const step = guest.capacity();
  for (let at = 0; at < file.size; at += step) {
    const data = await file.slice(at, at + step).arrayBuffer();
    if (!guest || !active()) return false;
    guest.hashPart(copy(new Uint8Array(data)));
  }
  guest.hashEnd();
  return true;
}
// Ignore late file reads after cancellation or a retry on another socket.
function uploadPump(ws, file, progress, fail) {
  let pumping = false;
  return async () => {
    if (pumping) return;
    pumping = true;
    try {
      while (ws === socket && guest.chunk() > 0) {
        const at = guest.offset();
        const buf = await file.slice(at, at + guest.chunk()).arrayBuffer();
        if (ws !== socket) return;
        if (guest.push(copy(new Uint8Array(buf))) < 0) return fail(-6);
        progress();
      }
    } catch { if (ws === socket) fail(-18); }
    finally { pumping = false; }
  };
}
function bindFileInput(select, note) {
  const drop = el('drop');
  el('file').onchange = e => select(e.target.files[0]);
  drop.ondragover = e => { e.preventDefault(); drop.classList.add('over'); };
  drop.ondragleave = () => drop.classList.remove('over');
  drop.ondrop = e => {
    e.preventDefault(); drop.classList.remove('over');
    if (e.dataTransfer.files.length !== 1) return note(t('Choose one file at a time.'), true);
    select(e.dataTransfer.files[0]);
  };
}
function sessionSocket(path) {
  const ws = new WebSocket((location.protocol === 'https:' ? 'wss://' : 'ws://') + location.host + path);
  ws.binaryType = 'arraybuffer';
  return ws;
}
function wipe() {
  if (guest) memory(0).fill(0);
  guest = null;
  el('ticket').value = el('file').value = '';
}
