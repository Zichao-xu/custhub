// One tab owns one temporary identity. Signed passes never enter web storage.
// The C guest authenticates both endpoints, permits operations and verifies bytes.
'use strict';
const CAPS=1, STATUS=2, GET=3, PUT=4, LOOKUP=5, HASH=6, NET=7, LOGS=8, LIST=9;
const operations = ['', 'caps', 'device', 'pull', 'send', 'receipt', 'hash', 'netcheck', 'log', 'files'];
const grants = new Map();
let current, selected, active, url;
const services = {file:'Files', photos:'Photos', status:'Device status', compute:'Checksum', info:'Diagnostics', drop:'File drop'};
const modes = {read:'Read only', write:'Write only', rw:'Read and write', once:'One new file', hash:'Checksum only'};
const states = {ok:'Access verified', pending:'Not checked', checking:'Checking…', offline:'Offline', expired:'Expired',
  denied:'Denied', revoked:'Revoked', unsupported:'Update required', failed:'Check failed', unknown:'Unconfirmed'};
function label(id, value) { el(id).textContent = value; }
function node(tag, value) {
  const item = document.createElement(tag);
  item.textContent = value;
  return item;
}
function note(message, error=false) {
  el('notice').className = error ? 'error' : '';
  label('notice', message);
}
function state(phase, code='pending', message='') {
  Object.assign(el('console').dataset, {state:phase, code, confirmed:phase==='confirmed',
    retryable:code==='offline' || code==='unknown' || phase==='pending'});
  if (phase==='awaiting_pass'||phase==='ready') el('console').dataset.operation='';
  el('notice').dataset.code = code;
  note(t(message), phase==='error');
}
function failure(rc) {
  if (rc===-3) return ['denied','Use a signed, time-limited pass for one service and one device.'];
  if (rc===-9) return ['unsupported','This device does not support this service.'];
  if (rc===-6) return ['failed','The device could not complete this request.'];
  return errors[-rc] || errors[6];
}
function dropResult() {
  if (url) URL.revokeObjectURL(url);
  url = null;
  el('save').removeAttribute('href');
  el('save').removeAttribute('download');
  for (const id of ['receipt','save','network','events','health']) el(id).hidden = true;
  for (const id of ['task','digest','delivered','network','events','health','bytes']) label(id,'');
  el('bytes').removeAttribute('value');
  el('files').replaceChildren();
  el('listing').hidden=el('more').hidden=true;
  delete el('more').dataset.cursor;
  for (const id of ['health','network']) {
    for (const key of Object.keys(el(id).dataset)) delete el(id).dataset[key];
  }
}
function describe(a) {
  if (a.service==='photos') return t(a.mode==='read'?'Selected photo only':'Add photos only');
  if (a.service==='info') return t('Network summary and recent events');
  if (a.service==='status') return t('Battery and free space');
  return t(modes[a.mode]);
}
function navButton(parent,a,pressed,primary,secondary) {
  const item = node('button','');
  item.setAttribute('aria-pressed',String(pressed));
  const lines = node('span','');
  lines.append(node('b',primary),node('small',secondary));
  item.append(lines);
  item.onclick = () => choose(a);
  item.disabled = !!active;
  el(parent).append(item);
  return item;
}
function navigation() {
  el('devices').replaceChildren(); el('grants').replaceChildren();
  const groups = new Map();
  for (const a of grants.values()) {
    if (!groups.has(a.peer)) groups.set(a.peer,[]);
    groups.get(a.peer).push(a);
  }
  for (const [peer,list] of groups) {
    const a = list.find(g=>g===current) || list.find(g=>g.code==='ok') || list[0];
    const title = [...groups.values()].some(other=>other[0].target===a.target && other!==list)
      ? a.target+' · '+peer.slice(0,6) : a.target;
    const button = navButton('devices',a,peer===current.peer,title,t(states[a.code]));
    Object.assign(button.dataset,{target:a.target,code:a.code});
    if (peer!==current.peer) continue;
    for (const g of list) {
      const sub = g.service==='file'||g.service==='drop' ? g.folder+' · '+describe(g) :
        g.service==='photos' ? describe(g) : '';
      const b = navButton('grants',g,g===current,t(services[g.service]),sub);
      Object.assign(b.dataset,{service:g.service,action:g.mode,grant:g.id,code:g.code});
    }
  }
  label('state',t(states[current.code]));
  el('state').dataset.code=current.code;
}
function controls() {
  const a = current;
  const writable = a.can[PUT], photos = a.service==='photos';
  const own = a.code==='ok', done = a.mode==='once' && a.job?.done;
  const busy = !!active;
  el('actions').hidden = !own;
  el('upload').hidden = !writable;
  el('drop').hidden = el('send').hidden = !!done;
  el('file').accept = photos ? 'image/*' : '';
  el('file').disabled = busy || !own || !writable || !!done;
  el('send').disabled = el('file').disabled || !selected;
  label('send', t(a.job && !a.job.done ? 'Retry' : photos ? 'Add photo' : a.service==='file' ? 'Upload file' : 'Send file'));
  el('receipt-check').hidden = !a.job || (!!selected && a.job.done);
  el('read').hidden = !a.can[HASH] && !a.can[GET];
  el('remote-label').hidden = el('remote').hidden = photos;
  el('list').hidden = !a.can[LIST];
  el('get').hidden = !a.can[GET];
  el('hash').hidden = !a.can[HASH];
  label('get', t(photos?'Fetch selected photo':'Fetch file'));
  el('device').hidden = !a.can[STATUS];
  el('diagnostics').hidden = !a.can[NET];
  for (const id of ['get','remote','net','logs','hash','device','receipt-check','list','more']) el(id).disabled=busy||!own;
  for (const id of ['check','add','remove']) el(id).disabled=busy;
  el('working').hidden = !busy;
  el('panel').setAttribute('aria-busy',String(busy));
  navigation();
}
function select(file) {
  if (active) return;
  if (file) {
    dropResult(); state('ready','ok');
  }
  selected=file;
  label('filename', file?.name || t('Choose a file or drop it here'));
  const hint = current.mode==='once' ? t('New files only. No overwriting.') :
    current.service==='photos' ? t('One image at a time') : t('A file with the same name will be replaced.');
  label('filesize', (file ? file.size.toLocaleString()+t(' bytes')+' · ' : '') + hint);
  if (!file) el('file').value='';
  controls();
}
function importPass(raw) {
  const rc=guest.consolePass(text(raw),Date.now()/1000);
  if (rc) throw rc;
  const can = operations.map((_, op) => guest.supports(op));
  return {raw, can, id:str(guest.task()), peer:str(guest.peerKey()), target:str(guest.target()), folder:str(guest.folder()),
    service:str(guest.service()), mode:str(guest.action()), until:guest.expires(), code:'pending'};
}
function showAccess(show) {
  el('access').hidden=!show;
  el('workspace').hidden=show;
  el('back').hidden=!current;
  if (show) el('access').after(el('notice'));
  else el('working').after(el('notice'));
  state(show?'awaiting_pass':'checking');
}
function choose(a) {
  if (active) return;
  current=a;
  showAccess(false); dropResult();
  label('name',a.target); label('folder',a.folder);
  label('mode',describe(a));
  el('folder').hidden = el('path-label').hidden = !['file','drop','compute'].includes(a.service);
  const date=new Date(a.until*1000);
  el('expires').dateTime=date.toISOString();
  label('expires',date.toLocaleString(document.documentElement.lang));
  label('revoke','custhub key revoke '+a.target+' '+a.id);
  el('manage').open=false;
  el('remote').value='';
  select(null);
  run(CAPS);
}
el('add').onclick=()=>showAccess(true);
el('back').onclick=()=>{ el('ticket').value=''; choose(current); };
el('remove').onclick=()=>{
  grants.delete(current.id);
  dropResult();
  current=grants.values().next().value;
  if (current) return choose(current);
  selected=null; el('file').value=el('remote').value='';
  for (const id of ['name','folder','mode','revoke','expires','state','filename','filesize']) label(id,'');
  el('expires').removeAttribute('datetime');
  delete el('state').dataset.code;
  el('actions').hidden=true;
  el('devices').replaceChildren(); el('grants').replaceChildren();
  showAccess(true);
};
el('import').onchange=async e=>{
  try {
    const tickets=[];
    for (const item of e.target.files) {
      if (item.size>guest.capacity()) throw -1;
      tickets.push((await item.text()).trim());
    }
    el('ticket').value=tickets.join('\n');
    state('awaiting_pass');
  } catch { el('ticket').value=''; state('error','denied',failure(-1)[1]); }
  e.target.value='';
};
el('apply').onclick=async()=>{
  if (active) return;
  try {
    const batch=el('ticket').value.trim().replaceAll('\r\n','\n').split(/(?=^custhub-pass v1$)/m).map(s=>importPass(s.trim()+'\n'));
    for (const a of batch) if (!grants.has(a.id)) grants.set(a.id,a);
    el('ticket').value='';
    choose(grants.get(batch[0].id));
  } catch (rc) { state('error',...failure(typeof rc==='number'?rc:-1)); }
};
function report(id,fields) {
  const out=el(id);
  for (const [key,val] of fields) out.append(node('dt',t(key)),node('dd',val));
  out.hidden=false;
}
const events = {'start':'Started', 'listening':'Listening', 'listen.failed':'Listener failed', 'network.changed':'Network changed',
  'link.up':'Link connected','link.down':'Link disconnected','connect.failed':'Connection failed', 'access.start':'Access started',
  'access.end':'Access ended','access.denied':'Access denied','file.receiving':'Receiving file','file.received':'File received',
  'file.sent':'File sent','shell.started':'Terminal opened','shell.failed':'Terminal failed to open','shell.exited':'Terminal closed','upnp.failed':'Port mapping failed'};
function display(op,raw) {
  const data=JSON.parse(raw);
  if (op===CAPS) {
    if (!data.available || data.service!==current.service || data.action!==current.mode || data.until!==current.until) throw -12;
  } else if (op===LIST) {
    if (!Array.isArray(data.files) || (data.next!==null &&
        (!Number.isSafeInteger(data.next) || data.next<=Number(active.arg)))) throw -6;
    const list=el('files');
    for (const {name,bytes} of data.files) {
      if (typeof name!=='string' || !name || !Number.isSafeInteger(bytes) || bytes<0) throw -6;
      const row=node('li',''), button=node('button','');
      Object.assign(button.dataset,{name,bytes});
      button.append(node('bdi',name),node('small',bytes.toLocaleString()+t(' bytes')));
      button.onclick=()=>{ el('remote').value=name; el('get').focus(); };
      row.append(button); list.append(row);
    }
    if (!list.children.length) list.append(node('li',t('No files to display')));
    el('more').hidden=data.next===null;
    if (data.next!==null) el('more').dataset.cursor=data.next;
    el('listing').hidden=false;
    list.scrollTop=0;
  } else if (op===STATUS) {
    const pct=data.battery_pct, free=data.free_bytes;
    if (!(pct===null||Number.isInteger(pct))||!Number.isSafeInteger(free)) throw -6;
    report('health',[['Battery',pct===null?t('Unavailable'):pct+'%'],['Free space',free<0?t('Unavailable'):(free/1e9).toLocaleString(undefined,{maximumFractionDigits:2})+' GB']]);
    Object.assign(el('health').dataset,{batteryPct:pct??'',freeBytes:free});
  } else if (op===NET) {
    const yes=flag=>t(flag?'Reachable':'Not confirmed');
    if (typeof data.version!=='string' || typeof data.platform!=='string') throw -6;
    report('network',[['Platform',data.platform],['Version',data.version],['Local addresses',data.local_addrs.join(', ')||t('Unavailable')],
      ['Inbound TCP',yes(data.tcp_in.ok)],['Inbound UDP',yes(data.udp_in.ok)],['IPv6',yes(data.ipv6.ok)]]);
    Object.assign(el('network').dataset,{version:data.version,platform:data.platform,tcp:data.tcp_in.ok,udp:data.udp_in.ok,ipv6:data.ipv6.ok});
  } else if (op===LOGS) {
    if (!Array.isArray(data.events)) throw -6;
    const list=el('events');
    for (const e of data.events.reverse()) {
      if (!Object.hasOwn(events,e.type)) continue;
      const row=node('li','');
      row.dataset.type=e.type;
      row.append(node('time',e.time),node('span',t(events[e.type])));
      list.append(row);
    }
    if (!list.children.length) list.append(node('li',t('No recent events')));
    list.hidden=false; list.scrollTop=0;
  }
}
function receipt(title,name,size,digest,task='') {
  label('verified',t(title)); label('delivered',name);
  el('bytes').value=String(size);
  label('bytes',size.toLocaleString()+t(' bytes')+' · BLAKE2b-256');
  label('digest',digest);
  el('task-detail').hidden=!task; el('task-detail').open=false;
  label('task',task);
  el('receipt').hidden=false;
}
function stop() {
  if (!active) return;
  clearTimeout(active.timer);
  if (socket) socket.close();
  active=socket=null;
}
function fail(rc) {
  if (!active) return;
  const [code,msg]=failure(rc);
  if (active.op===LIST && (rc===-9 || rc===-19 || rc===-12)) {
    stop(); dropResult(); controls();
    state('error',code,'Cannot list files. Try entering the file name.');
    return;
  }
  if (active.op===PUT && rc===-11) delete current.job;
  if (['offline','expired','denied','unsupported','revoked'].includes(code) || active.op===CAPS) current.code=code;
  stop(); dropResult(); controls(); state('error',code,msg);
}
function completed(job,evt) {
  let phase='confirmed', code='ok', message='';
  const {op,arg,file,parts}=job;
  if (op===GET) {
    if (evt!==5) throw -15;
    const blob=new Blob(parts);
    if (blob.size!==guest.total()) throw -15;
    url=URL.createObjectURL(blob);
    Object.assign(el('save'),{href:url,download:arg,hidden:false});
    receipt('Ready to save',arg,blob.size,str(guest.digest()));
  } else if (op===PUT || op===LOOKUP) {
    const item=current.job;
    if (op===LOOKUP && str(guest.result())==='PENDING '+item.id) {
      phase=code='pending'; message='Not completed. Resume with the original file.';
    } else {
      if (op===LOOKUP && str(guest.result())!=='DONE '+item.id+' '+item.size+' '+item.digest) throw -15;
      if (op===PUT && (evt!==3 || str(guest.digest())!==item.digest)) throw -15;
      item.done=true;
      receipt('Saved and verified',item.name,item.size,item.digest,item.id);
      selected=null; el('file').value='';
    }
  } else if (op===HASH) {
    const [,size,sum]=str(guest.result()).split(' ');
    receipt('File checksum',arg,Number(size),sum);
  } else {
    display(op,str(guest.result()));
    if (op===CAPS) phase='ready';
  }
  current.code='ok';
  stop();
  if (op===PUT||op===LOOKUP) select(selected);
  else controls();
  state(phase,code,message);
}
function arm(job,ms) {
  clearTimeout(job.timer);
  job.timer=setTimeout(()=>{ if (active===job) fail(job.sent?-13:-8); },ms);
}
function progress(job) {
  const n=guest.offset(), size=guest.total();
  const pct=size ? Math.floor(100*n/size) : 100;
  el('meter').value=pct;
  note(t(n===size?'Verifying…':job.op===GET?'Receiving…':'Sending…')+' '+pct+'%');
  arm(job,120000);
}
function send(job, bytes) {
  const event=guest.receive(copy(new Uint8Array(bytes)));
  if (event<0) throw event;
  if (event===1) {
    const rc=guest.put(text(job.file.name),job.file.size);
    if (rc<0) throw rc;
    current.job=job.upload;
    job.sent=true;
    arm(job,120000);
  } else if (event===2) progress(job);
  if (event===4||event===5) {
    if (guest.blockSize()) job.parts.push(memory(guest.buffer(),guest.blockSize()).slice());
    progress(job);
  }
  if ([3,5,6].includes(event)) completed(job,event);
  else if (guest.chunk()) job.pump();
}
async function run(op,arg='') {
  if (active || !current) return;
  const a=current;
  const job=active={op,arg,file:selected,parts:[]};
  el('console').dataset.operation=operations[op];
  dropResult();
  if (op===CAPS) a.code='checking';
  el('meter').removeAttribute('value');
  state(op===CAPS?'checking':'running','pending',op===PUT?'Computing file checksum…':'Verifying identity and permissions…');
  controls();
  try {
    if (op===PUT) {
      const file=job.file;
      if (!await hashFile(file,()=>active===job)) return;
      const digest=str(guest.digest());
      if (a.job && !a.job.done) {
        if (file.name!==a.job.name || digest!==a.job.digest || file.size!==a.job.size) throw -10;
        job.upload=a.job;
      } else {
        const id=a.mode==='once'?a.id:crypto.randomUUID().replaceAll('-','');
        job.upload={name:file.name,size:file.size,digest,id};
      }
      arg=job.upload.id;
    }
    const rc=guest.consolePass(text(a.raw),Date.now()/1000) || guest.prepare(op,text(arg));
    if (rc<0) throw rc;
    const ws=socket=sessionSocket('/session');
    if (op===PUT) job.pump=uploadPump(ws,job.file,()=>progress(job),fail);
    arm(job,30000);
    ws.onopen=()=>{ if (active===job) guest.connect(); };
    ws.onmessage=e=>{
      if (active!==job) return;
      try { send(job,e.data); } catch (error) { fail(typeof error==='number'?error:-6); }
    };
    ws.onclose=()=>{ if (active===job) fail(job.sent?-13:-17); };
  } catch (error) { if (job===active) fail(typeof error==='number'?error:-6); }
}
bindFileInput(select, note);
el('check').onclick=()=>run(CAPS);
el('send').onclick=()=>run(PUT);
el('cancel').onclick=()=>{
  if (active?.sent) return fail(-13);
  if (active?.op===CAPS) current.code='pending';
  stop(); dropResult(); controls(); state('cancelled','cancelled','Cancelled');
};
el('remote').oninput=()=>{
  if (el('receipt').hidden) return;
  dropResult(); state('ready','ok');
};
el('list').onclick=()=>run(LIST);
el('more').onclick=()=>run(LIST,el('more').dataset.cursor);
el('receipt-check').onclick=()=>run(LOOKUP,current.job.id);
el('get').onclick=()=>run(GET,current.service==='photos'?'selected.jpg':el('remote').value);
el('hash').onclick=()=>run(HASH,el('remote').value);
el('device').onclick=()=>run(STATUS);
el('net').onclick=()=>run(NET);
el('logs').onclick=()=>run(LOGS);
function clear() {
  stop(); wipe(); dropResult(); grants.clear();
  current=selected=null;
}
setInterval(()=>{
  if (!current) return;
  let updated=false;
  for (const a of grants.values()) {
    if (Date.now()<a.until*1000 || a.code==='expired') continue;
    a.code='expired'; updated=true;
    if (a===current) {
      stop(); dropResult();
      if (!el('workspace').hidden) state('error',...failure(-4));
    }
  }
  if (updated) controls();
},1000);
init().then(()=>state('awaiting_pass')).catch(()=>{
  label('public',t('Identity unavailable'));
  state('error','unsupported','Check your secure connection and make sure this browser supports WebAssembly.');
});
