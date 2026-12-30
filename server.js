'use strict';

const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = parseInt(process.env.PORT || '10000', 10);
const HOST = '0.0.0.0';
const DATA_FILE = process.env.DATA_FILE || path.join(__dirname, 'cards.json');
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || '7Wadmin2026';
const TOKEN_SECRET = process.env.TOKEN_SECRET || crypto.randomBytes(24).toString('hex');
const ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';

let memoryDb = null;
function loadDb() {
  if (memoryDb) return memoryDb;
  try {
    const j = JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'));
    memoryDb = j && Array.isArray(j.cards) ? j : { cards: [] };
  } catch {
    memoryDb = { cards: [] };
  }
  return memoryDb;
}
function saveDb(db) {
  memoryDb = db;
  try { fs.writeFileSync(DATA_FILE, JSON.stringify(db, null, 2)); } catch {}
}
function normalize(s) { return String(s || '').toUpperCase().replace(/[^A-Z0-9]/g, ''); }
function pretty(code) {
  const n = normalize(code);
  let out = '';
  for (let i = 0; i < n.length; i++) { if (i > 0 && i % 4 === 0) out += '-'; out += n[i]; }
  return out;
}
function genCode() {
  let s = '7W';
  for (let i = 0; i < 14; i++) s += ALPHABET[crypto.randomInt(ALPHABET.length)];
  return s;
}
function validFormat(code) { const n = normalize(code); return n.length >= 6 && n.length <= 32; }
function expireFromDays(days, created) {
  const d = Math.max(0, parseInt(days, 10) || 0);
  return d > 0 ? (created || Date.now()) + d * 86400000 : 0;
}
function signToken() {
  const payload = Buffer.from(JSON.stringify({ role: 'admin', exp: Date.now() + 7 * 86400000 })).toString('base64url');
  const sig = crypto.createHmac('sha256', TOKEN_SECRET).update(payload).digest('base64url');
  return payload + '.' + sig;
}
function verifyToken(token) {
  if (!token || !token.includes('.')) return false;
  const [payload, sig] = token.split('.');
  const want = crypto.createHmac('sha256', TOKEN_SECRET).update(payload).digest('base64url');
  if (sig !== want) return false;
  try {
    const j = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    return j.role === 'admin' && j.exp > Date.now();
  } catch { return false; }
}
function sendJson(res, status, obj) {
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization',
    'Access-Control-Allow-Methods': 'GET, POST, DELETE, OPTIONS'
  });
  res.end(JSON.stringify(obj));
}
function readBody(req) {
  return new Promise((resolve) => {
    let size = 0; const chunks = [];
    req.on('data', (c) => {
      size += c.length;
      if (size > 1024 * 1024) { req.destroy(); resolve({}); return; }
      chunks.push(c);
    });
    req.on('end', () => {
      if (!chunks.length) return resolve({});
      try { resolve(JSON.parse(Buffer.concat(chunks).toString('utf8'))); } catch { resolve({}); }
    });
    req.on('error', () => resolve({}));
  });
}
function authOk(req) {
  const h = req.headers['authorization'] || '';
  return verifyToken(h.replace(/^Bearer\s+/i, '').trim());
}

function api(req, res, pathname) {
  if (req.method === 'OPTIONS') return sendJson(res, 200, { ok: true });
  if (req.method === 'GET' && pathname === '/api/ping') return sendJson(res, 200, { ok: true, app: '7wangduan' });

  if (req.method === 'POST' && pathname === '/api/login') {
    return readBody(req).then((b) => {
      if (String(b.password || '') !== ADMIN_PASSWORD) return sendJson(res, 401, { ok: false, error: '密码错误' });
      return sendJson(res, 200, { ok: true, token: signToken() });
    });
  }
  if (req.method === 'GET' && pathname === '/api/public/cards') {
    const db = loadDb();
    return sendJson(res, 200, { ok: true, cards: db.cards.map((c) => ({
      code: c.code, disabled: !!c.disabled, used: !!c.used,
      createdAt: c.createdAt || 0, expireAt: c.expireAt || 0, days: c.days || 0,
      deviceId: c.deviceId || '', deviceName: c.deviceName || ''
    })) });
  }
  if (req.method === 'GET' && pathname === '/api/cards') {
    if (!authOk(req)) return sendJson(res, 401, { ok: false, error: '未登录或登录已过期' });
    return sendJson(res, 200, { ok: true, cards: loadDb().cards.slice().sort((a, b) => (b.createdAt || 0) - (a.createdAt || 0)) });
  }
  if (req.method === 'POST' && pathname === '/api/cards') {
    if (!authOk(req)) return sendJson(res, 401, { ok: false, error: '未登录或登录已过期' });
    return readBody(req).then((b) => {
      const db = loadDb();
      const code = b.code ? normalize(b.code) : genCode();
      if (!validFormat(code)) return sendJson(res, 400, { ok: false, error: '卡密格式不正确' });
      if (db.cards.some((c) => c.code === code)) return sendJson(res, 409, { ok: false, error: '卡密已存在' });
      const days = Math.max(0, parseInt(b.days, 10) || 0);
      const created = Date.now();
      const card = { code, used: false, disabled: false, createdAt: created, usedAt: null, days, expireAt: expireFromDays(days, created), deviceId: '', deviceName: '' };
      db.cards.push(card); saveDb(db);
      return sendJson(res, 200, { ok: true, card, pretty: pretty(code) });
    });
  }
  if (req.method === 'DELETE' && pathname === '/api/cards') {
    if (!authOk(req)) return sendJson(res, 401, { ok: false, error: '未登录或登录已过期' });
    return readBody(req).then((b) => {
      const db = loadDb(); const code = normalize(b.code);
      const before = db.cards.length;
      db.cards = db.cards.filter((c) => c.code !== code);
      if (db.cards.length === before) return sendJson(res, 404, { ok: false, error: '卡密不存在' });
      saveDb(db); return sendJson(res, 200, { ok: true });
    });
  }
  if (req.method === 'POST' && pathname === '/api/cards/toggle') {
    if (!authOk(req)) return sendJson(res, 401, { ok: false, error: '未登录或登录已过期' });
    return readBody(req).then((b) => {
      const db = loadDb(); const code = normalize(b.code);
      const card = db.cards.find((c) => c.code === code);
      if (!card) return sendJson(res, 404, { ok: false, error: '卡密不存在' });
      card.disabled = !!b.disabled;
      if (b.days !== undefined) { const days = Math.max(0, parseInt(b.days, 10) || 0); card.days = days; card.expireAt = expireFromDays(days, card.createdAt || Date.now()); }
      saveDb(db); return sendJson(res, 200, { ok: true, card });
    });
  }
  if (req.method === 'POST' && pathname === '/api/cards/clear') {
    if (!authOk(req)) return sendJson(res, 401, { ok: false, error: '未登录或登录已过期' });
    saveDb({ cards: [] }); return sendJson(res, 200, { ok: true });
  }
  if (req.method === 'POST' && pathname === '/api/verify') {
    return readBody(req).then((b) => {
      const db = loadDb(); const code = normalize(b.code);
      const device = String(b.device || '');
      if (!validFormat(code)) return sendJson(res, 200, { ok: false, error: '卡密格式不正确' });
      const card = db.cards.find((c) => c.code === code);
      if (!card) return sendJson(res, 200, { ok: false, error: '卡密不存在' });
      if (card.disabled) return sendJson(res, 200, { ok: false, error: '卡密已被禁用' });
      if (card.expireAt > 0 && Date.now() > card.expireAt) return sendJson(res, 200, { ok: false, error: '卡密已过期' });
      if (card.used && card.deviceId && device && card.deviceId !== device) return sendJson(res, 200, { ok: false, error: '卡密已绑定其他设备' });
      card.used = true; card.usedAt = Date.now(); card.deviceId = device; card.deviceName = String(b.deviceName || '');
      saveDb(db);
      return sendJson(res, 200, { ok: true, message: '授权成功', expireAt: card.expireAt || 0 });
    });
  }
  return sendJson(res, 404, { ok: false, error: 'not found' });
}

// 网页管理后台
const HTML = `<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>7网端 · 卡密后台</title>
<style>
:root{--bg:#070b12;--panel:#111827;--line:#1e3a5f;--cyan:#22e6ff;--text:#e8f4ff;--dim:#7a8ca8;--danger:#ff4d6d;--ok:#3ddc97}
*{box-sizing:border-box}body{margin:0;background:radial-gradient(circle at 50% 0,#12233a 0,#070b12 55%);color:var(--text);font-family:system-ui,-apple-system,sans-serif;min-height:100vh}
.wrap{max-width:1000px;margin:0 auto;padding:24px 16px 60px}h1{font-size:28px;margin:0}.sub{color:var(--cyan);font:11px ui-monospace,monospace;letter-spacing:3px;margin-top:4px}
.card{background:linear-gradient(180deg,rgba(255,255,255,.05),rgba(255,255,255,.02));border:1px solid var(--line);border-radius:16px;padding:16px;margin-top:16px}
label{font:11px ui-monospace,monospace;color:var(--dim);letter-spacing:1px}
input{width:100%;margin-top:8px;padding:12px 14px;border-radius:12px;border:1px solid #22314a;background:#0b1220;color:var(--text);font:14px ui-monospace,monospace;outline:none}input:focus{border-color:var(--cyan)}
button{border:0;border-radius:12px;padding:11px 16px;font-weight:700;cursor:pointer;font-size:13px}.btn-main{background:var(--cyan);color:#001018}.btn-cyan{background:rgba(34,230,255,.1);color:var(--cyan);border:1px solid rgba(34,230,255,.4)}.btn-danger{background:rgba(255,77,109,.12);color:#ff7a8c;border:1px solid rgba(255,77,109,.4)}.btn-ghost{background:transparent;color:var(--dim);border:1px solid #22314a}
.row{display:flex;gap:10px;flex-wrap:wrap;margin-top:12px}.row input{flex:1;min-width:160px;margin-top:0}
.stats{display:flex;gap:12px;flex-wrap:wrap;margin-top:16px}.stat{flex:1;min-width:120px;background:#0b1220;border:1px solid var(--line);border-radius:14px;padding:14px}.stat b{display:block;font-size:26px;color:var(--cyan)}.stat span{font-size:12px;color:var(--dim)}
table{width:100%;border-collapse:collapse;margin-top:12px;font:13px ui-monospace,monospace}th,td{text-align:left;padding:10px 8px;border-bottom:1px solid rgba(255,255,255,.07);vertical-align:top}th{color:var(--dim);font-weight:400;font-size:11px}
.badge{display:inline-block;padding:3px 9px;border-radius:99px;font-size:11px}.used{background:rgba(61,220,151,.12);color:var(--ok)}.unused{background:rgba(34,230,255,.12);color:var(--cyan)}.disabled{background:rgba(255,77,109,.12);color:var(--danger)}
.hidden{display:none}.msg{margin-top:10px;font-size:13px;color:var(--dim);min-height:18px}.err{color:#ff7a8c}.ok{color:var(--cyan)}
</style></head><body><div class="wrap"><h1>7网端</h1><div class="sub">CARD CONTROL · CLOUD ENGINE</div>
<div id="loginBox" class="card"><label>ADMIN PASSWORD</label><input id="pw" type="password" placeholder="管理员密码"><div class="row"><button class="btn-main" onclick="login()">登录后台</button></div><div id="loginMsg" class="msg"></div></div>
<div id="app" class="hidden"><div class="stats"><div class="stat"><b id="stTotal">0</b><span>总卡密</span></div><div class="stat"><b id="stUnused">0</b><span>未使用</span></div><div class="stat"><b id="stUsed">0</b><span>已使用</span></div><div class="stat"><b id="stDisabled">0</b><span>已禁用</span></div></div>
<div class="card"><label>生成 / 添加卡密（有效天数，0 = 永久）</label><div class="row"><input id="days" type="number" min="0" placeholder="有效天数" style="max-width:120px"><input id="newCode" placeholder="留空自动生成，或输入自定义卡密"><button class="btn-main" onclick="addCard()">生成 / 添加</button></div><div class="row"><button class="btn-ghost" onclick="loadCards()">刷新</button><button class="btn-danger" onclick="clearAll()">清空全部</button><button class="btn-ghost" onclick="logout()">退出登录</button></div><div id="msg" class="msg"></div></div>
<div class="card"><label>CARD LIST</label><table><thead><tr><th>卡密</th><th>状态</th><th>有效期 / 设备</th><th>操作</th></tr></thead><tbody id="list"></tbody></table></div></div></div>
<script>
let token=localStorage.getItem('w7_cloud_token')||'';const $=function(id){return document.getElementById(id)};
function msg(t,c){const e=$('msg');e.textContent=t||'';e.className='msg '+(c||'')}function lmsg(t,c){const e=$('loginMsg');e.textContent=t||'';e.className='msg '+(c||'')}
function esc(s){return String(s||'').replace(/[&<>"']/g,function(c){return({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]})}
function pretty(c){c=String(c||'').toUpperCase().replace(/[^A-Z0-9]/g,'');let p='';for(let i=0;i<c.length;i++){if(i>0&&i%4===0)p+='-';p+=c[i]}return p}
function fmt(ts){if(!ts)return '--';const d=new Date(ts),p=function(n){return String(n).padStart(2,'0')};return d.getFullYear()+'-'+p(d.getMonth()+1)+'-'+p(d.getDate())+' '+p(d.getHours())+':'+p(d.getMinutes())}
function badge(c){if(c.disabled)return '<span class="badge disabled">已禁用</span>';if(c.used)return '<span class="badge used">已使用</span>';return '<span class="badge unused">未使用</span>'}
function validity(c){const d=c.days>0?c.days+' 天':'永久';const exp=c.expireAt?'至 '+fmt(c.expireAt):'';return d+(exp?'<br><span style="color:var(--dim);font-size:11px">'+esc(exp)+'</span>':'')}
async function api(path,opts){opts=opts||{};const r=await fetch(path,Object.assign({},opts,{headers:Object.assign({'Content-Type':'application/json'},token?{Authorization:'Bearer '+token}:{})}));const j=await r.json().catch(function(){return{}});if(!r.ok)throw new Error(j.error||('请求失败 '+r.status));return j}
async function login(){const pw=$('pw').value;if(!pw){lmsg('请输入密码','err');return}try{const j=await api('/api/login',{method:'POST',body:JSON.stringify({password:pw})});token=j.token;localStorage.setItem('w7_cloud_token',token);$('loginBox').classList.add('hidden');$('app').classList.remove('hidden');loadCards()}catch(e){lmsg(e.message,'err')}}
function logout(){token='';localStorage.removeItem('w7_cloud_token');$('app').classList.add('hidden');$('loginBox').classList.remove('hidden')}
async function loadCards(){try{const j=await api('/api/cards');const cards=j.cards||[];const used=cards.filter(function(c){return c.used&&!c.disabled}).length;const dis=cards.filter(function(c){return c.disabled}).length;$('stTotal').textContent=cards.length;$('stUsed').textContent=used;$('stUnused').textContent=cards.length-used-dis;$('stDisabled').textContent=dis;
$('list').innerHTML=cards.length?cards.map(function(c){return '<tr><td>'+esc(pretty(c.code))+'</td><td>'+badge(c)+'</td><td>'+validity(c)+(c.used&&c.deviceName?'<br><span style="color:var(--dim);font-size:11px">'+esc(c.deviceName)+'</span>':'')+'</td><td><button class="btn-cyan" onclick="copyCode(\\''+c.code+'\\')">复制</button> <button class="btn-cyan" onclick="toggleCard(\\''+c.code+'\\','+(c.disabled?0:1)+')">'+(c.disabled?'启用':'禁用')+'</button> <button class="btn-danger" onclick="delCard(\\''+c.code+'\\')">删除</button></td></tr>'}).join(''):'<tr><td colspan="4" style="color:var(--dim)">暂无卡密</td></tr>'}catch(e){msg(e.message,'err');if(e.message.indexOf('登录')>=0)logout()}}
async function addCard(){const code=$('newCode').value.trim();const days=parseInt($('days').value||'0',10);try{const j=await api('/api/cards',{method:'POST',body:JSON.stringify({code:code,days:days})});msg('已添加：'+pretty(j.card.code),'ok');$('newCode').value='';loadCards()}catch(e){msg(e.message,'err')}}
async function toggleCard(code,disabled){try{await api('/api/cards/toggle',{method:'POST',body:JSON.stringify({code:code,disabled:!!disabled})});loadCards()}catch(e){msg(e.message,'err')}}
async function delCard(code){if(!confirm('删除这张卡密？'))return;try{await api('/api/cards',{method:'DELETE',body:JSON.stringify({code:code})});msg('已删除','ok');loadCards()}catch(e){msg(e.message,'err')}}
async function clearAll(){if(!confirm('清空全部卡密？不可恢复'))return;try{await api('/api/cards/clear',{method:'POST'});msg('已清空','ok');loadCards()}catch(e){msg(e.message,'err')}}
function copyCode(c){if(navigator.clipboard)navigator.clipboard.writeText(pretty(c));msg('已复制','ok')}
if(token){api('/api/cards').then(function(){$('loginBox').classList.add('hidden');$('app').classList.remove('hidden');loadCards()}).catch(function(){token='';localStorage.removeItem('w7_cloud_token')})}
</script></body></html>`;

const server = http.createServer((req, res) => {
  const pathname = new URL(req.url, 'http://localhost').pathname || '/';
  if (pathname.startsWith('/api/')) {
    Promise.resolve(api(req, res, pathname)).catch(() => { try { sendJson(res, 500, { ok: false, error: 'server error' }); } catch (_) {} });
    return;
  }
  if (pathname === '/' || pathname === '/index.html') {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
    res.end(HTML);
    return;
  }
  res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
  res.end('not found');
});
server.listen(PORT, HOST, () => console.log('7网端 云端卡密后台已启动，端口 ' + PORT));
