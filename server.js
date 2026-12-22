// Inject007 Voice server (separate from container server) — zero dependencies, Node >= 18
// Run: node server.js   (env: PORT, ADMIN_USER, ADMIN_PASS, DATA_FILE)
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = process.env.PORT || 3000;
const ADMIN_USER = process.env.ADMIN_USER || 'admin';
const ADMIN_PASS = process.env.ADMIN_PASS || 'change-me-now';
const DATA_FILE = process.env.DATA_FILE || path.join(__dirname, 'data.json');

let db = { users: {}, sessions: {} };
try { db = JSON.parse(fs.readFileSync(DATA_FILE, 'utf8')); } catch (e) {}
db.users = db.users || {}; db.sessions = db.sessions || {};
db.settings = db.settings || {};
db.settings.maintenance = db.settings.maintenance || { on: false, message: 'التطبيق في وضع الصيانة، جرّب بعد شوية.' };
db.settings.update = db.settings.update || { latestVersionCode: 0, apkUrl: '', message: '', force: false };
function appInfo(u) {
  const seen = (u && u.filesSeenAt) || 0;
  return {
    maintenance: db.settings.maintenance,
    update: db.settings.update,
    newFiles: u ? (u.files || []).filter(f => (f.uploaded || 0) > seen).length : 0
  };
}
function save() { try { fs.writeFileSync(DATA_FILE, JSON.stringify(db, null, 2)); } catch (e) { console.error('save', e); } }

function hashPass(pass, salt) {
  salt = salt || crypto.randomBytes(16).toString('hex');
  const h = crypto.scryptSync(String(pass), salt, 32).toString('hex');
  return salt + ':' + h;
}
function checkPass(pass, stored) {
  try {
    const [salt, h] = String(stored).split(':');
    const calc = crypto.scryptSync(String(pass), salt, 32);
    return crypto.timingSafeEqual(calc, Buffer.from(h, 'hex'));
  } catch (e) { return false; }
}
function esc(s) { return String(s == null ? '' : s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }

// basic rate limit: 30 req/min/IP on auth endpoints
const hits = {};
function rateLimited(ip) {
  const now = Date.now();
  hits[ip] = (hits[ip] || []).filter(t => now - t < 60000);
  hits[ip].push(now);
  return hits[ip].length > 30;
}

function readBody(req) {
  return new Promise(resolve => {
    let b = '';
    req.on('data', c => { b += c; if (b.length > 9000000) req.destroy(); });
    req.on('end', () => {
      const ct = req.headers['content-type'] || '';
      try {
        if (ct.includes('application/json')) resolve(JSON.parse(b || '{}'));
        else resolve(Object.fromEntries(new URLSearchParams(b)));
      } catch (e) { resolve({}); }
    });
  });
}
function json(res, code, obj) {
  const s = JSON.stringify(obj);
  res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8' });
  res.end(s);
}
function html(res, body) {
  res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
  res.end(body);
}
function redirect(res, to) { res.writeHead(302, { Location: to }); res.end(); }

const adminSessions = new Set();
function isAdmin(req) {
  const cookie = req.headers.cookie || '';
  const m = cookie.match(/admin=([a-f0-9]+)/);
  return m && adminSessions.has(m[1]);
}


function publicUser(u){return {username:u.username,displayName:u.displayName||u.username,email:u.email||'',phone:u.phone||'',enabled:!!u.enabled,expires:u.expires||null,created:u.created||null,lastLogin:u.lastLogin||null,device:u.device||'',boundDevice:u.boundDeviceId?{name:u.boundDeviceName||u.device||'',at:u.boundDeviceAt||null}:null};}
function normEmail(v){return String(v||'').trim().toLowerCase();}
function normPhone(v){let x=String(v||'').trim().replace(/[\s\-()]/g,'');if(x.startsWith('00'))x='+'+x.slice(2);return x;}
function validEmail(v){return /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(v);}
function validPhone(v){return /^\+?\d{7,15}$/.test(v);}
function findUserByIdentifier(id){
  const raw=String(id||'').trim(); if(!raw)return null;
  if(db.users[raw])return db.users[raw];
  const em=normEmail(raw), ph=normPhone(raw);
  for(const u of Object.values(db.users)){
    if(u.email&&normEmail(u.email)===em)return u;
    if(u.phone&&normPhone(u.phone)===ph)return u;
  }
  return null;
}
function deviceCheck(u,deviceId,deviceName){const id=String(deviceId||'').trim().slice(0,80);if(!id)return{ok:false,message:'حدّث التطبيق عشان الحساب يرتبط بجهاز واحد'};if(u.boundDeviceId&&u.boundDeviceId!==id)return{ok:false,message:'الحساب مرتبط بجهاز تاني'};if(!u.boundDeviceId){u.boundDeviceId=id;u.boundDeviceName=String(deviceName||'').slice(0,120);u.boundDeviceAt=Date.now();}return{ok:true,id};}
function killSessions(name){for(const t of Object.keys(db.sessions)) if(db.sessions[t].username===name) delete db.sessions[t];}
function isAdminApi(req){
  const h=req.headers['authorization']||'';
  const m=h.match(/^Bearer\s+([a-f0-9]+)$/i);
  const t=(m&&m[1])||req.headers['x-admin-token']||'';
  return !!t && adminSessions.has(String(t));
}

const MAX_FILE = 5 * 1024 * 1024;
function fileMeta(f){return {id:f.id,name:f.name,size:f.size,uploaded:f.uploaded};}
function authUser(req){
  const h=req.headers['authorization']||'';
  const m=h.match(/^Bearer\s+(.+)$/i);
  const t=(m&&m[1])||req.headers['x-user-token']||'';
  const sess=db.sessions[String(t)];
  if(!sess) return null;
  const u=db.users[sess.username];
  if(!u || !userStatus(u).ok) return null;
  if(u.boundDeviceId && sess.deviceId!==u.boundDeviceId) return null;
  return u;
}
function userStatus(u) {
  if (!u) return { ok: false, message: 'الحساب مش موجود' };
  if (!u.enabled) return { ok: false, message: 'حسابك موقوف. كلم المسؤول.' };
  if (u.expires && Date.now() > u.expires) return { ok: false, message: 'حسابك انتهى. كلم المسؤول للتجديد.' };
  return { ok: true };
}

const CSS = `body{font-family:system-ui,sans-serif;background:#111;color:#eee;margin:0;padding:16px}
.card{background:#1d1d1d;border:1px solid #333;border-radius:14px;padding:16px;max-width:760px;margin:14px auto}
h1{color:#e8b93c;font-size:22px} input,button{font-size:16px;padding:10px;border-radius:10px;border:1px solid #444;background:#222;color:#eee;margin:4px 0;width:100%;box-sizing:border-box}
button{background:#b8860b;color:#fff;border:0;cursor:pointer;width:auto;padding:9px 16px}
button.red{background:#a33} button.green{background:#2a7} button.gray{background:#444}
table{width:100%;border-collapse:collapse} td,th{padding:8px;border-bottom:1px solid #333;text-align:right;vertical-align:top}
.badge{padding:2px 10px;border-radius:20px;font-size:13px} .on{background:#173;color:#cfc} .off{background:#511;color:#fcc}
form.inline{display:inline} form.inline button{margin:2px} .warn{background:#442;color:#ffd;padding:10px;border-radius:10px}
small{color:#aaa}`;

function page(title, inner) {
  return `<!DOCTYPE html><html lang="ar" dir="rtl"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>${esc(title)}</title><style>${CSS}</style></head>
<body><div class="card"><h1>Inject⁰⁰⁷ — لوحة التحكم</h1>${inner}</div></body></html>`;
}

function adminPage(msg) {
  const rows = Object.values(db.users).map(u => {
    const exp = u.expires ? new Date(u.expires).toLocaleDateString('ar-EG') : 'بدون انتهاء';
    const last = u.lastLogin ? new Date(u.lastLogin).toLocaleString('ar-EG') : '—';
    return `<tr><td><b>${esc(u.username)}</b><br><small>${esc(u.device || '')}</small></td>
<td><span class="badge ${u.enabled ? 'on' : 'off'}">${u.enabled ? 'مفعّل' : 'موقوف'}</span><br><small>انتهاء: ${exp}</small></td>
<td><small>آخر دخول: ${last}</small></td>
<td>
<form class="inline" method="post" action="/admin/toggle"><input type="hidden" name="username" value="${esc(u.username)}">
<button class="${u.enabled ? 'red' : 'green'}">${u.enabled ? 'إيقاف' : 'تفعيل'}</button></form>
<form class="inline" method="post" action="/admin/delete" onsubmit="return confirm('حذف الحساب نهائيًا؟')">
<input type="hidden" name="username" value="${esc(u.username)}"><button class="gray">حذف</button></form>
<form method="post" action="/admin/reset"><input type="hidden" name="username" value="${esc(u.username)}">
<input name="password" placeholder="كلمة سر جديدة" required><button class="gray">تغيير كلمة السر</button></form>
</td></tr>`;
  }).join('');
  return page('لوحة التحكم', `
${ADMIN_PASS === 'change-me-now' ? '<div class="warn">⚠️ كلمة سر الأدمن لسه الافتراضية! غيّر ADMIN_PASS في إعدادات الاستضافة فورًا.</div>' : ''}
${msg ? `<p>${esc(msg)}</p>` : ''}
<h3>إضافة حساب</h3>
<form method="post" action="/admin/add">
<input name="username" placeholder="اسم المستخدم" required>
<input name="password" placeholder="كلمة السر" required>
<input name="days" type="number" min="0" placeholder="مدة الصلاحية بالأيام (فاضي = بدون انتهاء)">
<button>إضافة الحساب</button></form>
<h3>الحسابات</h3>
<table><tr><th>المستخدم</th><th>الحالة</th><th>آخر دخول</th><th>تحكم</th></tr>${rows || '<tr><td colspan="4">مفيش حسابات لسه</td></tr>'}</table>
<p><small>الإيقاف بيمنع فتح التطبيق من أول مرة جاية يفتحه، ولو فاتحه حاليًا هيتقفل خلال دقائق في الفحص الدوري.</small></p>
<form method="post" action="/admin/logout"><button class="gray">خروج</button></form>`);
}


// ---- voice rooms (Inject007 Voice) ----
db.rooms = db.rooms || {};
const GIFTS = {
  heart:{name:'قلب',emoji:'❤️',cost:1}, kiss:{name:'بوسة',emoji:'💋',cost:2},
  rose:{name:'وردة',emoji:'🌹',cost:5}, coffee:{name:'قهوة',emoji:'☕',cost:10},
  chocolate:{name:'شوكولاتة',emoji:'🍫',cost:15}, balloon:{name:'بالونة',emoji:'🎈',cost:20},
  bouquet:{name:'بوكيه ورد',emoji:'💐',cost:30}, cake:{name:'تورتة',emoji:'🎂',cost:40},
  mic:{name:'مايك ذهبي',emoji:'🎤',cost:50}, guitar:{name:'جيتار',emoji:'🎸',cost:80},
  ring:{name:'خاتم',emoji:'💍',cost:100}, crown:{name:'تاج',emoji:'👑',cost:150},
  perfume:{name:'عطر',emoji:'🧴',cost:200}, watch:{name:'ساعة',emoji:'⌚',cost:300},
  trophy:{name:'كأس',emoji:'🏆',cost:400}, diamond:{name:'ماسة',emoji:'💎',cost:500},
  car:{name:'سيارة',emoji:'🚗',cost:800}, lion:{name:'أسد',emoji:'🦁',cost:1000},
  yacht:{name:'يخت',emoji:'🛥️',cost:2000}, plane:{name:'طيارة خاصة',emoji:'✈️',cost:3000},
  castle:{name:'قصر',emoji:'🏰',cost:5000}, rocket:{name:'صاروخ',emoji:'🚀',cost:8000},
  island:{name:'جزيرة',emoji:'🏝️',cost:10000}, galaxy:{name:'مجرة',emoji:'🌌',cost:20000},
  vipcrown:{name:'تاج VIP',emoji:'👑',cost:300,vip:true}, vipcar:{name:'عربية VIP ذهبية',emoji:'🏎️',cost:2500,vip:true},
  vipdragon:{name:'تنين VIP',emoji:'🐉',cost:15000,vip:true}
};
db.giftPrices=db.giftPrices||{};
function giftsCatalog(){const o={};for(const [k,g] of Object.entries(GIFTS))o[k]=Object.assign({},g,{cost:db.giftPrices[k]!=null?db.giftPrices[k]:g.cost});return o;}
function vipOf(u){if(!u||!u.vipLevel||(u.vipExpires&&Date.now()>u.vipExpires))return{level:0,expires:null};return{level:u.vipLevel,expires:u.vipExpires||null};}
function levelOf(u){return 1+Math.floor(Math.sqrt(Math.max(0,u.points||0)/500));}
function profileOf(u){const v=vipOf(u);return{avatar:u.avatar||'👤',bio:u.bio||'',level:levelOf(u),vipLevel:v.level,vipExpires:v.expires};}
function notify(u,text){u.notifications=u.notifications||[];u.notifications.push({id:crypto.randomBytes(6).toString('hex'),text:String(text).slice(0,300),at:Date.now(),read:false});if(u.notifications.length>50)u.notifications=u.notifications.slice(-50);}
function roomPublic(r){return {id:r.id,name:r.name,owner:r.owner,created:r.created,locked:!!r.locked,
  members:Object.keys(r.members||{}).length,persistent:true,
  seats:(r.seats||[]).map(x=>{const u=x.user?db.users[x.user]:null;const v=u?vipOf(u):{level:0};
    return{user:x.user||null,displayName:u?(u.displayName||u.username):null,avatar:u?(u.avatar||'👤'):null,
    vipLevel:v.level,level:u?levelOf(u):0,locked:!!x.locked,mic:!!x.mic,muted:!!x.muted};})};}
function newRoom(name,owner){const id=crypto.randomBytes(6).toString('hex');
  const r={id,name:String(name||'غرفة صوتية').slice(0,60),owner,created:Date.now(),
    members:{},persistent:true,seats:Array.from({length:13},()=>({user:null,locked:false,mic:false})),events:[],seq:0};
  db.rooms[id]=r;return r;}
function roomEvent(r,type,data){r.seq=(r.seq||0)+1;const e=Object.assign({seq:r.seq,type,at:Date.now()},data||{});
  r.events.push(e);if(r.events.length>200)r.events=r.events.slice(-200);return e;}
for(const r of Object.values(db.rooms)){r.persistent=true;r.members=r.members||{};r.events=r.events||[];
  if(!Array.isArray(r.seats)||r.seats.length!==13)r.seats=Array.from({length:13},(_,i)=>(r.seats&&r.seats[i])||{user:null,locked:false,mic:false});}
if(!Object.keys(db.rooms).length){newRoom('غرفة Inject⁰⁰⁷ العامة','admin');}
save();
const voiceSockets=new Map(); // socket -> {username,roomId}
function wsSend(sock,opcode,payload){try{
  const len=payload.length;let head;
  if(len<126){head=Buffer.from([0x80|opcode,len]);}
  else if(len<65536){head=Buffer.alloc(4);head[0]=0x80|opcode;head[1]=126;head.writeUInt16BE(len,2);}
  else{head=Buffer.alloc(10);head[0]=0x80|opcode;head[1]=127;head.writeBigUInt64BE(BigInt(len),2);}
  sock.write(Buffer.concat([head,payload]));}catch(e){}}
function wsBroadcast(roomId,except,opcode,payload){
  for(const [sock,info] of voiceSockets) if(info.roomId===roomId&&sock!==except) wsSend(sock,opcode,payload);}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://x');
  const ip = req.headers['x-forwarded-for'] || req.socket.remoteAddress || '';
  try {
    if (url.pathname === '/' && req.method === 'GET') {
      if (isAdmin(req)) return html(res, adminPage(url.searchParams.get('msg') || ''));
      return html(res, page('دخول الأدمن', `
<form method="post" action="/admin/login">
<input name="username" placeholder="اسم مستخدم الأدمن" required>
<input name="password" type="password" placeholder="كلمة سر الأدمن" required>
<button>دخول لوحة التحكم</button></form>`));
    }
    if (url.pathname === '/health') return json(res, 200, { ok: true });

    if (url.pathname === '/api/login' && req.method === 'POST') {
      if (rateLimited(ip)) return json(res, 429, { ok: false, message: 'محاولات كتير، استنى دقيقة' });
      const b = await readBody(req);
      const u = findUserByIdentifier(b.identifier || b.username || b.email || b.phone);
      if (!u || !checkPass(b.password || '', u.passHash))
        return json(res, 401, { ok: false, message: 'الجيميل/الرقم أو كلمة السر غلط' });
      const st = userStatus(u);
      if (!st.ok) return json(res, 403, st);
      const dc = deviceCheck(u, b.deviceId, b.device);
      if (!dc.ok) return json(res, 403, dc);
      const token = crypto.randomBytes(24).toString('hex');
      db.sessions[token] = { username: u.username, created: Date.now(), deviceId: dc.id };
      u.lastLogin = Date.now(); u.device = String(b.device || '').slice(0, 120);
      save();
      if(u.points==null)u.points=1000; if(u.diamonds==null)u.diamonds=100; return json(res, 200, Object.assign({ ok: true, token, username: u.username, displayName: u.displayName||u.username, email: u.email||'', phone: u.phone||'', points: u.points, diamonds: u.diamonds, expires: u.expires || null, message: 'أهلًا بيك' }, profileOf(u), appInfo(u)));
    }
    if (url.pathname === '/api/check' && req.method === 'POST') {
      if (rateLimited(ip)) return json(res, 429, { ok: false, message: 'محاولات كتير' });
      const b = await readBody(req);
      const s = db.sessions[String(b.token || '')];
      if (!s || s.username !== String(b.username || '').trim())
        return json(res, 401, { ok: false, message: 'الجلسة انتهت، سجّل دخول تاني' });
      const u = db.users[s.username];
      const st = userStatus(u);
      if (!st.ok) return json(res, 403, st);
      const dc = deviceCheck(u, b.deviceId, b.device);
      if (!dc.ok) return json(res, 403, dc);
      s.deviceId = dc.id; save();
      return json(res, 200, Object.assign({ ok: true, expires: u.expires || null }, appInfo(u)));
    }


    // ---- user cloud files ----
    if (url.pathname === '/api/files' && req.method === 'GET') {
      const u = authUser(req);
      if (!u) return json(res, 401, { ok: false, message: 'الجلسة انتهت، سجّل دخول تاني' });
      return json(res, 200, { ok: true, files: (u.files || []).map(fileMeta) });
    }
    const dl = url.pathname.match(/^\/api\/files\/([a-f0-9]+)\/download$/);
    if (dl && req.method === 'GET') {
      const u = authUser(req);
      if (!u) return json(res, 401, { ok: false, message: 'الجلسة انتهت، سجّل دخول تاني' });
      const f = (u.files || []).find(x => x.id === dl[1]);
      if (!f) return json(res, 404, { ok: false, message: 'الملف مش موجود في حسابك' });
      return json(res, 200, { ok: true, name: f.name, size: f.size, dataBase64: f.dataBase64 });
    }

    if (url.pathname === '/api/files/seen' && req.method === 'POST') {
      const u = authUser(req);
      if (!u) return json(res, 401, { ok: false, message: 'الجلسة انتهت، سجّل دخول تاني' });
      u.filesSeenAt = Date.now(); save();
      return json(res, 200, { ok: true, newFiles: 0 });
    }
    if (url.pathname === '/api/files/deletions' && req.method === 'GET') {
      const u = authUser(req);
      if (!u) return json(res, 401, { ok: false, message: 'الجلسة انتهت، سجّل دخول تاني' });
      return json(res, 200, { ok: true, deletions: u.tombstones || [] });
    }
    if (url.pathname === '/api/files/deletions/ack' && req.method === 'POST') {
      const u = authUser(req);
      if (!u) return json(res, 401, { ok: false, message: 'الجلسة انتهت، سجّل دخول تاني' });
      const b = await readBody(req);
      const ids = Array.isArray(b.ids) ? b.ids.map(String) : [];
      u.tombstones = (u.tombstones || []).filter(t => !ids.includes(t.fileId));
      save();
      return json(res, 200, { ok: true, remaining: u.tombstones.length });
    }


    // ---- voice rooms API ----
    if (url.pathname === '/api/voice/register' && req.method === 'POST') {
      if (rateLimited(ip)) return json(res,429,{ok:false,message:'محاولات كتير، استنى دقيقة'});
      const b=await readBody(req);
      const email=normEmail(b.email), phone=normPhone(b.phone);
      const displayName=String(b.displayName||b.name||'').trim().slice(0,40);
      let name=String(b.username||'').trim().slice(0,30);
      if(String(b.password||'').length<4)
        return json(res,400,{ok:false,message:'كلمة السر 4 على الأقل'});
      if(!email&&!phone&&!name)
        return json(res,400,{ok:false,message:'اكتب الجيميل أو رقم الموبايل'});
      if(email&&!validEmail(email))
        return json(res,400,{ok:false,message:'اكتب جيميل صحيح'});
      if(phone&&!validPhone(phone))
        return json(res,400,{ok:false,message:'اكتب رقم موبايل صحيح'});
      if(email&&findUserByIdentifier(email))
        return json(res,409,{ok:false,message:'الجيميل ده مسجل، سجّل دخول'});
      if(phone&&findUserByIdentifier(phone))
        return json(res,409,{ok:false,message:'الرقم ده مسجل، سجّل دخول'});
      if(name&&db.users[name])
        return json(res,409,{ok:false,message:'الحساب موجود، سجّل دخول'});
      if(!name){
        let base=email?email.split('@')[0].replace(/[^a-zA-Z0-9_.-]/g,''):phone.replace(/\D/g,'');
        if(base.length<3)base='user'+base;
        name=base.slice(0,24); let n=1;
        while(db.users[name]){n++;name=base.slice(0,20)+n;}
      } else if(name.length<3)
        return json(res,400,{ok:false,message:'اسم المستخدم 3 حروف على الأقل'});
      db.users[name]={username:name,displayName:displayName||name,email:email||'',phone:phone||'',
        passHash:hashPass(b.password),enabled:true,expires:null,
        created:Date.now(),lastLogin:null,device:'',files:[],points:1000,diamonds:100,voice:true};
      save(); return json(res,200,{ok:true,username:name,displayName:displayName||name,
        message:'تم إنشاء الحساب، سجّل دخول بالجيميل أو الرقم'});
    }
    if (url.pathname.startsWith('/api/voice/')) {
      const u=authUser(req);
      if(!u) return json(res,401,{ok:false,message:'الجلسة انتهت، سجّل دخول تاني'});
      if(u.points==null)u.points=1000; if(u.diamonds==null)u.diamonds=100;
      if(url.pathname==='/api/voice/me'&&req.method==='GET')
        return json(res,200,Object.assign({ok:true,username:u.username,displayName:u.displayName||u.username,email:u.email||'',phone:u.phone||'',points:u.points,diamonds:u.diamonds,gifts:giftsCatalog(),
          notifications:(u.notifications||[]).filter(n=>!n.read).length},profileOf(u)));
      if(url.pathname==='/api/voice/profile'&&req.method==='POST'){
        const b=await readBody(req);
        if(b.displayName)u.displayName=String(b.displayName).trim().slice(0,40);
        if(b.avatar!=null)u.avatar=String(b.avatar).trim().slice(0,8)||'👤';
        if(b.bio!=null)u.bio=String(b.bio).trim().slice(0,120);
        save();return json(res,200,Object.assign({ok:true,message:'تم حفظ البروفايل',displayName:u.displayName},profileOf(u)));}
      if(url.pathname==='/api/voice/notifications'&&req.method==='GET'){
        const list=(u.notifications||[]).slice().reverse();
        for(const n of (u.notifications||[]))n.read=true;save();
        return json(res,200,{ok:true,notifications:list});}
      if(url.pathname==='/api/voice/rooms'&&req.method==='GET')
        return json(res,200,{ok:true,rooms:Object.values(db.rooms).sort((a,b)=>(a.created||0)-(b.created||0)).map(roomPublic)});
      if(url.pathname==='/api/voice/rooms'&&req.method==='POST'){
        const b=await readBody(req); const r=newRoom(b.name,u.username);
        roomEvent(r,'system',{text:'تم إنشاء الغرفة'}); save();
        return json(res,200,{ok:true,room:roomPublic(r)});}
      const vm=url.pathname.match(/^\/api\/voice\/rooms\/([a-f0-9]+)\/(join|leave|seat|chat|gift|state|mic)$/);
      if(vm){
        const r=db.rooms[vm[1]]; if(!r) return json(res,404,{ok:false,message:'الغرفة مش موجودة'});
        const act=vm[2];
        if(act==='state'&&req.method==='GET'){
          const since=parseInt(url.searchParams.get('since')||'0',10)||0;
          return json(res,200,Object.assign({ok:true,room:roomPublic(r),points:u.points,diamonds:u.diamonds,seq:r.seq||0},profileOf(u),{
            events:(r.events||[]).filter(e=>e.seq>since)}));}
        const b=await readBody(req);
        if(act==='join'){
          if(r.locked&&r.owner!==u.username)return json(res,403,{ok:false,message:'الغرفة مقفولة من الإدارة'});
          r.members[u.username]=Date.now();const v=vipOf(u);
          roomEvent(r,'join',{user:u.username,vipLevel:v.level,avatar:u.avatar||'👤',
            text:(v.level?'👑 VIP'+v.level+' ':'')+(u.displayName||u.username)+' دخل الغرفة'});save();
          return json(res,200,Object.assign({ok:true,room:roomPublic(r),seq:r.seq,points:u.points,diamonds:u.diamonds},profileOf(u)));}
        if(act==='leave'){delete r.members[u.username];
          for(const st of r.seats) if(st.user===u.username){st.user=null;st.mic=false;}
          roomEvent(r,'leave',{user:u.username,text:u.username+' خرج'});save();
          return json(res,200,{ok:true});}
        if(act==='seat'){const i=parseInt(b.seat,10);
          if(!(i>=0&&i<13)) return json(res,400,{ok:false,message:'مقعد غلط'});
          const st=r.seats[i];
          if(b.action==='lock'||b.action==='unlock'){
            if(r.owner!==u.username) return json(res,403,{ok:false,message:'صاحب الغرفة بس يقفل المقاعد'});
            st.locked=b.action==='lock'; if(st.locked&&st.user&&st.user!==u.username){st.user=null;st.mic=false;}
          } else if(b.action==='take'){
            if(st.locked) return json(res,403,{ok:false,message:'المقعد مقفل'});
            if(st.user&&st.user!==u.username) return json(res,409,{ok:false,message:'المقعد مشغول'});
            for(const x of r.seats) if(x.user===u.username){x.user=null;x.mic=false;}
            st.user=u.username;
          } else if(b.action==='leave'){ if(st.user===u.username){st.user=null;st.mic=false;} }
          else if(b.action==='kick'||b.action==='mute'||b.action==='unmute'){
            if(r.owner!==u.username)return json(res,403,{ok:false,message:'صاحب الغرفة بس'});
            if(b.action==='kick'&&st.user){delete r.members[st.user];
              roomEvent(r,'kick',{user:st.user,text:st.user+' اتطرد من الغرفة'});st.user=null;st.mic=false;}
            else{st.muted=b.action==='mute';if(st.muted)st.mic=false;}
          }
          roomEvent(r,'seat',{user:u.username,seat:i});save();
          return json(res,200,{ok:true,room:roomPublic(r)});}
        if(act==='mic'){for(const st of r.seats) if(st.user===u.username){if(st.muted&&b.on)return json(res,403,{ok:false,message:'انت مكتوم من صاحب الغرفة'});st.mic=!!b.on;}
          roomEvent(r,'mic',{user:u.username,on:!!b.on});save();
          return json(res,200,{ok:true,room:roomPublic(r)});}
        if(act==='chat'){const text=String(b.text||'').trim().slice(0,300);
          if(!text) return json(res,400,{ok:false,message:'اكتب رسالة'});
          const e=roomEvent(r,'chat',{user:u.username,displayName:u.displayName||u.username,vipLevel:vipOf(u).level,level:levelOf(u),text});save();
          return json(res,200,{ok:true,event:e});}
        if(act==='gift'){const g=giftsCatalog()[b.gift];
          if(!g) return json(res,400,{ok:false,message:'هدية مش موجودة'});
          if(g.vip&&!vipOf(u).level)return json(res,403,{ok:false,message:'الهدية دي للـ VIP بس 👑'});
          if((u.diamonds||0)<g.cost) return json(res,403,{ok:false,message:'الماس 💎 مش كفاية، اشحن من الأدمن',diamonds:u.diamonds||0});
          u.diamonds-=g.cost; u.points=(u.points||0)+g.cost;
          const e=roomEvent(r,'gift',{user:u.username,gift:b.gift,emoji:g.emoji,
            giftName:g.name,cost:g.cost,to:String(b.to||'الغرفة').slice(0,30)});save();
          return json(res,200,{ok:true,event:e,points:u.points,diamonds:u.diamonds});}
      }
      return json(res,404,{ok:false,message:'not found'});
    }

    // ---- admin API (for in-app إدارة الحسابات) ----
    if (url.pathname.startsWith('/api/admin/')) {
      if (url.pathname === '/api/admin/login' && req.method === 'POST') {
        if (rateLimited(ip)) return json(res, 429, { ok: false, message: 'محاولات كتير، استنى دقيقة' });
        const b = await readBody(req);
        if (b.username === ADMIN_USER && b.password === ADMIN_PASS) {
          const t = crypto.randomBytes(24).toString('hex');
          adminSessions.add(t);
          return json(res, 200, { ok: true, token: t, message: 'أهلًا بيك يا مسؤول' });
        }
        return json(res, 401, { ok: false, message: 'بيانات الأدمن غلط' });
      }
      if (!isAdminApi(req)) return json(res, 401, { ok: false, message: 'جلسة الإدارة انتهت، ادخل تاني' });

      // ---- admin voice control ----
      if (url.pathname === '/api/admin/voice/overview' && req.method === 'GET') {
        const us=Object.values(db.users);
        return json(res,200,{ok:true,
          stats:{users:us.length,rooms:Object.keys(db.rooms||{}).length,
            diamonds:us.reduce((a,u)=>a+(u.diamonds||0),0),points:us.reduce((a,u)=>a+(u.points||0),0),
            vip:us.filter(u=>vipOf(u).level).length,
            online:Object.values(db.rooms||{}).reduce((a,r)=>a+Object.keys(r.members||{}).length,0)},
          users:us.map(u=>Object.assign(publicUser(u),{points:u.points||0,diamonds:u.diamonds||0},profileOf(u))),
          rooms:Object.values(db.rooms||{}).map(roomPublic), settings:db.settings, gifts:giftsCatalog()});
      }
      if(url.pathname==='/api/admin/voice/broadcast'&&req.method==='POST'){
        const b=await readBody(req);const text=String(b.text||'').trim().slice(0,300);
        if(!text)return json(res,400,{ok:false,message:'اكتب الإعلان'});
        if(b.roomId&&db.rooms[b.roomId]){roomEvent(db.rooms[b.roomId],'announce',{user:'الإدارة',text:'📢 '+text});}
        else{for(const u of Object.values(db.users))notify(u,'📢 '+text);
          for(const r of Object.values(db.rooms||{}))roomEvent(r,'announce',{user:'الإدارة',text:'📢 '+text});}
        save();return json(res,200,{ok:true,message:'تم إرسال الإعلان 📢'});}
      if(url.pathname==='/api/admin/voice/vip'&&req.method==='POST'){
        const b=await readBody(req);const u=findUserByIdentifier(b.identifier||b.username);
        if(!u)return json(res,404,{ok:false,message:'الحساب مش موجود'});
        const lvl=Math.max(0,Math.min(5,parseInt(b.level,10)||0));
        const days=parseInt(b.days,10)||0;
        u.vipLevel=lvl;u.vipExpires=lvl?(days>0?Date.now()+days*86400000:null):null;
        notify(u,lvl?('👑 مبروك! بقيت VIP'+lvl+(days?' لمدة '+days+' يوم':'')):'تم إلغاء VIP من حسابك');
        save();return json(res,200,{ok:true,username:u.username,vipLevel:lvl,vipExpires:u.vipExpires,
          message:lvl?('👑 VIP'+lvl+' لـ '+(u.displayName||u.username)):'تم إلغاء VIP من '+u.username});}
      if(url.pathname==='/api/admin/voice/gift-price'&&req.method==='POST'){
        const b=await readBody(req);if(!GIFTS[b.gift])return json(res,404,{ok:false,message:'هدية مش موجودة'});
        const cost=Math.max(0,parseInt(b.cost,10)||0);db.giftPrices[b.gift]=cost;save();
        return json(res,200,{ok:true,message:'سعر '+GIFTS[b.gift].name+' بقى 💎'+cost,gifts:giftsCatalog()});}
      const rl=url.pathname.match(/^\/api\/admin\/voice\/rooms\/([a-f0-9]+)\/lock$/);
      if(rl&&req.method==='POST'){const b=await readBody(req);const r=(db.rooms||{})[rl[1]];
        if(!r)return json(res,404,{ok:false,message:'الغرفة مش موجودة'});
        r.locked=typeof b.locked==='boolean'?b.locked:!r.locked;save();
        return json(res,200,{ok:true,locked:r.locked,message:r.locked?'🔒 اتقفلت غرفة '+r.name:'🔓 اتفتحت غرفة '+r.name});}
      const av=url.pathname.match(/^\/api\/admin\/voice\/(points|diamonds|rooms\/([a-f0-9]+)\/delete)$/);
      if(av&&req.method==='POST'){
        const b=await readBody(req);
        if(av[1]==='points'||av[1]==='diamonds'){
          const u=findUserByIdentifier(b.identifier||b.username||b.email||b.phone);
          if(!u) return json(res,404,{ok:false,message:'الحساب مش موجود'});
          const amt=parseInt(b.amount,10)||0;
          if(av[1]==='diamonds'){u.diamonds=Math.max(0,(u.diamonds||0)+amt);if(amt>0)notify(u,'💎 اتشحن لك '+amt+' ماس، رصيدك '+u.diamonds);save();
            return json(res,200,{ok:true,diamonds:u.diamonds,username:u.username,
              message:'💎 ماس '+(u.displayName||u.username)+': '+u.diamonds});}
          u.points=Math.max(0,(u.points||0)+amt);save();
          return json(res,200,{ok:true,points:u.points,message:'نقاط '+u.username+': '+u.points});}
        const r=(db.rooms||{})[av[2]];
        if(!r) return json(res,404,{ok:false,message:'الغرفة مش موجودة'});
        delete db.rooms[av[2]];save();
        return json(res,200,{ok:true,message:'تم حذف غرفة '+r.name});
      }
      if (url.pathname === '/api/admin/users' && req.method === 'GET') {
        return json(res, 200, { ok: true, users: Object.values(db.users).map(publicUser) });
      }
      if (url.pathname === '/api/admin/settings' && req.method === 'GET') {
        return json(res, 200, { ok: true, settings: db.settings });
      }
      if (url.pathname === '/api/admin/settings' && req.method === 'POST') {
        const b = await readBody(req);
        if (b.maintenance) {
          db.settings.maintenance = {
            on: !!b.maintenance.on,
            message: String(b.maintenance.message || '').slice(0, 300) ||
              'التطبيق في وضع الصيانة، جرّب بعد شوية.'
          };
        }
        if (b.update) {
          db.settings.update = {
            latestVersionCode: parseInt(b.update.latestVersionCode, 10) || 0,
            apkUrl: String(b.update.apkUrl || '').trim().slice(0, 500),
            message: String(b.update.message || '').slice(0, 300),
            force: !!b.update.force
          };
        }
        save();
        return json(res, 200, { ok: true, settings: db.settings, message: 'تم حفظ الإعدادات' });
      }
      if (url.pathname === '/api/admin/users' && req.method === 'POST') {
        const b = await readBody(req);
        const name = String(b.username || '').trim();
        if (!name || !b.password) return json(res, 400, { ok: false, message: 'اكتب اسم المستخدم وكلمة السر' });
        if (db.users[name]) return json(res, 409, { ok: false, message: 'الحساب موجود أصلًا' });
        const days = parseInt(b.days, 10);
        db.users[name] = { username: name, passHash: hashPass(b.password), enabled: true,
          expires: days > 0 ? Date.now() + days * 86400000 : null,
          created: Date.now(), lastLogin: null, device: '', files: [] };
        save();
        return json(res, 200, { ok: true, user: publicUser(db.users[name]), message: 'تمت إضافة حساب ' + name });
      }
      const fm = url.pathname.match(/^\/api\/admin\/users\/([^/]+)\/files(?:\/([a-f0-9]+))?$/);
      if (fm) {
        const name = decodeURIComponent(fm[1]);
        const u = db.users[name];
        if (!u) return json(res, 404, { ok: false, message: 'الحساب مش موجود' });
        u.files = u.files || [];
        if (req.method === 'GET' && !fm[2])
          return json(res, 200, { ok: true, files: u.files.map(fileMeta) });
        if (req.method === 'POST' && !fm[2]) {
          const b = await readBody(req);
          const filename = String(b.filename || '').split(/[\\/]/).pop().trim().slice(0, 200);
          const data = String(b.dataBase64 || '');
          if (!filename || !data) return json(res, 400, { ok: false, message: 'اختار ملف الأول' });
          let buf;
          try { buf = Buffer.from(data, 'base64'); } catch (e) { buf = Buffer.alloc(0); }
          if (!buf.length) return json(res, 400, { ok: false, message: 'الملف فاضي أو تالف' });
          if (buf.length > MAX_FILE) return json(res, 413, { ok: false, message: 'الملف أكبر من 5 ميجا' });
          const f = { id: crypto.randomBytes(12).toString('hex'), name: filename,
            size: buf.length, uploaded: Date.now(), dataBase64: buf.toString('base64') };
          u.files.push(f); save();
          return json(res, 200, { ok: true, file: fileMeta(f), message: 'تم رفع ' + filename + ' لحساب ' + name });
        }
        if (req.method === 'DELETE' && !fm[2]) {
          const fromUser = url.searchParams.get('fromUser') === '1';
          const gone = u.files; const n = gone.length;
          if (fromUser && n) {
            u.tombstones = u.tombstones || [];
            for (const f of gone) u.tombstones.push({ fileId: f.id, filename: f.name, at: Date.now() });
          }
          u.files = []; save();
          return json(res, 200, { ok: true, deleted: n, fromUser,
            message: 'تم حذف كل ملفات ' + name + ' (' + n + ')' + (fromUser ? ' وهيتمسحوا من عند المستخدم كمان' : ' من السحابة بس') });
        }
        if (req.method === 'DELETE' && fm[2]) {
          const i = u.files.findIndex(x => x.id === fm[2]);
          if (i < 0) return json(res, 404, { ok: false, message: 'الملف مش موجود' });
          const fromUser = url.searchParams.get('fromUser') === '1';
          const gone = u.files.splice(i, 1)[0];
          if (fromUser) {
            u.tombstones = u.tombstones || [];
            u.tombstones.push({ fileId: gone.id, filename: gone.name, at: Date.now() });
          }
          save();
          return json(res, 200, { ok: true, fromUser,
            message: 'تم حذف ' + gone.name + (fromUser ? ' وهيتمسح من عند المستخدم كمان' : ' من السحابة بس') });
        }
        return json(res, 404, { ok: false, message: 'not found' });
      }
      const m = url.pathname.match(/^\/api\/admin\/users\/([^/]+)(\/(toggle|password|unbind-device|expiry))?$/);
      if (m) {
        const name = decodeURIComponent(m[1]);
        const action = m[3] || '';
        if (!db.users[name]) return json(res, 404, { ok: false, message: 'الحساب مش موجود' });
        if (req.method === 'DELETE' && !action) {
          delete db.users[name]; killSessions(name); save();
          return json(res, 200, { ok: true, message: 'تم حذف ' + name });
        }
        const b = await readBody(req);
        if (req.method === 'POST' && action === 'toggle') {
          db.users[name].enabled = (typeof b.enabled === 'boolean') ? b.enabled : !db.users[name].enabled;
          if (!db.users[name].enabled) killSessions(name);
          save();
          return json(res, 200, { ok: true, user: publicUser(db.users[name]),
            message: (db.users[name].enabled ? 'تم تفعيل ' : 'تم إيقاف ') + name });
        }
        if (req.method === 'POST' && action === 'unbind-device') {
          delete db.users[name].boundDeviceId;
          delete db.users[name].boundDeviceName;
          delete db.users[name].boundDeviceAt;
          killSessions(name); save();
          return json(res, 200, { ok: true, user: publicUser(db.users[name]),
            message: 'تم فك ربط جهاز ' + name + '، أول جهاز يدخل بعد كده هيرتبط بيه الحساب' });
        }
        if (req.method === 'POST' && action === 'expiry') {
          const days=parseInt(b.days,10)||0;
          db.users[name].expires=days>0?Date.now()+days*86400000:null;save();
          return json(res,200,{ok:true,expires:db.users[name].expires,
            message:days>0?('صلاحية '+name+' '+days+' يوم'):('صلاحية '+name+' بدون انتهاء')});
        }
        if (req.method === 'POST' && action === 'password') {
          if (!b.password) return json(res, 400, { ok: false, message: 'اكتب كلمة سر جديدة' });
          db.users[name].passHash = hashPass(b.password); killSessions(name); save();
          return json(res, 200, { ok: true, message: 'تم تغيير كلمة سر ' + name });
        }
      }
      return json(res, 404, { ok: false, message: 'not found' });
    }

    // admin actions
    if (url.pathname.startsWith('/admin/')) {
      if (url.pathname === '/admin/login' && req.method === 'POST') {
        if (rateLimited(ip)) return html(res, page('خطأ', '<p>محاولات كتير، استنى دقيقة</p>'));
        const b = await readBody(req);
        if (b.username === ADMIN_USER && b.password === ADMIN_PASS) {
          const t = crypto.randomBytes(24).toString('hex');
          adminSessions.add(t);
          res.writeHead(302, { Location: '/', 'Set-Cookie': `admin=${t}; HttpOnly; Path=/; Max-Age=86400` });
          return res.end();
        }
        return html(res, page('خطأ', '<p>بيانات الأدمن غلط</p><a href="/">رجوع</a>'));
      }
      if (!isAdmin(req)) return redirect(res, '/');
      const b = await readBody(req);
      const name = String(b.username || '').trim();
      if (url.pathname === '/admin/logout') {
        const m = (req.headers.cookie || '').match(/admin=([a-f0-9]+)/);
        if (m) adminSessions.delete(m[1]);
        return redirect(res, '/');
      }
      if (url.pathname === '/admin/add') {
        if (!name || !b.password) return redirect(res, '/?msg=' + encodeURIComponent('اكتب اسم المستخدم وكلمة السر'));
        if (db.users[name]) return redirect(res, '/?msg=' + encodeURIComponent('الحساب موجود أصلًا'));
        const days = parseInt(b.days, 10);
        db.users[name] = {
          username: name, passHash: hashPass(b.password), enabled: true,
          expires: days > 0 ? Date.now() + days * 86400000 : null,
          created: Date.now(), lastLogin: null, device: '', files: []
        };
        save();
        return redirect(res, '/?msg=' + encodeURIComponent('تمت إضافة حساب ' + name));
      }
      if (url.pathname === '/admin/toggle' && db.users[name]) {
        db.users[name].enabled = !db.users[name].enabled;
        if (!db.users[name].enabled) {
          for (const t of Object.keys(db.sessions))
            if (db.sessions[t].username === name) delete db.sessions[t];
        }
        save();
        return redirect(res, '/?msg=' + encodeURIComponent((db.users[name].enabled ? 'تم تفعيل ' : 'تم إيقاف ') + name));
      }
      if (url.pathname === '/admin/delete') {
        delete db.users[name];
        for (const t of Object.keys(db.sessions))
          if (db.sessions[t].username === name) delete db.sessions[t];
        save();
        return redirect(res, '/?msg=' + encodeURIComponent('تم حذف ' + name));
      }
      if (url.pathname === '/admin/reset' && db.users[name] && b.password) {
        db.users[name].passHash = hashPass(b.password);
        for (const t of Object.keys(db.sessions))
          if (db.sessions[t].username === name) delete db.sessions[t];
        save();
        return redirect(res, '/?msg=' + encodeURIComponent('تم تغيير كلمة سر ' + name));
      }
      return redirect(res, '/');
    }
    json(res, 404, { ok: false, message: 'not found' });
  } catch (e) {
    console.error(e);
    json(res, 500, { ok: false, message: 'server error' });
  }
});

// WebSocket PCM voice relay: /ws/voice?token=..&room=..
server.on('upgrade',(req,sock)=>{
  const url=new URL(req.url,'http://x');
  if(url.pathname!=='/ws/voice'){sock.destroy();return;}
  const sess=db.sessions[String(url.searchParams.get('token')||'')];
  const roomId=String(url.searchParams.get('room')||'');
  if(!sess||!db.rooms[roomId]){sock.destroy();return;}
  const key=req.headers['sec-websocket-key']||'';
  const accept=crypto.createHash('sha1').update(key+'258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64');
  sock.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: '+accept+'\r\n\r\n');
  voiceSockets.set(sock,{username:sess.username,roomId});
  let buf=Buffer.alloc(0);
  sock.on('data',chunk=>{buf=Buffer.concat([buf,chunk]);
    while(buf.length>=2){const opcode=buf[0]&0x0f;const masked=(buf[1]&0x80)!==0;
      let len=buf[1]&0x7f,off=2;
      if(len===126){if(buf.length<4)return;len=buf.readUInt16BE(2);off=4;}
      else if(len===127){if(buf.length<10)return;len=Number(buf.readBigUInt64BE(2));off=10;}
      if(len>262144){sock.destroy();return;}
      const maskOff=off; if(masked)off+=4;
      if(buf.length<off+len)return;
      let payload=Buffer.from(buf.slice(off,off+len));
      if(masked){const m=buf.slice(maskOff,maskOff+4);
        for(let i=0;i<payload.length;i++)payload[i]^=m[i%4];}
      buf=buf.slice(off+len);
      if(opcode===8){sock.end();return;}
      if(opcode===9){wsSend(sock,10,payload);continue;}
      if(opcode===1||opcode===2) wsBroadcast(roomId,sock,opcode,payload);
    }});
  const bye=()=>voiceSockets.delete(sock);
  sock.on('close',bye);sock.on('error',bye);
});
server.listen(PORT, () => console.log('Inject007 remote server on port', PORT));
