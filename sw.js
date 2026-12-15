/* VRTU S7: decrypts the guide's files in your browser once the right password is entered */
const DB='vrtu-lock',ST='k';let KEY=null,MAN=null,BASE=new URL('./',self.registration.scope).href;const PK={};
const idb=()=>new Promise((res,rej)=>{const r=indexedDB.open(DB,1);r.onupgradeneeded=()=>r.result.createObjectStore(ST);r.onsuccess=()=>res(r.result);r.onerror=()=>rej(r.error)});
const put=async v=>{const d=await idb();return new Promise(r=>{const t=d.transaction(ST,'readwrite');t.objectStore(ST).put(v,'key');t.oncomplete=r})};
const get=async()=>{const d=await idb();return new Promise(r=>{const q=d.transaction(ST).objectStore(ST).get('key');q.onsuccess=()=>r(q.result);q.onerror=()=>r(null)})};
const del=async()=>{const d=await idb();return new Promise(r=>{const t=d.transaction(ST,'readwrite');t.objectStore(ST).delete('key');t.oncomplete=r})};
const dec=async(buf,key)=>crypto.subtle.decrypt({name:'AES-GCM',iv:buf.slice(0,12)},key,buf.slice(12));
/* the key is kept as raw bytes: Safari on iPhone can't pass or store a CryptoKey object inside a service worker */
const imp=raw=>crypto.subtle.importKey('raw',raw,{name:'AES-GCM'},false,['decrypt']);
async function load(){if(KEY&&MAN)return true;const s=await get();if(!s)return false;if(s.exp&&Date.now()>s.exp){await del();return false}
 try{const k=s.raw?await imp(s.raw):s.key;const b=await (await fetch(BASE+'manifest.bin',{cache:'no-cache'})).arrayBuffer();MAN=JSON.parse(new TextDecoder().decode(await dec(b,k)));KEY=k;return true}catch(e){await del();KEY=MAN=null;return false}}
/* encrypted files are bundled in packNN.bin; keep each pack per build version in the Cache API */
async function pack(n){const id=`pack${String(n).padStart(2,'0')}.bin`,k=id+'@'+MAN.v;if(PK[k])return PK[k];
 return PK[k]=(async()=>{const c=await caches.open('vrtu-packs');const u=BASE+id+'?v='+MAN.v;let r=await c.match(u);
  if(!r){r=await fetch(u,{cache:'no-cache'});if(!r.ok)throw new Error('pack '+r.status);await c.put(u,r.clone());
   for(const q of await c.keys())if(!q.url.endsWith('?v='+MAN.v))c.delete(q)}
  return r.arrayBuffer()})().catch(e=>{delete PK[k];throw e})}
self.addEventListener('install',()=>self.skipWaiting());
self.addEventListener('activate',e=>e.waitUntil(self.clients.claim()));
const reply=(e,msg)=>{const p=e.ports&&e.ports[0];if(p)p.postMessage(msg);else if(e.source)e.source.postMessage(msg)};
self.addEventListener('message',e=>{const m=e.data||{};
 if(m.t==='key')e.waitUntil((async()=>{let ok=false;try{await put({raw:m.raw,exp:m.exp||0});KEY=MAN=null;ok=await load()}catch(err){ok=false}reply(e,{t:'ready',ok})})());
 if(m.t==='logout')e.waitUntil((async()=>{await del();KEY=MAN=null;reply(e,{t:'out'})})());});
self.addEventListener('fetch',e=>{const u=new URL(e.request.url);if(!u.href.startsWith(BASE+'app/'))return;
 e.respondWith((async()=>{if(!(await load()))return Response.redirect(BASE,302);
  let p=decodeURIComponent(u.pathname.slice(new URL(BASE+'app/').pathname.length));if(p===''||p.endsWith('/'))p+='index.html';
  const m=MAN.f[p];if(!m)return new Response('Not found',{status:404});
  try{const buf=await pack(m[0]);return new Response(await dec(buf.slice(m[1],m[1]+m[2]),KEY),{headers:{'Content-Type':m[3]+(/^text|json/.test(m[3])?'; charset=utf-8':''),'Cache-Control':'no-store','X-Vrtu':'1'}})}
  catch(err){return new Response('Could not load this file. Check your connection and refresh.',{status:500})}})())});
