/* VRTU S7: decrypts the guide's files in your browser once the right password is entered */
const DB='vrtu-lock',ST='k';let KEY=null,MAN=null,BASE=new URL('./',self.registration.scope).href;
const idb=()=>new Promise((res,rej)=>{const r=indexedDB.open(DB,1);r.onupgradeneeded=()=>r.result.createObjectStore(ST);r.onsuccess=()=>res(r.result);r.onerror=()=>rej(r.error)});
const put=async v=>{const d=await idb();return new Promise(r=>{const t=d.transaction(ST,'readwrite');t.objectStore(ST).put(v,'key');t.oncomplete=r})};
const get=async()=>{const d=await idb();return new Promise(r=>{const q=d.transaction(ST).objectStore(ST).get('key');q.onsuccess=()=>r(q.result);q.onerror=()=>r(null)})};
const del=async()=>{const d=await idb();return new Promise(r=>{const t=d.transaction(ST,'readwrite');t.objectStore(ST).delete('key');t.oncomplete=r})};
const dec=async(buf,key)=>crypto.subtle.decrypt({name:'AES-GCM',iv:buf.slice(0,12)},key,buf.slice(12));
async function load(){if(KEY&&MAN)return true;const s=await get();if(!s)return false;if(s.exp&&Date.now()>s.exp){await del();return false}
 try{const b=await (await fetch(BASE+'enc/manifest.bin',{cache:'no-cache'})).arrayBuffer();MAN=JSON.parse(new TextDecoder().decode(await dec(b,s.key)));KEY=s.key;return true}catch(e){await del();KEY=MAN=null;return false}}
self.addEventListener('install',()=>self.skipWaiting());
self.addEventListener('activate',e=>e.waitUntil(self.clients.claim()));
self.addEventListener('message',e=>{const m=e.data||{};
 if(m.t==='key')e.waitUntil((async()=>{await put({key:m.key,exp:m.exp||0});KEY=MAN=null;const ok=await load();e.source&&e.source.postMessage({t:'ready',ok})})());
 if(m.t==='logout')e.waitUntil((async()=>{await del();KEY=MAN=null;e.source&&e.source.postMessage({t:'out'})})());});
self.addEventListener('fetch',e=>{const u=new URL(e.request.url);if(!u.href.startsWith(BASE+'app/'))return;
 e.respondWith((async()=>{if(!(await load()))return Response.redirect(BASE,302);
  let p=decodeURIComponent(u.pathname.slice(new URL(BASE+'app/').pathname.length));if(p===''||p.endsWith('/'))p+='index.html';
  const m=MAN[p];if(!m)return new Response('Not found',{status:404});
  try{const b=await (await fetch(BASE+'enc/'+m[0])).arrayBuffer();return new Response(await dec(b,KEY),{headers:{'Content-Type':m[1]+(/^text|json/.test(m[1])?'; charset=utf-8':''),'Cache-Control':'no-store','X-Vrtu':'1'}})}
  catch(err){return new Response('Could not decrypt',{status:500})}})())});
