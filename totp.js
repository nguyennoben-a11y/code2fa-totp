// Code2FA TOTP core — https://code2fa.co — MIT License
// Pure browser/Node (>=19) JavaScript using the Web Crypto API. No dependencies.
const B32='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const ALGOS={SHA1:'SHA-1',SHA256:'SHA-256',SHA512:'SHA-512'};
const STEAM='23456789BCDFGHJKMNPQRTVWXY';
const enc=new TextEncoder(),dec=new TextDecoder();
const MIN_LEN=16;

function b32decode(s){
  s=s.replace(/[\s=-]/g,'').toUpperCase();
  let bits=0,val=0;const out=[];
  for(const ch of s){const i=B32.indexOf(ch);if(i<0)throw new Error('bad:'+ch);val=(val<<5)|i;bits+=5;if(bits>=8){out.push((val>>>(bits-8))&255);bits-=8;val&=(1<<bits)-1;}}
  return new Uint8Array(out);
}
function b32encode(u8){let bits=0,val=0,out='';for(const b of u8){val=(val<<8)|b;bits+=8;while(bits>=5){out+=B32[(val>>>(bits-5))&31];bits-=5;}val&=(1<<bits)-1;}if(bits>0)out+=B32[(val<<(5-bits))&31];return out;}
function b64enc(u8){let s='';for(let i=0;i<u8.length;i+=8192)s+=String.fromCharCode.apply(null,u8.subarray(i,i+8192));return btoa(s);}
function b64dec(s){s=s.replace(/-/g,'+').replace(/_/g,'/').replace(/\s/g,'+');const bin=atob(s);const u=new Uint8Array(bin.length);for(let i=0;i<bin.length;i++)u[i]=bin.charCodeAt(i);return u;}

const keyCache=new Map();
function hmacKey(secret,algo){const k=algo+':'+secret;let p=keyCache.get(k);if(!p){p=crypto.subtle.importKey('raw',b32decode(secret),{name:'HMAC',hash:ALGOS[algo]},false,['sign']);keyCache.set(k,p);}return p;}
async function hotpBin(secret,algo,counter){
  const key=await hmacKey(secret,algo);const buf=new ArrayBuffer(8),dv=new DataView(buf);
  dv.setUint32(0,Math.floor(counter/4294967296));dv.setUint32(4,counter>>>0);
  const h=new Uint8Array(await crypto.subtle.sign('HMAC',key,buf));const o=h[h.length-1]&15;
  return ((h[o]&0x7f)<<24)|(h[o+1]<<16)|(h[o+2]<<8)|h[o+3];
}
async function genCode(e,counter){
  const bin=await hotpBin(e.secret,e.algo||'SHA1',counter);
  if(e.type==='steam'){let n=bin,s='';for(let i=0;i<5;i++){s+=STEAM[n%26];n=Math.floor(n/26);}return s;}
  const d=e.digits||6;return String(bin%Math.pow(10,d)).padStart(d,'0');
}
const stepOf=(ms,period)=>Math.floor(ms/1000/period);
function analyzeKey(s){const clean=String(s).replace(/[\s=-]/g,'').toUpperCase();const bad=[...new Set([...clean].filter(c=>!B32.includes(c)))];return{clean,len:clean.length,bad,ok:clean.length>0&&bad.length===0};}
function isCandidate(t){const a=analyzeKey(t);return a.ok&&a.len>=MIN_LEN;}

function parseOtpauth(uri){
  const u=new URL(uri);const type=u.hostname.toLowerCase();
  let label=decodeURIComponent(u.pathname.replace(/^\//,''));let issuer=u.searchParams.get('issuer')||'';
  if(!issuer&&label.includes(':'))issuer=label.split(':')[0].trim();
  if(label.includes(':'))label=label.split(':').slice(1).join(':').trim();
  return{type,label,issuer,secret:(u.searchParams.get('secret')||'').replace(/[\s=-]/g,'').toUpperCase(),
    algo:(u.searchParams.get('algorithm')||'SHA1').toUpperCase().replace('-',''),
    digits:parseInt(u.searchParams.get('digits')||'6',10),period:parseInt(u.searchParams.get('period')||'30',10)};
}
// protobuf (Google Authenticator migration)
function readVarint(b,i){let r=0,m=1,x;do{x=b[i++];r+=(x&127)*m;m*=128;}while(x&128);return[r,i];}
function pbParse(b){const f=[];let i=0;while(i<b.length){let t;[t,i]=readVarint(b,i);const fn=Math.floor(t/8),wt=t&7;
  if(wt===0){let v;[v,i]=readVarint(b,i);f.push({fn,v});}else if(wt===2){let l;[l,i]=readVarint(b,i);f.push({fn,b:b.subarray(i,i+l)});i+=l;}else if(wt===1)i+=8;else if(wt===5)i+=4;else break;}return f;}
function parseMigration(uri){
  const data=new URL(uri).searchParams.get('data');if(!data)throw new Error('no data');const out=[];
  for(const m of pbParse(b64dec(data))){if(m.fn!==1||!m.b)continue;const p=pbParse(m.b);const g=n=>p.find(x=>x.fn===n);
    const sec=g(1),nm=g(2),is=g(3),al=g(4),dg=g(5),ty=g(6);
    let label=nm?dec.decode(nm.b):'',issuer=is?dec.decode(is.b):'';
    if(issuer&&label.startsWith(issuer+':'))label=label.slice(issuer.length+1).trim();
    out.push({secret:sec?b32encode(sec.b):'',label,issuer,algo:({1:'SHA1',2:'SHA256',3:'SHA512'})[al?al.v:1]||'SHA1',digits:dg&&dg.v===2?8:6,period:30,type:ty&&ty.v===1?'hotp':'totp'});}
  return out;
}
const pbVar=n=>{const o=[];while(n>127){o.push((n%128)|128);n=Math.floor(n/128);}o.push(n);return o;};
const pbB=(fn,b)=>[...pbVar(fn*8+2),...pbVar(b.length),...b];
const pbI=(fn,v)=>[...pbVar(fn*8),...pbVar(v)];
function gaEligible(e){return e.type==='totp'&&e.period===30&&(e.digits===6||e.digits===8);}
function encodeMigration(list,index,size,id){
  const out=[];
  for(const e of list){
    const p=[...pbB(1,b32decode(e.secret)),...pbB(2,enc.encode(e.label||e.issuer||'Account')),...pbB(3,enc.encode(e.issuer||'')),...pbI(4,({SHA1:1,SHA256:2,SHA512:3})[e.algo]||1),...pbI(5,e.digits===8?2:1),...pbI(6,2)];
    out.push(...pbB(1,p));
  }
  out.push(...pbI(2,1),...pbI(3,size),...pbI(4,index),...pbI(5,id));
  return'otpauth-migration://offline?data='+encodeURIComponent(b64enc(new Uint8Array(out)));
}
function migrationBatches(list,per=10){const id=Math.floor(Math.random()*2147483647);const n=Math.ceil(list.length/per);const r=[];for(let i=0;i<n;i++)r.push(encodeMigration(list.slice(i*per,i*per+per),i,n,id));return r;}

function blank(defs,raw){return{raw:raw||'',label:'',issuer:'',algo:defs.algo||'SHA1',digits:defs.digits||6,period:defs.period||30,type:defs.steam?'steam':'totp',secret:'',error:null};}
function parseLine(line,defs){
  const raw=String(line).trim();if(!raw)return[];
  const mk=o=>Object.assign(blank(defs,raw),o);
  if(/^otpauth-migration:\/\//i.test(raw)){try{return parseMigration(raw).map(e=>finalize(mk(e)));}catch(_){return[mk({error:{k:'migration'}})];}}
  if(/^otpauth:\/\//i.test(raw)){try{return[finalize(mk(parseOtpauth(raw)))];}catch(_){return[mk({error:{k:'uri'}})];}}
  let body=raw,type=null;const sm=raw.match(/^steam:\/\/(.*)$/i);if(sm){body=sm[1];type='steam';}
  let tokens=/[|;\t,:]/.test(body)?body.split(/[|;\t,:]/).map(x=>x.trim()):[body];
  let idx=-1;
  if(tokens.length===1&&/\s/.test(body)){const ws=body.split(/\s+/);if(ws.length>1&&isCandidate(ws[ws.length-1])){tokens=ws;idx=ws.length-1;}}
  if(idx<0)for(let i=tokens.length-1;i>=0;i--){if(isCandidate(tokens[i])){idx=i;break;}}
  if(idx<0){const a=analyzeKey(tokens[tokens.length-1]);if(a.bad.length)return[mk({error:{k:'chars',bad:a.bad.join(' ')}})];if(a.len===0)return[];return[mk({error:{k:'short',n:a.len}})];}
  const e=mk({secret:analyzeKey(tokens[idx]).clean,label:tokens.slice(0,idx).filter(Boolean).join(' | ')});
  if(type)e.type=type;
  return[finalize(e)];
}
function finalize(e){
  if(e.error)return e;
  if(e.type==='hotp'){e.error={k:'hotp'};return e;}
  if(e.type!=='steam')e.type='totp';
  const a=analyzeKey(e.secret);
  if(!a.ok){e.error=a.bad.length?{k:'chars',bad:a.bad.join(' ')}:{k:'short',n:a.len};return e;}
  if(a.len<MIN_LEN&&!e.trusted){e.error={k:'short',n:a.len};return e;}
  e.secret=a.clean;e.algo=String(e.algo||'SHA1').toUpperCase().replace('-','');
  if(!ALGOS[e.algo])e.algo='SHA1';
  e.digits=+e.digits;e.period=+e.period;
  if(e.type==='steam'){e.algo='SHA1';e.digits=5;e.period=30;}
  else if(![6,7,8].includes(e.digits))e.digits=6;
  if(!(e.period>=5&&e.period<=300))e.period=30;
  return e;
}
function parseInput(text,defs){const out=[];for(const l of String(text).split(/\r?\n/))out.push(...parseLine(l,defs));return out;}
function buildOtpauth(e){
  const lbl=(e.issuer?encodeURIComponent(e.issuer)+':':'')+encodeURIComponent(e.label||'account');
  let q='secret='+e.secret;if(e.issuer)q+='&issuer='+encodeURIComponent(e.issuer);
  if(e.algo!=='SHA1')q+='&algorithm='+e.algo;if(e.digits!==6)q+='&digits='+e.digits;if(e.period!==30)q+='&period='+e.period;
  return'otpauth://totp/'+lbl+'?'+q;
}
// other apps
function fromApps(j,defs){
  const T=o=>finalize(Object.assign(blank(defs,o.label||o.issuer||''),{trusted:true},o));
  if(j&&j.db!==undefined&&j.header){ // Aegis
    if(typeof j.db==='string')throw new Error('encrypted');
    return(j.db.entries||[]).map(x=>T({type:x.type==='steam'?'steam':x.type==='hotp'?'hotp':'totp',label:x.name||'',issuer:x.issuer||'',secret:x.info&&x.info.secret||'',algo:x.info&&x.info.algo||'SHA1',digits:x.info&&x.info.digits||6,period:x.info&&x.info.period||30}));
  }
  if(j&&(Array.isArray(j.services)||j.servicesEncrypted)){ // 2FAS
    if(!Array.isArray(j.services)||(j.servicesEncrypted&&!j.services.length))throw new Error('encrypted');
    return j.services.map(s=>{const o=s.otp||{};const tt=String(o.tokenType||'TOTP').toUpperCase();
      return T({type:tt==='STEAM'?'steam':tt==='HOTP'?'hotp':'totp',issuer:o.issuer||s.name||'',label:o.account||o.label||'',secret:s.secret||'',algo:o.algorithm||'SHA1',digits:o.digits||6,period:o.period||30});});
  }
  if(j&&Array.isArray(j.items)&&j.items.some(i=>i&&i.login!==undefined)){ // Bitwarden
    if(j.encrypted)throw new Error('encrypted');
    const out=[];
    for(const it of j.items){const tp=it.login&&it.login.totp;if(!tp)continue;
      if(/^otpauth:/i.test(tp)){const r=parseLine(tp,defs)[0];if(r){if(!r.issuer)r.issuer=it.name||'';if(!r.label)r.label=(it.login.username||'');out.push(r);}}
      else if(/^steam:/i.test(tp))out.push(T({type:'steam',secret:tp.slice(8),issuer:it.name||'',label:it.login.username||''}));
      else out.push(T({secret:tp,issuer:it.name||'',label:it.login.username||''}));}
    return out;
  }
  if(j&&Array.isArray(j.items)){ // Code2FA plain backup
    return j.items.map(i=>T({type:i.type,label:i.label,issuer:i.issuer,secret:i.secret,algo:i.algo,digits:i.digits,period:i.period}));
  }
  return null;
}
function toAegis(list){
  const uuid=()=>(crypto.randomUUID?crypto.randomUUID():'xxxxxxxx-xxxx-4xxx-8xxx-xxxxxxxxxxxx'.replace(/x/g,()=>(Math.random()*16|0).toString(16)));
  return JSON.stringify({version:1,header:{slots:null,params:null},db:{version:2,entries:list.map(e=>({type:e.type==='steam'?'steam':'totp',uuid:uuid(),name:e.label||'',issuer:e.issuer||'',note:'',favorite:false,icon:null,info:{secret:e.secret,algo:e.algo,digits:e.digits,period:e.period}}))}},null,2);
}

export { b32encode, b32decode, genCode, stepOf, analyzeKey, parseOtpauth, parseLine, parseInput, parseMigration, encodeMigration, migrationBatches, gaEligible, buildOtpauth, fromApps, toAegis };
