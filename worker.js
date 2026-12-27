const CORS = {
 "Access-Control-Allow-Origin":"*",
 "Access-Control-Allow-Methods":"GET,POST,DELETE,OPTIONS",
 "Access-Control-Allow-Headers":"Content-Type, Authorization, X-Guest-Id, X-Inbox-Token",
 "Content-Type":"application/json; charset=utf-8"
};
const json=(data,status=200)=>new Response(JSON.stringify(data),{status,headers:CORS});
const enc=new TextEncoder();
async function sha256(s){const b=await crypto.subtle.digest("SHA-256",enc.encode(s));return [...new Uint8Array(b)].map(v=>v.toString(16).padStart(2,"0")).join("");}
function randomHex(bytes=24){const a=new Uint8Array(bytes);crypto.getRandomValues(a);return [...a].map(v=>v.toString(16).padStart(2,"0")).join("");}
function headerValue(headers,name){const escaped=name.replace(/[.*+?^${}()|[\]\\]/g,"\\$&");const re=new RegExp("^"+escaped+":\\s*(.*(?:\\r?\\n[ \\t].*)*)","im");return (headers.match(re)||[])[1]?.replace(/\r?\n[ \t]+/g," ").trim()||"";}
function splitMessage(raw){const m=raw.match(/\r?\n\r?\n/);if(!m)return {headers:"",body:raw};const i=m.index;return {headers:raw.slice(0,i),body:raw.slice(i+m[0].length)};}
function qp(s){return s.replace(/=\r?\n/g,"").replace(/=([0-9a-f]{2})/gi,(_,h)=>String.fromCharCode(parseInt(h,16)));}
function decodeTransfer(text,transfer){
	 if(/quoted-printable/i.test(transfer)){text=qp(text);try{text=decodeURIComponent(escape(text));}catch{}}
	 else if(/base64/i.test(transfer)){try{text=decodeURIComponent(escape(atob(text.replace(/\s/g,""))));}catch{}}
	 return text;
}
function htmlToText(html){return html.replace(/<a\b[^>]*href=["']([^"']+)["'][^>]*>([\s\S]*?)<\/a>/gi,(_,url,label)=>label.replace(/<[^>]*>/g," ").trim()+" ("+url+")").replace(/<style[\s\S]*?<\/style>/gi," ").replace(/<script[\s\S]*?<\/script>/gi," ").replace(/<[^>]*>/g," ").replace(/&nbsp;|&#160;/gi," ").replace(/&amp;/gi,"&").replace(/&lt;/gi,"<").replace(/&gt;/gi,">").replace(/&quot;/gi,"\"").replace(/&#39;/gi,"'");}
function decodeBody(raw){
	 const {headers,body}=splitMessage(raw),ct=headerValue(headers,"Content-Type");let text=body,html_body="";
	 if(/multipart\//i.test(ct)){
	  const boundary=(ct.match(/boundary="?([^";]+)"?/i)||[])[1];
	  if(boundary){const parts=body.split("--"+boundary),html=parts.find(p=>/Content-Type:\s*text\/html/i.test(p)),plain=parts.find(p=>/Content-Type:\s*text\/plain/i.test(p)),part=html||plain;
	   if(part){const section=splitMessage(part),decoded=decodeTransfer(section.body,headerValue(section.headers,"Content-Transfer-Encoding"));if(html){html_body=decoded;text=htmlToText(decoded);}else text=decoded;}
	  }
	 }else{
	  text=decodeTransfer(body,headerValue(headers,"Content-Transfer-Encoding"));
	  if(/text\/html/i.test(ct)){html_body=text;text=htmlToText(text);}
	 }
	 return {headers,body_text:text.replace(/\0/g,""),html_body};
}
function decodeHeader(s){return s.replace(/=\?UTF-8\?B\?([^?]+)\?=/gi,(_,v)=>{try{return decodeURIComponent(escape(atob(v)));}catch{return v;}}).replace(/=\?UTF-8\?Q\?([^?]+)\?=/gi,(_,v)=>v.replace(/_/g," ").replace(/=([0-9a-f]{2})/gi,(_,h)=>String.fromCharCode(parseInt(h,16))));}
function findOtp(text){
	 const patterns=[/\b(?:otp|verification(?:\s+|-)code|one[- ]time(?: password| code)?|security code|login code|confirmation code|access code|passcode|code)\b[^\d]{0,40}(\d{4,8})\b/i,/\b(\d{4,8})\b[^\r\n]{0,40}\b(?:is your|is the|your|as your)\s*(?:otp|verification code|security code|login code|passcode)\b/i];
 for(const p of patterns){const m=text.match(p);if(m)return m[1];}
 return "";
}
async function getInbox(env,token){
 if(!/^[a-f0-9]{48}$/.test(token||""))return null;
 return env.DB.prepare("SELECT id,address,expires_at,owner_sub FROM inboxes WHERE token_hash=? AND expires_at>?").bind(await sha256(token),Date.now()).first();
}
let schemaReady=null;
function ensureSchema(env){
 if(!schemaReady)schemaReady=(async()=>{
  await env.DB.batch([
   env.DB.prepare("CREATE TABLE IF NOT EXISTS inboxes (id INTEGER PRIMARY KEY AUTOINCREMENT,address TEXT NOT NULL UNIQUE,token_hash TEXT NOT NULL UNIQUE,created_at INTEGER NOT NULL,expires_at INTEGER NOT NULL)"),
   env.DB.prepare("CREATE TABLE IF NOT EXISTS messages (id INTEGER PRIMARY KEY AUTOINCREMENT,inbox_id INTEGER NOT NULL,sender TEXT NOT NULL,subject TEXT NOT NULL,body_text TEXT NOT NULL,preview TEXT NOT NULL,otp TEXT NOT NULL DEFAULT '',received_at INTEGER NOT NULL,expires_at INTEGER NOT NULL,FOREIGN KEY(inbox_id) REFERENCES inboxes(id) ON DELETE CASCADE)"),
   env.DB.prepare("CREATE TABLE IF NOT EXISTS create_events (id INTEGER PRIMARY KEY AUTOINCREMENT,ip_hash TEXT NOT NULL,created_at INTEGER NOT NULL)"),
   env.DB.prepare("CREATE TABLE IF NOT EXISTS sessions (token_hash TEXT PRIMARY KEY,sub TEXT NOT NULL,email TEXT NOT NULL,name TEXT NOT NULL DEFAULT '',picture TEXT NOT NULL DEFAULT '',created_at INTEGER NOT NULL,expires_at INTEGER NOT NULL)"),
   env.DB.prepare("CREATE INDEX IF NOT EXISTS idx_sessions_sub ON sessions(sub)")
  ]);
  const cols=await env.DB.prepare("PRAGMA table_info(inboxes)").all();
  if(!(cols.results||[]).some(c=>c.name==="owner_sub"))await env.DB.prepare("ALTER TABLE inboxes ADD COLUMN owner_sub TEXT NOT NULL DEFAULT ''").run();
  const mcols=await env.DB.prepare("PRAGMA table_info(messages)").all();
  if(!(mcols.results||[]).some(c=>c.name==="html_body"))await env.DB.prepare("ALTER TABLE messages ADD COLUMN html_body TEXT NOT NULL DEFAULT ''").run();
  if(!(cols.results||[]).some(c=>c.name==="imap_pass_hash"))await env.DB.prepare("ALTER TABLE inboxes ADD COLUMN imap_pass_hash TEXT NOT NULL DEFAULT ''").run();
 })().catch(e=>{schemaReady=null;throw e;});
 return schemaReady;
}
async function getSessionUser(request,env){
 const h=request.headers.get("Authorization")||"";
 const m=h.match(/^Bearer ([a-f0-9]{64})$/);if(!m)return null;
 return env.DB.prepare("SELECT sub,email,name,picture,expires_at FROM sessions WHERE token_hash=? AND expires_at>?").bind(await sha256(m[1]),Date.now()).first();
}
async function ownerAndLimit(request,env){
 const user=await getSessionUser(request,env);
 if(user)return {owner:user.sub,limit:30,user};
 const gid=(request.headers.get("X-Guest-Id")||"").trim();
 const owner=gid?("guest:"+(await sha256(gid)).slice(0,32)):"";
 return {owner,limit:1,user:null};
}
async function activeCount(env,owner){
 if(!owner)return 0;
 const r=await env.DB.prepare("SELECT COUNT(*) AS n FROM inboxes WHERE owner_sub=? AND expires_at>?").bind(owner,Date.now()).first();
 return r?.n||0;
}
async function api(request,env,url){
 if(url.pathname.startsWith("/api/")&&url.pathname!=="/api/health")await ensureSchema(env);
 if(request.method==="OPTIONS")return new Response(null,{status:204,headers:CORS});
 if(url.pathname==="/api/health")return json({ok:true,service:"EmailMLID API"});
 if(url.pathname==="/api/config"&&request.method==="GET")return json({google_client_id:String(env.GOOGLE_CLIENT_ID||""),login_enabled:!!env.GOOGLE_CLIENT_ID,imap_host:String(env.IMAP_HOST||""),imap_port:Number(env.IMAP_PORT)||143,guest_limit:1,user_limit:30});
 if(url.pathname==="/api/auth/google"&&request.method==="POST"){
  if(!env.GOOGLE_CLIENT_ID)return json({error:"Login Google durung diaktifke (GOOGLE_CLIENT_ID durung dipasang)."},503);
  let credential="";try{credential=String((await request.json())?.credential||"");}catch{}
  if(!credential)return json({error:"Credential kosong."},400);
  const vr=await fetch("https://oauth2.googleapis.com/tokeninfo?id_token="+encodeURIComponent(credential));
  if(!vr.ok)return json({error:"Token Google ora valid."},401);
  const info=await vr.json();
  if(info.aud!==env.GOOGLE_CLIENT_ID||!(info.iss==="accounts.google.com"||info.iss==="https://accounts.google.com")||Number(info.exp)*1000<Date.now()||!info.sub)return json({error:"Token Google ora valid kanggo EmailMLID."},401);
  const session=randomHex(32),now=Date.now(),expires=now+30*86400000;
  await env.DB.prepare("INSERT INTO sessions (token_hash,sub,email,name,picture,created_at,expires_at) VALUES (?,?,?,?,?,?,?)").bind(await sha256(session),String(info.sub),String(info.email||""),String(info.name||""),String(info.picture||""),now,expires).run();
  return json({session,expires_at:expires,user:{email:String(info.email||""),name:String(info.name||""),picture:String(info.picture||"")}});
 }
 if(url.pathname==="/api/me"&&request.method==="GET"){
  const user=await getSessionUser(request,env);if(!user)return json({error:"Durung login."},401);
  const rows=await env.DB.prepare("SELECT address,expires_at,created_at FROM inboxes WHERE owner_sub=? AND expires_at>? ORDER BY created_at DESC LIMIT 30").bind(user.sub,Date.now()).all();
  return json({user:{email:user.email,name:user.name,picture:user.picture},addresses:rows.results||[]});
 }
 if(url.pathname==="/api/addresses"&&request.method==="GET"){
  const {owner,limit,user}=await ownerAndLimit(request,env);
  if(!owner)return json({addresses:[],logged_in:false});
  const rows=await env.DB.prepare("SELECT address,expires_at,created_at FROM inboxes WHERE owner_sub=? AND expires_at>? ORDER BY created_at DESC LIMIT ?").bind(owner,Date.now(),limit).all();
  return json({addresses:rows.results||[],logged_in:!!user});
 }
 const delAddr=url.pathname.match(/^\/api\/address\/([^/]+)$/);
 if(delAddr&&request.method==="DELETE"){
  const address=decodeURIComponent(delAddr[1]).toLowerCase();
  const {owner}=await ownerAndLimit(request,env);
  const box=await env.DB.prepare("SELECT id,owner_sub,token_hash FROM inboxes WHERE address=?").bind(address).first();
  if(!box)return json({error:"Alamat ora ditemokke."},404);
  let allowed=!!owner&&box.owner_sub===owner;
  if(!allowed){
   const tok=(request.headers.get("X-Inbox-Token")||"").trim();
   if(/^[a-f0-9]{48}$/.test(tok)&&box.token_hash===(await sha256(tok)))allowed=true;
  }
  if(!allowed)return json({error:"Alamat iki dudu duwekmu."},403);
  await env.DB.prepare("DELETE FROM messages WHERE inbox_id=?").bind(box.id).run();
  const r=await env.DB.prepare("DELETE FROM inboxes WHERE id=?").bind(box.id).run();
  if(!(r.meta?.changes))return json({error:"Alamat ora ditemokke."},404);
  return json({ok:true,deleted:address});
 }

 if(url.pathname==="/api/imap-password"&&request.method==="POST"){
  let address="";try{address=String((await request.json())?.address||"").toLowerCase().trim();}catch{}
  const box=await env.DB.prepare("SELECT id,owner_sub,token_hash FROM inboxes WHERE address=? AND expires_at>?").bind(address,Date.now()).first();
  if(!box)return json({error:"Alamat ora ditemokke utawa wis kadaluwarsa."},404);
  const {owner}=await ownerAndLimit(request,env);
  let allowed=!!owner&&box.owner_sub===owner;
  if(!allowed){const tok=(request.headers.get("X-Inbox-Token")||"").trim();if(/^[a-f0-9]{48}$/.test(tok)&&box.token_hash===(await sha256(tok)))allowed=true;}
  if(!allowed)return json({error:"Alamat iki dudu duwekmu."},403);
  const password=randomHex(8);
  await env.DB.prepare("UPDATE inboxes SET imap_pass_hash=? WHERE id=?").bind(await sha256(address+":"+password),box.id).run();
  return json({address,password,imap_host:String(env.IMAP_HOST||""),imap_port:Number(env.IMAP_PORT)||143,security:"None"});
 }
 if(url.pathname==="/api/imap/login"&&request.method==="POST"){
  let address="",password="";try{const b=await request.json();address=String(b?.address||"").toLowerCase().trim();password=String(b?.password||"");}catch{}
  if(!address||!password)return json({error:"Alamat/sandi kosong."},400);
  const box=await env.DB.prepare("SELECT id,address,expires_at,imap_pass_hash FROM inboxes WHERE address=? AND expires_at>?").bind(address,Date.now()).first();
  if(!box||!box.imap_pass_hash||box.imap_pass_hash!==(await sha256(address+":"+password)))return json({error:"Login IMAP gagal."},401);
  const rows=await env.DB.prepare("SELECT id,sender,subject,body_text,html_body,received_at FROM messages WHERE inbox_id=? AND expires_at>? ORDER BY received_at ASC LIMIT 200").bind(box.id,Date.now()).all();
  return json({address:box.address,expires_at:box.expires_at,messages:rows.results||[]});
 }
 if(url.pathname==="/api/logout"&&request.method==="POST"){
  const h=request.headers.get("Authorization")||"",m=h.match(/^Bearer ([a-f0-9]{64})$/);
  if(m)await env.DB.prepare("DELETE FROM sessions WHERE token_hash=?").bind(await sha256(m[1])).run();
  return json({ok:true});
 }
 if(url.pathname==="/api/new"&&request.method==="POST"){
  const domain=String(env.MAIL_DOMAIN||"").toLowerCase().trim();
  if(!domain||!/^([a-z0-9-]+\.)+[a-z]{2,}$/i.test(domain))return json({error:"Set MAIL_DOMAIN to your real domain in Worker variables."},500);
  const ip=request.headers.get("CF-Connecting-IP")||"unknown",now=Date.now();
  const rate=await env.DB.prepare("SELECT COUNT(*) AS n FROM create_events WHERE ip_hash=? AND created_at>?").bind(await sha256(ip),now-60*60*1000).first();
  if((rate?.n||0)>=30)return json({error:"Too many inboxes from this connection. Try again later."},429);
  const {owner:ownerSub,limit}=await ownerAndLimit(request,env);
  if(ownerSub&&(await activeCount(env,ownerSub))>=limit)return json({error:limit===1?"Tamu mung isa 1 alamat aktif. Login Google kanggo nganti 30 alamat.":"Wis 30 alamat aktif. Enteni kadaluwarsa 24 jam."},403);
  const token=randomHex(24),address=randomHex(5)+"@"+domain,expires=now+(Math.max(1,Math.min(24,Number(env.INBOX_TTL_HOURS)||24))*3600000);
  await env.DB.prepare("INSERT INTO inboxes (address,token_hash,created_at,expires_at,owner_sub) VALUES (?,?,?,?,?)").bind(address,await sha256(token),now,expires,ownerSub).run();
  await env.DB.prepare("INSERT INTO create_events (ip_hash,created_at) VALUES (?,?)").bind(await sha256(ip),now).run();
  return json({address,token,expires_at:expires});
 }
 if(url.pathname==="/api/new-batch"&&request.method==="POST"){
  const domain=String(env.MAIL_DOMAIN||"").toLowerCase().trim();
  if(!domain||!/^([a-z0-9-]+\.)+[a-z]{2,}$/i.test(domain))return json({error:"Set MAIL_DOMAIN to your real domain in Worker variables."},500);
  let count=1;try{count=Number((await request.json())?.count)||1;}catch{}
  count=Math.max(1,Math.min(30,Math.floor(count)));
  const ip=request.headers.get("CF-Connecting-IP")||"unknown",now=Date.now();
  const rate=await env.DB.prepare("SELECT COUNT(*) AS n FROM create_events WHERE ip_hash=? AND created_at>?").bind(await sha256(ip),now-60*60*1000).first();
  if((rate?.n||0)>=100)return json({error:"Too many inboxes from this connection. Try again later."},429);
  const ownerInfo=await ownerAndLimit(request,env),ownerSub=ownerInfo.owner;
  const already=await activeCount(env,ownerSub);
  if(ownerSub&&already>=ownerInfo.limit)return json({error:ownerInfo.limit===1?"Tamu mung isa 1 alamat aktif. Login Google kanggo nganti 30 alamat.":"Wis 30 alamat aktif. Enteni kadaluwarsa 24 jam."},403);
  if(ownerSub)count=Math.min(count,ownerInfo.limit-already);
  const expires=now+(Math.max(1,Math.min(24,Number(env.INBOX_TTL_HOURS)||24))*3600000),out=[],stmts=[];
  for(let i=0;i<count;i++){const token=randomHex(24),address=randomHex(5)+"@"+domain;out.push({address,token,expires_at:expires});stmts.push(env.DB.prepare("INSERT INTO inboxes (address,token_hash,created_at,expires_at,owner_sub) VALUES (?,?,?,?,?)").bind(address,await sha256(token),now,expires,ownerSub));}
  stmts.push(env.DB.prepare("INSERT INTO create_events (ip_hash,created_at) VALUES (?,?)").bind(await sha256(ip),now));
  await env.DB.batch(stmts);
  return json({addresses:out,expires_at:expires});
 }
 const list=url.pathname.match(/^\/api\/inbox\/([a-f0-9]+)$/);
 if(list&&request.method==="GET"){
  const box=await getInbox(env,list[1]);if(!box)return json({error:"Inbox expired or invalid. Generate a new address."},404);
  if(box.owner_sub&&!box.owner_sub.startsWith("guest:")){const u=await getSessionUser(request,env);if(!u||u.sub!==box.owner_sub)return json({error:"Inbox iki duweke akun liya. Login nganggo akun sing gawe alamat iki."},403);}
  const rows=await env.DB.prepare("SELECT id,sender,subject,preview,otp,received_at FROM messages WHERE inbox_id=? AND expires_at>? ORDER BY received_at DESC LIMIT 50").bind(box.id,Date.now()).all();
  return json({address:box.address,expires_at:box.expires_at,messages:rows.results||[]});
 }
 const msg=url.pathname.match(/^\/api\/message\/([a-f0-9]+)\/(\d+)$/);
 if(msg&&request.method==="GET"){
  const box=await getInbox(env,msg[1]);if(!box)return json({error:"Inbox expired or invalid."},404);
  if(box.owner_sub&&!box.owner_sub.startsWith("guest:")){const u=await getSessionUser(request,env);if(!u||u.sub!==box.owner_sub)return json({error:"Inbox iki duweke akun liya."},403);}
  const m=await env.DB.prepare("SELECT id,sender,subject,body_text,html_body,otp,received_at FROM messages WHERE id=? AND inbox_id=? AND expires_at>?").bind(Number(msg[2]),box.id,Date.now()).first();
  return m?json(m):json({error:"Message not found."},404);
 }
 const mybox=url.pathname.match(/^\/api\/my-inbox\/([^/]+)$/);
 if(mybox&&request.method==="GET"){
  const u=await getSessionUser(request,env);if(!u)return json({error:"Durung login."},401);
  const box=await env.DB.prepare("SELECT id,address,expires_at FROM inboxes WHERE address=? AND owner_sub=? AND expires_at>?").bind(decodeURIComponent(mybox[1]).toLowerCase(),u.sub,Date.now()).first();
  if(!box)return json({error:"Alamat ora ditemokke nang akun iki."},404);
  const rows=await env.DB.prepare("SELECT id,sender,subject,preview,otp,received_at FROM messages WHERE inbox_id=? AND expires_at>? ORDER BY received_at DESC LIMIT 50").bind(box.id,Date.now()).all();
  return json({address:box.address,expires_at:box.expires_at,messages:rows.results||[]});
 }
 const mymsg=url.pathname.match(/^\/api\/my-message\/([^/]+)\/(\d+)$/);
 if(mymsg&&request.method==="GET"){
  const u=await getSessionUser(request,env);if(!u)return json({error:"Durung login."},401);
  const box=await env.DB.prepare("SELECT id FROM inboxes WHERE address=? AND owner_sub=? AND expires_at>?").bind(decodeURIComponent(mymsg[1]).toLowerCase(),u.sub,Date.now()).first();
  if(!box)return json({error:"Alamat ora ditemokke nang akun iki."},404);
  const m=await env.DB.prepare("SELECT id,sender,subject,body_text,html_body,otp,received_at FROM messages WHERE id=? AND inbox_id=? AND expires_at>?").bind(Number(mymsg[2]),box.id,Date.now()).first();
  return m?json(m):json({error:"Message not found."},404);
 }
 return json({error:"Not found"},404);
}

const ICON_192_B64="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";
const ICON_512_B64="iVBORw0KGgoAAAANSUhEUgAAAgAAAAIACAYAAAD0eNT6AAAS50lEQVR4nO3dzY5l11kG4FWlA3ILGdlmmIxQeoSEBErSdjoSQwu4hh4xhWuwfA1kmhFX4SFSN6YJElKmRLkDUp4xoxlUV3f9nTp7n/2zft7nkY7sSHa8z/5Z37u/tc7qiz/6k5+8KwBAlMvaBwAA7E8AAIBAAgAABBIAACCQAAAAgQQAAAgkAABAIAEAAAIJAAAQSAAAgECHUi5qHwMAsDMdAAAIJAAAQCABAAACCQAAEEgAAIBAAgAABBIAACCQAAAAgQQAAAgkAABAIFsBA0AgHQAACCQAAECggxkAAMijAwAAgQQAAAgkAABAIAEAAAIJAAAQSAAAgEB2AgSAQDoAABBIAACAQAIAAAQSAAAgkAAAAIEEAAAIJAAAQCABAAACCQAAEEgAAIBAtgIGgEA6AAAQSAAAgEACAAAEOlgBAAB5dAAAINDBjwAAII8OAAAEEgAAIJAAAACBBAAACGQrYAAIpAMAAIEEAAAIJAAAQCABAAACCQAAEEgAAIBAAgAABBIAACCQAAAAgewECACBdAAAIJAAAACBBAAACCQAAEAgAQAAAgkAABBIAACAQAIAAAQSAAAg0MFGgJDrhzcvy2cv39Q+DKCCiz/+0794V/sggP398OYXH/7+s5f/VvFIgBpMAUCg28X/sf8NjE8AAIBAAgCEOfa2rwsAWQQACHKqyAsBkEMAgBBTi7sQABkEAAigqAP3CQDAAwIDjE8AgMGdW8yFABibAAADW1rEhQAYlwAAg1K8gaccij8MAHjCD29+UT57+X3twwBWpgMAA/rhzVdN//8B9QkAMJitirUQAGMRAGAgijQwlQAAg9ij+AsYMA4BAJhFCIAxCAAwgL2LshAA/RMAoHO1irEQAH072AUA+nVVuQgbP6BfOgDQqdrFv5VjAM5jJ0Bgkas3X5XPX/577cMAZtIBgA5dvfmy9iHc0drxAKcdNACgL1evGy22xhLoig4AdKTZ4l/aPjbgIQGArigybUu+PsnfnT4JAHTn6vWXkYNtL9+5l+NcS+r9SP8OtQ8AznUz6H7+y/FXoCsw7XFN6J0AQPduD8QjhoEeC83V6y9dC2icKQCGMlo7tufv0vOx3zfafQWlCAAMyoDdht6vgfuIkQkADK3nAbzX476vx+/R830DU9kKmAh31wm8rXgk01y9flH7EFbW/jizzjlv/3vCDR0A4ly9ftF0gW352M7V8ndq/X6ArQgAxGpx4G/teNbU2ndr8frDngQA4ikE+2nhPLvecM0+APDe7aJQY52AorQd5xYe0gGAR+z9lphUoPY+r0nnFuYQAOAJexSQxAK1xzlNPK8whwAAEygo69vifLpOMJ01ADDD2usEFKvlnEM4jw4AnGnp26bCtewceNuHZQQAWOicQqRwfXTOuXP+YDlbAcNKborS57/8jxP/3M/3OJyuXL1+Mch5M57SD2sAYGW3C9WposbT+ij60CdTALChq9c/v1PEFLTj7p8n5wq2pQMAO1DMpnGeYD8HU1YAKzGe0hFTAAAQSAAAgEACAAAEEgAAIJAAAACB7AQIsBrjKf3QAQCAQAIAAAQSAAAgkAAAAIEEAAAIJAAAQCABAAACCQAAEEgAAIBAAgAABLIVMMBqjKf04+B2BViH8ZSemAIAgEACAAAEEgAAIJAAAACBBAAACCQAAECgg9+tAKzEeEpHdAAAIJAAAACBLj75/K/f1T4IAGBfOgAAEEgAAIBAAgAABBIAACCQAAAAgQQAAAgkAABAIAEAAAIJAAAQ6OBPrwCAPDoAABBIAACAQAIAAAQSAAAgkAAAAIEEAAAIJAAAQCABAAACCQAAEEgAAIBAh3JhK2AASKMDAACBBAAACCQAAEAgAQAAAh1qH0Ar/vCvf1X7EADYwRd/81+1D6EJOgDvuSEAxmes/+jiky9++q72QbRGNwBgLAr/QzoAj3CjAIzDmP44HYATdAMA+qX4HycATCAEAPRF4T/tUIqtgE/5/e9+W/78J39Z+zAAmOD3v/ttUdtOu/jki5/pADzhP399d5mEIADQpuvC/9FP/+H/Kh1JHywCnOn+DQZAfcbm+QSAJ9x/+7/hRgNox7Ex+dgYzjVTAEdMvXFMCQDUMfVlzFTA4y6eCQAP/GZmahQCAPY1txP7MyHgAX8WwEJff/viw9//97/8b8UjAcjw/NWzUsqL8t03b2sfStd0AO6Z8/Z/u/jfEAIAtnFd+O+aEwJ0Ae6yQuJMjxX/Uh6/QQFY5tjYemws5jQdgFumvv1PveF0AwCWmfpSNbUToAvw0eX1bkk+W+wapRsAcL5txtDadaadjymAmea2m4QAgPnmjp2mAubzK4Ad3NzIpgQAnualaT86AO/95tfrTwHc58YGOG6PMXKPsb4Xlw1MQ7TxmWCNFtPzV88EAYB71hgXJ4/RtetNIx8dgEqEAAAvRTUJABW56YFkxsC6LAKszAJBII3C3wYdgEZ4IIAExrp2CAAN8WAAIzPGtcUUQGNMCQCjUfjbZCvgD5+2eGCAEbQ5ltWuN218TAE0zM9jgJ4Zv9omAHTAQwT0xMtLHwSATniYgB4Yq/ohAHREqgZaZnzqiwDQIQ8Z0BIvJ30SADrlYQNaYCzql30AOmbPAKAWhb9/OgAD8CACezLmjEEAGIQ5OGAPxplxCACD8XACW/CSMR5bAX/4jMNDCqxpvDGldr1p46MDMChpHViDcWRcAsDgPLzAObxEjE8ACOAhBuYwZmSwD0AIewYApyj8WXQAwnjAgccYG/IcBlsAzwS6AcBtccVf3Sul6ABEi3vogTss9MsmAITz8EMmzz4CAN4CIIznnVJKOZgMufGu9gFU9/zVM+sCYGAK/w11rxQdAO4xQMCYPNvcJwDwgCkBGIvnmccIABxl0IC+CfM8RQDgSQYQ6JPnllMEACYxmEAfhHamEgCYzKACbfOMMocAwCzeLqBNnkvmEgA4i8EG2iCUc67Li3K9JUL6h/kMOlCXZ/A8tetNKx8dABbx9gF1eO5YylbArMI2wrAPhX8N6l4pOgCsSDcAtuX5Yk0CAKszSMG6hGu2IACwCYMVrMOzxFYEADbjrQWW8fywJQGAzRnEYB7hmT0IAOzCYAbTeFbYiwDAbrzVwNM8H+xJAGB3Bjm4SzimhoP9EKjhZrCzeRDpFP4K1L1Sig4AlRn8SOWtn9ou6/9xBK18qMUgSBr3fG21600bHx0AmuBtiBTuc1ohANAUgyOjEnJpjQBAcwyUjMb9TIsEAJpl0GQE7mNaJQDQNIMnvdLJonUCAM0zkNIb9ys9EADohkGVHrhP6YUAQFcMrrRKp4reCAB0x0BLa9yP9OhgFzx69fzVM3+WAFUp/L1S90rRAaBzugHU4r6jdwIAQzAYsyf3GyMQABiGQZmt6TgxEgGAoRig2Yr7itEIAAzJYM2a3E+MSABgWAZtltJRYmQCAEMzgHMu9w2jEwCIYDBnKqGRFAIAMQzsnOL+IIkAQByDPI9xX5DGVsBEso0wNxT+ROpeKToABDMlgOtPsstyUYrP4vNIxxSBTK57sNr1ppGPDgAUxSCJzg9cEwDgPYVhfK4vfCQAwD2KxJhcV7jrUPsAoEU3xcIvBfqn8MPjdADgCYpH31w/OE4AgBMUkf5YzwGnCQAwgYLSD9cJphEAYAbFpW2uD0xnK2CYyTbC7VH4mUfdK0UHAM5iSqAdrgOc57KB3Qib+MA5FJ+6nH/OUbvetPKxDwAsZM+A/Sn8sJwpAFiJorQP5xnWIQDAihSn7Vh3AesSAGBlCtX6nE9YnwAAG1G01uE8wjYEANiQ4nU+nRTYlgAAG1PI5nO+YHuX9X+J2MoHtqWoTeM8sb3a9aaNj30AYEf2DDhO4Yd9mQKAChS7u5wP2J8AAJUoetZHQE0CAFSUXABTvze04rKBdQhtfKCitGKY9n1pTO1608hHBwAakVAUkzse0BoBABoycoEc9XtBrwQAaNBoxXK07wMjsA8ANGqEPQMUfmiXDgA0rtci2utxQwpbAX/4QLt6K6a9HS9patebNj6mAKATPUwJKPzQD1MA0JlWi2yrxwU8TgCADrVUbEf+6SKMTACATrVQeGv/94HzCQDQuVpFWPGHvlkECAPYc4Ggwg9j0AGAgWxdnBV/GIcAAIPZqkgr/jAWUwAwoDWnBBR+GJMOAAxsafFW/GFcB9vgwtiev3o2uxOg8DM2da8UHQCIMGfPAMUfMggAEORUcVf8IYdFgBDmsQWCCj/k0QGAUDdFX/GHTAIABFP8IZcAAACBDn4NAUAUda+UogMAAJEEAAAIZCdAAMKoe6XoAABAJAEAAAIJAAAQSAAAgEACAAAEOlgLCUASde+aDgAABBIAACCQAAAAgQQAmOG7b97WPgSOcG1gHlsBwwS3i8t337wtX3/7ouLRcN/N9bn5q+vD09S9Uko51D4AaJm3yj4JAnCaKQA44qniLxi0w3WC8wgAcM9337ydVDgUl/qmXifXCh4yBQDvKRJjMy0Ad+kAEG/JG6LQUM+Sa+a6gQ4AwZYWAW+Sdd2c/6XhzXUklQ4AkZYU/6+/faFoNGTp9dANIJUAQJSl7V+Fv11LQ4AgQBpTAETQ7s9gWgCmEwAYmsKfSRCA0w7lwpaIjEfhpxRBgCPUvVKKNQAMyAI/7rNQEB4SABiGBX6cYqEgfGQNAN3T7mcO0wJwTQCgWwo/SwgCpBMA6I7Cz5oEAVJZA0BXLPBjKxYKkkYAoAsW+LEXCwVJYQqApmn3U4NpARIIADRJ4acFggAjO5RiRyTaotVPa9YIAu7Nlqh7pegA0BCFn9YtCQK6AbTGIkCqs8CP3lgoyAh0AKjGPD89sz6A3gkA7E7hZySCAL0yBcCubOTDqGwkRG8EAHZhnp8U1gfQC1MAbEq7n0SmBeiBAMAmFH4QBGibAMCqFH54SBCgRdYAsBoL/OBpFgrSElsBs5i3fpjn629f6AZUpe6VYgqABRR+OJ9pAWoTAJhN4Yf1CALUctAJYSqFH7YjCOxI3SulWATIRBb4wT4sFGQvAgBPsoMf1GFHQbZmDQCP0u6H+kwLsCUBgDsUfmiPIMAWBABKKQo/9EAQYE3WAGCBH3TGQkHWcPBriFze+qFvdhQ8j7p3zVbAgRR+GIdpgXOoe6VYAxBF4YdxCQLMJQAEUPghhyDAVBYBDs4CP8hkoSCnCACDsoMfUIodBTnOFMBgtPuB+0wL8BgBYBAKP3CKIMBtAkDnFH5gLkGAUqwB6JoFfsASFgpmEwA6ZIEfsCYLBTPZCbAj2v3AVrKmBdS9UqwB6ILCD+wlKwhkMwXQOPP8QA3WB4xPB6BR5viBFizpCOgGtE0HoDEW+AEtslBwPDoAjTDPD7TO+oCxCACVKfxAbwSBMRz8GqIerX6gZ2sEgSpjmbpXSrEGoArz/MBIrA/okymAHWn3A6MyLdAfAWAHCj+QQhDoh62AN6TwA6naDgLqXimlXHz6o799V/sgWvD9r/4w6Z+bejOa4wf4aI8xcep/46t//OLsYxmJRYDvrXVDWOAH8FArCwUV/4+sAViJdj/A09qeFshjCuCWc6YBFH6A86w5fmr/z6cDcCaFH2AZHYG6dADumdoFOJcbFeBxW28I5O3/LosAd6T4AxxnjNyXDsAj1u4CuKkB5lm7G+Dt/yFrADak8AOcZ+n6AE7TAThiSRdA4QdY15Ig4O3/cRef/ujvBIAjvv/V/5z97woBAOtYVvz/bMUjGYsAcMKSEABAPYr/0/wKAAACCQAnSJAA/TF2n2YKYAbTAQBtU/in0wGYwY0F0C5j9DwCwExuMID2GJvnMwWwgCkBgLoU/vMJACsQBAD2pfAvd/HpjwWAtX3/zwIBwJq++icFf20Xn/747wUAAAhjESAABBIAACDQ4aL2EQAAu9MBAIBAAgAABBIAACCQAAAAgQQAAAgkAABAIAEAAAIdSrETAACk0QEAgEACAAAEEgAAIJAAAACBBAAACCQAAEAgAQAAAgkAABBIAACAQAIAAASyFTAABDqo/wCQxxQAAAQSAAAgkAAAAIEEAAAIJAAAQCABAAACCQAAEEgAAIBAdgIEgEA6AAAQSAAAgEACAAAEEgAAIJAAAACBBAAACCQAAEAgAQAAAgkAABBIAACAQLYCBoBAOgAAEEgAAIBAAgAABBIAACDQwRpAAMijAwAAgQ4aAACQRwcAAAIJAAAQSAAAgEC2AgaAQDoAABBIAACAQAIAAAQSAAAgkAAAAIEEAAAIJAAAQCABAAACCQAAEMhOgAAQSAcAAAIJAAAQSAAAgEACAAAEEgAAIJAAAACBBAAACHSwDQAA5NEBAIBAAgAABLIVMAAE0gEAgEACAAAEEgAAIJAAAACBBAAACCQAAEAgAQAAAgkAABBIAACAQAIAAASyFTAABNIBAIBAAgAABBIAACCQAAAAgQQAAAgkAABAIAEAAAIJAAAQSAAAgED/D3BqKeLnfwM8AAAAAElFTkSuQmCC";
function iconResponse(b64){const bin=atob(b64);const bytes=new Uint8Array(bin.length);for(let i=0;i<bin.length;i++)bytes[i]=bin.charCodeAt(i);return new Response(bytes,{headers:{"Content-Type":"image/png","Cache-Control":"public, max-age=86400"}});}

const PRIVACY_HTML="<!doctype html><html lang=\"id\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n<title>Kebijakan Privasi \u2014 EmailMLID</title><style>body{margin:0;font:16px/1.6 system-ui,sans-serif;color:#eef1ff;background:#050b24}main{max-width:760px;margin:auto;padding:28px 18px 48px}h1{color:#f6d365}a{color:#f6d365}</style></head><body><main>\n<h1>Kebijakan Privasi EmailMLID</h1>\n<p>Terakhir diperbarui: 27 Desember 2026.</p>\n<p>EmailMLID adalah layanan email sementara. Anda dapat membuat sampai 30 alamat email sementara; alamat dan pesan yang masuk disimpan maksimal 24 jam, lalu dihapus otomatis dari server.</p>\n<h2>Data yang diproses</h2>\n<ul>\n<li>Alamat email sementara yang Anda buat dan pesan yang dikirim ke alamat tersebut (pengirim, subjek, isi pesan), disimpan maksimal 24 jam untuk ditampilkan di inbox Anda.</li>\n<li>Jika Anda login dengan Google: nama, alamat email, dan foto profil akun Google Anda, serta token sesi, agar alamat sementara Anda terpisah per akun dan hanya dapat dibuka oleh akun Anda. Sesi berlaku maksimal 30 hari.</li>\n<li>Data teknis terbatas untuk mencegah penyalahgunaan (mis. hitungan pembuatan alamat per koneksi, disimpan dalam bentuk hash).</li>\n</ul>\n<h2>Penggunaan dan pembagian</h2>\n<p>Data hanya digunakan untuk menjalankan layanan inbox sementara. Kami tidak menjual data pribadi dan tidak membagikannya ke pihak ketiga untuk iklan. Jangan gunakan alamat sementara untuk akun penting atau data sensitif, karena alamat bersifat sementara dan pesan terhapus setelah 24 jam.</p>\n<h2>Penghapusan</h2>\n<p>Alamat dan pesan terhapus otomatis setelah 24 jam. Keluar (logout) menghapus sesi login Anda dari server. Untuk permintaan terkait data, hubungi pengembang melalui alamat email yang tercantum di listing Play Store.</p>\n<p><a href=\"./\">Kembali ke EmailMLID</a></p>\n</main></body></html>\n";
export default {
 async fetch(request,env){try{const url=new URL(request.url);if(url.pathname==="/privacy.html"||url.pathname==="/privacy")return new Response(PRIVACY_HTML,{headers:{"Content-Type":"text/html; charset=utf-8"}});if(url.pathname==="/icon-192.png")return iconResponse(ICON_192_B64);if(url.pathname==="/icon-512.png")return iconResponse(ICON_512_B64);if(!url.pathname.startsWith("/api/")&&env.ASSETS)return await env.ASSETS.fetch(request);return await api(request,env,url);}catch(e){return json({error:"Server error. Check Worker logs and D1 setup."},500);}},
 async email(message,env){
  try{
   await ensureSchema(env);
   const recipient=String(message.to||"").toLowerCase(),addrParts=recipient.split("@"),local=addrParts[0]||"",domain=addrParts[1]||"",alias=(local.startsWith("inbox-")?local.slice(6):"inbox-"+local)+"@"+domain;
   const box=await env.DB.prepare("SELECT id FROM inboxes WHERE (lower(address)=? OR lower(address)=?) AND expires_at>?").bind(recipient,alias,Date.now()).first();
   if(!box){message.setReject("Temporary inbox does not exist or has expired.");return;}
   const raw=await new Response(message.raw).text(),parsed=decodeBody(raw),subject=decodeHeader(headerValue(parsed.headers,"Subject")||"(No subject)");
   const sender=headerValue(parsed.headers,"From")||String(message.from||"Unknown sender");
	  const body=parsed.body_text,displayBody=parsed.html_body||body,otp=findOtp(body),preview=body.replace(/\s+/g," ").trim().slice(0,240);
	  const now=Date.now(),ttl=Math.max(1,Math.min(24,Number(env.MESSAGE_TTL_HOURS)||24))*3600000;
	  await env.DB.prepare("INSERT INTO messages (inbox_id,sender,subject,body_text,html_body,preview,otp,received_at,expires_at) VALUES (?,?,?,?,?,?,?,?,?)")
	   .bind(box.id,sender.slice(0,320),subject.slice(0,500),body,parsed.html_body||'',preview,otp,now,now+ttl).run();
  }catch(e){message.setReject("Temporary inbox processing failed.");}
 },
 async scheduled(event,env,ctx){ctx.waitUntil((async()=>{const now=Date.now();await env.DB.prepare("DELETE FROM messages WHERE expires_at<=?").bind(now).run();await env.DB.prepare("DELETE FROM inboxes WHERE expires_at<=?").bind(now).run();await env.DB.prepare("DELETE FROM create_events WHERE created_at<?").bind(now-86400000).run();await env.DB.prepare("DELETE FROM sessions WHERE expires_at<=?").bind(now).run();})());}
};
