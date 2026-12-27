const CORS = {
 "Access-Control-Allow-Origin":"*",
 "Access-Control-Allow-Methods":"GET,POST,OPTIONS",
 "Access-Control-Allow-Headers":"Content-Type",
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
 return env.DB.prepare("SELECT id,address,expires_at FROM inboxes WHERE token_hash=? AND expires_at>?").bind(await sha256(token),Date.now()).first();
}
let schemaReady=null;
function ensureSchema(env){
 if(!schemaReady)schemaReady=(async()=>{
  await env.DB.batch([
   env.DB.prepare("CREATE TABLE IF NOT EXISTS inboxes (id INTEGER PRIMARY KEY AUTOINCREMENT,address TEXT NOT NULL UNIQUE,token_hash TEXT NOT NULL UNIQUE,created_at INTEGER NOT NULL,expires_at INTEGER NOT NULL)"),
   env.DB.prepare("CREATE TABLE IF NOT EXISTS messages (id INTEGER PRIMARY KEY AUTOINCREMENT,inbox_id INTEGER NOT NULL,sender TEXT NOT NULL,subject TEXT NOT NULL,body_text TEXT NOT NULL,preview TEXT NOT NULL,otp TEXT NOT NULL DEFAULT '',received_at INTEGER NOT NULL,expires_at INTEGER NOT NULL,FOREIGN KEY(inbox_id) REFERENCES inboxes(id) ON DELETE CASCADE)"),
   env.DB.prepare("CREATE TABLE IF NOT EXISTS create_events (id INTEGER PRIMARY KEY AUTOINCREMENT,ip_hash TEXT NOT NULL,created_at INTEGER NOT NULL)")
  ]);
 })().catch(e=>{schemaReady=null;throw e;});
 return schemaReady;
}
async function api(request,env,url){
 if(url.pathname.startsWith("/api/")&&url.pathname!=="/api/health")await ensureSchema(env);
 if(request.method==="OPTIONS")return new Response(null,{status:204,headers:CORS});
 if(url.pathname==="/api/health")return json({ok:true,service:"EmailMLID API"});
 if(url.pathname==="/api/new"&&request.method==="POST"){
  const domain=String(env.MAIL_DOMAIN||"").toLowerCase().trim();
  if(!domain||!/^([a-z0-9-]+\.)+[a-z]{2,}$/i.test(domain))return json({error:"Set MAIL_DOMAIN to your real domain in Worker variables."},500);
  const ip=request.headers.get("CF-Connecting-IP")||"unknown",now=Date.now();
  const rate=await env.DB.prepare("SELECT COUNT(*) AS n FROM create_events WHERE ip_hash=? AND created_at>?").bind(await sha256(ip),now-60*60*1000).first();
  if((rate?.n||0)>=30)return json({error:"Too many inboxes from this connection. Try again later."},429);
  const token=randomHex(24),address=randomHex(5)+"@"+domain,expires=now+(Math.max(1,Math.min(24,Number(env.INBOX_TTL_HOURS)||24))*3600000);
  await env.DB.prepare("INSERT INTO inboxes (address,token_hash,created_at,expires_at) VALUES (?,?,?,?)").bind(address,await sha256(token),now,expires).run();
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
  const expires=now+(Math.max(1,Math.min(24,Number(env.INBOX_TTL_HOURS)||24))*3600000),out=[],stmts=[];
  for(let i=0;i<count;i++){const token=randomHex(24),address=randomHex(5)+"@"+domain;out.push({address,token,expires_at:expires});stmts.push(env.DB.prepare("INSERT INTO inboxes (address,token_hash,created_at,expires_at) VALUES (?,?,?,?)").bind(address,await sha256(token),now,expires));}
  stmts.push(env.DB.prepare("INSERT INTO create_events (ip_hash,created_at) VALUES (?,?)").bind(await sha256(ip),now));
  await env.DB.batch(stmts);
  return json({addresses:out,expires_at:expires});
 }
 const list=url.pathname.match(/^\/api\/inbox\/([a-f0-9]+)$/);
 if(list&&request.method==="GET"){
  const box=await getInbox(env,list[1]);if(!box)return json({error:"Inbox expired or invalid. Generate a new address."},404);
  const rows=await env.DB.prepare("SELECT id,sender,subject,preview,otp,received_at FROM messages WHERE inbox_id=? AND expires_at>? ORDER BY received_at DESC LIMIT 50").bind(box.id,Date.now()).all();
  return json({address:box.address,expires_at:box.expires_at,messages:rows.results||[]});
 }
 const msg=url.pathname.match(/^\/api\/message\/([a-f0-9]+)\/(\d+)$/);
 if(msg&&request.method==="GET"){
  const box=await getInbox(env,msg[1]);if(!box)return json({error:"Inbox expired or invalid."},404);
  const m=await env.DB.prepare("SELECT id,sender,subject,body_text,otp,received_at FROM messages WHERE id=? AND inbox_id=? AND expires_at>?").bind(Number(msg[2]),box.id,Date.now()).first();
  return m?json(m):json({error:"Message not found."},404);
 }
 return json({error:"Not found"},404);
}
export default {
 async fetch(request,env){try{const url=new URL(request.url);if(!url.pathname.startsWith("/api/")&&env.ASSETS)return await env.ASSETS.fetch(request);return await api(request,env,url);}catch(e){return json({error:"Server error. Check Worker logs and D1 setup."},500);}},
 async email(message,env){
  try{
   const recipient=String(message.to||"").toLowerCase(),addrParts=recipient.split("@"),local=addrParts[0]||"",domain=addrParts[1]||"",alias=(local.startsWith("inbox-")?local.slice(6):"inbox-"+local)+"@"+domain;
   const box=await env.DB.prepare("SELECT id FROM inboxes WHERE (lower(address)=? OR lower(address)=?) AND expires_at>?").bind(recipient,alias,Date.now()).first();
   if(!box){message.setReject("Temporary inbox does not exist or has expired.");return;}
   const raw=await new Response(message.raw).text(),parsed=decodeBody(raw),subject=decodeHeader(headerValue(parsed.headers,"Subject")||"(No subject)");
   const sender=headerValue(parsed.headers,"From")||String(message.from||"Unknown sender");
	  const body=parsed.body_text,displayBody=parsed.html_body||body,otp=findOtp(body),preview=body.replace(/\s+/g," ").trim().slice(0,240);
	  const now=Date.now(),ttl=Math.max(1,Math.min(24,Number(env.MESSAGE_TTL_HOURS)||24))*3600000;
	  await env.DB.prepare("INSERT INTO messages (inbox_id,sender,subject,body_text,preview,otp,received_at,expires_at) VALUES (?,?,?,?,?,?,?,?)")
	   .bind(box.id,sender.slice(0,320),subject.slice(0,500),displayBody,preview,otp,now,now+ttl).run();
  }catch(e){message.setReject("Temporary inbox processing failed.");}
 },
 async scheduled(event,env,ctx){ctx.waitUntil((async()=>{const now=Date.now();await env.DB.prepare("DELETE FROM messages WHERE expires_at<=?").bind(now).run();await env.DB.prepare("DELETE FROM inboxes WHERE expires_at<=?").bind(now).run();await env.DB.prepare("DELETE FROM create_events WHERE created_at<?").bind(now-86400000).run();})());}
};
