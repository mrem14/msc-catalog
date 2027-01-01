// MSC shared-password entrance. Configure MSC_ACCESS_PASSWORD as a Cloudflare Pages
// production Secret. No password or session credential is stored in this repository.
const COOKIE = "__Host-msc-entry";
const TTL = 12 * 60 * 60;
const LOGIN_PATH = "/_msc/enter";
const PREVIEW_PATH = "/_msc/entrance";

const PAGE_STYLE = [
  "@font-face{font-family:MSCDisplay;src:url('/assets/brand/fonts/Montserrat-Bold.ttf') format('truetype');font-weight:700;font-display:swap}",
  "*{box-sizing:border-box}",
  "html,body{margin:0;min-height:100%;background:#f5102e;color:#161616}",
  "body{font-family:MSCDisplay,Arial,sans-serif}",
  ".entrance{position:relative;isolation:isolate;display:grid;place-items:center;min-height:100vh;min-height:100svh;overflow:hidden;background:radial-gradient(ellipse at 15% 85%,#ed0b24 0%,#fa1531 60%,#f5112d 100%);padding:24px}",
  ".art{position:absolute;inset:0;overflow:hidden;pointer-events:none;z-index:-1}",
  ".letters{position:absolute;top:49%;left:50%;transform:translate(-50%,-50%) rotate(40deg);white-space:nowrap;font-family:MSCDisplay,'Arial Black',Arial,sans-serif;font-size:clamp(16rem,47vmax,76rem);font-weight:700;line-height:.85;letter-spacing:-.105em;color:#fffdfd;-webkit-text-stroke:.025em currentColor;text-shadow:0 .025em #e50b25,0 .045em #e50b25,0 .07em #e30a24,0 .095em #e10a24,0 .12em #d80a22,0 .16em #cd0b21,0 .195em #ba0a20,0 .235em .08em rgba(103,0,10,.66),0 .29em .12em rgba(103,0,10,.5)}",
  ".entry{width:min(100%,365px);position:relative;z-index:1}",
  ".field{display:flex;align-items:center;background:#fff;border:2px solid #151515;border-radius:15px;min-height:60px;box-shadow:0 4px 12px #79041718;overflow:hidden;transition:box-shadow .15s}",
  ".field:focus-within{box-shadow:0 0 0 4px #ffffff66}",
  ".field input{width:100%;min-width:0;background:transparent;border:0;outline:0;padding:18px 20px;text-align:center;font:700 clamp(14px,3.8vw,19px)/1.2 MSCDisplay,Arial,sans-serif;letter-spacing:2.5px;color:#171717;border-radius:0;min-height:60px}",
  ".field input::placeholder{color:#262626;opacity:1}",
  ".submit{flex:none;display:grid;place-items:center;height:42px;width:0;border:0;border-radius:10px;background:#e91634;color:white;font:700 24px/1 Arial,sans-serif;padding:0;opacity:0;overflow:hidden;transition:width .15s,opacity .15s,margin .15s;cursor:pointer}",
  ".field:focus-within .submit,.field:has(input:not(:placeholder-shown)) .submit{width:43px;margin-right:8px;opacity:1}",
  ".submit:focus-visible{outline:3px solid #171717;outline-offset:2px}",
  ".error{margin:12px 0 0;padding:10px 13px;background:#fff;color:#a50b23;border-radius:10px;text-align:center;font:700 13px/1.45 Arial,sans-serif}",
  ".sr-only{position:absolute;width:1px;height:1px;padding:0;margin:-1px;overflow:hidden;clip:rect(0,0,0,0);white-space:nowrap;border:0}",
  "@media(max-width:540px){.entry{width:min(100%,340px)}.letters{font-size:clamp(16rem,47vmax,35rem);top:48%;left:50%}.field{min-height:58px;border-radius:13px}.field input{min-height:58px;font-size:16px;letter-spacing:2.1px}}",
  "@media(prefers-reduced-motion:reduce){*{transition:none!important}}"
].join("\n");

function entrance(message = "", status = 200) {
  // Only fixed, application-authored messages are passed here.
  const safeMessage = message.replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"})[c]);
  const html = '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover"><meta name="theme-color" content="#f5102e"><meta name="robots" content="noindex,nofollow"><title>MSC — Enter Password</title><link rel="icon" href="/assets/brand/icons/favicon-32x32.png"><style>'+PAGE_STYLE+'</style></head><body><main class="entrance"><div class="art" aria-hidden="true"><div class="letters">MSC</div></div><form class="entry" method="post" action="'+LOGIN_PATH+'"><label class="sr-only" for="password">Enter MSC access password</label><div class="field"><input id="password" name="password" type="password" inputmode="numeric" autocomplete="current-password" placeholder="ENTER PASSWORD" maxlength="128" required'+(message?' aria-describedby="entry-error"':'')+'><button type="submit" class="submit" aria-label="Unlock catalog">→</button></div>'+(message?'<p class="error" id="entry-error" role="alert">'+safeMessage+'</p>':'')+'</form></main></body></html>';
  return new Response(html, {status,headers:{
    "Content-Type":"text/html; charset=utf-8",
    "Cache-Control":"private, no-store, max-age=0",
    "X-Robots-Tag":"noindex, nofollow",
    "X-Content-Type-Options":"nosniff",
    "Referrer-Policy":"same-origin",
    "Content-Security-Policy":"default-src 'none'; style-src 'unsafe-inline'; font-src 'self'; img-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
  }});
}
const hex = bytes => Array.from(new Uint8Array(bytes), b=>b.toString(16).padStart(2,"0")).join("");
const unhex = value => Uint8Array.from(value.match(/../g) || [], b=>parseInt(b,16));
const utf8 = value => new TextEncoder().encode(value);
async function key(secret) {
  return crypto.subtle.importKey("raw",utf8("MSC session v1:"+secret),{name:"HMAC",hash:"SHA-256"},false,["sign","verify"]);
}
async function passwordMatches(given, secret) {
  const [a,b] = await Promise.all([crypto.subtle.digest("SHA-256",utf8(given)),crypto.subtle.digest("SHA-256",utf8(secret))]);
  const aa=new Uint8Array(a),bb=new Uint8Array(b);
  let diff=0; for(let i=0;i<aa.length;i++)diff|=aa[i]^bb[i];
  return diff===0;
}
async function makeCookie(secret) {
  const expires = Math.floor(Date.now()/1000)+TTL;
  const nonce = hex(crypto.getRandomValues(new Uint8Array(16)));
  const payload = expires+"."+nonce;
  const sig = hex(await crypto.subtle.sign("HMAC",await key(secret),utf8(payload)));
  return COOKIE+"="+payload+"."+sig+"; Path=/; Max-Age="+TTL+"; HttpOnly; Secure; SameSite=Lax";
}
async function hasSession(request,secret) {
  const value=(request.headers.get("Cookie")||"").split(";").map(x=>x.trim()).find(x=>x.startsWith(COOKIE+"="))?.slice(COOKIE.length+1)||"";
  if(!/^\d{10}\.[a-f0-9]{32}\.[a-f0-9]{64}$/.test(value))return false;
  const [expires,nonce,sig]=value.split(".");
  const now=Math.floor(Date.now()/1000);
  if(Number(expires)<=now||Number(expires)>now+TTL+5)return false;
  try {return await crypto.subtle.verify("HMAC",await key(secret),unhex(sig),utf8(expires+"."+nonce));}
  catch {return false;}
}

export async function onRequest(context) {
  const {request,env}=context;
  const url=new URL(request.url);
  const path=url.pathname;
  const secret=typeof env.MSC_ACCESS_PASSWORD==="string"?env.MSC_ACCESS_PASSWORD:"";
  if(path===PREVIEW_PATH && (request.method==="GET"||request.method==="HEAD"))return entrance();
  if(path===LOGIN_PATH){
    if(request.method!=="POST")return entrance();
    if(!secret)return entrance("Store access is not enabled yet.",503);
    if(url.protocol!=="https:")return entrance("Please use the secure store website.",400);
    const origin=request.headers.get("Origin");
    if(origin && origin!==url.origin)return entrance("Please enter your password on the store website.",403);
    if(!(request.headers.get("Content-Type")||"").startsWith("application/x-www-form-urlencoded") || Number(request.headers.get("Content-Length")||0)>2048)return entrance("Please use the password field.",400);
    let password="";
    try{
      const raw=await request.text();
      if(raw.length>2048)return entrance("Please use the password field.",400);
      password=new URLSearchParams(raw).get("password")||"";
    }catch{return entrance("Please try again.",400);}
    if(!password||password.length>128||!(await passwordMatches(password,secret)))return entrance("Incorrect password. Try again.",401);
    return new Response(null,{status:303,headers:{"Location":"/","Set-Cookie":await makeCookie(secret),"Cache-Control":"private, no-store"}});
  }
  // While the owner configures the production secret, keep the existing shop
  // operational. After a deployment with the secret, all HTML routes require entry.
  if(!secret)return context.next();
  if(path.startsWith("/assets/")||path==="/favicon.ico"||path==="/robots.txt")return context.next();
  if(!(await hasSession(request,secret)))return entrance();
  const response=await context.next();
  const headers=new Headers(response.headers);
  headers.set("Cache-Control","private, no-store");
  headers.append("Vary","Cookie");
  return new Response(response.body,{status:response.status,statusText:response.statusText,headers});
}
