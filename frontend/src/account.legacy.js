(()=>{
const $=id=>document.getElementById(id);
const reduce=matchMedia("(prefers-reduced-motion: reduce)").matches, G=window.gsap&&!reduce?window.gsap:null;
const h=(tag,attrs,...kids)=>{const e=document.createElement(tag);for(const[k,v]of Object.entries(attrs||{})){if(k==="class")e.className=v;else if(k.startsWith("on"))e.addEventListener(k.slice(2),v);else if(v!==false&&v!=null)e.setAttribute(k,v===true?"":v);}for(const c of kids.flat())if(c!=null)e.append(c.nodeType?c:document.createTextNode(c));return e;};
const clear=el=>{while(el.firstChild)el.removeChild(el.firstChild);return el;};
const ago=iso=>{if(!iso)return"never";const s=(Date.now()-new Date(iso))/1000;if(s<60)return"just now";const r=new Intl.RelativeTimeFormat(undefined,{numeric:"auto"});
  for(const[u,n]of[["minute",60],["hour",3600],["day",86400],["month",2592000]]){if(s<n*(u==="minute"?60:u==="hour"?24:u==="day"?30:12))return r.format(-Math.round(s/n),u);}return new Date(iso).toLocaleDateString();};
const flag=cc=>/^[A-Z]{2}$/.test(cc)&&cc!=="XX"&&cc!=="T1"?String.fromCodePoint(...[...cc].map(c=>127397+c.charCodeAt(0)))+" ":"";
let S={};
function toast(m){const t=$("toast");t.textContent=m;t.style.display="block";if(G){G.killTweensOf(t);G.fromTo(t,{y:20,autoAlpha:0},{y:0,autoAlpha:1,duration:.3});G.to(t,{autoAlpha:0,delay:2.6,duration:.3,onComplete:()=>t.style.display="none"});}else setTimeout(()=>t.style.display="none",3000);}

/* ---------- api (handles "confirm it's you") ---------- */
async function api(path,opt={}){
  const r=await fetch(path,{credentials:"same-origin",...opt,headers:{"Content-Type":"application/json",...(opt.headers||{})}});
  let d={};try{d=await r.json()}catch{}
  if(r.status===403&&d.reauth){await reauth();return api(path,opt);}
  if(r.status===401&&!opt.quiet&&!path.includes("/reauth")){location.replace("/sso/login?app="+encodeURIComponent(document.documentElement.dataset.invokerApp||"ibhax")+"&theme="+encodeURIComponent(document.documentElement.dataset.invokerTheme||"aurora")+"&next="+encodeURIComponent(location.href));throw new Error("Sign-in required");}
  if(!r.ok)throw new Error(d.detail||"Something went wrong");return d;
}

/* ---------- modal ---------- */
let closeCb=null;
function openModal(title,sub,body,actions){
  const m=clear($("modal"));m.append(h("h3",{},title),sub?h("p",{},sub):"",h("div",{class:"body"},body),h("div",{class:"row"},actions));
  $("scrim").classList.add("on");
  if(G){G.fromTo("#scrim",{autoAlpha:0},{autoAlpha:1,duration:.2});G.fromTo(m,{y:26,scale:.96,autoAlpha:0},{y:0,scale:1,autoAlpha:1,duration:.4,ease:"back.out(1.6)"});G.from(m.querySelectorAll(".body > *"),{y:10,autoAlpha:0,duration:.3,stagger:.05,delay:.1});}
  const f=m.querySelector("input,button.primary");if(f)setTimeout(()=>f.focus(),60);
}
function closeModal(){const done=()=>{$("scrim").classList.remove("on");};if(G)G.to("#modal",{y:16,scale:.97,autoAlpha:0,duration:.2,onComplete:done});else done();if(closeCb){closeCb();closeCb=null;}}
$("scrim").addEventListener("click",e=>{if(e.target===$("scrim"))closeModal();});addEventListener("keydown",e=>{if(e.key==="Escape"&&$("scrim").classList.contains("on"))closeModal();});
const shake=()=>G&&G.fromTo("#modal",{x:-8},{x:0,duration:.5,ease:"elastic.out(1,.3)"});

/* ---------- confirm it's you ---------- */
function reauth(){return new Promise((resolve,reject)=>{
  const err=h("div",{class:"err"});const body=[];let pw,code;
  if(S.totp_enabled){code=h("input",{inputmode:"text",autocomplete:"one-time-code",placeholder:"123456 or recovery code",maxlength:"12"});body.push(h("label",{},"Authenticator or recovery code",code));}
  else if(S.has_password){pw=h("input",{type:"password",autocomplete:"current-password",placeholder:"Your IbhaX password"});body.push(h("label",{},"Password",pw));}
  if(S.passkeys)body.push(h("button",{class:"btn",type:"button",onclick:pk},"Use a passkey instead"));
  if(!S.totp_enabled&&!S.has_password&&!S.passkeys)body.push(h("p",{},"For your security, sign in again to continue."));
  body.push(err);
  const go=h("button",{class:"btn primary",onclick:submit},(S.totp_enabled||S.has_password)?"Confirm":"Sign in again");
  closeCb=()=>reject(new Error("Cancelled"));
  openModal("Confirm it's you","This protects sensitive changes even if someone borrows your session.",body,[h("button",{class:"btn",onclick:closeModal},"Cancel"),go]);
  async function ok(){closeCb=null;closeModal();S.fresh=true;resolve();}
  async function submit(){if(!S.totp_enabled&&!S.has_password&&!S.passkeys){location.href="/sso/logout?return="+encodeURIComponent(location.href);return;}
    go.disabled=true;err.textContent="";try{await api("/api/v1/security/reauth",{method:"POST",quiet:true,body:JSON.stringify(S.totp_enabled?{code:code.value}:{password:pw.value})});ok();}catch(e){err.textContent=e.message;shake();go.disabled=false;}}
  async function pk(){err.textContent="";try{const{challenge_id,cred}=await passkeyAssert();await api("/api/v1/security/reauth/passkey",{method:"POST",quiet:true,body:JSON.stringify({challenge_id,credential:cred})});ok();}catch(e){err.textContent=e.name==="NotAllowedError"?"Passkey prompt was cancelled.":e.message;}}
});}
const dec=s=>{s=s.replace(/-/g,"+").replace(/_/g,"/");return Uint8Array.from(atob(s+"=".repeat((4-s.length%4)%4)),c=>c.charCodeAt(0));};
const enc=b=>{let s="";new Uint8Array(b).forEach(x=>s+=String.fromCharCode(x));return btoa(s).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"");};
async function passkeyAssert(){const o=await api("/sso/passkey/auth/options",{method:"POST",quiet:true});const p=o.publicKey;p.challenge=dec(p.challenge);(p.allowCredentials||[]).forEach(x=>x.id=dec(x.id));
  const c=await navigator.credentials.get({publicKey:p});return{challenge_id:o.challenge_id,cred:{id:c.id,rawId:enc(c.rawId),type:c.type,authenticatorAttachment:c.authenticatorAttachment,clientExtensionResults:c.getClientExtensionResults(),response:{authenticatorData:enc(c.response.authenticatorData),clientDataJSON:enc(c.response.clientDataJSON),signature:enc(c.response.signature),userHandle:c.response.userHandle?enc(c.response.userHandle):null}}};}

/* ---------- renderers ---------- */
function stagger(sel){if(G)G.fromTo(sel,{y:12,autoAlpha:0},{y:0,autoAlpha:1,duration:.4,stagger:.05,ease:"power2.out",clearProps:"transform,opacity,visibility"});}
function renderOverview(first){
  $("who").textContent=S.email;$("admin-link").hidden=S.role!=="admin";$("admin-sec").hidden=S.role!=="admin";
  const L=326.7,off=L*(1-S.score/100);$("label").textContent=S.label;
  if(G){const o={v:first?0:+$("score").textContent};G.to(o,{v:S.score,duration:1.4,ease:"power3.out",onUpdate:()=>$("score").textContent=Math.round(o.v)});G.to("#arc",{strokeDashoffset:off,duration:1.4,ease:"power3.out"});}
  else{$("score").textContent=S.score;$("arc").setAttribute("stroke-dashoffset",off);}
  const items=[[S.passkeys>0,"Passkey added","Add a passkey for phishing-proof sign-in"],[S.totp_enabled,"Authenticator app on","Turn on the authenticator app"],[S.password_modern,"Strong password storage","Set or change your password to upgrade its protection"],[S.totp_enabled?S.recovery_remaining>0:S.passkeys>0,"Recovery path ready","Keep a way back in: recovery codes or a second passkey"]];
  clear($("todo")).append(...items.map(([y,a,b])=>h("div",{class:y?"y":"n"},h("i",{},y?"✓":"!"),y?a:b)));
  const b=$("riskbanner");if(S.current_risk>=30){b.classList.add("on");$("riskwhy").textContent="";}else b.classList.remove("on");
  const pb=$("pk-badge");pb.textContent=S.passkeys?S.passkeys+" active":"none";pb.className="badge "+(S.passkeys?"on":"off");
  const tb=$("totp-badge");tb.textContent=S.totp_enabled?"on":"off";tb.className="badge "+(S.totp_enabled?"on":"off");
  const ta=clear($("totp-actions"));
  if(S.totp_enabled){$("totp-text").textContent=`Password sign-ins ask for a 6-digit code. ${S.recovery_remaining} recovery code${S.recovery_remaining===1?"":"s"} left.`;
    ta.append(h("button",{class:"btn",onclick:regen},"New recovery codes"),h("button",{class:"btn danger",onclick:totpOff},"Turn off"));}
  else{$("totp-text").textContent="Adds a one-time code from an app like Google Authenticator, 1Password or Authy to password sign-ins.";ta.append(h("button",{class:"btn primary",onclick:totpOn},"Set up"));}
  const pw=$("pw-badge");pw.textContent=S.has_password?(S.password_modern?"scrypt":"upgrade pending"):"not set";pw.className="badge "+(S.has_password?"on":"off");
  $("pw-text").textContent=S.has_password?(S.password_modern?"Stored with memory-hard hashing. Changing it signs out your other devices.":"Your password will be upgraded to stronger hashing the next time you sign in with it."):"Optional. Google, GitHub and passkeys work without one.";
  $("pw-btn").textContent=S.has_password?"Change password":"Set a password";
  const ll=clear($("linked-list"));
  ll.append(h("li",{},h("div",{class:"t"},h("b",{},"Google"),h("small",{},S.google_linked?"Linked":"Not linked yet - sign in with Google once to link")),h("span",{class:"badge "+(S.google_linked?"on":"")},S.google_linked?"linked":"")));
  ll.append(h("li",{},h("div",{class:"t"},h("b",{},"GitHub"),h("small",{},S.github_linked?"Linked":S.github_enabled?"Not linked yet":"Not enabled by the administrator yet")),
    S.github_linked?h("span",{class:"badge on"},"linked"):S.github_enabled?h("a",{class:"btn sm",href:"/sso/github/start?next="+encodeURIComponent(location.href)},"Link GitHub"):""));
}
async function loadPasskeys(){const d=await api("/api/v1/security/passkeys");const ul=clear($("pk-list"));
  if(!d.passkeys.length)ul.append(h("li",{},h("div",{class:"t"},h("small",{},"No passkeys yet."))));
  d.passkeys.forEach(p=>ul.append(h("li",{},h("div",{class:"t"},h("b",{},p.label,p.synced?h("span",{class:"pill"},"synced"):""),h("small",{},"Added "+ago(p.created_at)+" · last used "+ago(p.last_used_at))),h("button",{class:"btn danger sm",onclick:()=>rmPasskey(p)},"Remove"))));stagger("#pk-list li");}
async function loadSessions(){const d=await api("/api/v1/security/sessions");const ul=clear($("sessions"));
  d.sessions.forEach(s=>ul.append(h("li",{},h("div",{class:"t"},h("b",{},s.device,s.current?h("span",{class:"pill"},"this device"):""),h("small",{},flag(s.country)+(s.country&&s.country!=="XX"?s.country+" · ":"")+(s.ip?s.ip+" · ":"")+"active "+ago(s.last_seen_at)+" · "+s.methods.join(" + "))),
    s.current?"":h("button",{class:"btn danger sm",onclick:async e=>{e.target.disabled=true;await api("/api/v1/security/sessions/"+s.id,{method:"DELETE"});toast("Device signed out");loadSessions();loadActivity();}},"Sign out"))));
  $("revoke-others").hidden=d.sessions.length<2;stagger("#sessions li");}
const EV={login:["Signed in","good"],login_failed:["Failed sign-in attempt","warn"],login_blocked:["Blocked a suspicious sign-in","bad"],mfa_failed:["Wrong two-step code","warn"],mfa_enabled:["Authenticator app turned on","good"],mfa_disabled:["Authenticator app turned off","warn"],mfa_reset:["Two-step reset by an administrator","warn"],password_set:["Password changed","good"],passkey_added:["Passkey added","good"],passkey_removed:["Passkey removed","warn"],session_revoked:["Device signed out","good"],sessions_revoked_others:["Signed out all other devices","good"],reauth:["Confirmed it's you","good"],reauth_failed:["Failed confirmation","warn"],recovery_regenerated:["New recovery codes created","good"]};
async function loadActivity(){const d=await api("/api/v1/security/activity?limit=30");const ul=clear($("activity"));
  d.events.forEach(e=>{const[t,k]=EV[e.event]||[e.event.replace(/_/g," "),""];const lvl=e.event==="login"&&e.level&&e.level!=="low"?"warn":k;
    ul.append(h("li",{class:lvl},h("b",{},t+(e.method&&e.event==="login"?" · "+e.method:"")),h("small",{},[flag(e.country)+(e.country&&e.country!=="XX"?e.country:""),e.device,ago(e.at)].filter(Boolean).join(" · ")),e.reasons&&e.reasons.length&&e.level!=="low"?h("small",{style:"color:var(--ibx-warn,#ffd479)"},"Flagged: "+e.reasons.join(", ")):""));});
  stagger("#activity li");}
async function refresh(first){S=await api("/api/v1/security/overview");renderOverview(first);}

/* ---------- actions ---------- */
async function rmPasskey(p){if(!confirm("Remove “"+p.label+"”?"))return;await api("/api/v1/passkeys/"+encodeURIComponent(p.id),{method:"DELETE"});toast("Passkey removed");await refresh();loadPasskeys();loadActivity();}
$("pk-add").onclick=()=>{if(!window.PublicKeyCredential){toast("This browser doesn't support passkeys");return;}
  const name=h("input",{value:/Android/.test(navigator.userAgent)?"Android phone":/iPhone|iPad/.test(navigator.userAgent)?"iPhone":/Mac/.test(navigator.userAgent)?"Mac":/Windows/.test(navigator.userAgent)?"Windows PC":"This device",maxlength:"60"});const err=h("div",{class:"err"});
  const go=h("button",{class:"btn primary",onclick:async()=>{go.disabled=true;err.textContent="";try{
      const r=await api("/sso/passkey/register/options",{method:"POST"});const p=r.publicKey;p.challenge=dec(p.challenge);p.user.id=dec(p.user.id);(p.excludeCredentials||[]).forEach(x=>x.id=dec(x.id));
      const c=await navigator.credentials.create({publicKey:p});
      await api("/sso/passkey/register/verify",{method:"POST",body:JSON.stringify({challenge_id:r.challenge_id,label:name.value||"Passkey",credential:{id:c.id,rawId:enc(c.rawId),type:c.type,authenticatorAttachment:c.authenticatorAttachment,clientExtensionResults:c.getClientExtensionResults(),response:{attestationObject:enc(c.response.attestationObject),clientDataJSON:enc(c.response.clientDataJSON),transports:c.response.getTransports?c.response.getTransports():[]}}})});
      closeModal();toast("Passkey added");await refresh();loadPasskeys();loadActivity();
    }catch(e){err.textContent=e.name==="NotAllowedError"?"Passkey setup was cancelled.":e.message;shake();go.disabled=false;}}},"Create passkey");
  openModal("Add a passkey","Your device will ask for your fingerprint, face or screen lock.",[h("label",{},"Name",name),err],[h("button",{class:"btn",onclick:closeModal},"Cancel"),go]);};
$("pw-btn").onclick=()=>{const pw=h("input",{type:"password",autocomplete:"new-password",placeholder:"At least 12 characters",maxlength:"256"}),bar=h("i"),err=h("div",{class:"err"});
  pw.addEventListener("input",()=>{const v=pw.value;const s=Math.min(100,v.length*5+(/[A-Z]/.test(v)?8:0)+(/\d/.test(v)?8:0)+(/[^A-Za-z0-9]/.test(v)?10:0));bar.style.background=s<60?"var(--ibx-error,#ff8f9b)":s<85?"var(--ibx-warn,#ffd479)":"var(--ibx-success,#7ee7d4)";if(G)G.to(bar,{width:s+"%",duration:.25});else bar.style.width=s+"%";});
  const go=h("button",{class:"btn primary",onclick:async()=>{go.disabled=true;err.textContent="";try{const d=await api("/api/v1/password/set",{method:"POST",body:JSON.stringify({password:pw.value})});closeModal();toast(d.message||"Password saved");await refresh();loadSessions();loadActivity();}catch(e){err.textContent=e.message;shake();go.disabled=false;}}},"Save password");
  openModal(S.has_password?"Change password":"Set a password","Checked privately against known data breaches. Your other devices will be signed out.",[h("label",{},"New password",pw),h("div",{class:"meter"},bar),err],[h("button",{class:"btn",onclick:closeModal},"Cancel"),go]);};
function showCodes(codes){const copy=()=>navigator.clipboard.writeText(codes.join("\n")).then(()=>toast("Copied"));
  const dl=()=>{const a=document.createElement("a");a.href=URL.createObjectURL(new Blob(["IbhaX recovery codes for "+S.email+"\nEach code works once.\n\n"+codes.join("\n")+"\n"],{type:"text/plain"}));a.download="ibhax-recovery-codes.txt";a.click();};
  const ok=h("input",{type:"checkbox",style:"width:auto;min-height:0"});const done=h("button",{class:"btn primary",disabled:true,onclick:closeModal},"Done");ok.onchange=()=>done.disabled=!ok.checked;
  openModal("Save your recovery codes","Use one if you lose your phone. Each works once. They won't be shown again.",[h("div",{class:"codes"},codes.map(c=>h("span",{},c))),h("div",{class:"row",style:"justify-content:flex-start"},h("button",{class:"btn sm",onclick:copy},"Copy"),h("button",{class:"btn sm",onclick:dl},"Download")),h("label",{style:"display:flex;gap:8px;align-items:center"},ok,"I've stored these somewhere safe")],[done]);
  if(G)G.from(".codes span",{scale:.8,autoAlpha:0,duration:.3,stagger:.04,delay:.15});}
async function totpOn(){let d;try{d=await api("/api/v1/security/totp/begin",{method:"POST"});}catch(e){toast(e.message);return;}
  const code=h("input",{inputmode:"numeric",autocomplete:"one-time-code",maxlength:"7",placeholder:"6-digit code"}),err=h("div",{class:"err"});
  const go=h("button",{class:"btn primary",onclick:async()=>{go.disabled=true;err.textContent="";try{const r=await api("/api/v1/security/totp/confirm",{method:"POST",body:JSON.stringify({code:code.value})});await refresh();loadActivity();showCodes(r.recovery_codes);}catch(e){err.textContent=e.message;shake();go.disabled=false;}}},"Turn on");
  openModal("Set up your authenticator app","Scan or enter this key in your authenticator app, then type the 6-digit code it shows.",[h("div",{class:"mono"},d.secret.match(/.{1,4}/g).join(" ")),h("a",{class:"btn",href:d.uri,style:"justify-content:center"},"Open in authenticator app"),h("button",{class:"btn sm",type:"button",onclick:()=>navigator.clipboard.writeText(d.secret).then(()=>toast("Key copied"))},"Copy key"),h("label",{},"Code",code),err],[h("button",{class:"btn",onclick:closeModal},"Cancel"),go]);}
async function totpOff(){if(!confirm("Turn off the authenticator app? Your other devices will be signed out."))return;await api("/api/v1/security/totp/disable",{method:"POST"});toast("Authenticator app turned off");await refresh();loadSessions();loadActivity();}
async function regen(){if(!confirm("Create new recovery codes? Old ones stop working."))return;const r=await api("/api/v1/security/recovery/regenerate",{method:"POST"});await refresh();loadActivity();showCodes(r.recovery_codes);}
$("revoke-others").onclick=async()=>{if(!confirm("Sign out every other device?"))return;const r=await api("/api/v1/security/sessions/revoke-others",{method:"POST"});toast(r.revoked+" device"+(r.revoked===1?"":"s")+" signed out");loadSessions();loadActivity();};

/* ---------- boot + motion ---------- */
(async()=>{
  try{await refresh(true);}catch{return;}
  await Promise.all([loadPasskeys(),loadSessions(),loadActivity()]);
  if(G){
    G.to(".aurora i",{x:"random(-60,60)",y:"random(-50,50)",duration:"random(10,16)",ease:"sine.inOut",repeat:-1,yoyo:true});
    G.from("header > *",{y:-14,autoAlpha:0,duration:.5,stagger:.08,ease:"power3.out"});
    if(window.ScrollTrigger){G.registerPlugin(ScrollTrigger);
      document.querySelectorAll(".reveal").forEach((el,i)=>G.from(el,{y:34,autoAlpha:0,duration:.7,ease:"power3.out",scrollTrigger:{trigger:el,start:"top 92%",once:true},delay:i<3?i*.08:0,clearProps:"transform,opacity,visibility"}));
      document.querySelectorAll(".card").forEach(c=>{if(!matchMedia("(pointer:fine)").matches)return;const rx=G.quickTo(c,"rotationY",{duration:.5,ease:"power3"}),ry=G.quickTo(c,"rotationX",{duration:.5,ease:"power3"});G.set(c,{transformPerspective:900});
        c.addEventListener("pointermove",e=>{const r=c.getBoundingClientRect();rx(((e.clientX-r.left)/r.width-.5)*4);ry(-((e.clientY-r.top)/r.height-.5)*4);});c.addEventListener("pointerleave",()=>{rx(0);ry(0);});});
    }
  }
  if(location.hash){const t=document.querySelector(location.hash);if(t)setTimeout(()=>t.scrollIntoView({behavior:"smooth",block:"center"}),400);}
})();
/* ---------- messages from admins ---------- */
(function(){const C={info:"#7c6cff",success:"#2fbfa5",warning:"#e0a43a",critical:"#e5586b"};let items=[];
  const rel=t=>{const m=(Date.now()-new Date(t))/60000;return m<1?"just now":m<60?Math.round(m)+"m ago":m<1440?Math.round(m/60)+"h ago":Math.round(m/1440)+"d ago"};
  function draw(unread){const box=$("inbox");box.hidden=!items.length;if(!items.length)return;const n=$("inbox-n");n.hidden=!unread;n.textContent=unread+" new";$("inbox-all").hidden=!unread;
    clear($("inbox-list")).append(...items.map(m=>{const li=h("li",{class:m.read?"":"un",onclick:async()=>{if(m.read)return;m.read=true;li.classList.remove("un");dot&&dot.remove();try{await api("/api/v1/notifications/"+m.id+"/read",{method:"POST",quiet:true})}catch{}draw(items.filter(x=>!x.read).length)}});
      const dot=m.read?null:h("span",{class:"dotu"});li.append(h("span",{class:"lv",style:"background:"+(C[m.level]||C.info)}),h("div",{class:"tx"},h("b",{},m.title),h("p",{},m.body),m.link&&/^https:\/\//.test(m.link)?h("a",{class:"go",href:m.link,rel:"noopener"},"Open"):null,h("small",{},rel(m.created_at))),dot);return li}))}
  async function load(){try{const d=await api("/api/v1/notifications?limit=20",{quiet:true});items=d.items;draw(d.unread)}catch{}}
  $("inbox-all").addEventListener("click",async()=>{try{await api("/api/v1/notifications/read-all",{method:"POST",quiet:true});items.forEach(m=>m.read=true);draw(0)}catch{}});
  load()})();
(function(){const sup="serviceWorker" in navigator&&"PushManager" in window&&"Notification" in window;const b=$("push-badge"),t=$("push-text"),box=$("push-actions");
  const set=(txt,badge,on)=>{t.textContent=txt;b.textContent=badge;b.className="badge "+(on?"on":"off")};
  const btn=(label,fn,cls)=>h("button",{class:"btn "+(cls||""),type:"button",onclick:async e=>{e.target.disabled=true;try{await fn()}catch(x){toast&&toast(x.message||"Something went wrong")}e.target.disabled=false;draw()}},label);
  async function reg(){return navigator.serviceWorker.register("/sw.js",{scope:"/"}).then(()=>navigator.serviceWorker.ready)}
  async function draw(){clear(box);
    if(!sup){set("This browser can't receive push notifications. On iPhone or iPad, add IbhaX to your Home Screen first.","unavailable",false);return}
    if(Notification.permission==="denied"){set("Notifications are blocked for this site. Allow them in your browser's site settings, then come back.","blocked",false);return}
    let sub=null;try{sub=await (await reg()).pushManager.getSubscription()}catch{}
    if(sub&&Notification.permission==="granted"){set("This device will get important IbhaX messages.","on",true);box.append(btn("Send a test",async()=>{await api("/api/v1/push/test",{method:"POST"});}),btn("Turn off",async()=>{await api("/api/v1/push/unsubscribe",{method:"POST",body:JSON.stringify({endpoint:sub.endpoint})});await sub.unsubscribe()},"danger"))}
    else{set("Get important IbhaX messages on this device, even when the page is closed.","off",false);box.append(btn("Turn on",async()=>{const p=await Notification.requestPermission();if(p!=="granted")throw Error("Permission wasn't granted");const r=await reg(),k=await api("/api/v1/push/key");
      const s=await r.pushManager.subscribe({userVisibleOnly:true,applicationServerKey:dec(k.key)});await api("/api/v1/push/subscribe",{method:"POST",body:JSON.stringify(s.toJSON())})},"primary"))}}
  draw()})();
})();
