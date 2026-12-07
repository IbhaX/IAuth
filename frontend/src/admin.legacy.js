"use strict";
const $=id=>document.getElementById(id),G=window.gsap||null,RM=matchMedia("(prefers-reduced-motion: reduce)").matches,ANIM=G&&!RM;
const h=(t,a,...k)=>{const e=document.createElement(t);for(const[n,v]of Object.entries(a||{})){if(n==="class")e.className=v;else if(n.startsWith("on"))e.addEventListener(n.slice(2),v);else if(v===true)e.setAttribute(n,"");else if(v!==false&&v!=null)e.setAttribute(n,v)}for(const c of k.flat(9))if(c!=null&&c!==false)e.append(c.nodeType?c:document.createTextNode(String(c)));return e};
const clear=e=>{e.replaceChildren();return e};
const ICON={overview:"M3 12 12 4l9 8M5 10v9h5v-5h4v5h5v-9",people:"M16 19v-1.5a3.5 3.5 0 0 0-3.5-3.5h-4A3.5 3.5 0 0 0 5 17.5V19M10.5 11a3 3 0 1 0 0-6 3 3 0 0 0 0 6M19 19v-1a3 3 0 0 0-2-2.8M16 5.3a3 3 0 0 1 0 5.4",sessions:"M4 6h16v10H4zM8 20h8M12 16v4",activity:"M3 12h4l3-8 4 16 3-8h4",messages:"M4 5h16v11H9l-5 4zM8 9.5h8M8 12.5h5",analytics:"M4 20V11M10 20V4M16 20v-6M22 20H2",monitor:"M12 3 5 6v5c0 4.5 3 7.7 7 9 4-1.3 7-4.5 7-9V6z"};
const icon=k=>{const s=document.createElementNS("http://www.w3.org/2000/svg","svg");s.setAttribute("viewBox","0 0 24 24");const p=document.createElementNS("http://www.w3.org/2000/svg","path");p.setAttribute("d",ICON[k]);s.append(p);return s};
const VIEWS={overview:"Overview",people:"People",sessions:"Sessions",messages:"Messages",analytics:"Analytics",activity:"Activity",monitor:"Monitor"};
const GROUPS=[["Workspace",["overview","people","sessions","messages"]],["Insights",["analytics","activity","monitor"]]];
let AN={days:30};
let S={},view="overview",PEOPLE={q:"",f:"all",page:1,pages:1,total:0},D=null,dtab="profile",SESS={all:false},ACT={cat:"all",q:"",data:[]},reauthP=null;

/* ---------- helpers ---------- */
const dec=s=>{s=s.replace(/-/g,"+").replace(/_/g,"/");return Uint8Array.from(atob(s+"=".repeat((4-s.length%4)%4)),c=>c.charCodeAt(0))};
const enc=b=>{let s="";new Uint8Array(b).forEach(x=>s+=String.fromCharCode(x));return btoa(s).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"")};
function toast(m,bad){const t=h("div",{class:"toast"+(bad?" bad":"")},m);$("toasts").append(t);if(ANIM)G.from(t,{y:14,autoAlpha:0,duration:.3});setTimeout(()=>t.remove(),3800)}
function ago(t){if(!t)return"never";const s=(Date.now()-new Date(t))/1000;if(s<45)return"just now";if(s<3600)return Math.round(s/60)+"m ago";if(s<86400)return Math.round(s/3600)+"h ago";if(s<86400*30)return Math.round(s/86400)+"d ago";return new Date(t).toLocaleDateString()}
const full=t=>t?new Date(t).toLocaleString():"-";
function dayLabel(t){const d=new Date(t),n=new Date(),y=new Date(n-864e5);const same=(a,b)=>a.toDateString()===b.toDateString();return same(d,n)?"Today":same(d,y)?"Yesterday":d.toLocaleDateString(undefined,{weekday:"long",month:"short",day:"numeric"})}
function ua(s){s=s||"";const b=/Edg\//.test(s)?"Edge":/OPR\//.test(s)?"Opera":/Firefox\//.test(s)?"Firefox":/Chrome\//.test(s)?"Chrome":/Safari\//.test(s)?"Safari":"";const o=/Windows/.test(s)?"Windows":/Android/.test(s)?"Android":/iPhone|iPad/.test(s)?"iOS":/Mac OS/.test(s)?"macOS":/Linux/.test(s)?"Linux":"";return[b,o].filter(Boolean).join(" on ")||"Unknown device"}
const riskLvl=r=>r==null?null:(typeof r==="string"?r:(r>=60?"high":r>=30?"medium":"low"));
const arr=v=>Array.isArray(v)?v:(typeof v==="string"&&v?v.replace(/[{}"]/g,"").split(","):[]);
async function api(path,opt={}){
  const o={cache:"no-store",...opt};if(o.body&&!o.headers)o.headers={"Content-Type":"application/json"};
  const r=await fetch(path,o);let d={};try{d=await r.json()}catch{}
  if(r.status===403&&d.reauth&&!opt._retry){await reauth();return api(path,{...opt,_retry:1})}
  if(r.status===401){location.replace("/sso/login?next="+encodeURIComponent(location.origin+location.pathname+location.search+location.hash));throw Error("Sign-in required")}
  if(!r.ok)throw Error(typeof d.detail==="string"?d.detail:"Something went wrong ("+r.status+")");return d}
const post=(p,b)=>api(p,{method:"POST",body:JSON.stringify(b||{})});

/* ---------- dialogs ---------- */
function openDialog(content){const d=clear($("dialog"));d.append(...content);$("scrim").classList.add("on");d.classList.add("on");if(ANIM)G.fromTo(d,{scale:.96},{scale:1,duration:.25,ease:"power2.out"});const f=d.querySelector("input,button");f&&f.focus()}
function closeDialog(){$("dialog").classList.remove("on");if(!$("drawer").classList.contains("on"))$("scrim").classList.remove("on")}
function ask(title,body,{ok="Confirm",danger=false}={}){return new Promise(res=>{const done=v=>{closeDialog();res(v)};openDialog([h("h3",{},title),h("p",{},body),h("div",{class:"acts"},h("button",{class:"btn",onclick:()=>done(false)},"Cancel"),h("button",{class:"btn "+(danger?"danger":"primary"),onclick:()=>done(true)},ok))])})}
function reauth(){if(reauthP)return reauthP;reauthP=new Promise((res,rej)=>{
  const err=h("div",{class:"err"}),fld=h("input",{class:"field",id:"ra",autocomplete:S.totp_enabled?"one-time-code":"current-password",type:S.totp_enabled?"text":"password",inputmode:S.totp_enabled?"numeric":null,placeholder:S.totp_enabled?"6-digit code or recovery code":"Your password"});
  const fin=ok=>{closeDialog();reauthP=null;ok?res():rej(Error("Confirmation cancelled"))};
  const go=h("button",{class:"btn primary",onclick:async()=>{go.disabled=true;err.textContent="";try{await api("/api/v1/security/reauth",{method:"POST",body:JSON.stringify(S.totp_enabled?{code:fld.value}:{password:fld.value}),_retry:1});fin(true)}catch(e){err.textContent=e.message;go.disabled=false}}},"Confirm");
  const pk=h("button",{class:"btn",onclick:async()=>{err.textContent="";try{const o=await api("/sso/passkey/auth/options",{method:"POST",_retry:1}),p=o.publicKey;p.challenge=dec(p.challenge);(p.allowCredentials||[]).forEach(x=>x.id=dec(x.id));const c=await navigator.credentials.get({publicKey:p});
    await api("/api/v1/security/reauth/passkey",{method:"POST",_retry:1,body:JSON.stringify({challenge_id:o.challenge_id,credential:{id:c.id,rawId:enc(c.rawId),type:c.type,authenticatorAttachment:c.authenticatorAttachment,clientExtensionResults:c.getClientExtensionResults(),response:{authenticatorData:enc(c.response.authenticatorData),clientDataJSON:enc(c.response.clientDataJSON),signature:enc(c.response.signature),userHandle:c.response.userHandle?enc(c.response.userHandle):null}}})});fin(true)}catch(e){err.textContent=e.name==="NotAllowedError"?"Passkey prompt was cancelled.":e.message}}},"Use passkey");
  fld.addEventListener("keydown",e=>{if(e.key==="Enter")go.click()});
  openDialog([h("h3",{},"Confirm it's you"),h("p",{},"This change affects other people's access, so please confirm before continuing."),fld,err,h("div",{class:"acts"},h("button",{class:"btn",onclick:()=>fin(false)},"Cancel"),S.passkeys>0?pk:null,go)])});
  return reauthP}

/* ---------- shell ---------- */
function buildNav(){
  const nav=clear($("nav"));nav.append(h("span",{class:"ind",id:"ind"}));
  GROUPS.forEach(([g,ks])=>{nav.append(h("div",{class:"ngrp"},g),...ks.map(k=>h("a",{href:"#"+k,"data-v":k},h("span",{class:"ni"},icon(k)),h("span",{class:"nl"},VIEWS[k]),k==="people"?h("span",{class:"n",id:"nbadge",hidden:true}):null)))});
  clear($("tabbar")).append(...GROUPS.flatMap(g=>g[1]).map(k=>h("a",{href:"#"+k,"data-v":k},icon(k),h("span",{},VIEWS[k]))))}
function moveInd(first){const a=document.querySelector("#nav a.on"),ind=$("ind");if(a&&ind){ind.style.height=a.offsetHeight+"px";if(first){ind.style.transition="none"}ind.style.transform="translateY("+a.offsetTop+"px)";ind.classList.add("on");if(first){ind.offsetHeight;ind.style.transition=""}}
  const t=document.querySelector("#tabbar a.on");if(t&&t.scrollIntoView)t.scrollIntoView({inline:"center",block:"nearest",behavior:RM?"auto":"smooth"})}
addEventListener("resize",()=>moveInd(true));
function show(v){view=v;document.querySelectorAll(".nav a,.tabbar a").forEach(a=>a.classList.toggle("on",a.dataset.v===v));$("title").textContent=VIEWS[v];document.title=VIEWS[v]+" · iAuth Admin";moveInd(!$("ind").classList.contains("on"));
  document.querySelectorAll(".view").forEach(s=>s.classList.toggle("on",s.id==="v-"+v));const el=$("v-"+v);if(ANIM)G.fromTo(el,{y:10,autoAlpha:0},{y:0,autoAlpha:1,duration:.35,ease:"power2.out",clearProps:"transform,opacity,visibility"});
  ({overview:loadOverview,people:loadPeople,sessions:loadSessions,messages:loadMessages,analytics:loadAnalytics,activity:loadActivity,monitor:loadMonitor})[v]().catch(e=>toast(e.message,true))}
function route(){const[v,id]=(location.hash.slice(1)||"overview").split("/");const nv=VIEWS[v]?v:"overview";if(nv!==view||!$("v-"+nv).classList.contains("on"))show(nv);if(nv==="people"&&id)openDrawer(id);else closeDrawer(true)}
function stagger(sel){if(ANIM)G.fromTo(sel,{y:12,autoAlpha:0},{y:0,autoAlpha:1,duration:.4,stagger:.04,ease:"power2.out",clearProps:"transform,opacity,visibility"})}
const skel=(n=4)=>Array.from({length:n},()=>h("div",{class:"sk"}));

/* ---------- events ---------- */
const EV={login:["Signed in","good"],logout:["Signed out","info"],login_failed:["Failed sign-in","warn"],login_blocked:["Blocked a suspicious sign-in","bad"],mfa_failed:["Wrong two-step code","warn"],mfa_enabled:["Two-step turned on","good"],mfa_disabled:["Two-step turned off","warn"],mfa_reset:["Two-step reset by an admin","warn"],password_set:["Password changed","good"],passkey_added:["Passkey added","good"],passkey_removed:["Passkey removed","warn"],reauth:["Confirmed identity","info"],reauth_failed:["Failed identity confirmation","warn"],admin_update:["Account updated by an admin","info"],admin_revoke_sessions:["Sessions revoked by an admin","warn"],admin_delete_passkey:["Passkey removed by an admin","warn"],sessions_revoked_others:["Signed out other devices","info"],register:["Account created","good"],admin_notify:["Message sent by an admin","info"],admin_notify_delete:["Message withdrawn by an admin","warn"]};
const evName=e=>(EV[e]||[e.replace(/_/g," ").replace(/^./,c=>c.toUpperCase()),"info"])[0],evTone=e=>(EV[e]||["","info"])[1];
const evCat=e=>/^admin_/.test(e)?"admin":/^(login|logout|register)$/.test(e)?"signin":"security";
function evDetail(e){const m=e.metadata||{},p=[];if(m.actor)p.push("by "+m.actor);if(m.changes)p.push(Object.entries(m.changes).map(([k,v])=>k+" → "+v).join(", "));if(m.country)p.push(m.country);if(m.ip)p.push(m.ip);if(m.method)p.push(m.method);if(m.level&&m.level!=="low")p.push(m.level+" risk");if((m.reasons||[]).length)p.push(m.reasons.join(", "));return p.join(" · ")}
function evRow(e){return h("div",{class:"ev"},h("span",{class:"dot "+evTone(e.event)}),h("div",{},h("b",{},evName(e.event)),e.email||e.name?h("span",{style:"color:var(--mute)"}," · "+(e.name||e.email)):null,h("small",{},evDetail(e))),h("time",{title:full(e.created_at||e.at)},ago(e.created_at||e.at)))}

/* ---------- overview ---------- */
async function loadOverview(){
  const[hh,none,sec,aud]=await Promise.all([api("/api/v1/admin/health"),api("/api/v1/admin/users?strong=none&page_size=10"),api("/api/v1/admin/security"),api("/api/v1/admin/audit?limit=8")]);
  const total=hh.users||0,weak=none.total||0,cov=total?Math.round((total-weak)/total*100):100;
  const hr=new Date().getHours(),g=hr<12?"Good morning":hr<18?"Good afternoon":"Good evening";
  $("hello").textContent=g+", "+((S.name||S.email||"").split(/[ @]/)[0]||"admin");
  $("hsub").textContent=weak?weak+" of "+total+" people sign in without a passkey or authenticator app. Reviewing them is the quickest way to raise protection.":"Everyone has a strong second factor. Nice work.";
  const nb=$("nbadge");nb.hidden=!weak;nb.textContent=weak;
  const o={v:0};if(ANIM){G.to(o,{v:cov,duration:1.2,ease:"power3.out",onUpdate:()=>$("cov").textContent=Math.round(o.v)+"%"});G.to("#arc",{strokeDashoffset:326.7*(1-cov/100),duration:1.2,ease:"power3.out"})}else{$("cov").textContent=cov+"%";$("arc").style.strokeDashoffset=326.7*(1-cov/100)}
  const T=(l,v,s)=>h("div",{class:"card tile"},h("small",{},l),h("strong",{},v),h("span",{},s));
  clear($("tiles")).append(T("People",hh.users,hh.active_users+" active · "+hh.administrators+" admin"),T("Live sessions",hh.sessions,hh.sessions_24h+" started today"),T("Events today",hh.events_24h,"across all apps"),T("Failed sign-ins",sec.failed_24h,sec.locked_now?sec.locked_now+" locked right now":"in the last 24h"));
  const A=[];
  if(weak)A.push(["warn","!",weak+" without a strong second factor","Ask them to add a passkey or authenticator app","#people!none","Review"]);
  if(sec.stats.legacy_hashes)A.push(["warn","↑",sec.stats.legacy_hashes+" older password hashes","They upgrade automatically at next sign-in",null]);
  if(sec.locked_now)A.push(["bad","⏸",sec.locked_now+" locked out right now","Too many wrong attempts; they clear on their own","#monitor","Open monitor"]);
  if(sec.failed_24h>=10)A.push(["bad","⚠",sec.failed_24h+" failed sign-ins in 24h","Higher than usual. Check the monitor for patterns","#monitor","Open monitor"]);
  if(hh.disabled_users)A.push(["ok","✓",hh.disabled_users+" disabled account"+(hh.disabled_users>1?"s":""),"Blocked from every app",null]);
  if(!A.some(a=>a[0]!=="ok"))A.unshift(["ok","✓","All clear","Nothing needs your attention right now",null]);
  clear($("todo")).append(...A.map(([t,i,a,b,link,cta])=>h("div",{class:"it "+t},h("i",{},i),h("div",{},h("b",{},a),h("span",{},b)),link?h("a",{class:"btn sm",href:link.replace("!none",""),onclick:link==="#people!none"?()=>{PEOPLE.f="none"}:null},cta):null)));
  clear($("feed")).append(...(aud.events.length?aud.events.map(evRow):[h("div",{class:"empty"},"No activity yet")]));
  stagger("#tiles .card,#todo .it")}

/* ---------- people ---------- */
const FILTERS=[["all","Everyone"],["admin","Admins"],["none","No strong factor"],["disabled","Disabled"]];
function pq(){const p=new URLSearchParams({q:PEOPLE.q,page:PEOPLE.page,page_size:25});if(PEOPLE.f==="admin")p.set("role","admin");if(PEOPLE.f==="disabled")p.set("status","disabled");if(PEOPLE.f==="none")p.set("strong","none");return p}
function chips(el,list,cur,on){clear(el).append(...list.map(([k,l])=>h("button",{class:"chip"+(k===cur?" on":""),onclick:()=>on(k)},l)))}
async function loadPeople(){chips($("pchips"),FILTERS,PEOPLE.f,k=>{PEOPLE.f=k;PEOPLE.page=1;loadPeople()});$("q").value=PEOPLE.q;clear($("plist")).append(...skel());
  const d=await api("/api/v1/admin/users?"+pq());PEOPLE.pages=d.pages;PEOPLE.total=d.total;
  clear($("plist")).append(...(d.users.length?d.users.map(personRow):[h("div",{class:"empty"},"No one matches that.")]));
  clear($("ppager")).append(h("span",{},d.total+" "+(d.total===1?"person":"people")),h("div",{class:"acts"},h("button",{class:"btn sm",disabled:d.page<=1,onclick:()=>{PEOPLE.page--;loadPeople()}},"Previous"),h("span",{style:"align-self:center"},d.page+" / "+d.pages),h("button",{class:"btn sm",disabled:d.page>=d.pages,onclick:()=>{PEOPLE.page++;loadPeople()}},"Next")));stagger("#plist .row")}
function personRow(u){return h("button",{class:"row",onclick:()=>{location.hash="#people/"+u.id}},h("div",{class:"av"},(u.name||u.email||"?")[0]),h("div",{class:"t"},h("b",{},u.name||u.email),h("small",{},u.email)),
  h("div",{class:"badges"},u.role==="admin"?h("span",{class:"b acc"},"admin"):null,u.status!=="active"?h("span",{class:"b bad"},"disabled"):null,u.passkey_count?h("span",{class:"b"},"passkey"):null,u.totp_enabled?h("span",{class:"b hide-s"},"2-step"):null,!u.passkey_count&&!u.totp_enabled?h("span",{class:"b warn"},"password only"):null),h("div",{class:"when"},ago(u.last_login_at)))}
let qt;$("q").addEventListener("input",e=>{clearTimeout(qt);qt=setTimeout(()=>{PEOPLE.q=e.target.value.trim();PEOPLE.page=1;loadPeople().catch(x=>toast(x.message,true))},260)});
const csvCell=v=>{v=String(v??"");if(/^[=+\-@\t\r]/.test(v))v="'"+v;return /[",\n]/.test(v)?'"'+v.replace(/"/g,'""')+'"':v};
$("export").onclick=async()=>{try{const all=[];let p=1,n=1;do{const q=pq();q.set("page",p);q.set("page_size",100);const d=await api("/api/v1/admin/users?"+q);all.push(...d.users);n=d.pages;p++}while(p<=n&&p<=100);
  const rows=[["email","name","role","status","two_step","passkeys","active_sessions","last_sign_in","created"],...all.map(u=>[u.email,u.name,u.role,u.status,u.totp_enabled?"yes":"no",u.passkey_count,u.active_sessions,u.last_login_at||"",u.created_at])];
  const a=h("a",{href:URL.createObjectURL(new Blob([rows.map(r=>r.map(csvCell).join(",")).join("\n")],{type:"text/csv"})),download:"iauth-people.csv"});document.body.append(a);a.click();a.remove();toast("Exported "+all.length+" people")}catch(e){toast(e.message,true)}};

/* ---------- drawer ---------- */
const posture=u=>{const s=(u.passkeys?40:0)+(u.totp?35:0)+(u.modern?15:0)+((u.totp&&u.recovery>0)||(u.passkeys&&!u.totp)?10:0);return[s,s>=90?"Fortress":s>=65?"Strong":s>=40?"Fair":"Basic"]};
async function openDrawer(id){if(D&&D.user.id===id&&$("drawer").classList.contains("on"))return;dtab="profile";
  $("drawer").classList.add("on");$("drawer").setAttribute("aria-hidden","false");$("scrim").classList.add("on");clear($("drawer")).append(h("div",{class:"db"},...skel(3)));if(ANIM)G.fromTo("#drawer",{x:"100%"},{x:"0%",duration:.42,ease:"power3.out",clearProps:"transform"});
  try{D=await api("/api/v1/admin/users/"+encodeURIComponent(id));renderDrawer()}catch(e){toast(e.message,true);location.hash="#people"}}
function closeDrawer(silent){const d=$("drawer");if(!d.classList.contains("on"))return;const fin=()=>{d.classList.remove("on");d.setAttribute("aria-hidden","true");D=null;if(!$("dialog").classList.contains("on"))$("scrim").classList.remove("on")};if(ANIM&&!silent)G.to(d,{x:"100%",duration:.28,ease:"power2.in",onComplete:()=>{fin();G.set(d,{clearProps:"transform"})}});else fin()}
const kv=(k,v)=>h("div",{class:"kv"},h("span",{},k),h("b",{},v));
async function act(fn,msg){try{await fn();if(msg)toast(msg);if(D){D=await api("/api/v1/admin/users/"+D.user.id);renderDrawer()}if(view==="people")loadPeople();}catch(e){if(e.message!=="Confirmation cancelled")toast(e.message,true)}}
function renderDrawer(){const u=D.user,id=u.id,pk=D.passkeys.length,[sc,lb]=posture({passkeys:pk,totp:u.totp_enabled,modern:u.password_modern,recovery:+u.recovery_remaining});
  const live=D.sessions.filter(s=>s.active);
  const head=h("div",{class:"dh"},h("div",{class:"av lg"},(u.name||u.email)[0]),h("div",{class:"t"},h("b",{},u.name||u.email),h("small",{},u.email),h("div",{class:"badges",style:"justify-content:flex-start;margin-top:6px"},u.role==="admin"?h("span",{class:"b acc"},"admin"):h("span",{class:"b off"},"member"),u.status==="active"?h("span",{class:"b"},"active"):h("span",{class:"b bad"},"disabled"))),h("button",{class:"btn sm","aria-label":"Close",onclick:()=>{location.hash="#people"}},"Close"));
  const tabs=h("div",{class:"dtabs"},...[["profile","Profile"],["sessions","Sessions ("+live.length+")"],["activity","Activity"]].map(([k,l])=>h("button",{class:"chip"+(k===dtab?" on":""),onclick:()=>{dtab=k;renderDrawer()}},l)));
  const body=h("div",{class:"db"});
  if(dtab==="profile"){
    body.append(h("div",{class:"blk"},h("h4",{},"Protection · "+lb+" ("+sc+")"),h("div",{class:"track"},h("i",{style:"width:"+sc+"%"})),
      h("div",{style:"margin-top:10px"},kv("Passkeys",pk?pk+" registered":"None"),kv("Two-step",u.totp_enabled?"On · "+u.recovery_remaining+" recovery codes left":"Off"),kv("Password",u.has_password?(u.password_modern?"Strong storage":"Upgrades at next sign-in"):"Not set"),kv("Linked sign-ins",D.oauth_accounts.length?D.oauth_accounts.map(o=>o.provider).join(", "):"None"),kv("Known devices",String(u.known_devices)))));
    if(pk)body.append(h("div",{class:"blk"},h("h4",{},"Passkeys"),...D.passkeys.map(p=>h("div",{class:"kv"},h("span",{},(p.label||"Passkey")+" · added "+ago(p.created_at)),h("button",{class:"btn sm danger",onclick:async()=>{if(await ask("Remove this passkey?","They will no longer be able to sign in with it.",{ok:"Remove",danger:true}))act(()=>api("/api/v1/admin/users/"+id+"/passkeys/"+encodeURIComponent(p.credential_id),{method:"DELETE"}),"Passkey removed")}},"Remove")))));
    if(D.apps.length)body.append(h("div",{class:"blk"},h("h4",{},"Apps"),h("div",{class:"badges",style:"justify-content:flex-start"},...D.apps.map(a=>h("span",{class:"b"+(a.central_disabled||a.local_status!=="active"?" bad":"")},a.app_key)))));
    const nm=h("input",{class:"field",value:u.name||"",maxlength:"120"}),rl=h("select",{class:"field"},...["user","admin"].map(r=>h("option",{value:r,selected:r===u.role},r==="admin"?"Administrator":"Member"))),st=h("select",{class:"field"},...["active","disabled"].map(r=>h("option",{value:r,selected:r===u.status},r==="active"?"Active":"Disabled")));
    body.append(h("div",{class:"blk"},h("h4",{},"Account"),h("div",{class:"form"},h("label",{},"Name",nm),h("label",{},"Role",rl),h("label",{},"Status",st),h("button",{class:"btn primary",onclick:async()=>{const ch={};if(nm.value!==(u.name||""))ch.name=nm.value;if(rl.value!==u.role)ch.role=rl.value;if(st.value!==u.status)ch.status=st.value;if(!Object.keys(ch).length)return toast("Nothing to change");
      if(await ask("Apply changes?",Object.entries(ch).map(([k,v])=>k+" → "+v).join(", ")+(ch.status==="disabled"?". They will be signed out and blocked in every app.":""),{ok:"Apply",danger:ch.status==="disabled"}))act(()=>api("/api/v1/admin/users/"+id,{method:"PATCH",body:JSON.stringify(ch)}),"Saved")}},"Save changes"))));
    body.append(h("div",{class:"blk"},h("h4",{},"Quick actions"),h("div",{class:"acts"},
      h("button",{class:"btn danger",disabled:!live.length,onclick:async()=>{if(await ask("Sign out everywhere?","This ends "+live.length+" active session"+(live.length>1?"s":"")+" across every app.",{ok:"Sign out",danger:true}))act(async()=>{const r=await post("/api/v1/admin/users/"+id+"/sessions/revoke",{});toast(r.revoked_count+" signed out")})}},"Sign out everywhere"),
      u.totp_enabled?h("button",{class:"btn danger",onclick:async()=>{if(await ask("Reset two-step?","Removes their authenticator app and recovery codes, and signs them out. Use this if they lost their device.",{ok:"Reset",danger:true}))act(()=>post("/api/v1/admin/users/"+id+"/mfa-reset"),"Two-step reset")}},"Reset two-step"):null)));
    body.append(h("div",{class:"blk"},h("h4",{},"Dates"),kv("Joined",full(u.created_at)),kv("Last sign-in",full(u.last_login_at)),kv("Password changed",full(u.password_changed_at)),kv("ID",h("span",{style:"font:12px ui-monospace,monospace"},id))));
  }else if(dtab==="sessions"){
    body.append(...(D.sessions.length?D.sessions.map(s=>sessionCard(s,id,true)):[h("div",{class:"empty"},"No sessions")]))
  }else{
    body.append(h("div",{class:"feed"},...(D.audit_events.length?D.audit_events.map(evRow):[h("div",{class:"empty"},"No activity")])))}
  clear($("drawer")).append(head,tabs,body);if(ANIM&&!RM)G.from(body.children,{y:10,autoAlpha:0,duration:.3,stagger:.04,clearProps:"all"})}

/* ---------- sessions ---------- */
function sessionCard(s,uid,inDrawer){const lv=riskLvl(s.risk),ms=arr(s.methods);
  return h("div",{class:"row scard",style:"align-items:stretch;cursor:default"},h("div",{class:"top"},inDrawer?null:h("div",{class:"av"},(s.name||s.email||"?")[0]),h("div",{class:"t"},h("b",{},inDrawer?ua(s.user_agent):(s.name||s.email)),h("small",{},inDrawer?"Started "+full(s.created_at):ua(s.user_agent)+" · "+s.email)),
    h("div",{class:"badges"},s.active?h("span",{class:"b"},"live"):h("span",{class:"b off"},s.revoked_at?"revoked":"expired"),lv&&lv!=="low"?h("span",{class:"b "+(lv==="high"?"bad":"warn")},lv+" risk"):null)),
    h("div",{class:"meta"},s.country?h("span",{},"📍 "+s.country):null,s.ip?h("span",{},s.ip):null,ms.length?h("span",{},ms.join(" + ")):null,h("span",{},"Active "+ago(s.last_seen_at||s.created_at))),
    s.active?h("div",{class:"acts"},inDrawer?null:h("button",{class:"btn sm",onclick:()=>{location.hash="#people/"+(s.user_id||uid)}},"View person"),h("button",{class:"btn sm danger",onclick:async()=>{if(!await ask("Revoke this session?","That device will be signed out.",{ok:"Revoke",danger:true}))return;try{await post("/api/v1/admin/users/"+(s.user_id||uid)+"/sessions/revoke",{session_id:s.id});toast("Session revoked");if(inDrawer){D=await api("/api/v1/admin/users/"+uid);renderDrawer()}else loadSessions()}catch(e){if(e.message!=="Confirmation cancelled")toast(e.message,true)}}},"Revoke")):null)}
async function loadSessions(){chips($("schips"),[["live","Live now"],["all","All recent"]],SESS.all?"all":"live",k=>{SESS.all=k==="all";loadSessions()});clear($("slist")).append(...skel());
  const d=await api("/api/v1/admin/sessions?limit=150");const list=d.sessions.filter(s=>SESS.all||s.active);
  clear($("slist")).append(...(list.length?list.map(s=>sessionCard(s,s.user_id,false)):[h("div",{class:"empty"},"No live sessions")]));stagger("#slist .row")}

/* ---------- activity ---------- */
async function loadActivity(){chips($("achips"),[["all","Everything"],["signin","Sign-ins"],["security","Security"],["admin","Admin actions"]],ACT.cat,k=>{ACT.cat=k;renderActivity()});clear($("alist")).append(...skel(6));
  const d=await api("/api/v1/admin/audit?limit=200");ACT.data=d.events;renderActivity()}
function renderActivity(){chips($("achips"),[["all","Everything"],["signin","Sign-ins"],["security","Security"],["admin","Admin actions"]],ACT.cat,k=>{ACT.cat=k;renderActivity()});
  const q=ACT.q.toLowerCase(),L=ACT.data.filter(e=>(ACT.cat==="all"||evCat(e.event)===ACT.cat)&&(!q||(evName(e.event)+" "+(e.email||"")+" "+(e.name||"")+" "+evDetail(e)).toLowerCase().includes(q)));
  const root=clear($("alist"));if(!L.length)return root.append(h("div",{class:"empty"},"Nothing matches."));
  let day="",box=null;for(const e of L){const d=dayLabel(e.created_at);if(d!==day){day=d;root.append(h("div",{class:"day"},d));box=h("div",{class:"card feed",style:"padding:6px 16px"});root.append(box)}box.append(evRow(e))}stagger("#alist .card")}
$("aq").addEventListener("input",e=>{ACT.q=e.target.value.trim();renderActivity()});

/* ---------- monitor ---------- */
async function loadMonitor(){const[hh,m]=await Promise.all([api("/api/v1/admin/health"),api("/api/v1/admin/security")]);const st=m.stats,tot=st.users||1;
  const T=(l,v,s)=>h("div",{class:"card tile"},h("small",{},l),h("strong",{},v),h("span",{},s));
  clear($("mtiles")).append(T("Failed sign-ins",m.failed_24h,"last 24 hours"),T("Locked out",m.locked_now,"right now"),T("Live sessions",hh.sessions,hh.sessions_24h+" new today"),T("Older hashes",st.legacy_hashes,"upgrade at next sign-in"));
  const B=(l,n)=>h("div",{class:"bar1"},h("label",{},l,h("span",{},n+" of "+st.users)),h("div",{class:"track"},h("i",{"data-w":Math.round(n/tot*100),style:ANIM?"":"width:"+Math.round(n/tot*100)+"%"})));
  clear($("mbars")).append(B("Authenticator app",st.mfa_users),B("Passkeys",st.passkey_users),B("Modern password storage",st.users-st.legacy_hashes));
  if(ANIM)G.to("#mbars .track i",{width:i=>document.querySelectorAll("#mbars .track i")[i].dataset.w+"%",duration:1,ease:"power3.out",stagger:.1});
  clear($("mfeed")).append(...(m.events.length?m.events.slice(0,30).map(e=>h("div",{class:"ev"},h("span",{class:"dot "+(e.level==="high"||e.event==="login_blocked"?"bad":evTone(e.event))}),h("div",{},h("b",{},evName(e.event)),e.email?h("span",{style:"color:var(--mute)"}," · "+e.email):null,h("small",{},[e.country,e.ip,e.level&&e.level!=="low"?e.level+" risk":"",(e.reasons||[]).join(", ")].filter(Boolean).join(" · "))),h("time",{title:full(e.at)},ago(e.at)))):[h("div",{class:"empty"},"Quiet. Nothing risky recently.")]));stagger("#mtiles .card")}


/* ---------- analytics ---------- */
const NS="http://www.w3.org/2000/svg";let chartN=0;
const sv=(t,a={},...k)=>{const e=document.createElementNS(NS,t);for(const[n,v]of Object.entries(a))e.setAttribute(n,v);k.flat().forEach(c=>c!=null&&e.append(c.nodeType?c:document.createTextNode(c)));return e};
const PAL=["#b7b3ff","var(--ibx-success,#7ee7d4)","var(--ibx-warn,#ffd479)","var(--ibx-error,#ff8f9b)","#8fb4ff","#d49bff","#9be58f"];
const niceMax=m=>{const p=Math.pow(10,Math.floor(Math.log10(m)));return[1,2,5,10].map(f=>f*p).find(v=>v>=m)};
const shortDay=d=>new Date(d+"T00:00:00Z").toLocaleDateString(undefined,{month:"short",day:"numeric",timeZone:"UTC"});
function tipShow(ev,title,lines){const t=$("tip");clear(t).append(h("b",{},title),...lines.map(l=>h("div",{},l)));t.style.display="block";const x=(ev.clientX??ev.touches?.[0]?.clientX??0),y=(ev.clientY??ev.touches?.[0]?.clientY??0);const w=t.offsetWidth;t.style.left=Math.max(8,Math.min(innerWidth-w-8,x+12))+"px";t.style.top=Math.max(8,y-t.offsetHeight-12)+"px"}
const tipHide=()=>{$("tip").style.display="none"};
function trend(rows,lines,{bars=false,H=190}={}){const W=640,pl=32,pr=8,pt=10,pb=22,n=rows.length,id="g"+(++chartN);
  const mx=niceMax(Math.max(1,...rows.flatMap(r=>lines.map(l=>r[l.k])))),x=i=>pl+(n<2?(W-pl-pr)/2:(W-pl-pr)*i/(n-1)),y=v=>pt+(H-pt-pb)*(1-v/mx);
  const svg=sv("svg",{viewBox:`0 0 ${W} ${H}`,class:"chart",role:"img"}),defs=sv("defs");
  lines.forEach((l,j)=>defs.append(sv("linearGradient",{id:id+j,x1:0,y1:0,x2:0,y2:1},sv("stop",{offset:0,"stop-color":l.color,"stop-opacity":.35}),sv("stop",{offset:1,"stop-color":l.color,"stop-opacity":0}))));svg.append(defs);
  [0,.5,1].forEach(f=>{const v=mx*f,yy=y(v);svg.append(sv("line",{x1:pl,x2:W-pr,y1:yy,y2:yy,stroke:"color-mix(in srgb,var(--ink) 8%,transparent)"}),sv("text",{x:pl-6,y:yy+3,"text-anchor":"end"},Number.isInteger(v)?v:v.toFixed(1)))});
  const step=Math.max(1,Math.ceil(n/6));rows.forEach((r,i)=>{if(i%step===0||i===n-1){if(i===n-1&&(n-1)%step!==0&&(n-1-Math.floor((n-1)/step)*step)<step/2)return;svg.append(sv("text",{x:x(i),y:H-6,"text-anchor":"middle"},r.t))}});
  const bw=Math.max(2,Math.min(22,(W-pl-pr)/n*.62));
  lines.forEach((l,j)=>{if(bars){rows.forEach((r,i)=>{const yy=y(r[l.k]);svg.append(sv("rect",{x:x(i)-bw/2,y:yy,width:bw,height:Math.max(0,y(0)-yy),rx:3,fill:l.color,opacity:.85}))})}
    else{const pts=rows.map((r,i)=>[x(i),y(r[l.k])]);const d=pts.map((p,i)=>(i?"L":"M")+p[0].toFixed(1)+" "+p[1].toFixed(1)).join("");
      if(l.area)svg.append(sv("path",{d:d+`L${x(n-1)} ${y(0)}L${x(0)} ${y(0)}Z`,fill:`url(#${id}${j})`}));svg.append(sv("path",{d,fill:"none",stroke:l.color,"stroke-width":2,"stroke-linejoin":"round","stroke-linecap":"round"}));
      if(n<=31)pts.forEach(p=>svg.append(sv("circle",{cx:p[0],cy:p[1],r:2.4,fill:l.color})))}});
  const cw=(W-pl-pr)/Math.max(1,n);rows.forEach((r,i)=>{const hit=sv("rect",{class:"hit",x:x(i)-cw/2,y:pt,width:cw,height:H-pt-pb});const show=e=>tipShow(e,r.tt||r.t,lines.map(l=>l.label+": "+r[l.k]));
    hit.addEventListener("mousemove",show);hit.addEventListener("touchstart",show,{passive:true});hit.addEventListener("mouseleave",tipHide);hit.addEventListener("touchend",()=>setTimeout(tipHide,1200));svg.append(hit)});
  return h("div",{},svg,lines.length>1||lines[0].legend?h("div",{class:"legend"},...lines.map(l=>h("span",{},h("i",{style:"background:"+l.color}),l.label))):null)}
function donut(items,center){const tot=items.reduce((a,b)=>a+b.n,0);const C=2*Math.PI*40;let off=0;
  const svg=sv("svg",{viewBox:"0 0 100 100",class:"donut",role:"img"},sv("circle",{cx:50,cy:50,r:40,stroke:"color-mix(in srgb,var(--ink) 7%,transparent)"}));
  if(tot)items.forEach((it,i)=>{const len=it.n/tot*C;svg.append(sv("circle",{cx:50,cy:50,r:40,stroke:PAL[i%PAL.length],"stroke-dasharray":`${Math.max(0,len-1.5)} ${C}`,"stroke-dashoffset":-off,transform:"rotate(-90 50 50)"}));off+=len});
  svg.append(sv("text",{x:50,y:center[1]?52:56},center[0]),center[1]?sv("text",{x:50,y:63,class:"s"},center[1]):null);
  return h("div",{class:"donutwrap"},svg,h("div",{class:"dl"},...(tot?items.map((it,i)=>h("div",{},h("i",{style:"background:"+PAL[i%PAL.length]}),h("em",{},it.k),h("span",{},it.n+" · "+Math.round(it.n/tot*100)+"%"))):[h("span",{style:"color:var(--mute)"},"No data yet")])))}
function hbars(items,{fmt=v=>v,max}={}){const m=max||Math.max(1,...items.map(i=>i.n));const box=h("div",{class:"hb"},...(items.length?items.map(it=>h("div",{class:"r"},h("label",{},h("span",{},it.k),h("span",{},fmt(it.n,it))),h("div",{class:"track"},h("i",{"data-w":Math.round(it.n/m*100),style:"width:"+(ANIM?0:Math.round(it.n/m*100))+"%"})))):[h("span",{style:"color:var(--mute)"},"No data yet")]));return box}
function acard(title,sub,...body){return h("div",{class:"card"},h("h3",{},title),h("p",{class:"sub"},sub),...body)}
function delta(cur,prev,badUp){if(!prev)return null;const p=Math.round((cur-prev)/prev*100);const tone=p===0?"flat":((p>0)!==!!badUp)?"up":"down";return h("span",{class:"delta "+tone},(p>0?"▲ ":p<0?"▼ ":"")+Math.abs(p)+"% vs previous")}
async function loadAnalytics(){
  chips($("rchips"),[["7","7 days"],["30","30 days"],["90","90 days"]],String(AN.days),k=>{AN.days=+k;loadAnalytics()});
  const root=clear($("anl"));root.append(...skel(5));
  const d=await api("/api/v1/admin/analytics?days="+AN.days),T=d.totals,E=d.engagement,U=d.users,tot=U.total||1;
  const rows=d.series.map(r=>({...r,t:shortDay(r.day),tt:new Date(r.day+"T00:00:00Z").toLocaleDateString(undefined,{weekday:"short",month:"short",day:"numeric",timeZone:"UTC"})}));
  const rate=T.logins+T.failed?Math.round(T.failed/(T.logins+T.failed)*100):0;
  const K=(l,v,sub,dl)=>h("div",{class:"card tile"},h("small",{},l),h("strong",{},v),h("span",{},sub,dl));
  const tiles=h("div",{class:"grid g4"},K("Sign-ins",T.logins,"last "+d.days+" days",delta(T.logins,T.prev_logins)),K("Failed attempts",T.failed,rate+"% of attempts",delta(T.failed,T.prev_failed,true)),K("New people",T.signups,"joined in this period",delta(T.signups,T.prev_signups)),K("Active people",E.mau,E.dau+" today · "+E.wau+" this week"));
  const hrs=d.hourly_utc.map((n,i)=>({n,t:String(i).padStart(2,"0"),tt:String(i).padStart(2,"0")+":00 UTC"}));
  const lv={low:"Low",medium:"Medium",high:"High"};
  const adopt=[["Password",U.with_password],["Google linked",U.google],["GitHub linked",U.github],["Authenticator app",U.totp],["Passkey",U.passkey],["Any strong factor",U.strong],["Inactive 30+ days",U.dormant]].map(([k,n])=>({k,n}));
  const modes={password:"Password",google:"Google",github:"GitHub",webauthn:"Passkey",unknown:"Unknown"};
  const lvlOrder=["low","medium","high"].map(k=>({k:lv[k],n:(d.levels.find(x=>x.k===k)||{n:0}).n}));
  root.replaceChildren(tiles,
   h("div",{class:"stack"},
    acard("Sign-ins and failed attempts","Daily totals. Hover or tap a day for the numbers.",trend(rows,[{k:"logins",label:"Sign-ins",color:PAL[1],area:true},{k:"failed",label:"Failed attempts",color:PAL[3]}])),
    h("div",{class:"grid g2"},acard("New people","Accounts created per day",trend(rows,[{k:"signups",label:"New people",color:PAL[0]}],{bars:true,H:170})),acard("Daily active people","Distinct people who signed in each day",trend(rows,[{k:"active",label:"Active people",color:PAL[4]}],{bars:true,H:170}))),
    h("div",{class:"grid g2"},acard("How people sign in","Sign-in methods used",donut(d.methods.map(m=>({k:modes[m.k]||m.k,n:m.n})),[String(T.logins),"sign-ins"])),acard("Where sign-ins come from","Top countries",hbars(d.countries,{fmt:n=>n}))),
    h("div",{class:"grid g2"},acard("Time of day","Sign-ins by hour (UTC)",trend(hrs.map(x=>({...x,v:x.n})),[{k:"v",label:"Sign-ins",color:PAL[2]}],{bars:true,H:170})),acard("Risk levels","How risky the sign-ins looked",donut(lvlOrder,[String(T.logins),"sign-ins"]))),
    h("div",{class:"grid g2"},acard("Browsers","From sign-ins that report a device",hbars(d.browsers)),acard("Operating systems","From sign-ins that report a device",hbars(d.systems))),
    h("div",{class:"grid g2"},acard("Protection adoption","Share of all "+U.total+" people",hbars(adopt,{max:tot,fmt:(n)=>n+" · "+Math.round(n/tot*100)+"%"})),acard("Connected apps","Accounts linked to each app",hbars(d.apps))),
    h("div",{class:"grid g2"},acard("Most common events","Everything recorded in this period",hbars(d.events.map(e=>({k:evName(e.k),n:e.n})))),acard("Most active people","By sign-ins in this period",h("div",{class:"hb"},...(d.top_users.length?d.top_users.map(t=>h("div",{class:"r"},h("label",{},h("span",{},t.name||t.email),h("span",{},t.n+" sign-ins")))):[h("span",{style:"color:var(--mute)"},"No data yet")]))))));
  if(ANIM){G.fromTo("#anl .card",{y:14,autoAlpha:0},{y:0,autoAlpha:1,duration:.45,stagger:.05,ease:"power2.out",clearProps:"transform,opacity,visibility"});document.querySelectorAll("#anl .track i").forEach(i=>G.to(i,{width:i.dataset.w+"%",duration:.9,ease:"power3.out",delay:.2}))}}


/* ---------- messages ---------- */
const MSG={push:false,level:"info",channel:"inapp",aud:"all",picked:new Map(),email:{ready:false,cap:450,used_24h:0},f:{}};
const AUD=[["all","Everyone"],["admins","Admins only"],["no_strong","People without a passkey or authenticator"],["dormant","Inactive for 30+ days"],["users","Specific people…"],["me","Just me (test)"]];
const AUDN=Object.fromEntries(AUD),LV={info:"Info",success:"Success",warning:"Warning",critical:"Critical"},LVC={info:"#7c6cff",success:"#2fbfa5",warning:"#e0a43a",critical:"#e5586b"};
const CHN={inapp:"In-app",email:"Email",both:"In-app + email"};
function msgBody(test){const f=MSG.f;return{title:f.title.value.trim(),body:f.body.value.trim(),level:MSG.level,link:f.link.value.trim(),channel:MSG.channel,push:MSG.push,audience:test?"me":MSG.aud,user_ids:[...MSG.picked.keys()]}}
function renderPreview(){const f=MSG.f,t=f.title.value.trim()||"Your title appears here",b=f.body.value.trim()||"Your message appears here. Keep it short and clear.",l=f.link.value.trim();
  clear($("msg-preview")).append(h("div",{class:"pv"},h("div",{class:"bar0",style:"background:"+LVC[MSG.level]}),h("div",{class:"in"},h("h4",{},t),h("p",{},b),l?h("span",{class:"btn sm lk"},"Open"):null)),
    MSG.channel!=="inapp"?h("p",{class:"sub",style:"margin:12px 0 0"},"Email subject: "+t):null,MSG.push?h("p",{class:"sub",style:"margin:8px 0 0"},"Also appears as a push notification on subscribed devices."):null);
  f.cnt.textContent=f.body.value.length+" / 2000"}
let ct;async function refreshCount(){const box=$("msg-count");if(MSG.aud==="users"&&!MSG.picked.size){box.replaceChildren("Choose at least one person.");return}
  try{const r=await post("/api/v1/admin/notifications/audience",{audience:MSG.aud,user_ids:[...MSG.picked.keys()]});
    box.replaceChildren(h("b",{},r.count+" "+(r.count===1?"person":"people")),r.sample.length?" · "+r.sample.join(", ")+(r.count>r.sample.length?"…":""):"",h("div",{style:"margin-top:5px;color:var(--mute);font-size:12px"},r.push_devices+" device"+(r.push_devices===1?"":"s")+" can receive push",r.push_devices===0?h("div",{style:"margin-top:6px;color:var(--warn,#d97706);font-size:12px"},"Push is not deliverable yet. Users must enable it from Account → Push notifications and allow browser permission."):null))}catch(e){box.replaceChildren(e.message)}}
function buildCompose(){const f=MSG.f={title:h("input",{class:"field",maxlength:"120",placeholder:"e.g. Scheduled maintenance tonight"}),body:h("textarea",{class:"field",maxlength:"2000",placeholder:"Write your message…"}),link:h("input",{class:"field",placeholder:"https://ibhax.com/… (optional)",inputmode:"url"}),cnt:h("span",{},"0 / 2000")};
  ["title","body","link"].forEach(k=>f[k].addEventListener("input",renderPreview));
  const lvl=h("div",{class:"lvl"}),seg=h("div",{class:"seg"}),pick=h("div",{class:"pick"}),sel=h("select",{class:"field"},...AUD.map(([k,l])=>h("option",{value:k},l)));
  const drawLvl=()=>clear(lvl).append(...Object.keys(LV).map(k=>h("button",{type:"button",class:MSG.level===k?"on":"",onclick:()=>{MSG.level=k;drawLvl();renderPreview()}},h("i",{style:"background:"+LVC[k]}),LV[k])));
  const drawSeg=()=>clear(seg).append(...Object.keys(CHN).map(k=>h("button",{type:"button",class:MSG.channel===k?"on":"",disabled:k!=="inapp"&&!MSG.email.ready,onclick:()=>{MSG.channel=k;drawSeg();renderPreview()}},CHN[k])));
  const chipsBox=h("div",{class:"pchips"}),q=h("input",{class:"field",placeholder:"Search people to add…",autocomplete:"off"}),dd=h("div",{class:"dd",hidden:true});
  const drawChips=()=>clear(chipsBox).append(...[...MSG.picked].map(([id,n])=>h("span",{class:"b acc",title:"Remove",onclick:()=>{MSG.picked.delete(id);drawChips();refreshCount()}},n+" ✕")));
  let qt2;q.addEventListener("input",()=>{clearTimeout(qt2);qt2=setTimeout(async()=>{const v=q.value.trim();if(v.length<2){dd.hidden=true;return}try{const d=await api("/api/v1/admin/users?q="+encodeURIComponent(v)+"&page_size=10");clear(dd).append(...(d.users.length?d.users.map(u=>h("button",{type:"button",onclick:()=>{MSG.picked.set(u.id,u.name||u.email);q.value="";dd.hidden=true;drawChips();refreshCount()}},u.name||u.email,h("small",{},u.email))):[h("div",{class:"empty"},"No matches")]));dd.hidden=false}catch{}},250)});
  pick.append(q,dd,chipsBox);pick.hidden=true;
  sel.value=MSG.aud;sel.addEventListener("change",()=>{MSG.aud=sel.value;pick.hidden=MSG.aud!=="users";refreshCount()});
  const send=async test=>{const b=msgBody(test);if(!b.title||!b.body)return toast("Add a title and a message",true);
    const n=test?1:null;const who=test?"just you":($("msg-count").textContent||"").split(" · ")[0];
    if(!await ask(test?"Send a test to yourself?":"Send this message?",(test?"Only you will receive it":"It goes to "+who)+(b.channel!=="inapp"?" by email":"")+(b.channel!=="email"?" and shows in their Security center":"")+".",{ok:"Send"}))return;
    try{const r=await api("/api/v1/admin/notifications",{method:"POST",body:JSON.stringify(b)});toast("Sent to "+r.recipients+(r.recipients===1?" person":" people")+(r.emailing?" · emails are on their way":"")+(r.pushing?" · push sent":""));f.title.value="";f.body.value="";f.link.value="";MSG.picked.clear();drawChips();loadMessages()}catch(e){if(e.message!=="Confirmation cancelled")toast(e.message,true)}};
  const em=MSG.email;const pushSeg=h("div",{class:"seg"});const drawPush=()=>clear(pushSeg).append(h("button",{type:"button",class:MSG.push?"on":"",onclick:()=>{MSG.push=!MSG.push;drawPush();renderPreview()}},MSG.push?"✓ Also send as push":"Also send as push"));drawPush();
  clear($("msg-compose")).append(h("h3",{},"New message"),h("p",{class:"sub"},"Send a notification to people's Security center, by email, or both."),
    h("label",{class:"fl"},"Title",f.title),h("label",{class:"fl"},h("span",{class:"row2"},h("span",{},"Message"),f.cnt),f.body),
    h("div",{class:"fl"},"Style",lvl),h("label",{class:"fl"},"Link",f.link),
    h("div",{class:"fl"},"Send to",sel,pick),h("div",{class:"count",id:"msg-count"},"…"),
    h("div",{class:"fl"},"Delivery",seg,em.ready?h("span",{},"Email sends from "+em.from+" · "+em.used_24h+" of "+em.cap+" daily emails used"):h("span",{},"Email isn't set up on the server yet, so only in-app messages can be sent.")),
    h("div",{class:"fl"},"Push notification",pushSeg),
    h("div",{class:"acts"},h("button",{class:"btn",type:"button",onclick:()=>send(true)},"Send test to me"),h("button",{class:"btn primary",type:"button",onclick:()=>send(false)},"Send message")));
  drawLvl();drawSeg();renderPreview();refreshCount()}
function histItem(n){const rd=n.channel!=="email"&&n.recipients?Math.round(n.read_count/n.recipients*100):null;
  return h("div",{class:"hi"},h("div",{class:"tp"},h("span",{class:"b",style:"border-color:"+LVC[n.level]+"88;color:"+LVC[n.level]+";background:"+LVC[n.level]+"14"},LV[n.level]),h("b",{},n.title),h("time",{class:"when",title:full(n.created_at)},ago(n.created_at))),
    h("p",{},n.body),
    h("div",{class:"badges",style:"justify-content:flex-start"},h("span",{class:"b off"},AUDN[n.audience]||n.audience),h("span",{class:"b off"},CHN[n.channel]),h("span",{class:"b off"},n.recipients+" recipient"+(n.recipients===1?"":"s")),
      rd!=null?h("span",{class:"b"},n.read_count+" read · "+rd+"%"):null,
      n.push?h("span",{class:"b"+(n.push_failed?" warn":"")},n.push_sent+" pushed"+(n.push_failed?" · "+n.push_failed+" failed":"")):null,
      n.email_state==="sending"?h("span",{class:"b warn"},"sending…"):n.email_state==="done"?h("span",{class:"b"+(n.emails_failed?" warn":"")},n.emails_sent+" emailed"+(n.emails_failed?" · "+n.emails_failed+" failed":"")):null),
    h("div",{class:"acts"},h("button",{class:"btn sm danger",onclick:async()=>{if(!await ask("Withdraw this message?","It disappears from everyone's Security center. Emails already sent can't be recalled.",{ok:"Withdraw",danger:true}))return;try{await api("/api/v1/admin/notifications/"+n.id,{method:"DELETE"});toast("Withdrawn");loadMessages()}catch(e){if(e.message!=="Confirmation cancelled")toast(e.message,true)}}},"Withdraw")))}
async function loadMessages(){const d=await api("/api/v1/admin/notifications");MSG.email=d.email;if(!d.email.ready&&MSG.channel!=="inapp")MSG.channel="inapp";buildCompose();
  clear($("msg-history")).append(...(d.items.length?d.items.map(histItem):[h("div",{class:"empty card"},"Nothing sent yet. Your messages will show up here with delivery and read stats.")]));
  if(ANIM)G.fromTo("#msg-compose,#msg-history .hi",{y:12,autoAlpha:0},{y:0,autoAlpha:1,duration:.4,stagger:.04,clearProps:"transform,opacity,visibility"})}

/* ---------- command palette ---------- */
let palIdx=0,palItems=[],pt;
function palOpen(){$("scrim").classList.add("on");$("pal").classList.add("on");$("pin").value="";palRender("");$("pin").focus()}
function palClose(){$("pal").classList.remove("on");if(!$("drawer").classList.contains("on")&&!$("dialog").classList.contains("on"))$("scrim").classList.remove("on")}
async function palRender(q){const nav=Object.entries(VIEWS).filter(([k,v])=>!q||v.toLowerCase().includes(q.toLowerCase())).map(([k,v])=>({g:"Go to",t:v,s:"",run:()=>{location.hash="#"+k}}));
  nav.push(...[{g:"Go to",t:"My security center",s:"/account",run:()=>location.assign("/account")},{g:"Account",t:"Sign out",s:"",run:()=>location.assign("/sso/logout?return=https%3A%2F%2Fibhax.com%2F")}].filter(x=>!q||x.t.toLowerCase().includes(q.toLowerCase())));
  let people=[];if(q.length>=2){try{people=(await api("/api/v1/admin/users?q="+encodeURIComponent(q)+"&page_size=10")).users.map(u=>({g:"People",t:u.name||u.email,s:u.email,run:()=>{location.hash="#people/"+u.id}}))}catch{}}
  if($("pin").value.trim()!==q)return;palItems=[...people,...nav];palIdx=0;const root=clear($("pres"));let g="";
  if(!palItems.length)return root.append(h("div",{class:"empty"},"No results"));
  palItems.forEach((it,i)=>{if(it.g!==g){g=it.g;root.append(h("div",{class:"grp"},g))}root.append(h("button",{class:i===0?"on":"",onclick:()=>{palClose();it.run()}},h("span",{},it.t),h("small",{},it.s)))})}
function palMove(d){const b=$("pres").querySelectorAll("button");if(!b.length)return;b[palIdx]&&b[palIdx].classList.remove("on");palIdx=(palIdx+d+b.length)%b.length;b[palIdx].classList.add("on");b[palIdx].scrollIntoView({block:"nearest"})}
$("pin").addEventListener("input",e=>{clearTimeout(pt);const q=e.target.value.trim();pt=setTimeout(()=>palRender(q),180)});
$("pin").addEventListener("keydown",e=>{if(e.key==="ArrowDown"){e.preventDefault();palMove(1)}else if(e.key==="ArrowUp"){e.preventDefault();palMove(-1)}else if(e.key==="Enter"){const it=palItems[palIdx];if(it){palClose();it.run()}}});
$("open-pal").onclick=palOpen;
document.addEventListener("keydown",e=>{const tag=(document.activeElement||{}).tagName;
  if((e.key==="k"&&(e.metaKey||e.ctrlKey))||(e.key==="/"&&!/INPUT|SELECT|TEXTAREA/.test(tag))){e.preventDefault();palOpen()}
  else if(e.key==="Escape"){if($("pal").classList.contains("on"))palClose();else if($("dialog").classList.contains("on")){}else if($("drawer").classList.contains("on"))location.hash="#people"}});
$("scrim").addEventListener("click",()=>{if($("pal").classList.contains("on"))palClose();else if(!$("dialog").classList.contains("on")&&$("drawer").classList.contains("on"))location.hash="#people"});

/* ---------- boot ---------- */
(async function(){
  buildNav();
  try{S=await api("/api/v1/security/overview")}catch(e){return}
  if(S.role!=="admin"){document.body.replaceChildren(h("main",{style:"display:grid;place-items:center;min-height:100svh;text-align:center;padding:20px"},h("div",{},h("h2",{},"Administrators only"),h("p",{style:"color:#9aa1b5"},"Your account doesn't have access to this console."),h("a",{class:"btn",href:"/account"},"Go to my security"))));return}
  clear($("who")).append(h("b",{},S.name||S.email),S.email);
  const OUT="/sso/logout?return=https%3A%2F%2Fibhax.com%2F",mi=(d,t,href,cls)=>{const sv2=document.createElementNS("http://www.w3.org/2000/svg","svg");sv2.setAttribute("viewBox","0 0 24 24");const pp=document.createElementNS("http://www.w3.org/2000/svg","path");pp.setAttribute("d",d);sv2.append(pp);return h("a",{href,class:cls||"",role:"menuitem"},sv2,t)};
  const menu=h("div",{class:"menu",id:"acct-menu",role:"menu",hidden:true},h("div",{class:"me"},h("b",{},S.name||S.email),h("small",{},S.email)),mi("M12 3 5 6v5c0 4.5 3 7.7 7 9 4-1.3 7-4.5 7-9V6z","My security","/account"),((n)=>(n.addEventListener("click",e=>{e.preventDefault();document.getElementById("acct-menu").hidden=true;window.IBX&&IBX.open()}),n))(mi("M12 3a9 9 0 1 0 0 18c1.5 0 2-1.2 2-2s-.5-1.8-.5-3 .8-2 2.5-2H18a3 3 0 0 0 0-6 9 9 0 0 0-6-5z","Appearance","#")),mi("M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4M16 17l5-5-5-5M21 12H9","Sign out",OUT,"out"),h("div",{style:"padding:8px 10px 4px;text-align:center;font-size:12px;color:var(--mute)"},h("a",{href:"/privacy"},"Privacy"),"  ·  ",h("a",{href:"/terms"},"Terms")));
  const ab=h("button",{type:"button","aria-haspopup":"menu","aria-expanded":"false","aria-label":"Account menu",onclick:e=>{e.stopPropagation();const o=menu.hidden;menu.hidden=!o;ab.setAttribute("aria-expanded",String(o));if(o&&ANIM)G.from(menu,{y:-6,autoAlpha:0,duration:.2})}},(S.name||S.email||"?")[0]);
  clear($("acct")).append(ab,menu);document.addEventListener("click",e=>{if(!menu.hidden&&!menu.contains(e.target)){menu.hidden=true;ab.setAttribute("aria-expanded","false")}});
  document.addEventListener("keydown",e=>{if(e.key==="Escape"&&!menu.hidden){menu.hidden=true;ab.focus()}});
  if(ANIM){G.to(".aurora i",{x:"random(-60,60)",y:"random(-40,40)",duration:16,ease:"sine.inOut",repeat:-1,yoyo:true,stagger:3});G.from(".rail > *",{x:-14,autoAlpha:0,duration:.5,stagger:.06,ease:"power2.out",clearProps:"all"})}
  window.addEventListener("hashchange",route);route();
})();
