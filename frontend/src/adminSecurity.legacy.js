(async()=>{
const $=id=>document.getElementById(id),G=window.gsap&&!matchMedia("(prefers-reduced-motion: reduce)").matches?window.gsap:null;
const h=(t,a,...k)=>{const e=document.createElement(t);for(const[x,v]of Object.entries(a||{}))e.setAttribute(x,v);for(const c of k.flat())if(c!=null)e.append(c.nodeType?c:document.createTextNode(c));return e;};
const r=await fetch("/api/v1/admin/security",{credentials:"same-origin"});if(!r.ok){document.body.textContent="Administrator access required";return;}
const d=await r.json(),s=d.stats;
const cards=[["Accounts",s.users,""],["With 2-step on",s.mfa_users+" / "+s.users,"good"],["With passkeys",s.passkey_users+" / "+s.users,"good"],["Failed sign-ins (24h)",d.failed_24h,d.failed_24h?"alert":""],["Locked right now",d.locked_now,d.locked_now?"alert":""],["Legacy password hashes",s.legacy_hashes,s.legacy_hashes?"alert":"good"]];
cards.forEach(([l,v,k])=>$("stats").append(h("div",{class:"stat "+k},h("b",{"data-n":typeof v==="number"?v:""},String(v)),h("span",{},l))));
const L={login_failed:["Failed sign-in","warn"],login_blocked:["Blocked sign-in","bad"],mfa_failed:["Wrong 2-step code","warn"],reauth_failed:["Failed confirmation","warn"],mfa_enabled:["2-step enabled","good"],mfa_disabled:["2-step disabled","warn"],mfa_reset:["2-step reset","warn"],password_set:["Password changed","good"],sessions_revoked_others:["Signed out other devices","good"],login:["Risky sign-in","warn"]};
d.events.forEach(e=>{const[t,k]=L[e.event]||[e.event,""];$("rows").append(h("tr",{},h("td",{},new Date(e.at).toLocaleString()),h("td",{},h("span",{class:"tag "+(e.level==="high"?"bad":k)},t)),h("td",{},e.email||"-"),h("td",{},[e.country,e.ip].filter(Boolean).join(" · ")||"-"),h("td",{},h("small",{},(e.reasons||[]).join(", ")||(e.level?e.level+" risk":"")))));});
if(!d.events.length)$("rows").append(h("tr",{},h("td",{colspan:"5"},"Nothing notable yet.")));
if(G){G.from(".stat",{y:24,autoAlpha:0,duration:.5,stagger:.07,ease:"power3.out"});G.from("#rows tr",{x:-14,autoAlpha:0,duration:.35,stagger:.025,delay:.3});
  document.querySelectorAll("[data-n]").forEach(el=>{const n=+el.dataset.n;if(!el.dataset.n&&el.dataset.n!=="0")return;const o={v:0};G.to(o,{v:n,duration:1,ease:"power2.out",onUpdate:()=>el.textContent=Math.round(o.v)});});}
})();
