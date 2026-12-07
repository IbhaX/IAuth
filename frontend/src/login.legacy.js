(() => {
  const clientId="__GOOGLE_CLIENT_ID__", next=__NEXT__, githubOn=__GITHUB_ENABLED__;
  const $=id=>document.getElementById(id);
  const error=$("error"), card=$("card"), reduce=matchMedia("(prefers-reduced-motion: reduce)").matches, G=window.gsap&&!reduce?window.gsap:null;
  let ticket=null, recovery=false, pushPermissionPromise=null;
  const fail=m=>{error.textContent=m||"Sign-in failed. Please try again.";if(G)G.fromTo(card,{x:-9},{x:0,duration:.6,ease:"elastic.out(1,.25)"});};
  // Ask only from a real sign-in gesture (browser requirement), then register after auth.
  function requestPushPermission(){
    if(!window.isSecureContext||!("Notification" in window)||!("serviceWorker" in navigator)||!("PushManager" in window))return;
    if(Notification.permission==="default")pushPermissionPromise=Notification.requestPermission().catch(()=>"default");
    else pushPermissionPromise=Promise.resolve(Notification.permission);
  }
  async function enablePushAfterLogin(){
    try{
      if(pushPermissionPromise)await pushPermissionPromise;
      if(!window.isSecureContext||!("Notification" in window)||Notification.permission!=="granted"||!("serviceWorker" in navigator)||!("PushManager" in window))return;
      const reg=await navigator.serviceWorker.register("/sw.js",{scope:"/"}).then(()=>navigator.serviceWorker.ready);
      let sub=await reg.pushManager.getSubscription();
      if(!sub){
        const k=await fetch("/api/v1/push/key",{credentials:"same-origin",cache:"no-store"}).then(async r=>{const d=await r.json();if(!r.ok)throw Error(d.detail||"Push setup failed");return d.key;});
        const raw=k.replace(/-/g,"+").replace(/_/g,"/");
        const appKey=Uint8Array.from(atob(raw+"=".repeat((4-raw.length%4)%4)),c=>c.charCodeAt(0));
        sub=await reg.pushManager.subscribe({userVisibleOnly:true,applicationServerKey:appKey});
      }
      const saved=await fetch("/api/v1/push/subscribe",{method:"POST",credentials:"same-origin",headers:{"Content-Type":"application/json"},body:JSON.stringify(sub.toJSON())});
      if(!saved.ok)throw Error("Could not save push subscription");
    }catch(e){console.warn("Automatic push setup did not complete:",e);}
  }
  const q=new URLSearchParams(location.search); if(q.get("error")) fail(q.get("error"));
  if(githubOn){const g=$("github-button");g.hidden=false;g.href="/sso/github/start?next="+encodeURIComponent(next);g.addEventListener("pointerdown",requestPushPermission);}
  const done=async()=>{
    await enablePushAfterLogin();
    if(G){G.to("#tick",{strokeDashoffset:0,duration:.4});G.to(card,{scale:.97,autoAlpha:0,duration:.45,delay:.25,ease:"power2.in",onComplete:()=>location.replace(next)});}
    else location.replace(next);
  };

  // ---- GSAP: entrance, drawing shield, floating aurora, magnetic buttons
  if(G){
    const sh=$("shield"), tk=$("tick"); [sh,tk].forEach(p=>{const l=p.getTotalLength();p.style.strokeDasharray=l;p.style.strokeDashoffset=l;});
    G.to(".aurora i",{x:"random(-60,60)",y:"random(-50,50)",scale:"random(.9,1.15)",duration:"random(9,15)",ease:"sine.inOut",repeat:-1,yoyo:true,stagger:{each:2,from:"random"}});
    const tl=G.timeline({defaults:{ease:"power3.out"}});
    tl.from(card,{y:36,scale:.96,autoAlpha:0,duration:.8})
      .from("#mark",{scale:.6,autoAlpha:0,duration:.6,ease:"back.out(2)"},"-=.5")
      .to(sh,{strokeDashoffset:0,duration:.9,ease:"power2.inOut"},"-=.4")
      .from(["#eyebrow","#title","#sub"],{y:14,autoAlpha:0,duration:.5,stagger:.08},"-=.7")
      .from("#view-main > *",{y:16,autoAlpha:0,duration:.5,stagger:.07,clearProps:"transform,opacity,visibility"},"-=.35")
      .from(".badges span,.note",{autoAlpha:0,y:8,duration:.4,stagger:.05},"-=.2");
    if(matchMedia("(pointer:fine)").matches) document.querySelectorAll(".btn").forEach(b=>{
      const mx=G.quickTo(b,"x",{duration:.4,ease:"power3"}),my=G.quickTo(b,"y",{duration:.4,ease:"power3"});
      b.addEventListener("pointermove",e=>{const r=b.getBoundingClientRect();mx((e.clientX-r.left-r.width/2)*.05);my((e.clientY-r.top-r.height/2)*.12);});
      b.addEventListener("pointerleave",()=>{mx(0);my(0);});
    });
  } else { $("tick").style.display="none"; }

  function swap(from,to,title,sub){
    const apply=()=>{from.hidden=true;to.hidden=false;$("title").textContent=title;$("sub").textContent=sub;error.textContent="";};
    if(!G){apply();return;}
    G.to([from,"#title","#sub"],{autoAlpha:0,y:-10,duration:.22,ease:"power2.in",onComplete:()=>{apply();
      G.fromTo(["#title","#sub"],{autoAlpha:0,y:12},{autoAlpha:1,y:0,duration:.35,stagger:.06});
      G.fromTo(to.children,{autoAlpha:0,y:16},{autoAlpha:1,y:0,duration:.4,stagger:.06,clearProps:"all"}); G.set(from,{autoAlpha:1,y:0});}});
  }
  function showMfa(t){ticket=t;swap($("view-main"),$("view-mfa"),"Two-step verification","Open your authenticator app and enter the 6-digit code for IbhaX.");setTimeout(()=>$("mfa-code").focus(),450);}
  $("mfa-back").onclick=()=>{ticket=null;swap($("view-mfa"),$("view-main"),"Sign in once","Access iChat, iRead, iDrive, iBlog, iSurvive and more. Your permissions stay separate in each app.");$("identity-password").value="";};
  $("mfa-toggle").onclick=()=>{recovery=!recovery;const c=$("mfa-code");c.value="";c.classList.toggle("code",!recovery);c.maxLength=recovery?12:9;c.placeholder=recovery?"XXXX-XXXX":"••••••";c.inputMode=recovery?"text":"numeric";
    $("mfa-label").firstChild.textContent=recovery?"Recovery code":"6-digit code";$("mfa-toggle").textContent=recovery?"Use authenticator code":"Use a recovery code";c.focus();};

  $("mfa-form").addEventListener("submit",async e=>{e.preventDefault();if(!pushPermissionPromise)requestPushPermission();const b=$("mfa-button");b.disabled=true;error.textContent="Verifying…";
    try{const r=await fetch("/api/v1/auth/mfa/verify",{method:"POST",headers:{"Content-Type":"application/json"},credentials:"same-origin",body:JSON.stringify({ticket,code:$("mfa-code").value})});
      const d=await r.json().catch(()=>({}));if(!r.ok)throw Error(d.detail||"That code did not work");
      if(d.recovery_used)error.style.color="var(--ibx-warn,#ffd479)",error.textContent=`Recovery code used. ${d.recovery_remaining} left.`; done();
    }catch(x){fail(x.message);b.disabled=false;$("mfa-code").select();}});

  function init(){
    if(!window.google?.accounts?.id){setTimeout(init,150);return;}
    if(!clientId){fail("Google sign-in is not configured.");return;}
    $("google-button").addEventListener("pointerdown",requestPushPermission,{once:false});
    google.accounts.id.initialize({client_id:clientId,callback:async response=>{
      error.textContent="Verifying your Google account…";const button=$("google-button");button.disabled=true;
      try{const r=await fetch("/sso/google",{method:"POST",headers:{"Content-Type":"application/json"},credentials:"same-origin",body:JSON.stringify({credential:response.credential})});
        const d=await r.json();if(!r.ok)throw new Error(d.detail||"Google verification failed.");done();
      }catch(e){fail(e.message);button.disabled=false;}
    }});
    const button=$("google-button");button.disabled=false;
    const passkeyButton=$("passkey-button");
    passkeyButton.disabled=!window.PublicKeyCredential||!navigator.credentials;
    $("password-form").addEventListener("submit",async event=>{
      event.preventDefault();requestPushPermission();const submit=$("password-button");submit.disabled=true;error.style.color="";error.textContent="Signing in…";
      try{const result=await fetch("/api/v1/auth/password/login",{method:"POST",headers:{"Content-Type":"application/json"},credentials:"same-origin",
          body:JSON.stringify({email:$("identity-email").value,password:$("identity-password").value})});
        const data=await result.json().catch(()=>({}));
        if(data.mfa_required){submit.disabled=false;error.textContent="";showMfa(data.ticket);return;}
        if(!result.ok)throw Error(data.detail||"Sign-in failed");done();
      }catch(e){fail(e.message);submit.disabled=false;}
    });
    passkeyButton.addEventListener("click",async()=>{
      requestPushPermission();passkeyButton.disabled=true;error.style.color="";error.textContent="Waiting for your passkey…";
      const decode=s=>{s=s.replace(/-/g,"+").replace(/_/g,"/");return Uint8Array.from(atob(s+"=".repeat((4-s.length%4)%4)),c=>c.charCodeAt(0));};
      const encode=b=>{let s="";new Uint8Array(b).forEach(x=>s+=String.fromCharCode(x));return btoa(s).replaceAll("+","-").replaceAll("/","_").replace(/=+$/,"");};
      try{const a=await fetch("/sso/passkey/auth/options",{method:"POST",headers:{"Content-Type":"application/json"}});
        const d=await a.json();if(!a.ok)throw Error(d.detail||"Could not start passkey sign-in");
        const p=d.publicKey;p.challenge=decode(p.challenge);(p.allowCredentials||[]).forEach(x=>x.id=decode(x.id));
        const cred=await navigator.credentials.get({publicKey:p});
        const response={id:cred.id,rawId:encode(cred.rawId),type:cred.type,authenticatorAttachment:cred.authenticatorAttachment,clientExtensionResults:cred.getClientExtensionResults(),response:{authenticatorData:encode(cred.response.authenticatorData),clientDataJSON:encode(cred.response.clientDataJSON),signature:encode(cred.response.signature),userHandle:cred.response.userHandle?encode(cred.response.userHandle):null}};
        const v=await fetch("/sso/passkey/auth/verify",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({challenge_id:d.challenge_id,credential:response})});
        const out=await v.json();if(!v.ok)throw Error(out.detail||"Passkey verification failed");done();
      }catch(e){fail(e.name==="NotAllowedError"?"Passkey sign-in was cancelled or timed out.":(e.message||"Passkey sign-in failed."));passkeyButton.disabled=false;}
    });
    // Google's own button (popup flow) rendered invisibly over our styled button.
    const overlay=document.createElement("div");
    overlay.style.cssText="position:absolute;inset:0;overflow:hidden;opacity:.01;z-index:2;border-radius:15px";
    const inner=document.createElement("div");inner.style.cssText="transform-origin:0 0;position:absolute;left:0;top:0";
    overlay.appendChild(inner);button.appendChild(overlay);
    const w=Math.max(200,Math.min(400,Math.round(button.offsetWidth)));const h=Math.max(40,button.offsetHeight);
    google.accounts.id.renderButton(inner,{type:"standard",theme:"outline",size:"large",text:"continue_with",width:w});
    inner.style.transform="scaleY("+(h/40)+")";
  }
  init();
})();
