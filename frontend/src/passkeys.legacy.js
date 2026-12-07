const statusEl=document.getElementById('status'),add=document.getElementById('add-passkey');
const dec=s=>{s=s.replace(/-/g,'+').replace(/_/g,'/');return Uint8Array.from(atob(s+'='.repeat((4-s.length%4)%4)),c=>c.charCodeAt(0));};
const enc=b=>{let s='';new Uint8Array(b).forEach(x=>s+=String.fromCharCode(x));return btoa(s).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');};
document.querySelectorAll('[data-id]').forEach(b=>b.onclick=async()=>{if(!confirm('Remove this passkey?'))return;const r=await fetch('/api/v1/passkeys/'+encodeURIComponent(b.dataset.id),{method:'DELETE'});if(r.ok)location.reload();else statusEl.textContent='Could not remove passkey.'});
add.onclick=async()=>{add.disabled=true;statusEl.textContent='Preparing secure registration…';try{
 const r=await fetch('/sso/passkey/register/options',{method:'POST'}),d=await r.json();if(!r.ok)throw Error(d.detail||'Could not start registration');
 const p=d.publicKey;p.challenge=dec(p.challenge);p.user.id=dec(p.user.id);(p.excludeCredentials||[]).forEach(x=>x.id=dec(x.id));
 const cred=await navigator.credentials.create({publicKey:p});
 const response={id:cred.id,rawId:enc(cred.rawId),type:cred.type,authenticatorAttachment:cred.authenticatorAttachment,clientExtensionResults:cred.getClientExtensionResults(),response:{attestationObject:enc(cred.response.attestationObject),clientDataJSON:enc(cred.response.clientDataJSON),transports:cred.response.getTransports?cred.response.getTransports():[]}};
 const v=await fetch('/sso/passkey/register/verify',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({challenge_id:d.challenge_id,credential:response,label:'This device'})});const out=await v.json();if(!v.ok)throw Error(out.detail||'Passkey registration failed');statusEl.textContent='Passkey added successfully.';setTimeout(()=>location.reload(),800);
 }catch(e){statusEl.textContent=e.name==='NotAllowedError'?'Passkey registration was cancelled.':e.message;add.disabled=false}};
