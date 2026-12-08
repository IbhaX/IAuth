/* Shared helpers for the account page: API client with "confirm it's you" handling, passkey codecs. */
let reauthFn = null;
export const setReauth = fn => { reauthFn = fn; };
export async function api(path, opt = {}) {
  const r = await fetch(path, { credentials: 'same-origin', ...opt, headers: { 'Content-Type': 'application/json', ...(opt.headers || {}) } });
  let d = {}; try { d = await r.json(); } catch { /* empty */ }
  if (r.status === 403 && d.reauth && reauthFn) { await reauthFn(); return api(path, opt); }
  if (r.status === 401 && !opt.quiet && !path.includes('/reauth')) {
    const ds = document.documentElement.dataset;
    location.replace('/sso/login?app=' + encodeURIComponent(ds.invokerApp || 'ibhax') + '&theme=' + encodeURIComponent(ds.invokerTheme || 'aurora') + '&next=' + encodeURIComponent(location.href));
    throw new Error('Sign-in required');
  }
  if (!r.ok) throw new Error(d.detail || 'Something went wrong');
  return d;
}
export const dec = s => { s = s.replace(/-/g, '+').replace(/_/g, '/'); return Uint8Array.from(atob(s + '='.repeat((4 - s.length % 4) % 4)), c => c.charCodeAt(0)); };
export const enc = b => { let s = ''; new Uint8Array(b).forEach(x => { s += String.fromCharCode(x); }); return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); };
export async function passkeyAssert() {
  const o = await api('/sso/passkey/auth/options', { method: 'POST', quiet: true });
  const p = o.publicKey; p.challenge = dec(p.challenge); (p.allowCredentials || []).forEach(x => { x.id = dec(x.id); });
  const c = await navigator.credentials.get({ publicKey: p });
  return { challenge_id: o.challenge_id, cred: { id: c.id, rawId: enc(c.rawId), type: c.type, authenticatorAttachment: c.authenticatorAttachment, clientExtensionResults: c.getClientExtensionResults(),
    response: { authenticatorData: enc(c.response.authenticatorData), clientDataJSON: enc(c.response.clientDataJSON), signature: enc(c.response.signature), userHandle: c.response.userHandle ? enc(c.response.userHandle) : null } } };
}
export const ago = iso => {
  if (!iso) return 'never'; const s = (Date.now() - new Date(iso)) / 1000; if (s < 60) return 'just now';
  const r = new Intl.RelativeTimeFormat(undefined, { numeric: 'auto' });
  for (const [u, n] of [['minute', 60], ['hour', 3600], ['day', 86400], ['month', 2592000]]) { if (s < n * (u === 'minute' ? 60 : u === 'hour' ? 24 : u === 'day' ? 30 : 12)) return r.format(-Math.round(s / n), u); }
  return new Date(iso).toLocaleDateString();
};
export const flag = cc => (/^[A-Z]{2}$/.test(cc) && cc !== 'XX' && cc !== 'T1' ? String.fromCodePoint(...[...cc].map(c => 127397 + c.charCodeAt(0))) + ' ' : '');
