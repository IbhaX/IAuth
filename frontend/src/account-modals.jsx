import { useEffect, useRef, useState } from 'react';
import { api, dec, enc, passkeyAssert } from './account-api.js';

export function Modal({ title, sub, actions, onClose, children }) {
  useEffect(() => { const k = e => { if (e.key === 'Escape') onClose(); }; addEventListener('keydown', k); return () => removeEventListener('keydown', k); }, [onClose]);
  const ref = useRef(null);
  useEffect(() => { const f = ref.current?.querySelector('input,button.primary'); if (f) setTimeout(() => f.focus(), 60); }, []);
  return <div className="scrim on" onMouseDown={e => { if (e.target === e.currentTarget) onClose(); }}>
    <div className="modal" role="dialog" aria-modal="true" ref={ref}><h3>{title}</h3>{sub && <p>{sub}</p>}<div className="body">{children}</div><div className="row">{actions}</div></div></div>;
}

export function ReauthModal({ S, onOk, onCancel }) {
  const [val, setVal] = useState(''); const [err, setErr] = useState(''); const [busy, setBusy] = useState(false);
  const none = !S.totp_enabled && !S.has_password && !S.passkeys;
  const submit = async () => {
    if (none) { location.href = '/sso/logout?return=' + encodeURIComponent(location.href); return; }
    setBusy(true); setErr('');
    try { await api('/api/v1/security/reauth', { method: 'POST', quiet: true, body: JSON.stringify(S.totp_enabled ? { code: val } : { password: val }) }); onOk(); }
    catch (e) { setErr(e.message); setBusy(false); }
  };
  const pk = async () => {
    setErr('');
    try { const { challenge_id, cred } = await passkeyAssert(); await api('/api/v1/security/reauth/passkey', { method: 'POST', quiet: true, body: JSON.stringify({ challenge_id, credential: cred }) }); onOk(); }
    catch (e) { setErr(e.name === 'NotAllowedError' ? 'Passkey prompt was cancelled.' : e.message); }
  };
  return <Modal title="Confirm it's you" sub="This protects sensitive changes even if someone borrows your session." onClose={onCancel}
    actions={<><button className="btn" onClick={onCancel}>Cancel</button><button className="btn primary" disabled={busy} onClick={submit}>{S.totp_enabled || S.has_password ? 'Confirm' : 'Sign in again'}</button></>}>
    {S.totp_enabled ? <label>Authenticator or recovery code<input inputMode="text" autoComplete="one-time-code" placeholder="123456 or recovery code" maxLength={12} value={val} onChange={e => setVal(e.target.value)} onKeyDown={e => e.key === 'Enter' && submit()} /></label>
      : S.has_password ? <label>Password<input type="password" autoComplete="current-password" placeholder="Your IbhaX password" value={val} onChange={e => setVal(e.target.value)} onKeyDown={e => e.key === 'Enter' && submit()} /></label> : null}
    {S.passkeys > 0 && <button className="btn" type="button" onClick={pk}>Use a passkey instead</button>}
    {none && <p>For your security, sign in again to continue.</p>}
    <div className="err">{err}</div></Modal>;
}

const deviceName = () => { const u = navigator.userAgent; return /Android/.test(u) ? 'Android phone' : /iPhone|iPad/.test(u) ? 'iPhone' : /Mac/.test(u) ? 'Mac' : /Windows/.test(u) ? 'Windows PC' : 'This device'; };
export function PasskeyModal({ onClose, onAdded }) {
  const [name, setName] = useState(deviceName); const [err, setErr] = useState(''); const [busy, setBusy] = useState(false);
  const go = async () => {
    setBusy(true); setErr('');
    try {
      const r = await api('/sso/passkey/register/options', { method: 'POST' }); const p = r.publicKey;
      p.challenge = dec(p.challenge); p.user.id = dec(p.user.id); (p.excludeCredentials || []).forEach(x => { x.id = dec(x.id); });
      const c = await navigator.credentials.create({ publicKey: p });
      await api('/sso/passkey/register/verify', { method: 'POST', body: JSON.stringify({ challenge_id: r.challenge_id, label: name || 'Passkey', credential: { id: c.id, rawId: enc(c.rawId), type: c.type, authenticatorAttachment: c.authenticatorAttachment, clientExtensionResults: c.getClientExtensionResults(), response: { attestationObject: enc(c.response.attestationObject), clientDataJSON: enc(c.response.clientDataJSON), transports: c.response.getTransports ? c.response.getTransports() : [] } } }) });
      onAdded();
    } catch (e) { setErr(e.name === 'NotAllowedError' ? 'Passkey setup was cancelled.' : e.message); setBusy(false); }
  };
  return <Modal title="Add a passkey" sub="Your device will ask for your fingerprint, face or screen lock." onClose={onClose} actions={<><button className="btn" onClick={onClose}>Cancel</button><button className="btn primary" disabled={busy} onClick={go}>Create passkey</button></>}>
    <label>Name<input value={name} maxLength={60} onChange={e => setName(e.target.value)} /></label><div className="err">{err}</div></Modal>;
}

export function PasswordModal({ S, onClose, onSaved }) {
  const [pw, setPw] = useState(''); const [err, setErr] = useState(''); const [busy, setBusy] = useState(false);
  const sc = Math.min(100, pw.length * 5 + (/[A-Z]/.test(pw) ? 8 : 0) + (/\d/.test(pw) ? 8 : 0) + (/[^A-Za-z0-9]/.test(pw) ? 10 : 0));
  const go = async () => {
    setBusy(true); setErr('');
    try { const d = await api('/api/v1/password/set', { method: 'POST', body: JSON.stringify({ password: pw }) }); onSaved(d.message || 'Password saved'); }
    catch (e) { setErr(e.message); setBusy(false); }
  };
  return <Modal title={S.has_password ? 'Change password' : 'Set a password'} sub="Checked privately against known data breaches. Your other devices will be signed out." onClose={onClose} actions={<><button className="btn" onClick={onClose}>Cancel</button><button className="btn primary" disabled={busy} onClick={go}>Save password</button></>}>
    <label>New password<input type="password" autoComplete="new-password" placeholder="At least 12 characters" maxLength={256} value={pw} onChange={e => setPw(e.target.value)} /></label>
    <div className="meter"><i style={{ width: sc + '%', transition: 'width .25s', background: sc < 60 ? 'var(--ibx-error,#ff8f9b)' : sc < 85 ? 'var(--ibx-warn,#ffd479)' : 'var(--ibx-success,#7ee7d4)' }} /></div><div className="err">{err}</div></Modal>;
}

export function TotpModal({ d, onClose, onConfirmed, toast }) {
  const [code, setCode] = useState(''); const [err, setErr] = useState(''); const [busy, setBusy] = useState(false);
  const go = async () => {
    setBusy(true); setErr('');
    try { const r = await api('/api/v1/security/totp/confirm', { method: 'POST', body: JSON.stringify({ code }) }); onConfirmed(r.recovery_codes); }
    catch (e) { setErr(e.message); setBusy(false); }
  };
  return <Modal title="Set up your authenticator app" sub="Scan or enter this key in your authenticator app, then type the 6-digit code it shows." onClose={onClose} actions={<><button className="btn" onClick={onClose}>Cancel</button><button className="btn primary" disabled={busy} onClick={go}>Turn on</button></>}>
    <div className="mono">{d.secret.match(/.{1,4}/g).join(' ')}</div>
    <a className="btn" href={d.uri} style={{ justifyContent: 'center' }}>Open in authenticator app</a>
    <button className="btn sm" type="button" onClick={() => navigator.clipboard.writeText(d.secret).then(() => toast('Key copied'))}>Copy key</button>
    <label>Code<input inputMode="numeric" autoComplete="one-time-code" maxLength={7} placeholder="6-digit code" value={code} onChange={e => setCode(e.target.value)} onKeyDown={e => e.key === 'Enter' && go()} /></label><div className="err">{err}</div></Modal>;
}

export function CodesModal({ codes, email, onClose, toast }) {
  const [ok, setOk] = useState(false);
  const copy = () => navigator.clipboard.writeText(codes.join('\n')).then(() => toast('Copied'));
  const dl = () => { const a = document.createElement('a'); a.href = URL.createObjectURL(new Blob(['IbhaX recovery codes for ' + email + '\nEach code works once.\n\n' + codes.join('\n') + '\n'], { type: 'text/plain' })); a.download = 'ibhax-recovery-codes.txt'; a.click(); };
  return <Modal title="Save your recovery codes" sub="Use one if you lose your phone. Each works once. They won't be shown again." onClose={onClose} actions={<button className="btn primary" disabled={!ok} onClick={onClose}>Done</button>}>
    <div className="codes">{codes.map(c => <span key={c}>{c}</span>)}</div>
    <div className="row" style={{ justifyContent: 'flex-start' }}><button className="btn sm" onClick={copy}>Copy</button><button className="btn sm" onClick={dl}>Download</button></div>
    <label style={{ display: 'flex', gap: 8, alignItems: 'center' }}><input type="checkbox" style={{ width: 'auto', minHeight: 0 }} checked={ok} onChange={e => setOk(e.target.checked)} />I've stored these somewhere safe</label></Modal>;
}
