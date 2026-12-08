import { useCallback, useEffect, useRef, useState } from 'react';
import './account.css';
import { ago, api, flag, setReauth } from './account-api.js';
import { CodesModal, PasskeyModal, PasswordModal, ReauthModal, TotpModal } from './account-modals.jsx';

const EV = { login: ['Signed in', 'good'], login_failed: ['Failed sign-in attempt', 'warn'], login_blocked: ['Blocked a suspicious sign-in', 'bad'], mfa_failed: ['Wrong two-step code', 'warn'], mfa_enabled: ['Authenticator app turned on', 'good'], mfa_disabled: ['Authenticator app turned off', 'warn'], mfa_reset: ['Two-step reset by an administrator', 'warn'], password_set: ['Password changed', 'good'], passkey_added: ['Passkey added', 'good'], passkey_removed: ['Passkey removed', 'warn'], session_revoked: ['Device signed out', 'good'], sessions_revoked_others: ['Signed out all other devices', 'good'], reauth: ["Confirmed it's you", 'good'], reauth_failed: ['Failed confirmation', 'warn'], recovery_regenerated: ['New recovery codes created', 'good'] };
const LV = { info: '#7c6cff', success: '#2fbfa5', warning: '#e0a43a', critical: '#e5586b' };
const rel = t => { const m = (Date.now() - new Date(t)) / 60000; return m < 1 ? 'just now' : m < 60 ? Math.round(m) + 'm ago' : m < 1440 ? Math.round(m / 60) + 'h ago' : Math.round(m / 1440) + 'd ago'; };
const dec = (s) => { s = s.replace(/-/g, '+').replace(/_/g, '/'); return Uint8Array.from(atob(s + '='.repeat((4 - s.length % 4) % 4)), c => c.charCodeAt(0)); };

function useCount(target) {
  const [v, setV] = useState(0); const from = useRef(0);
  useEffect(() => {
    const a = from.current, t0 = performance.now(); let raf;
    const step = t => { const k = Math.min(1, (t - t0) / 1200), e = 1 - Math.pow(1 - k, 3); setV(Math.round(a + (target - a) * e)); if (k < 1) raf = requestAnimationFrame(step); else from.current = target; };
    raf = requestAnimationFrame(step); return () => cancelAnimationFrame(raf);
  }, [target]);
  return v;
}

function Inbox({ toastErr }) {
  const [d, setD] = useState({ items: [], unread: 0 });
  useEffect(() => { api('/api/v1/notifications?limit=20', { quiet: true }).then(setD).catch(() => {}); }, []);
  const read = async m => {
    if (m.read) return;
    setD(p => ({ items: p.items.map(x => x.id === m.id ? { ...x, read: true } : x), unread: Math.max(0, p.unread - 1) }));
    try { await api('/api/v1/notifications/' + m.id + '/read', { method: 'POST', quiet: true }); } catch { /* ignore */ }
  };
  const all = async () => { try { await api('/api/v1/notifications/read-all', { method: 'POST', quiet: true }); setD(p => ({ items: p.items.map(x => ({ ...x, read: true })), unread: 0 })); } catch { /* ignore */ } };
  const unread = d.items.filter(x => !x.read).length;
  if (!d.items.length) return null;
  return <section className="panel reveal inbox"><div className="ih"><h2>Messages {unread > 0 && <span className="badge on">{unread} new</span>}</h2>{unread > 0 && <button className="mini" type="button" onClick={all}>Mark all read</button>}</div>
    <ul>{d.items.map(m => <li key={m.id} className={m.read ? '' : 'un'} onClick={() => read(m)}><span className="lv" style={{ background: LV[m.level] || LV.info }} />
      <div className="tx"><b>{m.title}</b><p>{m.body}</p>{m.link && /^https:\/\//.test(m.link) && <a className="go" href={m.link} rel="noopener">Open</a>}<small>{rel(m.created_at)}</small></div>{!m.read && <span className="dotu" />}</li>)}</ul></section>;
}

function Push({ toast }) {
  const sup = 'serviceWorker' in navigator && 'PushManager' in window && 'Notification' in window;
  const [st, setSt] = useState({ text: 'Get important IbhaX messages on this device, even when the page is closed.', badge: '…', on: false, sub: null, mode: 'loading' });
  const reg = () => navigator.serviceWorker.register('/sw.js', { scope: '/' }).then(() => navigator.serviceWorker.ready);
  const draw = useCallback(async () => {
    if (!sup) return setSt({ text: "This browser can't receive push notifications. On iPhone or iPad, add IbhaX to your Home Screen first.", badge: 'unavailable', on: false, mode: 'none' });
    if (Notification.permission === 'denied') return setSt({ text: "Notifications are blocked for this site. Allow them in your browser's site settings, then come back.", badge: 'blocked', on: false, mode: 'none' });
    let sub = null; try { sub = await (await reg()).pushManager.getSubscription(); } catch { /* ignore */ }
    if (sub && Notification.permission === 'granted') setSt({ text: 'This device will get important IbhaX messages.', badge: 'on', on: true, sub, mode: 'on' });
    else setSt({ text: 'Get important IbhaX messages on this device, even when the page is closed.', badge: 'off', on: false, sub: null, mode: 'off' });
  }, [sup]);
  useEffect(() => { draw(); }, [draw]);
  const run = fn => async e => { e.target.disabled = true; try { await fn(); } catch (x) { toast(x.message || 'Something went wrong'); } e.target.disabled = false; draw(); };
  const on = run(async () => {
    const p = await Notification.requestPermission(); if (p !== 'granted') throw Error("Permission wasn't granted");
    const r = await reg(), k = await api('/api/v1/push/key');
    const s = await r.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: dec(k.key) });
    await api('/api/v1/push/subscribe', { method: 'POST', body: JSON.stringify(s.toJSON()) });
  });
  const off = run(async () => { await api('/api/v1/push/unsubscribe', { method: 'POST', body: JSON.stringify({ endpoint: st.sub.endpoint }) }); await st.sub.unsubscribe(); });
  const test = run(async () => { await api('/api/v1/push/test', { method: 'POST' }); });
  return <section className="panel card reveal pushcard" id="push"><h2>Push notifications <span className={'badge ' + (st.on ? 'on' : 'off')}>{st.badge}</span></h2><p>{st.text}</p>
    <div className="row2">{st.mode === 'on' && <><button className="btn" type="button" onClick={test}>Send a test</button><button className="btn danger" type="button" onClick={off}>Turn off</button></>}{st.mode === 'off' && <button className="btn primary" type="button" onClick={on}>Turn on</button>}</div></section>;
}

export default function Account() {
  const [S, setS] = useState(null); const Sref = useRef({});
  const [passkeys, setPasskeys] = useState(null); const [sessions, setSessions] = useState(null); const [events, setEvents] = useState(null);
  const [modal, setModal] = useState(null);
  const [msg, setMsg] = useState(''); const tt = useRef();
  const toast = useCallback(m => { setMsg(m); clearTimeout(tt.current); tt.current = setTimeout(() => setMsg(''), 3000); }, []);
  const score = useCount(S?.score || 0);

  const loadPasskeys = useCallback(async () => setPasskeys((await api('/api/v1/security/passkeys')).passkeys), []);
  const loadSessions = useCallback(async () => setSessions((await api('/api/v1/security/sessions')).sessions), []);
  const loadActivity = useCallback(async () => setEvents((await api('/api/v1/security/activity?limit=30')).events), []);
  const refresh = useCallback(async () => { const d = await api('/api/v1/security/overview'); Sref.current = d; setS(d); }, []);
  const safe = fn => async (...a) => { try { await fn(...a); } catch (e) { toast(e.message); } };

  useEffect(() => {
    setReauth(() => new Promise((resolve, reject) => setModal({ kind: 'reauth', resolve, reject })));
    document.title = 'Security center · IbhaX';
    (async () => { try { await refresh(); } catch { return; } await Promise.all([loadPasskeys(), loadSessions(), loadActivity()]); if (location.hash) { const t = document.querySelector(location.hash); if (t) setTimeout(() => t.scrollIntoView({ behavior: 'smooth', block: 'center' }), 400); } })();
    return () => setReauth(null);
  }, [refresh, loadPasskeys, loadSessions, loadActivity]);

  const close = () => { if (modal?.kind === 'reauth') modal.reject(new Error('Cancelled')); setModal(null); };
  const after = (...fns) => Promise.all(fns.map(f => f().catch(() => {})));
  const rmPasskey = safe(async p => { if (!confirm('Remove “' + p.label + '”?')) return; await api('/api/v1/passkeys/' + encodeURIComponent(p.id), { method: 'DELETE' }); toast('Passkey removed'); await refresh(); after(loadPasskeys, loadActivity); });
  const signOutDevice = safe(async s => { await api('/api/v1/security/sessions/' + s.id, { method: 'DELETE' }); toast('Device signed out'); after(loadSessions, loadActivity); });
  const revokeOthers = safe(async () => { if (!confirm('Sign out every other device?')) return; const r = await api('/api/v1/security/sessions/revoke-others', { method: 'POST' }); toast(r.revoked + ' device' + (r.revoked === 1 ? '' : 's') + ' signed out'); after(loadSessions, loadActivity); });
  const totpOn = safe(async () => { const d = await api('/api/v1/security/totp/begin', { method: 'POST' }); setModal({ kind: 'totp', d }); });
  const totpOff = safe(async () => { if (!confirm('Turn off the authenticator app? Your other devices will be signed out.')) return; await api('/api/v1/security/totp/disable', { method: 'POST' }); toast('Authenticator app turned off'); await refresh(); after(loadSessions, loadActivity); });
  const regen = safe(async () => { if (!confirm('Create new recovery codes? Old ones stop working.')) return; const r = await api('/api/v1/security/recovery/regenerate', { method: 'POST' }); await refresh(); loadActivity(); setModal({ kind: 'codes', codes: r.recovery_codes }); });
  const addPasskey = () => { if (!window.PublicKeyCredential) return toast("This browser doesn't support passkeys"); setModal({ kind: 'passkey' }); };

  const s = S || {}; const arc = 326.7 * (1 - (s.score || 0) / 100);
  const todo = S ? [[s.passkeys > 0, 'Passkey added', 'Add a passkey for phishing-proof sign-in'], [s.totp_enabled, 'Authenticator app on', 'Turn on the authenticator app'], [s.password_modern, 'Strong password storage', 'Set or change your password to upgrade its protection'], [s.totp_enabled ? s.recovery_remaining > 0 : s.passkeys > 0, 'Recovery path ready', 'Keep a way back in: recovery codes or a second passkey']] : [];

  return <div className="acct">
    <div className="aurora" aria-hidden="true"><i /><i /></div>
    <div className="wrap">
      <header><div className="brand"><div className="mark"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 2.5 4.5 5.6v5.7c0 4.6 3.1 8.2 7.5 10.2 4.4-2 7.5-5.6 7.5-10.2V5.6z" /><path d="m8.6 12.1 2.4 2.4 4.4-4.9" /></svg></div><div><b>Security center</b><span>{S ? s.email : 'Loading…'}</span></div></div>
        <nav>{s.role === 'admin' && <><a className="chip" href="/">Identity console</a><a className="chip" href="/#monitor">Security monitor</a></>}<a className="chip" href="/sso/logout?return=https%3A%2F%2Fibhax.com%2F">Sign out</a></nav></header>
      <div className={'alert' + (s.current_risk >= 30 ? ' on' : '')} role="status"><div>⚠️</div><div><b>This sign-in looked unusual.</b> <span /> If it wasn't you, sign out your other devices and change your password.</div></div>
      <section className="panel hero reveal" id="hero"><div className="ring"><svg viewBox="0 0 120 120" aria-hidden="true"><defs><linearGradient id="g" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stopColor="#b7b3ff" /><stop offset="1" stopColor="var(--ibx-success,#7ee7d4)" /></linearGradient></defs><circle className="bg" cx="60" cy="60" r="52" /><circle className="fg" cx="60" cy="60" r="52" strokeDasharray="326.7" strokeDashoffset={S ? arc : 326.7} style={{ transition: 'stroke-dashoffset 1.4s cubic-bezier(.2,.8,.2,1)' }} /></svg><div className="num"><b>{score}</b><span>{s.label || '-'}</span></div></div>
        <div><h1>Your account protection</h1><p>Passkeys and an authenticator app stop phishing and password theft. Every sign-in is also checked for risk: new devices, new countries and sudden location changes.</p><div className="todo">{todo.map(([y, a, b]) => <div key={a} className={y ? 'y' : 'n'}><i>{y ? '✓' : '!'}</i>{y ? a : b}</div>)}</div></div></section>
      <Inbox />
      <div className="grid">
        <section className="panel card reveal" id="passkeys"><h2>Passkeys <span className={'badge ' + (s.passkeys ? 'on' : 'off')}>{S ? (s.passkeys ? s.passkeys + ' active' : 'none') : '…'}</span></h2><p>Sign in with your fingerprint, face, screen lock or a hardware key. Phishing-proof.</p>
          <ul className="list">{passkeys && !passkeys.length && <li><div className="t"><small>No passkeys yet.</small></div></li>}{(passkeys || []).map(p => <li key={p.id}><div className="t"><b>{p.label}{p.synced && <span className="pill">synced</span>}</b><small>Added {ago(p.created_at)} · last used {ago(p.last_used_at)}</small></div><button className="btn danger sm" onClick={() => rmPasskey(p)}>Remove</button></li>)}</ul>
          <div className="actions"><button className="btn primary" onClick={addPasskey}>Add a passkey</button></div></section>
        <section className="panel card reveal" id="totp"><h2>Authenticator app <span className={'badge ' + (s.totp_enabled ? 'on' : 'off')}>{S ? (s.totp_enabled ? 'on' : 'off') : '…'}</span></h2>
          <p>{s.totp_enabled ? `Password sign-ins ask for a 6-digit code. ${s.recovery_remaining} recovery code${s.recovery_remaining === 1 ? '' : 's'} left.` : 'Adds a one-time code from an app like Google Authenticator, 1Password or Authy to password sign-ins.'}</p>
          <div className="actions">{S && (s.totp_enabled ? <><button className="btn" onClick={regen}>New recovery codes</button><button className="btn danger" onClick={totpOff}>Turn off</button></> : <button className="btn primary" onClick={totpOn}>Set up</button>)}</div></section>
        <section className="panel card reveal" id="password"><h2>Password <span className={'badge ' + (s.has_password ? 'on' : 'off')}>{S ? (s.has_password ? (s.password_modern ? 'scrypt' : 'upgrade pending') : 'not set') : '…'}</span></h2>
          <p>{s.has_password ? (s.password_modern ? 'Stored with memory-hard hashing. Changing it signs out your other devices.' : 'Your password will be upgraded to stronger hashing the next time you sign in with it.') : 'Optional. Google, GitHub and passkeys work without one.'}</p>
          <div className="actions"><button className="btn" onClick={() => setModal({ kind: 'password' })}>{s.has_password ? 'Change password' : 'Set a password'}</button></div></section>
        <Push toast={toast} />
        <section className="panel card reveal" id="linked"><h2>Linked sign-ins</h2><p>Services you can use to sign in to IbhaX.</p><ul className="list">
          <li><div className="t"><b>Google</b><small>{s.google_linked ? 'Linked' : 'Not linked yet - sign in with Google once to link'}</small></div><span className={'badge ' + (s.google_linked ? 'on' : '')}>{s.google_linked ? 'linked' : ''}</span></li>
          <li><div className="t"><b>GitHub</b><small>{s.github_linked ? 'Linked' : s.github_enabled ? 'Not linked yet' : 'Not enabled by the administrator yet'}</small></div>{s.github_linked ? <span className="badge on">linked</span> : s.github_enabled ? <a className="btn sm" href={'/sso/github/start?next=' + encodeURIComponent(location.href)}>Link GitHub</a> : null}</li></ul></section>
      </div>
      <section className="panel reveal" id="sessions-card" style={{ marginBottom: 16 }}><div className="sectionhead"><div><h2>Where you're signed in</h2><p>Sign out any device you don't recognise.</p></div>{sessions && sessions.length >= 2 && <button className="btn danger sm" onClick={revokeOthers}>Sign out all other devices</button>}</div>
        <ul className="list">{(sessions || []).map(x => <li key={x.id}><div className="t"><b>{x.device}{x.current && <span className="pill">this device</span>}</b><small>{flag(x.country) + (x.country && x.country !== 'XX' ? x.country + ' · ' : '') + (x.ip ? x.ip + ' · ' : '') + 'active ' + ago(x.last_seen_at) + ' · ' + x.methods.join(' + ')}</small></div>{!x.current && <button className="btn danger sm" onClick={e => { e.target.disabled = true; signOutDevice(x); }}>Sign out</button>}</li>)}</ul></section>
      <section className="panel reveal" id="activity-card"><h2>Recent security activity</h2><p>Sign-ins, changes to your protection, and anything that looked risky.</p>
        <ul className="tl">{(events || []).map((e, i) => { const [t, k] = EV[e.event] || [e.event.replace(/_/g, ' '), '']; const lvl = e.event === 'login' && e.level && e.level !== 'low' ? 'warn' : k;
          return <li key={i} className={lvl}><b>{t + (e.method && e.event === 'login' ? ' · ' + e.method : '')}</b><small>{[flag(e.country) + (e.country && e.country !== 'XX' ? e.country : ''), e.device, ago(e.at)].filter(Boolean).join(' · ')}</small>{e.reasons && e.reasons.length > 0 && e.level !== 'low' && <small style={{ color: 'var(--ibx-warn,#ffd479)' }}>Flagged: {e.reasons.join(', ')}</small>}</li>; })}</ul></section>
    </div>
    <p style={{ position: 'relative', zIndex: 1, textAlign: 'center', fontSize: 13, color: '#8f96ab', padding: '0 12px 40px' }}><a href="/privacy" style={{ color: 'inherit' }}>Privacy Policy</a> · <a href="/terms" style={{ color: 'inherit' }}>Terms and Conditions</a></p>
    {modal?.kind === 'reauth' && <ReauthModal S={Sref.current} onCancel={close} onOk={() => { const r = modal.resolve; setModal(null); r(); }} />}
    {modal?.kind === 'passkey' && <PasskeyModal onClose={close} onAdded={async () => { setModal(null); toast('Passkey added'); await refresh(); after(loadPasskeys, loadActivity); }} />}
    {modal?.kind === 'password' && <PasswordModal S={s} onClose={close} onSaved={async m => { setModal(null); toast(m); await refresh(); after(loadSessions, loadActivity); }} />}
    {modal?.kind === 'totp' && <TotpModal d={modal.d} toast={toast} onClose={close} onConfirmed={async codes => { await refresh(); loadActivity(); setModal({ kind: 'codes', codes }); }} />}
    {modal?.kind === 'codes' && <CodesModal codes={modal.codes} email={s.email} toast={toast} onClose={close} />}
    {msg && <div className="toast" style={{ display: 'block' }} role="status">{msg}</div>}
  </div>;
}
