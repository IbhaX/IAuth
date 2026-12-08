import React, { useEffect, useRef, useState } from 'react';
import { authRequest, enablePushAfterSignIn, signInWithPasskey } from './auth-api';
import './login.css';

const DEFAULT_SUBTITLE = 'Access iChat, iRead, iDrive, iBlog, iSurvive and more. Your permissions stay separate in each app.';
const STEPS = ['Identify', 'Verify', 'Access'];
const STAGE_INDEX = { identify: 0, verify: 1, access: 2 };

function usePushPermission() {
  const permission = useRef(null);
  const request = () => {
    if (!window.isSecureContext || !('Notification' in window) || !('serviceWorker' in navigator) || !('PushManager' in window)) return;
    if (Notification.permission === 'default') permission.current = Notification.requestPermission().catch(() => 'default');
    else permission.current = Promise.resolve(Notification.permission);
    return permission.current;
  };
  return { request, permission };
}

const Icon = {
  shield: <svg viewBox="0 0 24 24"><path d="M12 2.5 4.5 5.6v5.7c0 4.6 3.1 8.2 7.5 10.2 4.4-2 7.5-5.6 7.5-10.2V5.6z"/><path d="m8.6 12.1 2.4 2.4 4.4-4.9"/></svg>,
  fingerprint: <svg viewBox="0 0 24 24"><path d="M12 10a2 2 0 0 0-2 2c0 1.02-.1 2.51-.26 4"/><path d="M14 13.12c0 2.38 0 6.38-1 8.88"/><path d="M17.29 21.02c.12-.6.43-2.3.5-3.02"/><path d="M2 12a10 10 0 0 1 18-6"/><path d="M2 16h.01"/><path d="M21.8 16c.2-2 .131-5.354 0-6"/><path d="M5 19.5C5.5 18 6 15 6 12a6 6 0 0 1 .34-2"/><path d="M8.65 22c.21-.66.45-1.32.57-2"/><path d="M9 6.8a6 6 0 0 1 9 5.2v2"/></svg>,
  google: <svg viewBox="0 0 48 48" aria-hidden="true"><path fill="#EA4335" d="M24 9.5c3.54 0 6.71 1.22 9.21 3.6l6.85-6.85C35.9 2.38 30.47 0 24 0 14.62 0 6.51 5.38 2.56 13.22l7.98 6.19C12.43 13.72 17.74 9.5 24 9.5z"/><path fill="#4285F4" d="M46.98 24.55c0-1.57-.15-3.09-.38-4.55H24v9.02h12.94c-.58 2.96-2.26 5.48-4.74 7.18l7.66 5.94c4.48-4.14 7.12-10.24 7.12-17.59z"/><path fill="#FBBC05" d="M10.53 28.59A14.4 14.4 0 0 1 9.75 24c0-1.59.27-3.13.76-4.59l-7.98-6.19A23.9 23.9 0 0 0 0 24c0 3.87.93 7.53 2.56 10.78l7.97-6.19z"/><path fill="#34A853" d="M24 48c6.48 0 11.93-2.13 15.9-5.86l-7.66-5.94c-2.13 1.43-4.86 2.28-8.24 2.28-6.26 0-11.57-4.22-13.47-9.91l-7.98 6.19C6.51 42.62 14.62 48 24 48z"/></svg>,
  github: <svg viewBox="0 0 24 24" aria-hidden="true"><path fill="currentColor" stroke="none" d="M12 .5a11.5 11.5 0 0 0-3.64 22.41c.58.1.79-.25.79-.56v-2c-3.2.7-3.88-1.36-3.88-1.36-.52-1.33-1.28-1.69-1.28-1.69-1.04-.71.08-.7.08-.7 1.16.08 1.77 1.19 1.77 1.19 1.03 1.76 2.7 1.25 3.36.96.1-.75.4-1.25.73-1.54-2.55-.29-5.24-1.28-5.24-5.69 0-1.26.45-2.28 1.19-3.09-.12-.29-.52-1.46.11-3.05 0 0 .97-.31 3.17 1.18a11 11 0 0 1 5.77 0c2.2-1.49 3.17-1.18 3.17-1.18.63 1.59.23 2.76.11 3.05.74.81 1.19 1.83 1.19 3.09 0 4.42-2.7 5.4-5.27 5.68.41.36.78 1.06.78 2.14v3.17c0 .31.21.67.8.56A11.5 11.5 0 0 0 12 .5z"/></svg>,
  mail: <svg viewBox="0 0 24 24" aria-hidden="true"><rect x="3" y="5" width="18" height="14" rx="3"/><path d="m4 8 8 5.5L20 8"/></svg>,
  lock: <svg viewBox="0 0 24 24" aria-hidden="true"><rect x="5" y="10.5" width="14" height="10" rx="2.5"/><path d="M8 10.5V8a4 4 0 0 1 8 0v2.5"/></svg>,
  eye: <svg viewBox="0 0 24 24" aria-hidden="true"><path d="M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12z"/><circle cx="12" cy="12" r="2.8"/></svg>,
  eyeOff: <svg viewBox="0 0 24 24" aria-hidden="true"><path d="M2.5 12S6 5.5 12 5.5c1.4 0 2.7.3 3.8.8M21.5 12S18 18.5 12 18.5c-1.4 0-2.7-.3-3.8-.8"/><path d="m4 4 16 16"/></svg>,
  chevron: <svg className="chev" viewBox="0 0 24 24" aria-hidden="true"><path d="m6 9 6 6 6-6"/></svg>,
  arrow: <svg className="go" viewBox="0 0 24 24" aria-hidden="true"><path d="M5 12h14m-6-6 6 6-6 6"/></svg>,
  check: <svg viewBox="0 0 24 24" aria-hidden="true"><path d="m5 12.5 4.5 4.5L19 7.5"/></svg>,
};

function BrandMark() {
  return <div className="mark" aria-hidden="true"><span className="orbit o1"/><span className="orbit o2"/>{Icon.shield}</div>;
}

function Stepper({ stage }) {
  const idx = STAGE_INDEX[stage];
  return <div className="steps" style={{ '--i': idx }}>
    <div className="track" aria-hidden="true"><i/></div>
    <ol aria-label="Sign-in progress">
      {STEPS.map((label, n) => <li key={label} className={n < idx ? 'done' : n === idx ? 'active' : ''} aria-current={n === idx ? 'step' : undefined}>
        <b>{n < idx ? Icon.check : `0${n + 1}`}</b><span>{label}</span>
      </li>)}
    </ol>
  </div>;
}

function PasswordForm({ onSubmit, busy }) {
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [peek, setPeek] = useState(false);
  return <form className="form" id="password-form" onSubmit={event => { event.preventDefault(); onSubmit(email, password); }} autoComplete="on">
    <div className="field">
      <label htmlFor="identity-email">Email address</label>
      <div className="inp">{Icon.mail}<input id="identity-email" type="email" value={email} onChange={e => setEmail(e.target.value)} autoComplete="username" required maxLength={320} placeholder="you@example.com"/></div>
    </div>
    <div className="field">
      <label htmlFor="identity-password">Password</label>
      <div className="inp">{Icon.lock}<input className="has-peek" id="identity-password" type={peek ? 'text' : 'password'} value={password} onChange={e => setPassword(e.target.value)} autoComplete="current-password" required maxLength={256} placeholder="Your IbhaX password"/>
        <button className="peek" type="button" onClick={() => setPeek(v => !v)} aria-label={peek ? 'Hide password' : 'Show password'} aria-pressed={peek}>{peek ? Icon.eyeOff : Icon.eye}</button></div>
    </div>
    <button className="btn primary" id="password-button" type="submit" disabled={busy}><span>{busy ? 'Signing in…' : 'Sign in'}</span>{Icon.arrow}</button>
  </form>;
}

function MfaForm({ ticket, onVerified, onBack, onError, requestPush }) {
  const [code, setCode] = useState('');
  const [recovery, setRecovery] = useState(false);
  const [busy, setBusy] = useState(false);
  async function submit(event) {
    event.preventDefault(); setBusy(true); requestPush();
    try { const result = await authRequest('/api/v1/auth/mfa/verify', { method: 'POST', body: JSON.stringify({ ticket, code }) }); onVerified(result); }
    catch (error) { onError(error.message); setBusy(false); }
  }
  return <form className="form" id="mfa-form" onSubmit={submit} autoComplete="off">
    <div className="field">
      <label id="mfa-label" htmlFor="mfa-code">{recovery ? 'Recovery code' : '6-digit code'}</label>
      <div className="inp"><input className={!recovery ? 'code' : 'plain'} id="mfa-code" value={code} onChange={e => setCode(e.target.value)} inputMode={recovery ? 'text' : 'numeric'} autoComplete="one-time-code" maxLength={recovery ? 12 : 9} placeholder={recovery ? 'XXXX-XXXX' : '••••••'} required autoFocus/></div>
    </div>
    <button className="btn primary" id="mfa-button" type="submit" disabled={busy}><span>{busy ? 'Verifying…' : 'Verify and sign in'}</span>{Icon.arrow}</button>
    <div className="row"><button className="link" type="button" onClick={() => { setRecovery(v => !v); setCode(''); }}>{recovery ? 'Use authenticator code' : 'Use a recovery code'}</button><button className="link" type="button" id="mfa-back" onClick={onBack}>← Back</button></div>
  </form>;
}

export default function Login() {
  const push = usePushPermission();
  const requestPush = push.request;
  const [mfaTicket, setMfaTicket] = useState(null);
  const [granted, setGranted] = useState(false);
  const [busy, setBusy] = useState(false);
  const [passkeyBusy, setPasskeyBusy] = useState(false);
  const [googleBusy, setGoogleBusy] = useState(false);
  const [gsiReady, setGsiReady] = useState(false);
  const passkeySupported = Boolean(window.PublicKeyCredential && navigator.credentials);
  const [drawerOpen, setDrawerOpen] = useState(!passkeySupported);
  const [error, setError] = useState(new URLSearchParams(location.search).get('error') || '');
  const [errorTone, setErrorTone] = useState('');
  const googleButton = useRef(null);
  const completeRef = useRef(null);
  const next = window.IAUTH_NEXT || 'https://ibhax.com/';
  const githubEnabled = Boolean(window.IAUTH_GITHUB_ENABLED);
  const stage = granted ? 'access' : mfaTicket ? 'verify' : 'identify';
  let destination = 'IbhaX';
  try { destination = new URL(next).hostname; } catch { /* keep default */ }

  useEffect(() => {
    const dsCss = document.createElement('link'); dsCss.rel = 'stylesheet'; dsCss.href = '/ds/ibhax-ds.css?v=global-20261206'; dsCss.dataset.iauth = 'true'; document.head.append(dsCss);
    const dsScript = document.createElement('script'); dsScript.src = '/ds/ibhax-ds.js?v=global-20261206'; dsScript.dataset.app = 'iauth'; dsScript.dataset.iauth = 'true'; document.head.append(dsScript);
    const gsapScript = document.createElement('script'); gsapScript.src = '/static/vendor/gsap.min.js'; gsapScript.dataset.iauth = 'true';
    gsapScript.onload = () => {
      if (!window.gsap || matchMedia('(prefers-reduced-motion: reduce)').matches) return;
      const gsap = window.gsap; const card = document.getElementById('card');
      if (!card) return;
      gsap.to('.aurora i', { x: 'random(-60,60)', y: 'random(-50,50)', scale: 'random(.9,1.15)', duration: 'random(9,15)', ease: 'sine.inOut', repeat: -1, yoyo: true, stagger: { each: 2, from: 'random' } });
      const tl = gsap.timeline({ defaults: { ease: 'power3.out' } });
      tl.from(card, { y: 40, scale: .96, autoAlpha: 0, duration: .8 })
        .from('.hud', { autoAlpha: 0, y: -8, duration: .5 }, '-=.5')
        .from('.mark', { scale: .6, autoAlpha: 0, duration: .6, ease: 'back.out(2)' }, '-=.4')
        .from('.steps li', { y: 12, autoAlpha: 0, duration: .45, stagger: .1 }, '-=.4')
        .from(['#eyebrow', '#title', '#sub'], { y: 14, autoAlpha: 0, duration: .5, stagger: .08 }, '-=.4')
        .from('#view-main > *', { y: 16, autoAlpha: 0, duration: .5, stagger: .07, clearProps: 'transform,opacity,visibility' }, '-=.3')
        .from('.badges span,.note', { autoAlpha: 0, y: 8, duration: .4, stagger: .05, clearProps: 'transform,opacity,visibility' }, '-=.2');
    };
    document.head.append(gsapScript);
    const script = document.createElement('script'); script.src = 'https://accounts.google.com/gsi/client'; script.async = true;
    script.onload = () => {
      if (!window.google?.accounts?.id || !window.IAUTH_GOOGLE_CLIENT_ID) return;
      window.google.accounts.id.initialize({ client_id: window.IAUTH_GOOGLE_CLIENT_ID, callback: async response => {
        setGoogleBusy(true); setErrorTone(''); setError('Verifying your Google account…');
        try { await authRequest('/sso/google', { method: 'POST', body: JSON.stringify({ credential: response.credential }) }); await completeRef.current(); }
        catch (err) { setError(err.message); setGoogleBusy(false); }
      }});
      setGsiReady(true);
    };
    document.head.append(script);
    return () => { script.remove(); gsapScript.remove(); dsScript.remove(); dsCss.remove(); document.querySelectorAll('[data-iauth="true"]').forEach(node => node.remove()); };
  }, []);

  // Overlay Google's real (invisible) button on our styled one. Re-run when the main view comes back (e.g. after MFA "Back").
  useEffect(() => {
    const host = googleButton.current;
    if (!gsiReady || !host || !window.google?.accounts?.id) return;
    host.querySelectorAll('.g-overlay').forEach(node => node.remove());
    const overlay = document.createElement('div'); overlay.className = 'g-overlay'; overlay.style.cssText = 'position:absolute;inset:0;overflow:hidden;opacity:.004;z-index:2;border-radius:inherit';
    const inner = document.createElement('div'); inner.style.cssText = 'transform-origin:0 0;position:absolute;left:0;top:0'; overlay.append(inner); host.append(overlay);
    const width = Math.max(200, Math.min(400, Math.round(host.offsetWidth))); const height = Math.max(40, host.offsetHeight);
    window.google.accounts.id.renderButton(inner, { type: 'standard', theme: 'outline', size: 'large', text: 'continue_with', width });
    inner.style.transform = `scaleY(${height / 40})`;
  }, [gsiReady, mfaTicket, granted, githubEnabled]);

  async function completeSignIn(permission = push.permission.current) {
    setGranted(true); setErrorTone(''); setError('');
    try { await enablePushAfterSignIn(permission); } catch { /* push is optional */ }
    await new Promise(resolve => setTimeout(resolve, 700));
    location.replace(next);
  }
  completeRef.current = completeSignIn;

  async function passwordSignIn(email, password) {
    requestPush(); setBusy(true); setError('Signing in…'); setErrorTone('');
    try {
      const response = await fetch('/api/v1/auth/password/login', { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ email, password }) });
      const result = await response.json().catch(() => ({}));
      if (result.mfa_required) { setMfaTicket(result.ticket); setError(''); setBusy(false); return; }
      if (!response.ok) throw new Error(result.detail || 'Sign-in failed');
      await completeSignIn();
    } catch (err) { setError(err.message); setBusy(false); }
  }
  async function passkeySignIn() {
    requestPush(); setPasskeyBusy(true); setError('Waiting for your passkey…'); setErrorTone('');
    try { await signInWithPasskey(); await completeSignIn(); }
    catch (err) { setError(err.name === 'NotAllowedError' ? 'Passkey sign-in was cancelled or timed out.' : err.message); setPasskeyBusy(false); }
  }

  const head = {
    identify: ['One account · All IbhaX apps', 'Sign in once', DEFAULT_SUBTITLE],
    verify: ['Step 02 · Verify it’s you', 'Two-step verification', 'Open your authenticator app and enter the 6-digit code for IbhaX.'],
    access: ['Identity confirmed', 'Access granted', `Taking you to ${destination}…`],
  }[stage];
  const tone = errorTone === 'warning' ? 'warning' : error.endsWith('…') ? 'info' : 'error';
  const spotlight = event => {
    const rect = event.currentTarget.getBoundingClientRect();
    event.currentTarget.style.setProperty('--mx', `${event.clientX - rect.left}px`);
    event.currentTarget.style.setProperty('--my', `${event.clientY - rect.top}px`);
  };

  return <div className="login-screen">
    <div className="bg-grid" aria-hidden="true"/><div className="aurora" aria-hidden="true"><i/><i/><i/></div><div className="grain" aria-hidden="true"/><div className="scanlines" aria-hidden="true"/>
    <main className={`card${stage === 'identify' && drawerOpen ? ' compact' : ''}`} id="card" onPointerMove={spotlight}>
      <i className="cn tl" aria-hidden="true"/><i className="cn tr" aria-hidden="true"/><i className="cn bl" aria-hidden="true"/><i className="cn br" aria-hidden="true"/>
      <div className="hud" aria-hidden="true"><span>IAUTH <em>//</em> IDENTITY</span><span className="live"><i/>Encrypted</span></div>
      <BrandMark/>
      <Stepper stage={stage}/>
      <div className="eyebrow" id="eyebrow">{head[0]}</div>
      <h1 id="title">{head[1]}</h1>
      <p className="sub" id="sub">{head[2]}</p>
      <div className="views" key={stage}>
        {stage === 'identify' && <section className="view" id="view-main">
          <button className={`scan${passkeyBusy ? ' busy' : ''}`} id="passkey-button" type="button" onClick={passkeySignIn} disabled={passkeyBusy || !passkeySupported}>
            <span className="orb"><span className="ring r1"/><span className="ring r2"/><span className="beam"/>{Icon.fingerprint}</span>
            <span className="txt"><strong>{passkeyBusy ? 'Waiting for your passkey…' : 'Sign in with a passkey'}</strong><small>{passkeySupported ? 'Fingerprint, face or security key' : 'Not supported on this device'}</small></span>
            {Icon.arrow}
          </button>
          <div className="or"><span>or continue with</span></div>
          <div className="social" style={{ '--n': githubEnabled ? 2 : 1 }}>
            <button ref={googleButton} className="btn" id="google-button" type="button" disabled={googleBusy} onPointerDown={requestPush}>{Icon.google}<span>Google</span></button>
            {githubEnabled && <a className="btn" id="github-button" href={`/sso/github/start?next=${encodeURIComponent(next)}`} onPointerDown={requestPush}>{Icon.github}<span>GitHub</span></a>}
          </div>
          <button className="disclose" type="button" aria-expanded={drawerOpen} aria-controls="password-drawer" onClick={() => setDrawerOpen(v => !v)}><span>Use email &amp; password</span>{Icon.chevron}</button>
          <div className={`drawer${drawerOpen ? ' open' : ''}`} id="password-drawer"><div className="drawer-in"><PasswordForm onSubmit={passwordSignIn} busy={busy}/></div></div>
        </section>}
        {stage === 'verify' && <section className="view" id="view-mfa"><MfaForm ticket={mfaTicket} requestPush={requestPush} onVerified={result => { if (result.recovery_used) { setErrorTone('warning'); setError(`Recovery code used. ${result.recovery_remaining} left.`); } completeSignIn(); }} onError={setError} onBack={() => { setMfaTicket(null); setError(''); setBusy(false); }}/></section>}
        {stage === 'access' && <section className="view granted" id="view-access" aria-live="polite"><div className="ok"><svg viewBox="0 0 52 52" aria-hidden="true"><circle cx="26" cy="26" r="23"/><path d="m15 27 8 8 15-17"/></svg></div><div className="bar" aria-hidden="true"><i/></div></section>}
      </div>
      <div id="error" className="status" data-tone={tone} role="alert">{error}</div>
      <div className="badges" aria-hidden="true"><span>Passkeys</span><span>Authenticator app</span><span>Adaptive risk checks</span></div>
      <div className="note">Protected across *.ibhax.com · <a href={`/account?app=${encodeURIComponent(window.IAUTH_APP || 'ibhax')}&theme=${encodeURIComponent(window.IAUTH_THEME || 'aurora')}`}>Security center</a> · <a href="/privacy">Privacy</a> · <a href="/terms">Terms</a></div>
    </main>
  </div>;
}
