import React, { useEffect, useRef, useState } from 'react';
import { authRequest, enablePushAfterSignIn, signInWithPasskey } from './auth-api';
import './login.css';

const DEFAULT_SUBTITLE = 'Access iChat, iRead, iDrive, iBlog, iSurvive and more. Your permissions stay separate in each app.';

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

function BrandMark() {
  return <div className="mark" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M12 2.5 4.5 5.6v5.7c0 4.6 3.1 8.2 7.5 10.2 4.4-2 7.5-5.6 7.5-10.2V5.6z"/><path d="m8.6 12.1 2.4 2.4 4.4-4.9"/></svg></div>;
}

function ProviderButtons({ onGoogle, onPasskey, onGithub, passkeyBusy, googleBusy, githubEnabled }) {
  return <>
    <button className="btn" id="google-button" type="button" onClick={onGoogle} disabled={googleBusy}>
      <svg viewBox="0 0 48 48" aria-hidden="true"><path fill="#EA4335" d="M24 9.5c3.54 0 6.71 1.22 9.21 3.6l6.85-6.85C35.9 2.38 30.47 0 24 0 14.62 0 6.51 5.38 2.56 13.22l7.98 6.19C12.43 13.72 17.74 9.5 24 9.5z"/><path fill="#4285F4" d="M46.98 24.55c0-1.57-.15-3.09-.38-4.55H24v9.02h12.94c-.58 2.96-2.26 5.48-4.74 7.18l7.66 5.94c4.48-4.14 7.12-10.24 7.12-17.59z"/><path fill="#FBBC05" d="M10.53 28.59A14.4 14.4 0 0 1 9.75 24c0-1.59.27-3.13.76-4.59l-7.98-6.19A23.9 23.9 0 0 0 0 24c0 3.87.93 7.53 2.56 10.78l7.97-6.19z"/><path fill="#34A853" d="M24 48c6.48 0 11.93-2.13 15.9-5.86l-7.66-5.94c-2.13 1.43-4.86 2.28-8.24 2.28-6.26 0-11.57-4.22-13.47-9.91l-7.98 6.19C6.51 42.62 14.62 48 24 48z"/></svg>
      <span>Continue with Google</span><span className="arrow" aria-hidden="true">→</span>
    </button>
    {githubEnabled && <a className="btn" id="github-button" href={`/sso/github/start?next=${encodeURIComponent(window.IAUTH_NEXT || 'https://ibhax.com/')}`} onClick={onGithub}><span>Continue with GitHub</span><span className="arrow">→</span></a>}
    <button className="btn passkey" id="passkey-button" type="button" onClick={onPasskey} disabled={passkeyBusy || !window.PublicKeyCredential || !navigator.credentials}>
      <svg viewBox="0 0 24 24" fill="none" stroke="#c9c7ff" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><circle cx="8" cy="9" r="3.5"/><path d="M10.6 11.6 20 21M16 17l2.2-2.2M13.6 14.6l1.8-1.8"/></svg>
      <span>{passkeyBusy ? 'Waiting for your passkey…' : 'Use a passkey · Fingerprint, face or key'}</span>
    </button>
  </>;
}

function PasswordForm({ onSubmit, busy }) {
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  return <form className="form" id="password-form" onSubmit={event => { event.preventDefault(); onSubmit(email, password); }} autoComplete="on">
    <label>Email address<input id="identity-email" type="email" value={email} onChange={e => setEmail(e.target.value)} autoComplete="username" required maxLength={320} placeholder="you@example.com"/></label>
    <label>Password<input id="identity-password" type="password" value={password} onChange={e => setPassword(e.target.value)} autoComplete="current-password" required maxLength={256} placeholder="Your IbhaX password"/></label>
    <button className="btn primary" id="password-button" type="submit" disabled={busy} style={{ marginTop: 4 }}>{busy ? 'Signing in…' : 'Sign in'}</button>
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
    <label id="mfa-label">{recovery ? 'Recovery code' : '6-digit code'}<input className={!recovery ? 'code' : ''} id="mfa-code" value={code} onChange={e => setCode(e.target.value)} inputMode={recovery ? 'text' : 'numeric'} autoComplete="one-time-code" maxLength={recovery ? 12 : 9} placeholder={recovery ? 'XXXX-XXXX' : '••••••'} required autoFocus/></label>
    <button className="btn primary" id="mfa-button" type="submit" disabled={busy}>{busy ? 'Verifying…' : 'Verify and sign in'}</button>
    <div className="row"><button className="link" type="button" onClick={() => { setRecovery(v => !v); setCode(''); }}>{recovery ? 'Use authenticator code' : 'Use a recovery code'}</button><button className="link" type="button" id="mfa-back" onClick={onBack}>← Back</button></div>
  </form>;
}

export default function Login() {
  const push = usePushPermission();
  const requestPush = push.request;
  const [mfaTicket, setMfaTicket] = useState(null);
  const [busy, setBusy] = useState(false);
  const [passkeyBusy, setPasskeyBusy] = useState(false);
  const [googleBusy, setGoogleBusy] = useState(false);
  const [error, setError] = useState(new URLSearchParams(location.search).get('error') || '');
  const [errorTone, setErrorTone] = useState('');
  const googleButton = useRef(null);
  const next = window.IAUTH_NEXT || 'https://ibhax.com/';
  const githubEnabled = Boolean(window.IAUTH_GITHUB_ENABLED);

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
      tl.from(card, { y: 36, scale: .96, autoAlpha: 0, duration: .8 })
        .from('.mark', { scale: .6, autoAlpha: 0, duration: .6, ease: 'back.out(2)' }, '-=.5')
        .from(['#eyebrow', '#title', '#sub'], { y: 14, autoAlpha: 0, duration: .5, stagger: .08 }, '-=.7')
        .from('#view-main > *', { y: 16, autoAlpha: 0, duration: .5, stagger: .07, clearProps: 'transform,opacity,visibility' }, '-=.35')
        .from('.badges span,.note', { autoAlpha: 0, y: 8, duration: .4, stagger: .05 }, '-=.2');
    };
    document.head.append(gsapScript);
    const script = document.createElement('script'); script.src = 'https://accounts.google.com/gsi/client'; script.async = true;
    script.onload = () => {
      if (!window.google?.accounts?.id || !window.IAUTH_GOOGLE_CLIENT_ID || !googleButton.current) return;
      window.google.accounts.id.initialize({ client_id: window.IAUTH_GOOGLE_CLIENT_ID, callback: async response => {
        setGoogleBusy(true); setError('Verifying your Google account…');
        try { await authRequest('/sso/google', { method: 'POST', body: JSON.stringify({ credential: response.credential }) }); await completeSignIn(); }
        catch (err) { setError(err.message); setGoogleBusy(false); }
      }});
      const host = googleButton.current; host.replaceChildren();
      const overlay = document.createElement('div'); overlay.style.cssText = 'position:absolute;inset:0;overflow:hidden;opacity:.01;z-index:2;border-radius:15px';
      const inner = document.createElement('div'); inner.style.cssText = 'transform-origin:0 0;position:absolute;left:0;top:0'; overlay.append(inner); host.append(overlay);
      const width = Math.max(200, Math.min(400, Math.round(host.offsetWidth))); const height = Math.max(40, host.offsetHeight);
      window.google.accounts.id.renderButton(inner, { type: 'standard', theme: 'outline', size: 'large', text: 'continue_with', width });
      inner.style.transform = `scaleY(${height / 40})`;
    };
    document.head.append(script);
    return () => { script.remove(); gsapScript.remove(); dsScript.remove(); dsCss.remove(); document.querySelectorAll('[data-iauth=\"true\"]').forEach(node => node.remove()); };
  }, []);

  async function completeSignIn(permission = push.permission.current) { await enablePushAfterSignIn(permission); location.replace(next); }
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
  return <div className="login-screen">
    <div className="aurora" aria-hidden="true"><i/><i/><i/></div><div className="grain" aria-hidden="true"/>
    <main className="card" id="card">
      <BrandMark/><div className="eyebrow" id="eyebrow">One account · All IbhaX apps</div>
      <h1 id="title">{mfaTicket ? 'Two-step verification' : 'Sign in once'}</h1>
      <p className="sub" id="sub">{mfaTicket ? 'Open your authenticator app and enter the 6-digit code for IbhaX.' : DEFAULT_SUBTITLE}</p>
      <div className="views">
        {!mfaTicket ? <section className="view" id="view-main">
          <button ref={googleButton} className="btn" id="google-button" type="button" disabled={googleBusy} onPointerDown={requestPush}>
            <svg viewBox="0 0 48 48" aria-hidden="true"><path fill="#EA4335" d="M24 9.5c3.54 0 6.71 1.22 9.21 3.6l6.85-6.85C35.9 2.38 30.47 0 24 0 14.62 0 6.51 5.38 2.56 13.22l7.98 6.19C12.43 13.72 17.74 9.5 24 9.5z"/><path fill="#4285F4" d="M46.98 24.55c0-1.57-.15-3.09-.38-4.55H24v9.02h12.94c-.58 2.96-2.26 5.48-4.74 7.18l7.66 5.94c4.48-4.14 7.12-10.24 7.12-17.59z"/><path fill="#FBBC05" d="M10.53 28.59A14.4 14.4 0 0 1 9.75 24c0-1.59.27-3.13.76-4.59l-7.98-6.19A23.9 23.9 0 0 0 0 24c0 3.87.93 7.53 2.56 10.78l7.97-6.19z"/><path fill="#34A853" d="M24 48c6.48 0 11.93-2.13 15.9-5.86l-7.66-5.94c-2.13 1.43-4.86 2.28-8.24 2.28-6.26 0-11.57-4.22-13.47-9.91l-7.98 6.19C6.51 42.62 14.62 48 24 48z"/></svg>
            <span>Continue with Google</span><span className="arrow" aria-hidden="true">→</span>
          </button>
          {githubEnabled && <a className="btn" id="github-button" href={`/sso/github/start?next=${encodeURIComponent(next)}`} onPointerDown={requestPush}>Continue with GitHub<span className="arrow">→</span></a>}
          <button className="btn passkey" id="passkey-button" type="button" onClick={passkeySignIn} disabled={passkeyBusy || !window.PublicKeyCredential || !navigator.credentials}><svg viewBox="0 0 24 24" fill="none" stroke="#c9c7ff" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round"><circle cx="8" cy="9" r="3.5"/><path d="M10.6 11.6 20 21M16 17l2.2-2.2M13.6 14.6l1.8-1.8"/></svg><span>{passkeyBusy ? 'Waiting for your passkey…' : 'Use a passkey · Fingerprint, face or key'}</span></button>
          <div className="or"><span>or use your password</span></div>
          <PasswordForm onSubmit={passwordSignIn} busy={busy}/>
        </section> : <section className="view" id="view-mfa"><MfaForm ticket={mfaTicket} requestPush={requestPush} onVerified={result => { if (result.recovery_used) { setErrorTone('warning'); setError(`Recovery code used. ${result.recovery_remaining} left.`); } completeSignIn(); }} onError={setError} onBack={() => { setMfaTicket(null); setError(''); setBusy(false); }}/></section>}
      </div>
      <div id="error" role="alert" style={errorTone === 'warning' ? { color: 'var(--ibx-warn,#ffd479)' } : undefined}>{error}</div>
      <div className="badges" aria-hidden="true"><span>Passkeys</span><span>Authenticator app</span><span>Adaptive risk checks</span></div>
      <div className="note">Protected across *.ibhax.com · <a href={`/account?app=${encodeURIComponent(window.IAUTH_APP || 'ibhax')}&theme=${encodeURIComponent(window.IAUTH_THEME || 'aurora')}`}>Security center</a> · <a href="/privacy">Privacy</a> · <a href="/terms">Terms</a></div>
    </main>
  </div>;
}
