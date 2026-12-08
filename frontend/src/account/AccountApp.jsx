import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Link, useLocation, useNavigate } from 'react-router-dom';
import '../account.css';
import './hud.css';
import { api, setReauth } from '../account-api.js';
import { CodesModal, PasskeyModal, PasswordModal, ReauthModal, TotpModal } from '../account-modals.jsx';
import { AcctCtx, Avatar, Icon } from './ui.jsx';
import Overview from './Overview.jsx';
import Profile from './Profile.jsx';
import Security from './Security.jsx';
import Devices from './Devices.jsx';
import Activity from './Activity.jsx';
import Apps from './Apps.jsx';
import Messages from './Messages.jsx';
import Privacy from './Privacy.jsx';

const NAV = [['overview', 'Overview', 'home'], ['profile', 'Profile', 'user'], ['security', 'Security', 'shield'], ['devices', 'Devices', 'device'], ['activity', 'Activity', 'pulse'], ['apps', 'Apps', 'grid'], ['messages', 'Messages', 'bell'], ['privacy', 'Privacy & data', 'lock']];
const PAGES = { overview: Overview, profile: Profile, security: Security, devices: Devices, activity: Activity, apps: Apps, messages: Messages, privacy: Privacy };
const LEGACY = { passkeys: 'security', totp: 'security', password: 'security', linked: 'security', 'sessions-card': 'devices', 'activity-card': 'activity', push: 'messages' };
const OUT = '/sso/logout?return=https%3A%2F%2Fibhax.com%2F';

function Clock() {
  const [t, setT] = useState(() => new Date());
  useEffect(() => { const i = setInterval(() => setT(new Date()), 1000); return () => clearInterval(i); }, []);
  return <span className="hide-s">{t.toLocaleTimeString([], { hour12: false })}</span>;
}

function Boot() {
  const [show] = useState(() => { try { if (sessionStorage.getItem('iauth-boot')) return false; sessionStorage.setItem('iauth-boot', '1'); } catch { /* ignore */ } return !matchMedia('(prefers-reduced-motion: reduce)').matches; });
  return show ? <div className="hud-boot" aria-hidden="true"><div className="ring" /><span>Identity core online</span><small>IbhaX // secure session</small></div> : null;
}

export default function AccountApp() {
  const { pathname, hash } = useLocation(); const nav = useNavigate();
  const page = pathname.split('/')[2] || 'overview';
  const [S, setS] = useState(null); const Sref = useRef({});
  const [P, setP] = useState(null); const [unread, setUnread] = useState(0);
  const [modal, setModal] = useState(null); const [msg, setMsg] = useState(''); const tt = useRef();
  const toast = useCallback(m => { setMsg(m); clearTimeout(tt.current); tt.current = setTimeout(() => setMsg(''), 3200); }, []);
  const refresh = useCallback(async () => { const d = await api('/api/v1/security/overview'); Sref.current = d; setS(d); return d; }, []);
  const loadProfile = useCallback(async () => { const p = await api('/api/v1/profile'); setP(p); return p; }, []);
  const safe = useCallback(fn => async (...a) => { try { await fn(...a); } catch (e) { toast(e.message); } }, [toast]);

  useEffect(() => {
    setReauth(() => new Promise((resolve, reject) => setModal({ kind: 'reauth', resolve, reject })));
    refresh().then(() => loadProfile()).catch(() => {});
    api('/api/v1/notifications?limit=5', { quiet: true }).then(d => setUnread(d.unread || 0)).catch(() => {});
    return () => setReauth(null);
  }, [refresh, loadProfile]);

  // old links such as /account#passkeys keep working
  useEffect(() => {
    const id = hash.slice(1);
    if (pathname.replace(/\/$/, '') === '/account' && LEGACY[id]) nav('/account/' + LEGACY[id] + hash, { replace: true });
  }, [pathname, hash, nav]);
  useEffect(() => { const t = NAV.find(n => n[0] === page); document.title = (t ? t[1] : 'Account') + ' · IbhaX'; window.scrollTo?.(0, 0); }, [page]);

  const close = () => { if (modal?.kind === 'reauth') modal.reject(new Error('Cancelled')); setModal(null); };
  const ctx = useMemo(() => ({ S, P, setP, refresh, loadProfile, toast, safe, setModal, unread, setUnread, Sref }), [S, P, refresh, loadProfile, toast, safe, unread]);
  const Page = PAGES[page] || Overview; const s = S || {};
  const risk = (s.current_risk || 0) >= 30 ? 'warn' : '';

  return <AcctCtx.Provider value={ctx}>
    <div className="acct">
      <Boot />
      <div className="hud-bg" aria-hidden="true" />
      <div className="hud-shell">
        <aside className="hud-side">
          <Link className="hud-brand" to="/account"><div className="mark"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 2.5 4.5 5.6v5.7c0 4.6 3.1 8.2 7.5 10.2 4.4-2 7.5-5.6 7.5-10.2V5.6z" /><path d="m8.6 12.1 2.4 2.4 4.4-4.9" /></svg></div><div><b>IbhaX ID</b><small>IDENTITY CORE</small></div></Link>
          <div className="hud-nav" role="navigation" aria-label="Account sections">
            {NAV.map(([k, l, ic]) => <Link key={k} to={k === 'overview' ? '/account' : '/account/' + k} className={page === k ? 'on' : ''} aria-current={page === k ? 'page' : undefined}><Icon k={ic} /><span className="t">{l}</span>{k === 'messages' && unread > 0 && <span className="cnt">{unread}</span>}</Link>)}
          </div>
          <div className="sp" />
          {s.role === 'admin' && <div className="hud-nav side-extra"><div className="lbl">Admin</div><a href="/"><Icon k="console" /><span className="t">Identity console</span></a></div>}
          <div className="hud-nav side-extra"><a href={OUT}><Icon k="out" /><span className="t">Sign out</span></a></div>
        </aside>
        <main className="hud-main">
          <div className="hud-top">
            <div className="grow"><div className="hud-status"><span className={risk}><i />{risk ? 'Unusual sign-in' : 'Session secure'}</span><span>{s.session_country ? 'Region ' + s.session_country : 'Encrypted'}</span><Clock /></div></div>
            <Link className="hud-user" to="/account/profile"><Avatar name={P?.name} email={s.email} hue={P?.avatar_hue} size={34} /><span>{P?.name || s.email || 'Account'}</span></Link>
          </div>
          <div className="hud-page" key={page}><Page /></div>
          <p className="hud-foot"><a href="/privacy">Privacy Policy</a> · <a href="/terms">Terms and Conditions</a></p>
        </main>
      </div>
      {modal?.kind === 'reauth' && <ReauthModal S={Sref.current} onCancel={close} onOk={() => { const r = modal.resolve; setModal(null); r(); }} />}
      {modal?.kind === 'passkey' && <PasskeyModal onClose={close} onAdded={async () => { setModal(null); await modal.after?.(); }} />}
      {modal?.kind === 'password' && <PasswordModal S={s} onClose={close} onSaved={async m => { setModal(null); await modal.after?.(m); }} />}
      {modal?.kind === 'totp' && <TotpModal d={modal.d} toast={toast} onClose={close} onConfirmed={async codes => { await modal.after?.(codes); }} />}
      {modal?.kind === 'codes' && <CodesModal codes={modal.codes} email={s.email} toast={toast} onClose={close} />}
      {msg && <div className="toast" style={{ display: 'block' }} role="status">{msg}</div>}
    </div>
  </AcctCtx.Provider>;
}
