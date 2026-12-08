import { createContext, useContext, useEffect, useRef, useState } from 'react';
import { Link } from 'react-router-dom';

export const AcctCtx = createContext(null);
export const useAcct = () => useContext(AcctCtx);

export const EV = {
  login: ['Signed in', 'good'], logout: ['Signed out', ''], register: ['Account created', 'good'], login_failed: ['Failed sign-in attempt', 'warn'], login_blocked: ['Blocked a suspicious sign-in', 'bad'],
  mfa_failed: ['Wrong two-step code', 'warn'], mfa_enabled: ['Authenticator app turned on', 'good'], mfa_disabled: ['Authenticator app turned off', 'warn'], mfa_reset: ['Two-step reset by an administrator', 'warn'],
  password_set: ['Password changed', 'good'], passkey_added: ['Passkey added', 'good'], passkey_removed: ['Passkey removed', 'warn'], session_revoked: ['Device signed out', 'good'],
  sessions_revoked_others: ['Signed out all other devices', 'good'], reauth: ["Confirmed it's you", 'good'], reauth_failed: ['Failed confirmation', 'warn'], recovery_regenerated: ['New recovery codes created', 'good'],
  profile_updated: ['Profile updated', 'good'], device_forgotten: ['Device forgotten', 'warn'], data_export: ['Account data downloaded', ''],
};
export const evInfo = e => EV[e] || [e.replace(/_/g, ' ').replace(/^./, c => c.toUpperCase()), ''];

export function useCount(target, ms = 1100) {
  const [v, setV] = useState(0); const from = useRef(0);
  useEffect(() => {
    if (matchMedia('(prefers-reduced-motion: reduce)').matches) { setV(target); from.current = target; return undefined; }
    const a = from.current, t0 = performance.now(); let raf;
    const step = t => { const k = Math.min(1, (t - t0) / ms), e = 1 - Math.pow(1 - k, 3); setV(Math.round(a + (target - a) * e)); if (k < 1) raf = requestAnimationFrame(step); else from.current = target; };
    raf = requestAnimationFrame(step); return () => cancelAnimationFrame(raf);
  }, [target, ms]);
  return v;
}

const hashHue = s => { let h = 0; for (const c of String(s || '')) h = (h * 31 + c.charCodeAt(0)) % 360; return h; };
export const avatarHue = (hue, seed) => (hue == null ? hashHue(seed) : hue);
export function Avatar({ name, email, hue, size = 40 }) {
  const t = (name || email || '?').trim(), parts = t.split(/[\s@._-]+/).filter(Boolean);
  const ini = ((parts[0] || '?')[0] + (parts.length > 1 ? parts[1][0] : '')).toUpperCase();
  const h = avatarHue(hue, email || name);
  return <span className="hud-av" aria-hidden="true" style={{ width: size, height: size, fontSize: size * 0.38, background: `linear-gradient(135deg,hsl(${h} 85% 70%),hsl(${(h + 50) % 360} 80% 58%))` }}>{ini}</span>;
}

export const Panel = ({ title, sub, badge, right, children, id, className = '', delay }) => (
  <section className={'panel ' + className} id={id} style={delay ? { '--d': delay + 's' } : undefined}>
    {(title || right) && <div className="ph"><div><h2>{title}{badge}</h2>{sub && <p>{sub}</p>}</div>{right}</div>}
    {children}
  </section>
);

export function Kpi({ l, v, sub, delta, to }) {
  const body = <><small className="lbl">{l}</small><strong>{v}</strong><span>{sub}{delta}</span></>;
  return to ? <Link className="panel kpi" to={to}>{body}</Link> : <div className="panel kpi">{body}</div>;
}
export function Delta({ cur, prev, badUp }) {
  if (!prev) return null; const p = Math.round((cur - prev) / prev * 100); const tone = p === 0 ? 'flat' : ((p > 0) !== !!badUp) ? 'up' : 'down';
  return <span className={'dl2 ' + tone}>{(p > 0 ? '▲' : p < 0 ? '▼' : '•') + ' ' + Math.abs(p) + '%'}</span>;
}
export const Sk = ({ n = 3 }) => <>{Array.from({ length: n }, (_, i) => <div className="sk2" key={i} />)}</>;
export const rel = t => { const m = (Date.now() - new Date(t)) / 60000; return m < 1 ? 'just now' : m < 60 ? Math.round(m) + 'm ago' : m < 1440 ? Math.round(m / 60) + 'h ago' : Math.round(m / 1440) + 'd ago'; };
export const fdate = t => (t ? new Date(t).toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' }) : '-');

const P = {
  home: 'M3 11.5 12 4l9 7.5M5.5 10v9.5h5v-5h3v5h5V10', user: 'M12 12a4 4 0 1 0 0-8 4 4 0 0 0 0 8M4.5 20c.8-3.6 3.8-5.5 7.5-5.5s6.7 1.9 7.5 5.5',
  shield: 'M12 3 5 6v5.2c0 4.4 3 7.7 7 9.3 4-1.6 7-4.9 7-9.3V6zM9 12l2 2 4-4', device: 'M4 6h16v10H4zM8 20h8M12 16v4',
  pulse: 'M3 12h4l3-8 4 16 3-8h4', grid: 'M4 4h6v6H4zM14 4h6v6h-6zM4 14h6v6H4zM14 14h6v6h-6z', bell: 'M6 9a6 6 0 1 1 12 0c0 5 2 6 2 6H4s2-1 2-6M10 19a2 2 0 0 0 4 0',
  lock: 'M6 10V8a6 6 0 1 1 12 0v2M5 10h14v10H5zM12 14v2', out: 'M14 4h5v16h-5M10 8l-4 4 4 4M6 12h9', console: 'M4 5h16v14H4zM8 9l3 3-3 3M13 15h4',
};
export const Icon = ({ k }) => <svg viewBox="0 0 24 24" aria-hidden="true"><path d={P[k]} /></svg>;
