import { createContext, useContext } from 'react';
export const Ctx = createContext(null);
export const useAdmin = () => useContext(Ctx);

/* ---- api (handles "confirm it's you") ---- */
let reauthFn = null;
export const setReauth = fn => { reauthFn = fn; };
export async function api(path, opt = {}) {
  const o = { cache: 'no-store', ...opt };
  if (o.body && !o.headers) o.headers = { 'Content-Type': 'application/json' };
  const r = await fetch(path, o); let d = {}; try { d = await r.json(); } catch { /* empty */ }
  if (r.status === 403 && d.reauth && !opt._retry && reauthFn) { await reauthFn(); return api(path, { ...opt, _retry: 1 }); }
  if (r.status === 401) { location.replace('/sso/login?next=' + encodeURIComponent(location.origin + location.pathname + location.search + location.hash)); throw Error('Sign-in required'); }
  if (!r.ok) throw Error(typeof d.detail === 'string' ? d.detail : 'Something went wrong (' + r.status + ')');
  return d;
}
export const post = (p, b) => api(p, { method: 'POST', body: JSON.stringify(b || {}) });
export const dec = s => { s = s.replace(/-/g, '+').replace(/_/g, '/'); return Uint8Array.from(atob(s + '='.repeat((4 - s.length % 4) % 4)), c => c.charCodeAt(0)); };
export const enc = b => { let s = ''; new Uint8Array(b).forEach(x => { s += String.fromCharCode(x); }); return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); };

/* ---- formatting ---- */
export function ago(t) { if (!t) return 'never'; const s = (Date.now() - new Date(t)) / 1000; if (s < 45) return 'just now'; if (s < 3600) return Math.round(s / 60) + 'm ago'; if (s < 86400) return Math.round(s / 3600) + 'h ago'; if (s < 86400 * 30) return Math.round(s / 86400) + 'd ago'; return new Date(t).toLocaleDateString(); }
export const full = t => (t ? new Date(t).toLocaleString() : '-');
export function dayLabel(t) { const d = new Date(t), n = new Date(), y = new Date(n - 864e5); const same = (a, b) => a.toDateString() === b.toDateString(); return same(d, n) ? 'Today' : same(d, y) ? 'Yesterday' : d.toLocaleDateString(undefined, { weekday: 'long', month: 'short', day: 'numeric' }); }
export function ua(s) { s = s || ''; const b = /Edg\//.test(s) ? 'Edge' : /OPR\//.test(s) ? 'Opera' : /Firefox\//.test(s) ? 'Firefox' : /Chrome\//.test(s) ? 'Chrome' : /Safari\//.test(s) ? 'Safari' : ''; const o = /Windows/.test(s) ? 'Windows' : /Android/.test(s) ? 'Android' : /iPhone|iPad/.test(s) ? 'iOS' : /Mac OS/.test(s) ? 'macOS' : /Linux/.test(s) ? 'Linux' : ''; return [b, o].filter(Boolean).join(' on ') || 'Unknown device'; }
export const riskLvl = r => (r == null ? null : typeof r === 'string' ? r : r >= 60 ? 'high' : r >= 30 ? 'medium' : 'low');
export const arr = v => (Array.isArray(v) ? v : typeof v === 'string' && v ? v.replace(/[{}"]/g, '').split(',') : []);

/* ---- events ---- */
const EV = { login: ['Signed in', 'good'], logout: ['Signed out', 'info'], login_failed: ['Failed sign-in', 'warn'], login_blocked: ['Blocked a suspicious sign-in', 'bad'], mfa_failed: ['Wrong two-step code', 'warn'], mfa_enabled: ['Two-step turned on', 'good'], mfa_disabled: ['Two-step turned off', 'warn'], mfa_reset: ['Two-step reset by an admin', 'warn'], password_set: ['Password changed', 'good'], passkey_added: ['Passkey added', 'good'], passkey_removed: ['Passkey removed', 'warn'], reauth: ['Confirmed identity', 'info'], reauth_failed: ['Failed identity confirmation', 'warn'], admin_update: ['Account updated by an admin', 'info'], admin_revoke_sessions: ['Sessions revoked by an admin', 'warn'], admin_delete_passkey: ['Passkey removed by an admin', 'warn'], sessions_revoked_others: ['Signed out other devices', 'info'], register: ['Account created', 'good'], admin_notify: ['Message sent by an admin', 'info'], admin_notify_delete: ['Message withdrawn by an admin', 'warn'] };
export const evName = e => (EV[e] || [e.replace(/_/g, ' ').replace(/^./, c => c.toUpperCase()), 'info'])[0];
export const evTone = e => (EV[e] || ['', 'info'])[1];
export const evCat = e => (/^admin_/.test(e) ? 'admin' : /^(login|logout|register)$/.test(e) ? 'signin' : 'security');
export const appName = k => !k ? '' : k === 'ibhax' ? 'IbhaX' : 'i' + (k[1] || '').toUpperCase() + k.slice(2);
export function evDetail(e) { const m = e.metadata || {}, p = []; if (m.app) p.push('via ' + appName(m.app)); if (m.actor) p.push('by ' + m.actor); if (m.changes) p.push(Object.entries(m.changes).map(([k, v]) => k + ' → ' + v).join(', ')); if (m.country) p.push(m.country); if (m.ip) p.push(m.ip); if (m.method) p.push(m.method); if (m.level && m.level !== 'low') p.push(m.level + ' risk'); if ((m.reasons || []).length) p.push(m.reasons.join(', ')); return p.join(' · '); }

/* ---- small shared components ---- */
export const ICON = { overview: 'M3 12 12 4l9 8M5 10v9h5v-5h4v5h5v-9', people: 'M16 19v-1.5a3.5 3.5 0 0 0-3.5-3.5h-4A3.5 3.5 0 0 0 5 17.5V19M10.5 11a3 3 0 1 0 0-6 3 3 0 0 0 0 6M19 19v-1a3 3 0 0 0-2-2.8M16 5.3a3 3 0 0 1 0 5.4', sessions: 'M4 6h16v10H4zM8 20h8M12 16v4', activity: 'M3 12h4l3-8 4 16 3-8h4', messages: 'M4 5h16v11H9l-5 4zM8 9.5h8M8 12.5h5', analytics: 'M4 20V11M10 20V4M16 20v-6M22 20H2', monitor: 'M12 3 5 6v5c0 4.5 3 7.7 7 9 4-1.3 7-4.5 7-9V6z' };
export const Icon = ({ k, d }) => <svg viewBox="0 0 24 24"><path d={d || ICON[k]} /></svg>;
export const Chips = ({ list, cur, on, style }) => <div className="chips" style={style}>{list.map(([k, l]) => <button key={k} className={'chip' + (k === cur ? ' on' : '')} onClick={() => on(k)}>{l}</button>)}</div>;
export const Skel = ({ n = 4 }) => <>{Array.from({ length: n }, (_, i) => <div className="sk" key={i} />)}</>;
export const Empty = ({ children, card }) => <div className={'empty' + (card ? ' card' : '')}>{children}</div>;
export const Tile = ({ l, v, s, children }) => <div className="card tile"><small>{l}</small><strong>{v}</strong><span>{s}{children}</span></div>;
export function EvRow({ e }) {
  return <div className="ev"><span className={'dot ' + evTone(e.event)} /><div><b>{evName(e.event)}</b>{(e.email || e.name) && <span style={{ color: 'var(--mute)' }}>{' · ' + (e.name || e.email)}</span>}<small>{evDetail(e)}</small></div><time title={full(e.created_at || e.at)}>{ago(e.created_at || e.at)}</time></div>;
}
