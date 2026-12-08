import { useEffect, useState } from 'react';
import './adminSecurity.css';
const L = { login_failed: ['Failed sign-in', 'warn'], login_blocked: ['Blocked sign-in', 'bad'], mfa_failed: ['Wrong 2-step code', 'warn'], reauth_failed: ['Failed confirmation', 'warn'], mfa_enabled: ['2-step enabled', 'good'], mfa_disabled: ['2-step disabled', 'warn'], mfa_reset: ['2-step reset', 'warn'], password_set: ['Password changed', 'good'], sessions_revoked_others: ['Signed out other devices', 'good'], login: ['Risky sign-in', 'warn'] };
export default function AdminSecurity() {
  const [d, setD] = useState(null); const [denied, setDenied] = useState(false);
  useEffect(() => {
    document.title = 'Security monitor · IbhaX';
    fetch('/api/v1/admin/security', { credentials: 'same-origin' }).then(r => { if (!r.ok) throw new Error(); return r.json(); }).then(setD).catch(() => setDenied(true));
  }, []);
  if (denied) return <div className="asec" style={{ padding: 24 }}>Administrator access required</div>;
  const s = d?.stats;
  const cards = d ? [['Accounts', s.users, ''], ['With 2-step on', s.mfa_users + ' / ' + s.users, 'good'], ['With passkeys', s.passkey_users + ' / ' + s.users, 'good'], ['Failed sign-ins (24h)', d.failed_24h, d.failed_24h ? 'alert' : ''], ['Locked right now', d.locked_now, d.locked_now ? 'alert' : ''], ['Legacy password hashes', s.legacy_hashes, s.legacy_hashes ? 'alert' : 'good']] : [];
  return <div className="asec"><div className="wrap">
    <header><div><h1>Security monitor</h1><p>Live view of sign-in risk, lockouts and protection coverage.</p></div><div style={{ display: 'flex', gap: 8 }}><a className="chip" href="/">Identity console</a><a className="chip" href="/account">My security</a></div></header>
    <section className="stats">{cards.map(([l, v, k]) => <div key={l} className={'stat ' + k}><b>{String(v)}</b><span>{l}</span></div>)}</section>
    <section className="panel"><table><thead><tr><th>When</th><th>Event</th><th>Account</th><th>Where</th><th>Details</th></tr></thead><tbody>
      {d && d.events.map((e, i) => { const [t, k] = L[e.event] || [e.event, '']; return <tr key={i}><td>{new Date(e.at).toLocaleString()}</td><td><span className={'tag ' + (e.level === 'high' ? 'bad' : k)}>{t}</span></td><td>{e.email || '-'}</td><td>{[e.country, e.ip].filter(Boolean).join(' · ') || '-'}</td><td><small>{(e.reasons || []).join(', ') || (e.level ? e.level + ' risk' : '')}</small></td></tr>; })}
      {d && !d.events.length && <tr><td colSpan="5">Nothing notable yet.</td></tr>}</tbody></table></section>
  </div></div>;
}
