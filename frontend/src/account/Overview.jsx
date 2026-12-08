import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { api, flag } from '../account-api.js';
import { appName, Trend, shortDay, longDay, useTip } from '../charts.jsx';
import { Delta, Kpi, Panel, Sk, evInfo, rel, useAcct, useCount } from './ui.jsx';

const C = 2 * Math.PI * 76;

function Reactor({ score, label, ready }) {
  const n = useCount(score || 0);
  return <div className="reactor"><svg viewBox="0 0 200 200" aria-hidden="true"><defs><linearGradient id="rg" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stopColor="var(--hud2)" /><stop offset="1" stopColor="var(--hud)" /></linearGradient></defs>
    <circle className="r1" cx="100" cy="100" r="97" fill="none" stroke="var(--hud)" strokeOpacity=".5" strokeWidth="3" strokeDasharray="1.5 7.5" />
    <circle className="r2" cx="100" cy="100" r="90" fill="none" stroke="var(--hud2)" strokeOpacity=".55" strokeWidth="1.5" strokeDasharray="38 14 6 14" />
    <circle className="r3" cx="100" cy="100" r="58" fill="none" stroke="var(--hud)" strokeOpacity=".35" strokeWidth="1" strokeDasharray="3 5" />
    <circle className="trk" cx="100" cy="100" r="76" />
    <circle className="arc" cx="100" cy="100" r="76" strokeDasharray={C} strokeDashoffset={ready ? C * (1 - score / 100) : C} /></svg>
    <div className="core"><b>{n}</b><span>{label || '...'}</span></div></div>;
}

export default function Overview() {
  const { S, P, unread } = useAcct(); const s = S || {};
  const [an, setAn] = useState(null); const [ev, setEv] = useState(null); const [tip, tipNode] = useTip();
  useEffect(() => {
    api('/api/v1/me/analytics?days=30').then(setAn).catch(() => setAn(false));
    api('/api/v1/security/activity?limit=6').then(d => setEv(d.events)).catch(() => setEv([]));
  }, []);
  const todo = S ? [[s.passkeys > 0, 'Passkey added', 'Add a passkey for phishing-proof sign-in'], [s.totp_enabled, 'Authenticator app on', 'Turn on the authenticator app'], [s.password_modern, 'Strong password storage', 'Set or change your password to upgrade its protection'], [s.totp_enabled ? s.recovery_remaining > 0 : s.passkeys > 0, 'Recovery path ready', 'Keep a way back in: recovery codes or a second passkey']] : [];
  const rows = an ? an.series.map(r => ({ ...r, t: shortDay(r.day), tt: longDay(r.day) })) : [];
  const T = an?.totals;
  return <>
    {(s.current_risk || 0) >= 30 && <Panel className="alert-p"><b>This sign-in looked unusual.</b> <span style={{ color: 'var(--mute)' }}>If it wasn't you, <Link to="/account/devices" style={{ color: 'var(--hud)' }}>sign out your other devices</Link> and change your password.</span></Panel>}
    <Panel className="hud-hero">
      <Reactor score={s.score || 0} label={s.label} ready={!!S} />
      <div><div className="lbl">Protection level</div><h1>{P?.name ? 'Welcome back, ' + P.name.split(' ')[0] : 'Your account protection'}</h1>
        <p>Passkeys and an authenticator app stop phishing and password theft. Every sign-in is also checked for new devices, new countries and sudden location changes.</p>
        <div className="todo">{todo.map(([y, a, b]) => <div key={a} className={'it ' + (y ? 'y' : 'n')}><i>{y ? '✓' : '!'}</i>{y ? a : <Link to="/account/security">{b}</Link>}</div>)}</div></div>
    </Panel>
    <div className="g4">
      <Kpi l="Active devices" v={S ? s.active_sessions : '…'} sub={(s.known_devices || 0) + ' known'} to="/account/devices" />
      <Kpi l="Sign-ins · 30d" v={T ? T.logins : '…'} sub="" delta={T && <Delta cur={T.logins} prev={T.prev_logins} />} to="/account/activity" />
      <Kpi l="Apps connected" v={P ? P.apps : '…'} sub="across IbhaX" to="/account/apps" />
      <Kpi l="Unread messages" v={unread} sub="from IbhaX" to="/account/messages" />
    </div>
    <div className="g2">
      <Panel title="Sign-in activity" sub="Last 30 days" right={<Link className="chip" to="/account/activity">Full analytics</Link>}>
        {an === null ? <Sk n={2} /> : an === false ? <p className="empty">Couldn't load activity.</p> : <Trend tip={tip} rows={rows} lines={[{ k: 'logins', label: 'Sign-ins', color: 'var(--hud)', area: true }, { k: 'failed', label: 'Failed', color: 'var(--bad)' }]} />}
        {tipNode}</Panel>
      <Panel title="Latest events" sub="Security activity on your account" right={<Link className="chip" to="/account/activity">View all</Link>}>
        {!ev ? <Sk n={3} /> : !ev.length ? <p className="empty">Nothing yet.</p> : <ul className="tl">{ev.map((e, i) => { const [t, k] = evInfo(e.event); return <li key={i} className={e.event === 'login' && e.level && e.level !== 'low' ? 'warn' : k}><b>{t}</b><small>{[flag(e.country) + (e.country && e.country !== 'XX' ? e.country : ''), e.app && e.event === 'login' ? 'via ' + appName(e.app) : '', e.device, rel(e.at)].filter(Boolean).join(' · ')}</small></li>; })}</ul>}</Panel>
    </div>
    {P && P.completeness < 100 && <Panel title="Finish your profile" sub={P.completeness + '% complete'} right={<Link className="btn primary" to="/account/profile">Edit profile</Link>}><div className="pbar"><i style={{ width: P.completeness + '%' }} /></div></Panel>}
  </>;
}
