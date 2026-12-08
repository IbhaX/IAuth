import { useEffect, useState } from 'react';
import { appName, HBars, Heatmap, PAL, Trend, longDay, shortDay } from '../charts.jsx';
import { Skel, api, useAdmin } from './lib.jsx';

const Card = ({ title, sub, children }) => <div className="card"><h3>{title}</h3><p className="sub">{sub}</p>{children}</div>;
const K = ({ l, v, sub }) => <div className="card tile"><small>{l}</small><strong>{v}</strong><span>{sub}</span></div>;
const REASON = { new_device: 'New device', new_country: 'New country', impossible_travel: 'Rapid location change', rapid_location_change: 'Rapid location change', tor: 'Tor network', recent_failures: 'Recent failed attempts', first_login: 'First sign-in' };
const reason = k => REASON[k] || k.replace(/_/g, ' ').replace(/^./, c => c.toUpperCase());
const cellStyle = p => (p == null ? undefined : { background: `color-mix(in srgb,var(--hud,var(--ibx-success,#7ee7d4)) ${Math.round(8 + p * 0.72)}%,transparent)` });

function Retention({ rows }) {
  if (!rows.length) return <span style={{ color: 'var(--mute)' }}>No signups in the last 8 weeks.</span>;
  return <div className="ret-wrap"><table className="ret"><thead><tr><th>Joined week of</th><th>People</th>{['Week 0', 'Week 1', 'Week 2', 'Week 3', 'Week 4'].map(w => <th key={w}>{w}</th>)}</tr></thead>
    <tbody>{rows.map(r => <tr key={r.week}><td>{shortDay(r.week)}</td><td>{r.size}</td>{r.cells.map((c, i) => <td key={i} className={c == null ? 'nil' : ''} style={cellStyle(c)}>{c == null ? '–' : c + '%'}</td>)}</tr>)}</tbody></table></div>;
}

export function Insights({ days, tab, tip }) {
  const { toast } = useAdmin(); const [d, setD] = useState(null);
  useEffect(() => { let on = true; setD(null); api('/api/v1/admin/analytics/insights?days=' + days).then(r => on && setD(r)).catch(e => toast(e.message, true)); return () => { on = false; }; }, [days, toast]);
  if (!d) return <Skel n={4} />;
  if (tab === 'engagement') {
    const rows = d.adoption.map(r => ({ ...r, t: shortDay(r.day), tt: longDay(r.day), pct: r.people ? Math.round(r.strong / r.people * 100) : 0 }));
    const last = rows[rows.length - 1] || { people: 0, strong: 0, pct: 0 };
    return <div className="stack">
      <div className="grid g4"><K l="People" v={last.people} sub="accounts today" /><K l="With strong sign-in" v={last.strong} sub={last.pct + '% of people'} /><K l="Online now" v={d.sessions.people_online} sub={d.sessions.active_now + ' active sessions'} /><K l={'Sessions · ' + d.days + 'd'} v={d.sessions.created} sub={d.sessions.revoked + ' ended early'} /></div>
      <Card title="Protection adoption" sub="People with a passkey or authenticator app, over time"><Trend tip={tip} rows={rows} lines={[{ k: 'people', label: 'People', color: PAL[0], area: true }, { k: 'strong', label: 'With passkey or authenticator', color: PAL[1], area: true }]} /></Card>
      <Card title="When people sign in" sub={'Sign-ins by weekday and hour (UTC), last ' + d.days + ' days'}><Heatmap grid={d.heatmap} tip={tip} zone=" UTC" /></Card>
      <div className="grid g2"><Card title="Retention by signup week" sub="Share of each week's new people who signed in again"><Retention rows={d.retention} /></Card>
        <Card title="Apps" sub={'Linked accounts · new in the last ' + d.days + ' days'}><HBars items={d.app_links} fmt={(n, it) => n + (it.fresh ? ' · +' + it.fresh : '')} /></Card></div>
    </div>;
  }
  return <div className="stack">
    <div className="grid g4"><K l="Accounts locked" v={d.locked_accounts} sub="too many attempts right now" /><K l="High-risk sessions" v={d.sessions.risky_active} sub="active right now" /><K l="Failure hotspots" v={d.failures_by_country.length} sub="countries with failed attempts" /><K l="Flag types" v={d.risk_reasons.length} sub={'seen in the last ' + d.days + ' days'} /></div>
    {d.login_apps && d.login_apps.length > 0 && <div className="grid g2"><Card title="Sign-ins by app" sub={"Which app started the sign-in · last " + d.days + " days"}><HBars items={d.login_apps.map(a => ({ ...a, k: appName(a.k) }))} /></Card></div>}
    <div className="grid g2"><Card title="Where failed attempts come from" sub="Failed, blocked and wrong-code attempts by country"><HBars items={d.failures_by_country} /></Card>
      <Card title="Why sign-ins were flagged" sub="Risk signals on successful sign-ins"><HBars items={d.risk_reasons.map(r => ({ ...r, k: reason(r.k) }))} /></Card></div>
  </div>;
}
