import { useEffect, useState } from 'react';
import { Donut, HBars, PAL, Trend, longDay, shortDay, useTip } from '../charts.jsx';
import { Chips, Skel, api, evName, useAdmin } from './lib.jsx';
import { Insights } from './insights.jsx';

const ACard = ({ title, sub, children }) => <div className="card"><h3>{title}</h3><p className="sub">{sub}</p>{children}</div>;
function Delta({ cur, prev, badUp }) {
  if (!prev) return null; const p = Math.round((cur - prev) / prev * 100); const tone = p === 0 ? 'flat' : ((p > 0) !== !!badUp) ? 'up' : 'down';
  return <span className={'delta ' + tone}>{(p > 0 ? '▲ ' : p < 0 ? '▼ ' : '') + Math.abs(p) + '% vs previous'}</span>;
}
const K = ({ l, v, sub, children }) => <div className="card tile"><small>{l}</small><strong>{v}</strong><span>{sub}{children}</span></div>;

export function Analytics() {
  const { toast } = useAdmin();
  const [days, setDays] = useState(30); const [d, setD] = useState(null); const [tab, setTab] = useState('overview'); const [tip, tipNode] = useTip();
  useEffect(() => { let alive = true; setD(null); api('/api/v1/admin/analytics?days=' + days).then(r => alive && setD(r)).catch(e => toast(e.message, true)); return () => { alive = false; }; }, [days, toast]);
  let body = <Skel n={5} />;
  if (d) {
    const T = d.totals, E = d.engagement, U = d.users, tot = U.total || 1;
    const rows = d.series.map(r => ({ ...r, t: shortDay(r.day), tt: longDay(r.day) }));
    const rate = T.logins + T.failed ? Math.round(T.failed / (T.logins + T.failed) * 100) : 0;
    const hrs = d.hourly_utc.map((n, i) => ({ n, v: n, t: String(i).padStart(2, '0'), tt: String(i).padStart(2, '0') + ':00 UTC' }));
    const lv = { low: 'Low', medium: 'Medium', high: 'High' };
    const adopt = [['Password', U.with_password], ['Google linked', U.google], ['GitHub linked', U.github], ['Authenticator app', U.totp], ['Passkey', U.passkey], ['Any strong factor', U.strong], ['Inactive 30+ days', U.dormant]].map(([k, n]) => ({ k, n }));
    const modes = { password: 'Password', google: 'Google', github: 'GitHub', webauthn: 'Passkey', unknown: 'Unknown' };
    const lvlOrder = ['low', 'medium', 'high'].map(k => ({ k: lv[k], n: (d.levels.find(x => x.k === k) || { n: 0 }).n }));
    body = <>
      <div className="grid g4"><K l="Sign-ins" v={T.logins} sub={'last ' + d.days + ' days'}><Delta cur={T.logins} prev={T.prev_logins} /></K><K l="Failed attempts" v={T.failed} sub={rate + '% of attempts'}><Delta cur={T.failed} prev={T.prev_failed} badUp /></K><K l="New people" v={T.signups} sub="joined in this period"><Delta cur={T.signups} prev={T.prev_signups} /></K><K l="Active people" v={E.mau} sub={E.dau + ' today · ' + E.wau + ' this week'} /></div>
      <div className="stack">
        <ACard title="Sign-ins and failed attempts" sub="Daily totals. Hover or tap a day for the numbers."><Trend tip={tip} rows={rows} lines={[{ k: 'logins', label: 'Sign-ins', color: PAL[1], area: true }, { k: 'failed', label: 'Failed attempts', color: PAL[3] }]} /></ACard>
        <div className="grid g2"><ACard title="New people" sub="Accounts created per day"><Trend tip={tip} rows={rows} bars H={170} lines={[{ k: 'signups', label: 'New people', color: PAL[0] }]} /></ACard><ACard title="Daily active people" sub="Distinct people who signed in each day"><Trend tip={tip} rows={rows} bars H={170} lines={[{ k: 'active', label: 'Active people', color: PAL[4] }]} /></ACard></div>
        <div className="grid g2"><ACard title="How people sign in" sub="Sign-in methods used"><Donut items={d.methods.map(m => ({ k: modes[m.k] || m.k, n: m.n }))} center={[String(T.logins), 'sign-ins']} /></ACard><ACard title="Where sign-ins come from" sub="Top countries"><HBars items={d.countries} /></ACard></div>
        <div className="grid g2"><ACard title="Time of day" sub="Sign-ins by hour (UTC)"><Trend tip={tip} rows={hrs} bars H={170} lines={[{ k: 'v', label: 'Sign-ins', color: PAL[2] }]} /></ACard><ACard title="Risk levels" sub="How risky the sign-ins looked"><Donut items={lvlOrder} center={[String(T.logins), 'sign-ins']} /></ACard></div>
        <div className="grid g2"><ACard title="Browsers" sub="From sign-ins that report a device"><HBars items={d.browsers} /></ACard><ACard title="Operating systems" sub="From sign-ins that report a device"><HBars items={d.systems} /></ACard></div>
        <div className="grid g2"><ACard title="Protection adoption" sub={'Share of all ' + U.total + ' people'}><HBars items={adopt} max={tot} fmt={n => n + ' · ' + Math.round(n / tot * 100) + '%'} /></ACard><ACard title="Connected apps" sub="Accounts linked to each app"><HBars items={d.apps} /></ACard></div>
        <div className="grid g2"><ACard title="Most common events" sub="Everything recorded in this period"><HBars items={d.events.map(e => ({ k: evName(e.k), n: e.n }))} /></ACard>
          <ACard title="Most active people" sub="By sign-ins in this period"><div className="hb">{d.top_users.length ? d.top_users.map((t, i) => <div className="r" key={i}><label><span>{t.name || t.email}</span><span>{t.n + ' sign-ins'}</span></label></div>) : <span style={{ color: 'var(--mute)' }}>No data yet</span>}</div></ACard></div>
      </div></>;
  }
  const csv = () => {
    if (!d) return;
    const lines = ['day,signups,logins,failed,active', ...d.series.map(r => [r.day, r.signups, r.logins, r.failed, r.active].join(','))];
    const url = URL.createObjectURL(new Blob([lines.join('\n')], { type: 'text/csv' })); const a = document.createElement('a');
    a.href = url; a.download = 'iauth-analytics-' + days + 'd.csv'; document.body.appendChild(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(url), 1500);
  };
  return <section className="view on" id="v-analytics"><div className="bar" style={{ justifyContent: 'space-between', gap: 10, flexWrap: 'wrap' }}><Chips list={[['overview', 'Overview'], ['engagement', 'Engagement'], ['security', 'Security']]} cur={tab} on={setTab} /><div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}><Chips list={[['7', '7 days'], ['30', '30 days'], ['90', '90 days']]} cur={String(days)} on={k => setDays(+k)} />{tab === 'overview' && <button className="chip" onClick={csv}>Export CSV</button>}</div></div>
    <div id="anl">{tab === 'overview' ? body : <Insights days={days} tab={tab} tip={tip} />}</div>{tipNode}</section>;
}
