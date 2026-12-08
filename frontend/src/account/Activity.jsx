import { useEffect, useMemo, useState } from 'react';
import { api, flag } from '../account-api.js';
import { appName, Donut, HBars, Heatmap, Trend, longDay, shortDay, useTip } from '../charts.jsx';
import { Delta, Kpi, Panel, Sk, evInfo, rel } from './ui.jsx';

const MODES = { password: 'Password', google: 'Google', github: 'GitHub', webauthn: 'Passkey', unknown: 'Unknown' };
const FILTERS = [['all', 'All'], ['signin', 'Sign-ins'], ['changes', 'Changes'], ['flagged', 'Flagged']];
const isSignin = e => e.event === 'login' || e.event === 'logout' || e.event === 'login_failed' || e.event === 'login_blocked' || e.event === 'mfa_failed';

export default function Activity() {
  const [days, setDays] = useState(30); const [an, setAn] = useState(null);
  const [events, setEvents] = useState(null); const [limit, setLimit] = useState(30); const [flt, setFlt] = useState('all');
  const [tip, tipNode] = useTip();
  useEffect(() => { let on = true; setAn(null); api('/api/v1/me/analytics?days=' + days).then(d => on && setAn(d)).catch(() => on && setAn(false)); return () => { on = false; }; }, [days]);
  useEffect(() => { api('/api/v1/security/activity?limit=' + limit).then(d => setEvents(d.events)).catch(() => setEvents([])); }, [limit]);

  const grid = useMemo(() => { // local-time weekday x hour
    const g = Array.from({ length: 7 }, () => Array(24).fill(0));
    (an?.login_times || []).forEach(t => { const d = new Date(t); g[(d.getDay() + 6) % 7][d.getHours()]++; });
    return g;
  }, [an]);
  const shown = (events || []).filter(e => flt === 'all' || (flt === 'signin' && isSignin(e)) || (flt === 'changes' && !isSignin(e)) || (flt === 'flagged' && (e.event === 'login_blocked' || (e.event === 'login' && e.level && e.level !== 'low'))));

  let top = <Sk n={3} />;
  if (an === false) top = <p className="empty">Couldn't load analytics.</p>;
  else if (an) {
    const T = an.totals, rows = an.series.map(r => ({ ...r, t: shortDay(r.day), tt: longDay(r.day) }));
    const lv = { low: 'Low', medium: 'Medium', high: 'High' };
    const levels = ['low', 'medium', 'high'].map(k => ({ k: lv[k], n: (an.levels.find(x => x.k === k) || { n: 0 }).n }));
    top = <>
      <div className="g4">
        <Kpi l="Sign-ins" v={T.logins} sub={'last ' + an.days + ' days'} delta={<Delta cur={T.logins} prev={T.prev_logins} />} />
        <Kpi l="Failed attempts" v={T.failed} sub="wrong codes or passwords" delta={<Delta cur={T.failed} prev={T.prev_failed} badUp />} />
        <Kpi l="Day streak" v={an.streak.current} sub={'best ' + an.streak.longest + ' · ' + an.streak.active_days + ' active days'} />
        <Kpi l="Flagged sign-ins" v={T.flagged} sub={T.flagged ? 'looked unusual' : 'all looked normal'} />
      </div>
      <Panel title="Sign-ins over time" sub="Hover or tap a day for the numbers."><Trend tip={tip} rows={rows} lines={[{ k: 'logins', label: 'Sign-ins', color: 'var(--hud)', area: true }, { k: 'failed', label: 'Failed', color: 'var(--bad)' }, { k: 'changes', label: 'Security changes', color: 'var(--hud2)' }]} /></Panel>
      <div className="g2">
        <Panel title="How you sign in" sub="Methods used"><Donut items={an.methods.map(m => ({ k: MODES[m.k] || m.k, n: m.n }))} center={[String(T.logins), 'sign-ins']} /></Panel>
        <Panel title="How risky they looked" sub="Checked on every sign-in"><Donut items={levels} center={[String(T.logins), 'sign-ins']} /></Panel>
      </div>
      <Panel title="When you sign in" sub="By weekday and hour, in your local time"><Heatmap grid={grid} tip={tip} zone="" /></Panel>
      <div className="g3">
        <Panel title="Places" sub="Where sign-ins came from"><HBars items={an.countries.map(c => ({ ...c, k: flag(c.k) + c.k }))} /></Panel>
        {an.apps && an.apps.length > 0 && <Panel title="Apps you signed in to" sub="Which IbhaX app started each sign-in"><HBars items={an.apps.map(a => ({ ...a, k: appName(a.k) }))} /></Panel>}
        <Panel title="Browsers" sub="Reported by your devices"><HBars items={an.browsers} /></Panel>
        <Panel title="Systems" sub="Reported by your devices"><HBars items={an.systems} /></Panel>
      </div>
      <p className="empty" style={{ textAlign: 'center' }}>{T.lifetime_logins} sign-ins in total{T.first_login ? ' since ' + new Date(T.first_login).toLocaleDateString(undefined, { month: 'short', year: 'numeric' }) : ''} · {T.devices} recognised device{T.devices === 1 ? '' : 's'}</p>
    </>;
  }
  return <>
    <div className="ev-tabs"><div><div className="lbl">Personal analytics</div></div><div className="chips">{[7, 30, 90].map(d => <button key={d} className={'chip' + (d === days ? ' on' : '')} onClick={() => setDays(d)}>{d} days</button>)}</div></div>
    {top}
    <Panel title="Security timeline" sub="Sign-ins, changes to your protection, and anything that looked risky." right={<div className="chips">{FILTERS.map(([k, l]) => <button key={k} className={'chip' + (k === flt ? ' on' : '')} onClick={() => setFlt(k)}>{l}</button>)}</div>}>
      {!events ? <Sk n={3} /> : !shown.length ? <p className="empty">Nothing matches this filter.</p> : <ul className="tl">{shown.map((e, i) => { const [t, k] = evInfo(e.event); const lvl = e.event === 'login' && e.level && e.level !== 'low' ? 'warn' : k;
        return <li key={i} className={lvl}><b>{t + (e.method && e.event === 'login' ? ' · ' + e.method : '')}</b><small>{[flag(e.country) + (e.country && e.country !== 'XX' ? e.country : ''), e.app && e.event === 'login' ? 'via ' + appName(e.app) : '', e.device, rel(e.at)].filter(Boolean).join(' · ')}</small>{e.reasons && e.reasons.length > 0 && e.level !== 'low' && <small style={{ color: 'var(--warn)' }}>Flagged: {e.reasons.join(', ')}</small>}</li>; })}</ul>}
      {events && events.length >= limit && limit < 100 && <div className="actions"><button className="btn" onClick={() => setLimit(100)}>Load more</button></div>}
    </Panel>
    {tipNode}
  </>;
}
