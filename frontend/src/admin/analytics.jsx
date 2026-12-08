import { useEffect, useState } from 'react';
import { Chips, Empty, Skel, api, evName, useAdmin } from './lib.jsx';

const PAL = ['#b7b3ff', 'var(--ibx-success,#7ee7d4)', 'var(--ibx-warn,#ffd479)', 'var(--ibx-error,#ff8f9b)', '#8fb4ff', '#d49bff', '#9be58f'];
const niceMax = m => { const p = Math.pow(10, Math.floor(Math.log10(m))); return [1, 2, 5, 10].map(f => f * p).find(v => v >= m); };
const shortDay = d => new Date(d + 'T00:00:00Z').toLocaleDateString(undefined, { month: 'short', day: 'numeric', timeZone: 'UTC' });
let chartN = 0;

function Trend({ rows, lines, bars = false, H = 190, tip }) {
  const [id] = useState(() => 'g' + (++chartN));
  const W = 640, pl = 32, pr = 8, pt = 10, pb = 22, n = rows.length;
  const mx = niceMax(Math.max(1, ...rows.flatMap(r => lines.map(l => r[l.k]))));
  const x = i => pl + (n < 2 ? (W - pl - pr) / 2 : (W - pl - pr) * i / (n - 1)), y = v => pt + (H - pt - pb) * (1 - v / mx);
  const step = Math.max(1, Math.ceil(n / 6)), bw = Math.max(2, Math.min(22, (W - pl - pr) / n * 0.62)), cw = (W - pl - pr) / Math.max(1, n);
  return <div>
    <svg viewBox={`0 0 ${W} ${H}`} className="chart" role="img">
      <defs>{lines.map((l, j) => <linearGradient key={j} id={id + j} x1="0" y1="0" x2="0" y2="1"><stop offset="0" stopColor={l.color} stopOpacity=".35" /><stop offset="1" stopColor={l.color} stopOpacity="0" /></linearGradient>)}</defs>
      {[0, .5, 1].map(f => { const v = mx * f, yy = y(v); return <g key={f}><line x1={pl} x2={W - pr} y1={yy} y2={yy} stroke="color-mix(in srgb,var(--ink) 8%,transparent)" /><text x={pl - 6} y={yy + 3} textAnchor="end">{Number.isInteger(v) ? v : v.toFixed(1)}</text></g>; })}
      {rows.map((r, i) => { if (!(i % step === 0 || i === n - 1)) return null; if (i === n - 1 && (n - 1) % step !== 0 && (n - 1 - Math.floor((n - 1) / step) * step) < step / 2) return null; return <text key={i} x={x(i)} y={H - 6} textAnchor="middle">{r.t}</text>; })}
      {lines.map((l, j) => bars
        ? rows.map((r, i) => { const yy = y(r[l.k]); return <rect key={j + '-' + i} x={x(i) - bw / 2} y={yy} width={bw} height={Math.max(0, y(0) - yy)} rx="3" fill={l.color} opacity=".85" />; })
        : (() => { const pts = rows.map((r, i) => [x(i), y(r[l.k])]); const d = pts.map((p, i) => (i ? 'L' : 'M') + p[0].toFixed(1) + ' ' + p[1].toFixed(1)).join('');
          return <g key={j}>{l.area && <path d={d + `L${x(n - 1)} ${y(0)}L${x(0)} ${y(0)}Z`} fill={`url(#${id}${j})`} />}<path d={d} fill="none" stroke={l.color} strokeWidth="2" strokeLinejoin="round" strokeLinecap="round" />{n <= 31 && pts.map((p, i) => <circle key={i} cx={p[0]} cy={p[1]} r="2.4" fill={l.color} />)}</g>; })())}
      {rows.map((r, i) => { const show = e => tip.show(e, r.tt || r.t, lines.map(l => l.label + ': ' + r[l.k])); return <rect key={'h' + i} className="hit" x={x(i) - cw / 2} y={pt} width={cw} height={H - pt - pb} onMouseMove={show} onTouchStart={show} onMouseLeave={tip.hide} onTouchEnd={() => setTimeout(tip.hide, 1200)} />; })}
    </svg>
    {(lines.length > 1 || lines[0].legend) && <div className="legend">{lines.map(l => <span key={l.k}><i style={{ background: l.color }} />{l.label}</span>)}</div>}
  </div>;
}
function Donut({ items, center }) {
  const tot = items.reduce((a, b) => a + b.n, 0), C = 2 * Math.PI * 40; let off = 0;
  return <div className="donutwrap"><svg viewBox="0 0 100 100" className="donut" role="img"><circle cx="50" cy="50" r="40" stroke="color-mix(in srgb,var(--ink) 7%,transparent)" />
    {tot > 0 && items.map((it, i) => { const len = it.n / tot * C, o = off; off += len; return <circle key={i} cx="50" cy="50" r="40" stroke={PAL[i % PAL.length]} strokeDasharray={`${Math.max(0, len - 1.5)} ${C}`} strokeDashoffset={-o} transform="rotate(-90 50 50)" />; })}
    <text x="50" y={center[1] ? 52 : 56}>{center[0]}</text>{center[1] && <text x="50" y="63" className="s">{center[1]}</text>}</svg>
    <div className="dl">{tot ? items.map((it, i) => <div key={i}><i style={{ background: PAL[i % PAL.length] }} /><em>{it.k}</em><span>{it.n + ' · ' + Math.round(it.n / tot * 100) + '%'}</span></div>) : <span style={{ color: 'var(--mute)' }}>No data yet</span>}</div></div>;
}
function HBars({ items, fmt = v => v, max }) {
  const m = max || Math.max(1, ...items.map(i => i.n)); const [on, setOn] = useState(false);
  useEffect(() => { const t = setTimeout(() => setOn(true), 150); return () => clearTimeout(t); }, []);
  return <div className="hb">{items.length ? items.map((it, i) => <div className="r" key={i}><label><span>{it.k}</span><span>{fmt(it.n, it)}</span></label><div className="track"><i style={{ width: (on ? Math.round(it.n / m * 100) : 0) + '%', transition: 'width .9s' }} /></div></div>) : <span style={{ color: 'var(--mute)' }}>No data yet</span>}</div>;
}
const ACard = ({ title, sub, children }) => <div className="card"><h3>{title}</h3><p className="sub">{sub}</p>{children}</div>;
function Delta({ cur, prev, badUp }) {
  if (!prev) return null; const p = Math.round((cur - prev) / prev * 100); const tone = p === 0 ? 'flat' : ((p > 0) !== !!badUp) ? 'up' : 'down';
  return <span className={'delta ' + tone}>{(p > 0 ? '▲ ' : p < 0 ? '▼ ' : '') + Math.abs(p) + '% vs previous'}</span>;
}
const K = ({ l, v, sub, children }) => <div className="card tile"><small>{l}</small><strong>{v}</strong><span>{sub}{children}</span></div>;

export function Analytics() {
  const { toast } = useAdmin();
  const [days, setDays] = useState(30); const [d, setD] = useState(null); const [tipState, setTipState] = useState(null);
  useEffect(() => { let alive = true; setD(null); api('/api/v1/admin/analytics?days=' + days).then(r => alive && setD(r)).catch(e => toast(e.message, true)); return () => { alive = false; }; }, [days, toast]);
  const tip = { show: (ev, title, lines) => setTipState({ title, lines, x: ev.clientX ?? ev.touches?.[0]?.clientX ?? 0, y: ev.clientY ?? ev.touches?.[0]?.clientY ?? 0 }), hide: () => setTipState(null) };
  let body = <Skel n={5} />;
  if (d) {
    const T = d.totals, E = d.engagement, U = d.users, tot = U.total || 1;
    const rows = d.series.map(r => ({ ...r, t: shortDay(r.day), tt: new Date(r.day + 'T00:00:00Z').toLocaleDateString(undefined, { weekday: 'short', month: 'short', day: 'numeric', timeZone: 'UTC' }) }));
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
  return <section className="view on" id="v-analytics"><div className="bar"><Chips list={[['7', '7 days'], ['30', '30 days'], ['90', '90 days']]} cur={String(days)} on={k => setDays(+k)} /></div><div id="anl">{body}</div>
    <div className="tip" style={tipState ? { display: 'block', left: Math.max(8, Math.min(innerWidth - 220, tipState.x + 12)), top: Math.max(8, tipState.y - 70) } : { display: 'none' }}>{tipState && <><b>{tipState.title}</b>{tipState.lines.map((l, i) => <div key={i}>{l}</div>)}</>}</div></section>;
}
