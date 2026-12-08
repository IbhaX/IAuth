import { useEffect, useMemo, useState } from 'react';
import './charts.css';

/* Shared SVG charts (no dependencies): used by the account pages and the admin analytics. */
export const PAL = ['#b7b3ff', 'var(--ibx-success,#7ee7d4)', 'var(--ibx-warn,#ffd479)', 'var(--ibx-error,#ff8f9b)', '#8fb4ff', '#d49bff', '#9be58f'];
export const niceMax = m => { const p = Math.pow(10, Math.floor(Math.log10(m))); return [1, 2, 5, 10].map(f => f * p).find(v => v >= m); };
export const shortDay = d => new Date(d + 'T00:00:00Z').toLocaleDateString(undefined, { month: 'short', day: 'numeric', timeZone: 'UTC' });
export const longDay = d => new Date(d + 'T00:00:00Z').toLocaleDateString(undefined, { weekday: 'short', month: 'short', day: 'numeric', timeZone: 'UTC' });
let chartN = 0;

export function useTip() {
  const [t, setT] = useState(null);
  const tip = useMemo(() => ({
    show: (ev, title, lines) => setT({ title, lines, x: ev.clientX ?? ev.touches?.[0]?.clientX ?? 0, y: ev.clientY ?? ev.touches?.[0]?.clientY ?? 0 }),
    hide: () => setT(null),
  }), []);
  const node = <div className="tip" style={t ? { display: 'block', left: Math.max(8, Math.min(innerWidth - 220, t.x + 12)), top: Math.max(8, t.y - 70) } : { display: 'none' }}>{t && <><b>{t.title}</b>{t.lines.map((l, i) => <div key={i}>{l}</div>)}</>}</div>;
  return [tip, node];
}

export function Trend({ rows, lines, bars = false, H = 190, tip }) {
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
        ? rows.map((r, i) => { const yy = y(r[l.k]); return <rect key={j + '-' + i} className="grow" x={x(i) - bw / 2} y={yy} width={bw} height={Math.max(0, y(0) - yy)} rx="3" fill={l.color} opacity=".85" style={{ animationDelay: Math.min(i * 14, 600) + 'ms' }} />; })
        : (() => { const pts = rows.map((r, i) => [x(i), y(r[l.k])]); const d = pts.map((p, i) => (i ? 'L' : 'M') + p[0].toFixed(1) + ' ' + p[1].toFixed(1)).join('');
          return <g key={j}>{l.area && <path d={d + `L${x(n - 1)} ${y(0)}L${x(0)} ${y(0)}Z`} fill={`url(#${id}${j})`} />}<path className="draw" pathLength="1" d={d} fill="none" stroke={l.color} strokeWidth="2" strokeLinejoin="round" strokeLinecap="round" />{n <= 31 && pts.map((p, i) => <circle key={i} cx={p[0]} cy={p[1]} r="2.4" fill={l.color} />)}</g>; })())}
      {rows.map((r, i) => { const show = e => tip.show(e, r.tt || r.t, lines.map(l => l.label + ': ' + r[l.k])); return <rect key={'h' + i} className="hit" x={x(i) - cw / 2} y={pt} width={cw} height={H - pt - pb} onMouseMove={show} onTouchStart={show} onMouseLeave={tip.hide} onTouchEnd={() => setTimeout(tip.hide, 1200)} />; })}
    </svg>
    {(lines.length > 1 || lines[0].legend) && <div className="legend">{lines.map(l => <span key={l.k}><i style={{ background: l.color }} />{l.label}</span>)}</div>}
  </div>;
}

const DONUT = ['#b7b3ff', '#5fd4c4', '#ffd479', '#ff8f9b', '#8fb4ff', '#d49bff', '#9be58f'];
export function Donut({ items, center }) {
  const tot = items.reduce((a, b) => a + b.n, 0), C = 2 * Math.PI * 40; let off = 0;
  return <div className="donutwrap"><svg viewBox="0 0 100 100" className="donut" role="img"><circle cx="50" cy="50" r="40" stroke="color-mix(in srgb,var(--ink) 7%,transparent)" />
    {tot > 0 && items.map((it, i) => { const len = it.n / tot * C, o = off; off += len; return <circle key={i} cx="50" cy="50" r="40" stroke={DONUT[i % DONUT.length]} strokeDasharray={`${Math.max(0, len - 1.5)} ${C}`} strokeDashoffset={-o} transform="rotate(-90 50 50)" />; })}
    <text x="50" y={center[1] ? 52 : 56}>{center[0]}</text>{center[1] && <text x="50" y="63" className="s">{center[1]}</text>}</svg>
    <div className="dl">{tot ? items.map((it, i) => <div key={i}><i style={{ background: DONUT[i % DONUT.length] }} /><em>{it.k}</em><span>{it.n + ' · ' + Math.round(it.n / tot * 100) + '%'}</span></div>) : <span style={{ color: 'var(--mute)' }}>No data yet</span>}</div></div>;
}

export function HBars({ items, fmt = v => v, max }) {
  const m = max || Math.max(1, ...items.map(i => i.n)); const [on, setOn] = useState(false);
  useEffect(() => { const t = setTimeout(() => setOn(true), 150); return () => clearTimeout(t); }, []);
  return <div className="hb">{items.length ? items.map((it, i) => <div className="r" key={i}><label><span>{it.k}</span><span>{fmt(it.n, it)}</span></label><div className="track"><i style={{ width: (on ? Math.round(it.n / m * 100) : 0) + '%', transition: 'width .9s' }} /></div></div>) : <span style={{ color: 'var(--mute)' }}>No data yet</span>}</div>;
}

/* weekday x hour grid. grid[7][24], rows start on Monday. */
export function Heatmap({ grid, tip, unit = 'sign-ins', zone = '' }) {
  const days = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'], mx = Math.max(1, ...grid.flat()), cw = 22, ch = 18, pl = 30, pt = 4;
  return <div className="heat"><svg viewBox={`0 0 ${pl + 24 * cw} ${pt + 7 * ch + 18}`} className="chart" role="img">
    {days.map((d, r) => <text key={d} x={pl - 6} y={pt + r * ch + 13} textAnchor="end">{d}</text>)}
    {[0, 6, 12, 18, 23].map(h => <text key={h} x={pl + h * cw + cw / 2} y={pt + 7 * ch + 13} textAnchor="middle">{String(h).padStart(2, '0')}</text>)}
    {grid.map((row, r) => row.map((n, h) => { const show = e => tip.show(e, days[r] + ' ' + String(h).padStart(2, '0') + ':00' + zone, [n + ' ' + unit]); return <rect key={r + '-' + h} className="hc" x={pl + h * cw + 1} y={pt + r * ch + 1} width={cw - 2} height={ch - 2} rx="3" style={{ fill: 'var(--hud,var(--ibx-success,#7ee7d4))', opacity: n ? 0.14 + 0.86 * n / mx : 0.05, animationDelay: ((r * 24 + h) * 4) + 'ms' }} onMouseMove={show} onTouchStart={show} onMouseLeave={tip.hide} onTouchEnd={() => setTimeout(tip.hide, 1200)} />; }))}
  </svg></div>;
}

export const appName = k => !k ? '' : k === 'ibhax' ? 'IbhaX' : 'i' + (k[1] || '').toUpperCase() + k.slice(2);
