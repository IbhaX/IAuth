import { useCallback, useEffect, useRef, useState } from 'react';
import { appName, Chips, Empty, EvRow, Skel, Tile, ago, api, arr, dayLabel, evCat, evDetail, evName, evTone, full, post, riskLvl, ua, useAdmin } from './lib.jsx';

/* ---------------- Overview ---------------- */
export function Overview() {
  const { S, toast, setPeopleFilter, setWeakBadge } = useAdmin();
  const [d, setD] = useState(null);
  useEffect(() => {
    let alive = true;
    Promise.all([api('/api/v1/admin/health'), api('/api/v1/admin/users?strong=none&page_size=10'), api('/api/v1/admin/security'), api('/api/v1/admin/audit?limit=8')])
      .then(([hh, none, sec, aud]) => { if (alive) { setD({ hh, weak: none.total || 0, sec, aud }); setWeakBadge(none.total || 0); } }).catch(e => toast(e.message, true));
    return () => { alive = false; };
  }, [toast, setWeakBadge]);
  const [cov, setCov] = useState(0);
  const target = d ? (d.hh.users ? Math.round((d.hh.users - d.weak) / d.hh.users * 100) : 100) : 0;
  useEffect(() => { const t = setTimeout(() => setCov(target), 50); return () => clearTimeout(t); }, [target]);
  if (!d) return <section className="view on"><div className="card hero"><h2>Loading…</h2></div></section>;
  const { hh, weak, sec, aud } = d, total = hh.users || 0;
  const hr = new Date().getHours(), g = hr < 12 ? 'Good morning' : hr < 18 ? 'Good afternoon' : 'Good evening';
  const A = [];
  if (weak) A.push(['warn', '!', weak + ' without a strong second factor', 'Ask them to add a passkey or authenticator app', '#people', 'Review', true]);
  if (sec.stats.legacy_hashes) A.push(['warn', '↑', sec.stats.legacy_hashes + ' older password hashes', 'They upgrade automatically at next sign-in', null]);
  if (sec.locked_now) A.push(['bad', '⏸', sec.locked_now + ' locked out right now', 'Too many wrong attempts; they clear on their own', '#monitor', 'Open monitor']);
  if (sec.failed_24h >= 10) A.push(['bad', '⚠', sec.failed_24h + ' failed sign-ins in 24h', 'Higher than usual. Check the monitor for patterns', '#monitor', 'Open monitor']);
  if (hh.disabled_users) A.push(['ok', '✓', hh.disabled_users + ' disabled account' + (hh.disabled_users > 1 ? 's' : ''), 'Blocked from every app', null]);
  if (!A.some(a => a[0] !== 'ok')) A.unshift(['ok', '✓', 'All clear', 'Nothing needs your attention right now', null]);
  return <section className="view on" id="v-overview">
    <div className="card hero"><div className="ring"><svg viewBox="0 0 120 120"><defs><linearGradient id="rg" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stopColor="#7c6cff" /><stop offset="1" stopColor="var(--ibx-success,#7ee7d4)" /></linearGradient></defs><circle className="bg" cx="60" cy="60" r="52" /><circle className="fg" cx="60" cy="60" r="52" style={{ strokeDashoffset: 326.7 * (1 - cov / 100), transition: 'stroke-dashoffset 1.2s cubic-bezier(.2,.8,.2,1)' }} /></svg><div><b>{cov}%</b><span>protected</span></div></div>
      <div><h2>{g + ', ' + ((S.name || S.email || '').split(/[ @]/)[0] || 'admin')}</h2><p>{weak ? weak + ' of ' + total + ' people sign in without a passkey or authenticator app. Reviewing them is the quickest way to raise protection.' : 'Everyone has a strong second factor. Nice work.'}</p></div></div>
    <div className="grid g4" style={{ marginTop: 14 }}>
      <Tile l="People" v={hh.users} s={hh.active_users + ' active · ' + hh.administrators + ' admin'} /><Tile l="Live sessions" v={hh.sessions} s={hh.sessions_24h + ' started today'} /><Tile l="Events today" v={hh.events_24h} s="across all apps" /><Tile l="Failed sign-ins" v={sec.failed_24h} s={sec.locked_now ? sec.locked_now + ' locked right now' : 'in the last 24h'} /></div>
    <div className="grid g2" style={{ marginTop: 14 }}>
      <div><h2 className="sec" style={{ marginTop: 12 }}>Needs attention</h2><div className="todo">{A.map(([t, i, a, b, link, cta, filter], k) => <div key={k} className={'it ' + t}><i>{i}</i><div><b>{a}</b><span>{b}</span></div>{link && <a className="btn sm" href={link} onClick={filter ? () => setPeopleFilter('none') : undefined}>{cta}</a>}</div>)}</div></div>
      <div><h2 className="sec" style={{ marginTop: 12 }}>Latest activity</h2><div className="card"><div className="feed">{aud.events.length ? aud.events.map((e, i) => <EvRow key={i} e={e} />) : <Empty>No activity yet</Empty>}</div><div className="acts" style={{ marginTop: 10 }}><a className="btn sm" href="#activity">See all activity</a></div></div></div></div>
  </section>;
}

/* ---------------- Sessions (list + card) ---------------- */
export function SessionCard({ s, uid, inDrawer, onChanged }) {
  const { ask, toast } = useAdmin();
  const lv = riskLvl(s.risk), ms = arr(s.methods);
  const revoke = async () => {
    if (!await ask('Revoke this session?', 'That device will be signed out.', { ok: 'Revoke', danger: true })) return;
    try { await post('/api/v1/admin/users/' + (s.user_id || uid) + '/sessions/revoke', { session_id: s.id }); toast('Session revoked'); onChanged(); }
    catch (e) { if (e.message !== 'Confirmation cancelled') toast(e.message, true); }
  };
  return <div className="row scard" style={{ alignItems: 'stretch', cursor: 'default' }}>
    <div className="top">{!inDrawer && <div className="av">{(s.name || s.email || '?')[0]}</div>}<div className="t"><b>{inDrawer ? ua(s.user_agent) : (s.name || s.email)}</b><small>{inDrawer ? 'Started ' + full(s.created_at) : ua(s.user_agent) + ' · ' + s.email}</small></div>
      <div className="badges">{s.active ? <span className="b">live</span> : <span className="b off">{s.revoked_at ? 'revoked' : 'expired'}</span>}{lv && lv !== 'low' && <span className={'b ' + (lv === 'high' ? 'bad' : 'warn')}>{lv} risk</span>}</div></div>
    <div className="meta">{s.app && <span>{'via ' + appName(s.app)}</span>}{s.country && <span>{'📍 ' + s.country}</span>}{s.ip && <span>{s.ip}</span>}{ms.length > 0 && <span>{ms.join(' + ')}</span>}<span>{'Active ' + ago(s.last_seen_at || s.created_at)}</span></div>
    {s.active && <div className="acts">{!inDrawer && <button className="btn sm" onClick={() => { location.hash = '#people/' + (s.user_id || uid); }}>View person</button>}<button className="btn sm danger" onClick={revoke}>Revoke</button></div>}
  </div>;
}
export function Sessions() {
  const { toast } = useAdmin();
  const [all, setAll] = useState(false); const [list, setList] = useState(null);
  const load = useCallback(() => { setList(null); api('/api/v1/admin/sessions?limit=150').then(d => setList(d.sessions)).catch(e => toast(e.message, true)); }, [toast]);
  useEffect(() => { load(); }, [load]);
  const shown = (list || []).filter(s => all || s.active);
  return <section className="view on" id="v-sessions"><div className="bar"><Chips list={[['live', 'Live now'], ['all', 'All recent']]} cur={all ? 'all' : 'live'} on={k => setAll(k === 'all')} /></div>
    <div className="list">{list === null ? <Skel /> : shown.length ? shown.map(s => <SessionCard key={s.id} s={s} uid={s.user_id} onChanged={load} />) : <Empty>No live sessions</Empty>}</div></section>;
}

/* ---------------- Activity ---------------- */
export function Activity() {
  const { toast } = useAdmin();
  const [cat, setCat] = useState('all'); const [q, setQ] = useState(''); const [data, setData] = useState(null);
  useEffect(() => { api('/api/v1/admin/audit?limit=200').then(d => setData(d.events)).catch(e => toast(e.message, true)); }, [toast]);
  const ql = q.toLowerCase();
  const L = (data || []).filter(e => (cat === 'all' || evCat(e.event) === cat) && (!ql || (evName(e.event) + ' ' + (e.email || '') + ' ' + (e.name || '') + ' ' + evDetail(e)).toLowerCase().includes(ql)));
  const groups = []; let day = '';
  for (const e of L) { const d = dayLabel(e.created_at); if (d !== day) { day = d; groups.push({ d, items: [] }); } groups[groups.length - 1].items.push(e); }
  return <section className="view on" id="v-activity"><div className="bar"><input className="field" type="search" placeholder="Filter by person, place or event" autoComplete="off" value={q} onChange={e => setQ(e.target.value.trim())} /></div>
    <Chips style={{ marginBottom: 6 }} list={[['all', 'Everything'], ['signin', 'Sign-ins'], ['security', 'Security'], ['admin', 'Admin actions']]} cur={cat} on={setCat} />
    <div>{data === null ? <Skel n={6} /> : !L.length ? <Empty>Nothing matches.</Empty> : groups.map(g => <div key={g.d}><div className="day">{g.d}</div><div className="card feed" style={{ padding: '6px 16px' }}>{g.items.map((e, i) => <EvRow key={i} e={e} />)}</div></div>)}</div></section>;
}

/* ---------------- Monitor ---------------- */
export function Monitor() {
  const { toast } = useAdmin(); const [d, setD] = useState(null); const [w, setW] = useState(false);
  useEffect(() => { Promise.all([api('/api/v1/admin/health'), api('/api/v1/admin/security')]).then(([hh, m]) => { setD({ hh, m }); setTimeout(() => setW(true), 50); }).catch(e => toast(e.message, true)); }, [toast]);
  if (!d) return <section className="view on" id="v-monitor" />;
  const { hh, m } = d, st = m.stats, tot = st.users || 1;
  const B = (l, n) => <div className="bar1" key={l}><label>{l}<span>{n + ' of ' + st.users}</span></label><div className="track"><i style={{ width: (w ? Math.round(n / tot * 100) : 0) + '%', transition: 'width 1s' }} /></div></div>;
  return <section className="view on" id="v-monitor"><div className="grid g4">
    <Tile l="Failed sign-ins" v={m.failed_24h} s="last 24 hours" /><Tile l="Locked out" v={m.locked_now} s="right now" /><Tile l="Live sessions" v={hh.sessions} s={hh.sessions_24h + ' new today'} /><Tile l="Older hashes" v={st.legacy_hashes} s="upgrade at next sign-in" /></div>
    <div className="grid g2" style={{ marginTop: 14 }}><div><h2 className="sec" style={{ marginTop: 12 }}>Protection coverage</h2><div className="card bars">{B('Authenticator app', st.mfa_users)}{B('Passkeys', st.passkey_users)}{B('Modern password storage', st.users - st.legacy_hashes)}</div></div>
      <div><h2 className="sec" style={{ marginTop: 12 }}>Risky and security events</h2><div className="card"><div className="feed">{m.events.length ? m.events.slice(0, 30).map((e, i) => <div className="ev" key={i}><span className={'dot ' + (e.level === 'high' || e.event === 'login_blocked' ? 'bad' : evTone(e.event))} /><div><b>{evName(e.event)}</b>{e.email && <span style={{ color: 'var(--mute)' }}>{' · ' + e.email}</span>}<small>{[e.country, e.ip, e.level && e.level !== 'low' ? e.level + ' risk' : '', (e.reasons || []).join(', ')].filter(Boolean).join(' · ')}</small></div><time title={full(e.at)}>{ago(e.at)}</time></div>) : <Empty>Quiet. Nothing risky recently.</Empty>}</div></div></div></div></section>;
}
