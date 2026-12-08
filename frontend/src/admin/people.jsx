import { useCallback, useEffect, useRef, useState } from 'react';
import { Chips, Empty, EvRow, Skel, ago, api, full, post, useAdmin } from './lib.jsx';
import { SessionCard } from './views1.jsx';

const FILTERS = [['all', 'Everyone'], ['admin', 'Admins'], ['none', 'No strong factor'], ['disabled', 'Disabled']];
const csvCell = v => { v = String(v ?? ''); if (/^[=+\-@\t\r]/.test(v)) v = "'" + v; return /[",\n]/.test(v) ? '"' + v.replace(/"/g, '""') + '"' : v; };
const pq = P => { const p = new URLSearchParams({ q: P.q, page: P.page, page_size: 25 }); if (P.f === 'admin') p.set('role', 'admin'); if (P.f === 'disabled') p.set('status', 'disabled'); if (P.f === 'none') p.set('strong', 'none'); return p; };

export function People() {
  const { toast, peopleFilter, setPeopleFilter } = useAdmin();
  const [q, setQ] = useState(''); const [page, setPage] = useState(1); const [d, setD] = useState(null);
  const f = peopleFilter;
  useEffect(() => {
    let alive = true; setD(null);
    const t = setTimeout(() => api('/api/v1/admin/users?' + pq({ q, page, f })).then(r => alive && setD(r)).catch(e => toast(e.message, true)), q ? 260 : 0);
    return () => { alive = false; clearTimeout(t); };
  }, [q, page, f, toast]);
  const exportCsv = async () => {
    try {
      const all = []; let p = 1, n = 1;
      do { const qq = pq({ q, page: p, f }); qq.set('page_size', 100); const r = await api('/api/v1/admin/users?' + qq); all.push(...r.users); n = r.pages; p++; } while (p <= n && p <= 100);
      const rows = [['email', 'name', 'role', 'status', 'two_step', 'passkeys', 'active_sessions', 'last_sign_in', 'created'], ...all.map(u => [u.email, u.name, u.role, u.status, u.totp_enabled ? 'yes' : 'no', u.passkey_count, u.active_sessions, u.last_login_at || '', u.created_at])];
      const a = document.createElement('a'); a.href = URL.createObjectURL(new Blob([rows.map(r => r.map(csvCell).join(',')).join('\n')], { type: 'text/csv' })); a.download = 'iauth-people.csv'; document.body.append(a); a.click(); a.remove(); toast('Exported ' + all.length + ' people');
    } catch (e) { toast(e.message, true); }
  };
  return <section className="view on" id="v-people">
    <div className="bar"><input className="field" type="search" placeholder="Search name, email or ID" autoComplete="off" defaultValue="" onChange={e => { setQ(e.target.value.trim()); setPage(1); }} /><button className="btn" onClick={exportCsv}>Export CSV</button></div>
    <Chips style={{ marginBottom: 14 }} list={FILTERS} cur={f} on={k => { setPeopleFilter(k); setPage(1); }} />
    <div className="list">{d === null ? <Skel /> : d.users.length ? d.users.map(u => <button key={u.id} className="row" onClick={() => { location.hash = '#people/' + u.id; }}>
      <div className="av">{(u.name || u.email || '?')[0]}</div><div className="t"><b>{u.name || u.email}</b><small>{u.email}</small></div>
      <div className="badges">{u.role === 'admin' && <span className="b acc">admin</span>}{u.status !== 'active' && <span className="b bad">disabled</span>}{u.passkey_count > 0 && <span className="b">passkey</span>}{u.totp_enabled && <span className="b hide-s">2-step</span>}{!u.passkey_count && !u.totp_enabled && <span className="b warn">password only</span>}</div><div className="when">{ago(u.last_login_at)}</div></button>) : <Empty>No one matches that.</Empty>}</div>
    {d && <div className="pager"><span>{d.total + ' ' + (d.total === 1 ? 'person' : 'people')}</span><div className="acts"><button className="btn sm" disabled={d.page <= 1} onClick={() => setPage(p => p - 1)}>Previous</button><span style={{ alignSelf: 'center' }}>{d.page + ' / ' + d.pages}</span><button className="btn sm" disabled={d.page >= d.pages} onClick={() => setPage(p => p + 1)}>Next</button></div></div>}
  </section>;
}

const posture = u => { const s = (u.passkeys ? 40 : 0) + (u.totp ? 35 : 0) + (u.modern ? 15 : 0) + ((u.totp && u.recovery > 0) || (u.passkeys && !u.totp) ? 10 : 0); return [s, s >= 90 ? 'Fortress' : s >= 65 ? 'Strong' : s >= 40 ? 'Fair' : 'Basic']; };
const Kv = ({ k, children }) => <div className="kv"><span>{k}</span><b>{children}</b></div>;

/* Slide-over with a person's profile, sessions and activity. */
export function Drawer({ id }) {
  const { ask, toast, onPeopleChanged } = useAdmin();
  const [D, setD] = useState(null); const [tab, setTab] = useState('profile');
  const [form, setForm] = useState({ name: '', role: 'user', status: 'active' });
  const load = useCallback(async () => { const d = await api('/api/v1/admin/users/' + encodeURIComponent(id)); setD(d); setForm({ name: d.user.name || '', role: d.user.role, status: d.user.status }); return d; }, [id]);
  useEffect(() => { setD(null); setTab('profile'); if (!id) return; load().catch(e => { toast(e.message, true); location.hash = '#people'; }); }, [id, load, toast]);
  const act = async (fn, msg) => { try { await fn(); if (msg) toast(msg); await load(); onPeopleChanged(); } catch (e) { if (e.message !== 'Confirmation cancelled') toast(e.message, true); } };
  if (!id) return null;
  if (!D) return <div className="db"><Skel n={3} /></div>;
  const u = D.user, pk = D.passkeys.length, [sc, lb] = posture({ passkeys: pk, totp: u.totp_enabled, modern: u.password_modern, recovery: +u.recovery_remaining });
  const live = D.sessions.filter(s => s.active);
  const save = async () => {
    const ch = {}; if (form.name !== (u.name || '')) ch.name = form.name; if (form.role !== u.role) ch.role = form.role; if (form.status !== u.status) ch.status = form.status;
    if (!Object.keys(ch).length) return toast('Nothing to change');
    if (await ask('Apply changes?', Object.entries(ch).map(([k, v]) => k + ' → ' + v).join(', ') + (ch.status === 'disabled' ? '. They will be signed out and blocked in every app.' : ''), { ok: 'Apply', danger: ch.status === 'disabled' }))
      act(() => api('/api/v1/admin/users/' + id, { method: 'PATCH', body: JSON.stringify(ch) }), 'Saved');
  };
  return <>
    <div className="dh"><div className="av lg">{(u.name || u.email)[0]}</div><div className="t"><b>{u.name || u.email}</b><small>{u.email}</small><div className="badges" style={{ justifyContent: 'flex-start', marginTop: 6 }}>{u.role === 'admin' ? <span className="b acc">admin</span> : <span className="b off">member</span>}{u.status === 'active' ? <span className="b">active</span> : <span className="b bad">disabled</span>}</div></div><button className="btn sm" aria-label="Close" onClick={() => { location.hash = '#people'; }}>Close</button></div>
    <div className="dtabs">{[['profile', 'Profile'], ['sessions', 'Sessions (' + live.length + ')'], ['activity', 'Activity']].map(([k, l]) => <button key={k} className={'chip' + (k === tab ? ' on' : '')} onClick={() => setTab(k)}>{l}</button>)}</div>
    <div className="db">
      {tab === 'profile' && <>
        <div className="blk"><h4>{'Protection · ' + lb + ' (' + sc + ')'}</h4><div className="track"><i style={{ width: sc + '%' }} /></div>
          <div style={{ marginTop: 10 }}><Kv k="Passkeys">{pk ? pk + ' registered' : 'None'}</Kv><Kv k="Two-step">{u.totp_enabled ? 'On · ' + u.recovery_remaining + ' recovery codes left' : 'Off'}</Kv><Kv k="Password">{u.has_password ? (u.password_modern ? 'Strong storage' : 'Upgrades at next sign-in') : 'Not set'}</Kv><Kv k="Linked sign-ins">{D.oauth_accounts.length ? D.oauth_accounts.map(o => o.provider).join(', ') : 'None'}</Kv><Kv k="Known devices">{String(u.known_devices)}</Kv></div></div>
        {pk > 0 && <div className="blk"><h4>Passkeys</h4>{D.passkeys.map(p => <div className="kv" key={p.credential_id}><span>{(p.label || 'Passkey') + ' · added ' + ago(p.created_at)}</span><button className="btn sm danger" onClick={async () => { if (await ask('Remove this passkey?', 'They will no longer be able to sign in with it.', { ok: 'Remove', danger: true })) act(() => api('/api/v1/admin/users/' + id + '/passkeys/' + encodeURIComponent(p.credential_id), { method: 'DELETE' }), 'Passkey removed'); }}>Remove</button></div>)}</div>}
        {D.apps.length > 0 && <div className="blk"><h4>Apps</h4><div className="badges" style={{ justifyContent: 'flex-start' }}>{D.apps.map(a => <span key={a.app_key} className={'b' + (a.central_disabled || a.local_status !== 'active' ? ' bad' : '')}>{a.app_key}</span>)}</div></div>}
        <div className="blk"><h4>Account</h4><div className="form">
          <label>Name<input className="field" value={form.name} maxLength={120} onChange={e => setForm(p => ({ ...p, name: e.target.value }))} /></label>
          <label>Role<select className="field" value={form.role} onChange={e => setForm(p => ({ ...p, role: e.target.value }))}><option value="user">Member</option><option value="admin">Administrator</option></select></label>
          <label>Status<select className="field" value={form.status} onChange={e => setForm(p => ({ ...p, status: e.target.value }))}><option value="active">Active</option><option value="disabled">Disabled</option></select></label>
          <button className="btn primary" onClick={save}>Save changes</button></div></div>
        <div className="blk"><h4>Quick actions</h4><div className="acts">
          <button className="btn danger" disabled={!live.length} onClick={async () => { if (await ask('Sign out everywhere?', 'This ends ' + live.length + ' active session' + (live.length > 1 ? 's' : '') + ' across every app.', { ok: 'Sign out', danger: true })) act(async () => { const r = await post('/api/v1/admin/users/' + id + '/sessions/revoke', {}); toast(r.revoked_count + ' signed out'); }); }}>Sign out everywhere</button>
          {u.totp_enabled && <button className="btn danger" onClick={async () => { if (await ask('Reset two-step?', 'Removes their authenticator app and recovery codes, and signs them out. Use this if they lost their device.', { ok: 'Reset', danger: true })) act(() => post('/api/v1/admin/users/' + id + '/mfa-reset'), 'Two-step reset'); }}>Reset two-step</button>}</div></div>
        <div className="blk"><h4>Dates</h4><Kv k="Joined">{full(u.created_at)}</Kv><Kv k="Last sign-in">{full(u.last_login_at)}</Kv><Kv k="Password changed">{full(u.password_changed_at)}</Kv><Kv k="ID"><span style={{ font: '12px ui-monospace,monospace' }}>{id}</span></Kv></div></>}
      {tab === 'sessions' && (D.sessions.length ? D.sessions.map(s => <SessionCard key={s.id} s={s} uid={id} inDrawer onChanged={() => load()} />) : <Empty>No sessions</Empty>)}
      {tab === 'activity' && <div className="feed">{D.audit_events.length ? D.audit_events.map((e, i) => <EvRow key={i} e={e} />) : <Empty>No activity</Empty>}</div>}
    </div></>;
}
