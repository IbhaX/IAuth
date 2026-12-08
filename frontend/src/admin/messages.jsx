import { useCallback, useEffect, useRef, useState } from 'react';
import { Empty, ago, api, full, post, useAdmin } from './lib.jsx';

const AUD = [['all', 'Everyone'], ['admins', 'Admins only'], ['no_strong', 'People without a passkey or authenticator'], ['dormant', 'Inactive for 30+ days'], ['users', 'Specific people…'], ['me', 'Just me (test)']];
const AUDN = Object.fromEntries(AUD);
const LV = { info: 'Info', success: 'Success', warning: 'Warning', critical: 'Critical' };
const LVC = { info: '#7c6cff', success: '#2fbfa5', warning: '#e0a43a', critical: '#e5586b' };
const CHN = { inapp: 'In-app', email: 'Email', both: 'In-app + email' };

function Audience({ aud, picked }) {
  const [box, setBox] = useState('…');
  useEffect(() => {
    let alive = true;
    if (aud === 'users' && !picked.size) { setBox('Choose at least one person.'); return undefined; }
    post('/api/v1/admin/notifications/audience', { audience: aud, user_ids: [...picked.keys()] }).then(r => {
      if (!alive) return;
      setBox(<><b>{r.count + ' ' + (r.count === 1 ? 'person' : 'people')}</b>{r.sample.length ? ' · ' + r.sample.join(', ') + (r.count > r.sample.length ? '…' : '') : ''}
        <div style={{ marginTop: 5, color: 'var(--mute)', fontSize: 12 }}>{r.push_devices + ' device' + (r.push_devices === 1 ? '' : 's') + ' can receive push'}{r.push_devices === 0 && <div style={{ marginTop: 6, color: 'var(--warn,#d97706)', fontSize: 12 }}>Push is not deliverable yet. Users must enable it from Account → Push notifications and allow browser permission.</div>}</div></>);
    }).catch(e => alive && setBox(e.message));
    return () => { alive = false; };
  }, [aud, picked]);
  return <div className="count" id="msg-count">{box}</div>;
}

function Compose({ email, onSent }) {
  const { ask, toast } = useAdmin();
  const [f, setF] = useState({ title: '', body: '', link: '' });
  const [level, setLevel] = useState('info'); const [channel, setChannel] = useState('inapp'); const [aud, setAud] = useState('all'); const [push, setPush] = useState(false);
  const [picked, setPicked] = useState(() => new Map()); const [q, setQ] = useState(''); const [dd, setDd] = useState(null);
  const countRef = useRef('');
  useEffect(() => {
    if (q.trim().length < 2) { setDd(null); return undefined; }
    const t = setTimeout(() => api('/api/v1/admin/users?q=' + encodeURIComponent(q.trim()) + '&page_size=10').then(d => setDd(d.users)).catch(() => {}), 250);
    return () => clearTimeout(t);
  }, [q]);
  const t = f.title.trim() || 'Your title appears here', b = f.body.trim() || 'Your message appears here. Keep it short and clear.', l = f.link.trim();
  const send = async test => {
    const body = { title: f.title.trim(), body: f.body.trim(), level, link: f.link.trim(), channel, push, audience: test ? 'me' : aud, user_ids: [...picked.keys()] };
    if (!body.title || !body.body) return toast('Add a title and a message', true);
    const who = test ? 'just you' : (document.getElementById('msg-count')?.textContent || '').split(' · ')[0];
    if (!await ask(test ? 'Send a test to yourself?' : 'Send this message?', (test ? 'Only you will receive it' : 'It goes to ' + who) + (channel !== 'inapp' ? ' by email' : '') + (channel !== 'email' ? ' and shows in their Security center' : '') + '.', { ok: 'Send' })) return;
    try {
      const r = await api('/api/v1/admin/notifications', { method: 'POST', body: JSON.stringify(body) });
      toast('Sent to ' + r.recipients + (r.recipients === 1 ? ' person' : ' people') + (r.emailing ? ' · emails are on their way' : '') + (r.pushing ? ' · push sent' : ''));
      setF({ title: '', body: '', link: '' }); setPicked(new Map()); onSent();
    } catch (e) { if (e.message !== 'Confirmation cancelled') toast(e.message, true); }
  };
  return <>
    <div className="card" id="msg-compose"><h3>New message</h3><p className="sub">Send a notification to people's Security center, by email, or both.</p>
      <label className="fl">Title<input className="field" maxLength={120} placeholder="e.g. Scheduled maintenance tonight" value={f.title} onChange={e => setF(p => ({ ...p, title: e.target.value }))} /></label>
      <label className="fl"><span className="row2"><span>Message</span><span>{f.body.length + ' / 2000'}</span></span><textarea className="field" maxLength={2000} placeholder="Write your message…" value={f.body} onChange={e => setF(p => ({ ...p, body: e.target.value }))} /></label>
      <div className="fl">Style<div className="lvl">{Object.keys(LV).map(k => <button key={k} type="button" className={level === k ? 'on' : ''} onClick={() => setLevel(k)}><i style={{ background: LVC[k] }} />{LV[k]}</button>)}</div></div>
      <label className="fl">Link<input className="field" placeholder="https://ibhax.com/… (optional)" inputMode="url" value={f.link} onChange={e => setF(p => ({ ...p, link: e.target.value }))} /></label>
      <div className="fl">Send to<select className="field" value={aud} onChange={e => setAud(e.target.value)}>{AUD.map(([k, lb]) => <option key={k} value={k}>{lb}</option>)}</select>
        <div className="pick" hidden={aud !== 'users'}><input className="field" placeholder="Search people to add…" autoComplete="off" value={q} onChange={e => setQ(e.target.value)} />
          <div className="dd" hidden={!dd}>{dd && (dd.length ? dd.map(u => <button key={u.id} type="button" onClick={() => { setPicked(p => new Map(p).set(u.id, u.name || u.email)); setQ(''); setDd(null); }}>{u.name || u.email}<small>{u.email}</small></button>) : <div className="empty">No matches</div>)}</div>
          <div className="pchips">{[...picked].map(([id, n]) => <span key={id} className="b acc" title="Remove" onClick={() => setPicked(p => { const m = new Map(p); m.delete(id); return m; })}>{n + ' ✕'}</span>)}</div></div></div>
      <Audience aud={aud} picked={picked} />
      <div className="fl">Delivery<div className="seg">{Object.keys(CHN).map(k => <button key={k} type="button" className={channel === k ? 'on' : ''} disabled={k !== 'inapp' && !email.ready} onClick={() => setChannel(k)}>{CHN[k]}</button>)}</div>
        {email.ready ? <span>{'Email sends from ' + email.from + ' · ' + email.used_24h + ' of ' + email.cap + ' daily emails used'}</span> : <span>Email isn't set up on the server yet, so only in-app messages can be sent.</span>}</div>
      <div className="fl">Push notification<div className="seg"><button type="button" className={push ? 'on' : ''} onClick={() => setPush(v => !v)}>{push ? '✓ Also send as push' : 'Also send as push'}</button></div></div>
      <div className="acts"><button className="btn" type="button" onClick={() => send(true)}>Send test to me</button><button className="btn primary" type="button" onClick={() => send(false)}>Send message</button></div></div>
    <div style={{ display: 'grid', gap: 14 }}><div className="card"><h3>Preview</h3><p className="sub">What people will see</p><div>
      <div className="pv"><div className="bar0" style={{ background: LVC[level] }} /><div className="in"><h4>{t}</h4><p>{b}</p>{l && <span className="btn sm lk">Open</span>}</div></div>
      {channel !== 'inapp' && <p className="sub" style={{ margin: '12px 0 0' }}>{'Email subject: ' + t}</p>}{push && <p className="sub" style={{ margin: '8px 0 0' }}>Also appears as a push notification on subscribed devices.</p>}</div></div></div>
  </>;
}

function HistItem({ n, onChanged }) {
  const { ask, toast } = useAdmin();
  const rd = n.channel !== 'email' && n.recipients ? Math.round(n.read_count / n.recipients * 100) : null;
  const withdraw = async () => {
    if (!await ask('Withdraw this message?', "It disappears from everyone's Security center. Emails already sent can't be recalled.", { ok: 'Withdraw', danger: true })) return;
    try { await api('/api/v1/admin/notifications/' + n.id, { method: 'DELETE' }); toast('Withdrawn'); onChanged(); } catch (e) { if (e.message !== 'Confirmation cancelled') toast(e.message, true); }
  };
  return <div className="hi"><div className="tp"><span className="b" style={{ borderColor: LVC[n.level] + '88', color: LVC[n.level], background: LVC[n.level] + '14' }}>{LV[n.level]}</span><b>{n.title}</b><time className="when" title={full(n.created_at)}>{ago(n.created_at)}</time></div><p>{n.body}</p>
    <div className="badges" style={{ justifyContent: 'flex-start' }}><span className="b off">{AUDN[n.audience] || n.audience}</span><span className="b off">{CHN[n.channel]}</span><span className="b off">{n.recipients + ' recipient' + (n.recipients === 1 ? '' : 's')}</span>
      {rd != null && <span className="b">{n.read_count + ' read · ' + rd + '%'}</span>}{n.push && <span className={'b' + (n.push_failed ? ' warn' : '')}>{n.push_sent + ' pushed' + (n.push_failed ? ' · ' + n.push_failed + ' failed' : '')}</span>}
      {n.email_state === 'sending' ? <span className="b warn">sending…</span> : n.email_state === 'done' ? <span className={'b' + (n.emails_failed ? ' warn' : '')}>{n.emails_sent + ' emailed' + (n.emails_failed ? ' · ' + n.emails_failed + ' failed' : '')}</span> : null}</div>
    <div className="acts"><button className="btn sm danger" onClick={withdraw}>Withdraw</button></div></div>;
}

export function Messages() {
  const { toast } = useAdmin(); const [d, setD] = useState(null);
  const load = useCallback(() => api('/api/v1/admin/notifications').then(setD).catch(e => toast(e.message, true)), [toast]);
  useEffect(() => { load(); }, [load]);
  return <section className="view on" id="v-messages"><div className="mgrid">{d ? <Compose email={d.email} onSent={load} /> : <div className="card" />}</div>
    <h2 className="sec">Sent messages</h2><div className="hist">{d && (d.items.length ? d.items.map(n => <HistItem key={n.id} n={n} onChanged={load} />) : <Empty card>Nothing sent yet. Your messages will show up here with delivery and read stats.</Empty>)}</div></section>;
}
