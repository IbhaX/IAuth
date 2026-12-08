import { useCallback, useEffect, useState } from 'react';
import { api } from '../account-api.js';
import { Panel, Sk, rel, useAcct } from './ui.jsx';

const LV = { info: '#7c6cff', success: '#2fbfa5', warning: '#e0a43a', critical: '#e5586b' };
const dec = s => { s = s.replace(/-/g, '+').replace(/_/g, '/'); return Uint8Array.from(atob(s + '='.repeat((4 - s.length % 4) % 4)), c => c.charCodeAt(0)); };

function Inbox() {
  const { setUnread } = useAcct();
  const [d, setD] = useState(null); const [only, setOnly] = useState(false);
  useEffect(() => { api('/api/v1/notifications?limit=100', { quiet: true }).then(x => { setD(x); setUnread(x.unread || 0); }).catch(() => setD({ items: [], unread: 0 })); }, [setUnread]);
  if (!d) return <Sk n={3} />;
  const read = async m => {
    if (m.read) return;
    setD(p => ({ items: p.items.map(x => x.id === m.id ? { ...x, read: true } : x), unread: Math.max(0, p.unread - 1) })); setUnread(u => Math.max(0, u - 1));
    try { await api('/api/v1/notifications/' + m.id + '/read', { method: 'POST', quiet: true }); } catch { /* ignore */ }
  };
  const all = async () => { try { await api('/api/v1/notifications/read-all', { method: 'POST', quiet: true }); setD(p => ({ items: p.items.map(x => ({ ...x, read: true })), unread: 0 })); setUnread(0); } catch { /* ignore */ } };
  const unread = d.items.filter(x => !x.read).length, list = only ? d.items.filter(x => !x.read) : d.items;
  return <Panel className="inbox" title="Inbox" badge={unread > 0 ? <span className="badge on">{unread} new</span> : null} right={<div className="chips"><button className={'chip' + (only ? ' on' : '')} onClick={() => setOnly(!only)}>Unread only</button>{unread > 0 && <button className="chip" onClick={all}>Mark all read</button>}</div>}>
    {!list.length ? <p className="empty">{only ? "You're all caught up." : 'No messages yet.'}</p> : <ul>{list.map(m => <li key={m.id} className={m.read ? '' : 'un'} onClick={() => read(m)}><span className="lv" style={{ background: LV[m.level] || LV.info }} />
      <div className="tx"><b>{m.title}</b><p>{m.body}</p>{m.link && /^https:\/\//.test(m.link) && <a className="go" href={m.link} rel="noopener">Open</a>}<small>{rel(m.created_at)}</small></div>{!m.read && <span className="dotu" />}</li>)}</ul>}
  </Panel>;
}

function Push() {
  const { toast } = useAcct();
  const sup = 'serviceWorker' in navigator && 'PushManager' in window && 'Notification' in window;
  const [st, setSt] = useState({ text: 'Get important IbhaX messages on this device, even when the page is closed.', badge: '…', on: false, sub: null, mode: 'loading' });
  const reg = () => navigator.serviceWorker.register('/sw.js', { scope: '/' }).then(() => navigator.serviceWorker.ready);
  const draw = useCallback(async () => {
    if (!sup) return setSt({ text: "This browser can't receive push notifications. On iPhone or iPad, add IbhaX to your Home Screen first.", badge: 'unavailable', on: false, mode: 'none' });
    if (Notification.permission === 'denied') return setSt({ text: "Notifications are blocked for this site. Allow them in your browser's site settings, then come back.", badge: 'blocked', on: false, mode: 'none' });
    let sub = null; try { sub = await (await reg()).pushManager.getSubscription(); } catch { /* ignore */ }
    if (sub && Notification.permission === 'granted') setSt({ text: 'This device will get important IbhaX messages.', badge: 'on', on: true, sub, mode: 'on' });
    else setSt({ text: 'Get important IbhaX messages on this device, even when the page is closed.', badge: 'off', on: false, sub: null, mode: 'off' });
  }, [sup]);
  useEffect(() => { draw(); }, [draw]);
  const run = fn => async e => { e.target.disabled = true; try { await fn(); } catch (x) { toast(x.message || 'Something went wrong'); } e.target.disabled = false; draw(); };
  const on = run(async () => {
    const p = await Notification.requestPermission(); if (p !== 'granted') throw Error("Permission wasn't granted");
    const r = await reg(), k = await api('/api/v1/push/key');
    const s = await r.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: dec(k.key) });
    await api('/api/v1/push/subscribe', { method: 'POST', body: JSON.stringify(s.toJSON()) });
  });
  const off = run(async () => { await api('/api/v1/push/unsubscribe', { method: 'POST', body: JSON.stringify({ endpoint: st.sub.endpoint }) }); await st.sub.unsubscribe(); });
  const test = run(async () => { await api('/api/v1/push/test', { method: 'POST' }); });
  return <Panel id="push" className="pushcard" title="Push notifications" badge={<span className={'badge ' + (st.on ? 'on' : 'off')}>{st.badge}</span>} sub={st.text}>
    <div className="row2">{st.mode === 'on' && <><button className="btn" type="button" onClick={test}>Send a test</button><button className="btn danger" type="button" onClick={off}>Turn off</button></>}{st.mode === 'off' && <button className="btn primary" type="button" onClick={on}>Turn on</button>}</div></Panel>;
}

export default function Messages() {
  return <><Push /><Inbox /></>;
}
