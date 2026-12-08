import { useCallback, useEffect, useState } from 'react';
import { ago, api, flag } from '../account-api.js';
import { appName } from '../charts.jsx';
import { Panel, Sk, useAcct } from './ui.jsx';

export default function Devices() {
  const { toast, safe, refresh } = useAcct();
  const [sessions, setSessions] = useState(null); const [devices, setDevices] = useState(null);
  const loadS = useCallback(async () => setSessions((await api('/api/v1/security/sessions')).sessions), []);
  const loadD = useCallback(async () => setDevices((await api('/api/v1/security/devices')).devices), []);
  useEffect(() => { loadS().catch(() => {}); loadD().catch(() => {}); }, [loadS, loadD]);
  const all = () => Promise.all([loadS(), loadD(), refresh()].map(p => p.catch(() => {})));
  const signOut = safe(async x => { await api('/api/v1/security/sessions/' + x.id, { method: 'DELETE' }); toast('Device signed out'); all(); });
  const others = safe(async () => { if (!confirm('Sign out every other device?')) return; const r = await api('/api/v1/security/sessions/revoke-others', { method: 'POST' }); toast(r.revoked + ' device' + (r.revoked === 1 ? '' : 's') + ' signed out'); all(); });
  const forget = safe(async x => { if (!confirm('Forget “' + x.device + '”? It will be signed out and treated as a new device next time.')) return; await api('/api/v1/security/devices/' + x.id, { method: 'DELETE' }); toast('Device forgotten'); all(); });
  return <>
    <Panel title="Where you're signed in" sub="Sign out any device you don't recognise." right={sessions && sessions.length >= 2 && <button className="btn danger sm" onClick={others}>Sign out all other devices</button>}>
      {!sessions ? <Sk n={2} /> : <ul className="list">{sessions.map(x => <li key={x.id}><div className="t"><b>{x.device}{x.current && <span className="pill">this device</span>}</b><small>{flag(x.country) + (x.country && x.country !== 'XX' ? x.country + ' · ' : '') + (x.ip ? x.ip + ' · ' : '') + (x.app ? 'via ' + appName(x.app) + ' · ' : '') + 'active ' + ago(x.last_seen_at) + ' · ' + x.methods.join(' + ')}</small></div>{!x.current && <button className="btn danger sm" onClick={e => { e.target.disabled = true; signOut(x); }}>Sign out</button>}</li>)}</ul>}
    </Panel>
    <Panel title="Devices we recognise" sub="Sign-ins from these devices are treated as familiar. Forget one and its next sign-in is checked as a new device.">
      {!devices ? <Sk n={2} /> : !devices.length ? <p className="empty">No devices yet.</p> : <ul className="list">{devices.map(x => <li key={x.id}><div className="t"><b>{x.device}{x.current && <span className="pill">this device</span>}</b><small>{flag(x.country) + (x.country && x.country !== 'XX' ? x.country + ' · ' : '') + (x.ip ? x.ip + ' · ' : '') + 'first seen ' + ago(x.first_seen_at) + ' · last seen ' + ago(x.last_seen_at) + (x.active_sessions ? ' · ' + x.active_sessions + ' active' : '')}</small></div>{!x.current && <button className="btn danger sm" onClick={() => forget(x)}>Forget</button>}</li>)}</ul>}
    </Panel>
  </>;
}
