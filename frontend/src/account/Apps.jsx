import { useEffect, useState } from 'react';
import { api } from '../account-api.js';
import { Panel, Sk, fdate } from './ui.jsx';

export default function Apps() {
  const [apps, setApps] = useState(null);
  useEffect(() => { api('/api/v1/me/apps').then(d => setApps(d.apps)).catch(() => setApps([])); }, []);
  if (!apps) return <Sk n={3} />;
  const mine = apps.filter(a => a.linked), rest = apps.filter(a => !a.linked);
  const card = a => <Panel key={a.key} className={'appcard' + (a.linked ? '' : ' off')}>
    <div className="logo" aria-hidden="true">{a.label.replace(/^i/, '').slice(0, 1).toUpperCase()}</div>
    <h3>{a.label}{a.linked && <span className={'badge ' + (a.status === 'active' ? 'on' : 'off')}>{a.status === 'active' ? 'connected' : a.status}</span>}</h3>
    <p>{a.blurb || 'IbhaX app'}</p>
    {a.linked && <p style={{ fontSize: 12 }}>Role: {a.role} · since {fdate(a.linked_at)}</p>}
    <div><a className={'btn sm' + (a.linked ? ' primary' : '')} href={a.url} rel="noopener">{a.linked ? 'Open' : 'Visit'}</a></div>
  </Panel>;
  return <>
    <div><div className="lbl">Connected · {mine.length}</div></div>
    {mine.length ? <div className="appgrid">{mine.map(card)}</div> : <Panel><p className="empty">No apps connected yet. Open one below and sign in with your IbhaX account.</p></Panel>}
    {rest.length > 0 && <><div><div className="lbl">More from IbhaX</div></div><div className="appgrid">{rest.map(card)}</div></>}
  </>;
}
