import { useEffect, useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { api } from '../account-api.js';
import { Avatar, Panel, Sk, fdate, useAcct } from './ui.jsx';

const HUES = [4, 28, 48, 96, 150, 176, 200, 225, 262, 290, 320];
const FIELDS = ['name', 'bio', 'location', 'website', 'timezone', 'avatar_hue'];
const MISSING = { name: 'Add your name', bio: 'Write a short bio', location: 'Add your location', website: 'Add a website', timezone: 'Set your time zone', avatar: 'Pick an avatar colour' };
const zones = () => { try { return Intl.supportedValuesOf('timeZone'); } catch { return []; } };

export default function Profile() {
  const { P, setP, S, toast } = useAcct();
  const [f, setF] = useState(null); const [busy, setBusy] = useState(false); const [err, setErr] = useState('');
  useEffect(() => { if (P && !f) setF(Object.fromEntries(FIELDS.map(k => [k, P[k] ?? (k === 'avatar_hue' ? null : '')]))); }, [P, f]);
  const tz = useMemo(zones, []);
  const dirty = f && P && FIELDS.some(k => (f[k] ?? '') !== (P[k] ?? ''));
  if (!P || !f) return <Sk n={3} />;
  const set = (k, v) => { setF(x => ({ ...x, [k]: v })); setErr(''); };
  const save = async e => {
    e.preventDefault(); setBusy(true); setErr('');
    try {
      const body = Object.fromEntries(FIELDS.filter(k => (f[k] ?? '') !== (P[k] ?? '')).map(k => [k, f[k]]));
      const p = await api('/api/v1/profile', { method: 'PATCH', body: JSON.stringify(body) });
      setP(p); setF(Object.fromEntries(FIELDS.map(k => [k, p[k] ?? (k === 'avatar_hue' ? null : '')]))); toast('Profile saved');
    } catch (x) { setErr(x.message); }
    setBusy(false);
  };
  const detect = () => { try { set('timezone', Intl.DateTimeFormat().resolvedOptions().timeZone); } catch { /* ignore */ } };
  return <>
    <Panel>
      <div className="profile-id"><Avatar name={f.name} email={P.email} hue={f.avatar_hue} size={84} />
        <div style={{ flex: 1, minWidth: 200 }}><div className="lbl">{P.role === 'admin' ? 'Administrator' : 'Member'}</div><h2>{f.name || P.email}</h2><p>{P.email}</p>{f.bio && <p style={{ marginTop: 8, whiteSpace: 'pre-wrap', color: 'var(--ink)', opacity: .85 }}>{f.bio}</p>}</div>
        <div style={{ minWidth: 180, flex: '0 1 220px' }}><div className="lbl">Profile strength</div><div style={{ font: '700 26px system-ui', margin: '4px 0 8px' }}>{P.completeness}%</div><div className="pbar"><i style={{ width: P.completeness + '%' }} /></div></div></div>
    </Panel>
    <div className="g2" style={{ alignItems: 'start' }}>
      <Panel title="Edit profile" sub="Shown to you across IbhaX apps.">
        <form onSubmit={save} style={{ display: 'grid', gap: 14 }}>
          <label className="fld"><span className="lbl">Display name</span><input value={f.name} maxLength={120} autoComplete="name" onChange={e => set('name', e.target.value)} required /></label>
          <label className="fld"><span className="lbl">Bio</span><textarea value={f.bio} maxLength={280} onChange={e => set('bio', e.target.value)} placeholder="A line or two about you" /><span className="count">{f.bio.length}/280</span></label>
          <div className="g2" style={{ gap: 12 }}>
            <label className="fld"><span className="lbl">Location</span><input value={f.location} maxLength={80} autoComplete="address-level2" onChange={e => set('location', e.target.value)} /></label>
            <label className="fld"><span className="lbl">Website</span><input value={f.website} type="url" inputMode="url" maxLength={200} placeholder="https://" onChange={e => set('website', e.target.value)} /></label>
          </div>
          <label className="fld"><span className="lbl">Time zone</span>
            <div style={{ display: 'flex', gap: 8 }}>{tz.length ? <select value={f.timezone} onChange={e => set('timezone', e.target.value)}><option value="">Not set</option>{tz.map(z => <option key={z}>{z}</option>)}</select> : <input value={f.timezone} onChange={e => set('timezone', e.target.value)} placeholder="Asia/Kolkata" />}<button type="button" className="btn" onClick={detect}>Detect</button></div></label>
          <div className="fld"><span className="lbl">Avatar colour</span><div className="hues">{HUES.map(h => <button type="button" key={h} aria-label={'Colour ' + h} className={f.avatar_hue === h ? 'on' : ''} style={{ background: `linear-gradient(135deg,hsl(${h} 85% 70%),hsl(${(h + 50) % 360} 80% 58%))` }} onClick={() => set('avatar_hue', h)} />)}<button type="button" aria-label="Automatic colour" className={'auto' + (f.avatar_hue == null ? ' on' : '')} onClick={() => set('avatar_hue', null)} /></div><small>Your avatar uses your initials{f.avatar_hue == null ? ' and a colour picked from your account.' : '.'}</small></div>
          <div className="err" role="alert">{err}</div>
          <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}><button className="btn primary" disabled={!dirty || busy}>{busy ? 'Saving…' : 'Save changes'}</button>{dirty && <button type="button" className="btn" onClick={() => setF(Object.fromEntries(FIELDS.map(k => [k, P[k] ?? (k === 'avatar_hue' ? null : '')])))}>Discard</button>}</div>
        </form>
      </Panel>
      <div style={{ display: 'grid', gap: 16 }}>
        <Panel title="Account" sub="Managed by your sign-in. Contact an administrator to change your email.">
          <div className="kv2"><div><span>Email</span><b>{P.email}</b></div><div><span>Member since</span><b>{fdate(P.created_at)}</b></div><div><span>Last sign-in</span><b>{P.last_login_at ? new Date(P.last_login_at).toLocaleString() : '-'}</b></div><div><span>Role</span><b>{P.role}</b></div>
            <div><span>Account ID</span><b style={{ fontFamily: 'ui-monospace,monospace', fontSize: 12 }}>{P.id}</b></div></div>
          <div className="actions" style={{ marginTop: 12 }}><button className="btn sm" onClick={() => navigator.clipboard?.writeText(P.id).then(() => toast('Account ID copied'))}>Copy ID</button></div>
        </Panel>
        <Panel title="Sign-in methods" right={<Link className="chip" to="/account/security">Manage</Link>}>
          <ul className="list"><li><div className="t"><b>Google</b></div><span className={'badge ' + (P.google_linked ? 'on' : '')}>{P.google_linked ? 'linked' : 'not linked'}</span></li><li><div className="t"><b>GitHub</b></div><span className={'badge ' + (P.github_linked ? 'on' : '')}>{P.github_linked ? 'linked' : 'not linked'}</span></li><li><div className="t"><b>Passkeys</b></div><span className={'badge ' + (S?.passkeys ? 'on' : 'off')}>{S?.passkeys || 'none'}</span></li></ul>
        </Panel>
        {P.missing.length > 0 && <Panel title="To complete" sub="Small touches that make your profile yours.">
          <ul className="list">{P.missing.map(m => <li key={m}><div className="t"><b>{MISSING[m]}</b></div></li>)}</ul></Panel>}
      </div>
    </div>
  </>;
}
