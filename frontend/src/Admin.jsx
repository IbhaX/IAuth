import { useCallback, useEffect, useRef, useState } from 'react';
import './admin/admin.css';
import './admin/hud-admin.css';
import { Ctx, Icon, api, dec, enc, setReauth } from './admin/lib.jsx';
import { Activity, Monitor, Overview, Sessions } from './admin/views1.jsx';
import { Drawer, People } from './admin/people.jsx';
import { Analytics } from './admin/analytics.jsx';
import { Messages } from './admin/messages.jsx';

const VIEWS = { overview: 'Overview', people: 'People', sessions: 'Sessions', messages: 'Messages', analytics: 'Analytics', activity: 'Activity', monitor: 'Monitor' };
const GROUPS = [['Workspace', ['overview', 'people', 'sessions', 'messages']], ['Insights', ['analytics', 'activity', 'monitor']]];
const THEMES = [['aurora', 'Aurora', 'linear-gradient(135deg,#b7b3ff,#7ee7d4)'], ['midnight', 'Midnight', 'linear-gradient(135deg,#83aaff,#65d6b5)'], ['graphite', 'Graphite', 'linear-gradient(135deg,#c1b7ff,#78d8b9)'], ['light', 'Light', 'linear-gradient(135deg,#f4f6fa,#5146c8)']];
const OUT = '/sso/logout?return=https%3A%2F%2Fibhax.com%2F';
const parseHash = () => { const [v, id] = (location.hash.slice(1) || 'overview').split('/'); return { view: VIEWS[v] ? v : 'overview', id: id || null }; };

function ReauthDialog({ S, onDone, onCancel }) {
  const [val, setVal] = useState(''); const [err, setErr] = useState(''); const [busy, setBusy] = useState(false);
  const go = async () => {
    setBusy(true); setErr('');
    try { await api('/api/v1/security/reauth', { method: 'POST', body: JSON.stringify(S.totp_enabled ? { code: val } : { password: val }), _retry: 1 }); onDone(); } catch (e) { setErr(e.message); setBusy(false); }
  };
  const pk = async () => {
    setErr('');
    try {
      const o = await api('/sso/passkey/auth/options', { method: 'POST', _retry: 1 }), p = o.publicKey; p.challenge = dec(p.challenge); (p.allowCredentials || []).forEach(x => { x.id = dec(x.id); });
      const c = await navigator.credentials.get({ publicKey: p });
      await api('/api/v1/security/reauth/passkey', { method: 'POST', _retry: 1, body: JSON.stringify({ challenge_id: o.challenge_id, credential: { id: c.id, rawId: enc(c.rawId), type: c.type, authenticatorAttachment: c.authenticatorAttachment, clientExtensionResults: c.getClientExtensionResults(), response: { authenticatorData: enc(c.response.authenticatorData), clientDataJSON: enc(c.response.clientDataJSON), signature: enc(c.response.signature), userHandle: c.response.userHandle ? enc(c.response.userHandle) : null } } }) });
      onDone();
    } catch (e) { setErr(e.name === 'NotAllowedError' ? 'Passkey prompt was cancelled.' : e.message); }
  };
  return <>
    <h3>Confirm it's you</h3><p>This change affects other people's access, so please confirm before continuing.</p>
    <input className="field" autoFocus autoComplete={S.totp_enabled ? 'one-time-code' : 'current-password'} type={S.totp_enabled ? 'text' : 'password'} inputMode={S.totp_enabled ? 'numeric' : undefined} placeholder={S.totp_enabled ? '6-digit code or recovery code' : 'Your password'} value={val} onChange={e => setVal(e.target.value)} onKeyDown={e => e.key === 'Enter' && go()} />
    <div className="err">{err}</div>
    <div className="acts"><button className="btn" onClick={onCancel}>Cancel</button>{S.passkeys > 0 && <button className="btn" onClick={pk}>Use passkey</button>}<button className="btn primary" disabled={busy} onClick={go}>Confirm</button></div></>;
}

function Palette({ open, onClose }) {
  const [q, setQ] = useState(''); const [people, setPeople] = useState([]); const [idx, setIdx] = useState(0); const inp = useRef(null);
  useEffect(() => { if (open) { setQ(''); setPeople([]); setIdx(0); setTimeout(() => inp.current?.focus(), 20); } }, [open]);
  useEffect(() => {
    if (q.length < 2) { setPeople([]); return undefined; }
    let alive = true; const t = setTimeout(() => api('/api/v1/admin/users?q=' + encodeURIComponent(q) + '&page_size=10').then(d => alive && setPeople(d.users.map(u => ({ g: 'People', t: u.name || u.email, s: u.email, run: () => { location.hash = '#people/' + u.id; } })))).catch(() => {}), 180);
    return () => { alive = false; clearTimeout(t); };
  }, [q]);
  const ql = q.toLowerCase();
  const nav = Object.entries(VIEWS).filter(([, v]) => !q || v.toLowerCase().includes(ql)).map(([k, v]) => ({ g: 'Go to', t: v, s: '', run: () => { location.hash = '#' + k; } }));
  nav.push(...[{ g: 'Go to', t: 'My security center', s: '/account', run: () => location.assign('/account') }, { g: 'Account', t: 'Sign out', s: '', run: () => location.assign(OUT) }].filter(x => !q || x.t.toLowerCase().includes(ql)));
  const items = [...people, ...nav]; const cur = Math.min(idx, Math.max(0, items.length - 1));
  const run = it => { onClose(); it.run(); };
  const key = e => {
    if (e.key === 'ArrowDown') { e.preventDefault(); setIdx((cur + 1) % items.length); } else if (e.key === 'ArrowUp') { e.preventDefault(); setIdx((cur - 1 + items.length) % items.length); } else if (e.key === 'Enter' && items[cur]) run(items[cur]);
  };
  let g = '';
  return <div className={'pal' + (open ? ' on' : '')} role="dialog" aria-label="Search"><input ref={inp} placeholder="Search people or jump to a page…" autoComplete="off" value={q} onChange={e => { setQ(e.target.value.trim() === e.target.value ? e.target.value : e.target.value); setIdx(0); }} onKeyDown={key} />
    <div className="res">{!items.length ? <div className="empty">No results</div> : items.map((it, i) => { const head = it.g !== g ? <div className="grp" key={'g' + i}>{it.g}</div> : null; g = it.g; return <span key={i} style={{ display: 'contents' }}>{head}<button className={i === cur ? 'on' : ''} onClick={() => run(it)}><span>{it.t}</span><small>{it.s}</small></button></span>; })}</div></div>;
}

export default function Admin() {
  const [S, setS] = useState(null); const [denied, setDenied] = useState(false);
  const [route, setRoute] = useState(parseHash);
  const [toasts, setToasts] = useState([]); const [dialog, setDialog] = useState(null);
  const [theme, setThemeState] = useState(() => { try { return localStorage.getItem('iauth-admin-theme') || 'aurora'; } catch { return 'aurora'; } });
  const [themeOpen, setThemeOpen] = useState(false); const [menuOpen, setMenuOpen] = useState(false); const [pal, setPal] = useState(false);
  const [peopleFilter, setPeopleFilter] = useState('all'); const [weak, setWeak] = useState(0); const [tick, setTick] = useState(0);
  const Sref = useRef({}); const reauthP = useRef(null); const toastId = useRef(0);

  const toast = useCallback((m, bad) => { const id = ++toastId.current; setToasts(t => [...t, { id, m, bad }]); setTimeout(() => setToasts(t => t.filter(x => x.id !== id)), 3800); }, []);
  const ask = useCallback((title, body, { ok = 'Confirm', danger = false } = {}) => new Promise(res => setDialog({ kind: 'ask', title, body, ok, danger, res })), []);
  const closeAsk = v => { const d = dialog; setDialog(null); d?.res(v); };

  useEffect(() => { // document-level theme, mirrors the previous behaviour
    const name = ['aurora', 'midnight', 'graphite', 'light'].includes(theme) ? theme : 'aurora';
    if (name === 'aurora') document.body.removeAttribute('data-admin-theme'); else document.body.dataset.adminTheme = name;
    try { localStorage.setItem('iauth-admin-theme', name); } catch { /* ignore */ }
    const meta = document.querySelector('meta[name="theme-color"]'); if (meta) meta.content = name === 'light' ? '#f4f6fa' : '#090b12';
    return () => document.body.removeAttribute('data-admin-theme');
  }, [theme]);

  useEffect(() => {
    setReauth(() => { if (reauthP.current) return reauthP.current; reauthP.current = new Promise((res, rej) => setDialog({ kind: 'reauth', res: () => { reauthP.current = null; setDialog(null); res(); }, rej: () => { reauthP.current = null; setDialog(null); rej(Error('Confirmation cancelled')); } })); return reauthP.current; });
    api('/api/v1/security/overview').then(s => { Sref.current = s; setS(s); }).catch(() => {});
    const hc = () => setRoute(parseHash()); addEventListener('hashchange', hc);
    return () => { removeEventListener('hashchange', hc); setReauth(null); };
  }, []);

  useEffect(() => {
    const onKey = e => {
      const tag = (document.activeElement || {}).tagName;
      if ((e.key === 'k' && (e.metaKey || e.ctrlKey)) || (e.key === '/' && !/INPUT|SELECT|TEXTAREA/.test(tag))) { e.preventDefault(); setPal(true); }
      else if (e.key === 'Escape') { if (pal) setPal(false); else if (themeOpen) setThemeOpen(false); else if (menuOpen) setMenuOpen(false); else if (!dialog && route.id) location.hash = '#people'; }
    };
    const onClick = () => { setThemeOpen(false); setMenuOpen(false); };
    document.addEventListener('keydown', onKey); document.addEventListener('click', onClick);
    return () => { document.removeEventListener('keydown', onKey); document.removeEventListener('click', onClick); };
  }, [pal, themeOpen, menuOpen, dialog, route.id]);

  useEffect(() => { const st = document.createElement('style'); st.textContent = '.ibx-fab{display:none!important}'; document.head.append(st); return () => st.remove(); }, []);
  useEffect(() => { if (S) document.title = VIEWS[route.view] + ' · iAuth Admin'; }, [route.view, S]);

  if (denied) return null;
  if (S && S.role !== 'admin') return <main style={{ display: 'grid', placeItems: 'center', minHeight: '100svh', textAlign: 'center', padding: 20 }}><div><h2>Administrators only</h2><p style={{ color: '#9aa1b5' }}>Your account doesn't have access to this console.</p><a className="btn" href="/account">Go to my security</a></div></main>;
  if (!S) return null;

  const ctx = { S, toast, ask, peopleFilter, setPeopleFilter, setWeakBadge: setWeak, onPeopleChanged: () => setTick(t => t + 1) };
  const V = { overview: Overview, people: People, sessions: Sessions, messages: Messages, analytics: Analytics, activity: Activity, monitor: Monitor }[route.view];
  const scrimOn = !!route.id && route.view === 'people' || !!dialog || pal;
  const onScrim = () => { if (pal) setPal(false); else if (!dialog && route.id) location.hash = '#people'; };
  const navLinks = k => <a key={k} href={'#' + k} className={route.view === k ? 'on' : ''}><span className="ni"><Icon k={k} /></span><span className="nl">{VIEWS[k]}</span>{k === 'people' && <span className="n" hidden={!weak}>{weak}</span>}</a>;

  return <Ctx.Provider value={ctx}>
    <div className="aurora" aria-hidden="true"><i /><i /><i /></div>
    <aside className="rail" aria-label="Primary">
      <div className="logo"><div className="mark"><svg viewBox="0 0 24 24"><path d="M12 2.5 4.5 5.6v5.7c0 4.6 3.1 8.2 7.5 10.2 4.4-2 7.5-5.6 7.5-10.2V5.6z" /><path d="m8.6 12.1 2.4 2.4 4.4-4.9" /></svg></div><div><b>iAuth</b><span>Admin</span></div></div>
      <nav className="nav" id="nav">{GROUPS.map(([g, ks]) => <div key={g} style={{ display: 'contents' }}><div className="ngrp">{g}</div>{ks.map(navLinks)}</div>)}</nav>
      <div className="railfoot"><div className="who"><b>{S.name || S.email}</b>{S.email}</div><a className="btn sm" href="/account">My security</a><a className="btn sm" href={OUT}>Sign out</a><div style={{ textAlign: 'center', fontSize: 11, color: 'var(--mute)' }}><a href="/privacy">Privacy</a> · <a href="/terms">Terms</a></div></div>
    </aside>
    <nav className="tabbar" aria-label="Primary">{GROUPS.flatMap(g => g[1]).map(k => <a key={k} href={'#' + k} className={route.view === k ? 'on' : ''}><Icon k={k} /><span>{VIEWS[k]}</span></a>)}</nav>
    <main className="main">
      <div className="topbar"><h1>{VIEWS[route.view]}</h1>
        <button className="search" aria-label="Search and jump" onClick={e => { e.stopPropagation(); setPal(true); }}><svg viewBox="0 0 24 24"><circle cx="11" cy="11" r="7" /><path d="m20 20-3.5-3.5" /></svg><span className="l">Search or jump to…</span><span className="kbd">⌘K</span></button>
        <div className="theme-control" style={{ position: 'relative' }}><button className="theme-toggle" type="button" aria-label="Choose dashboard theme" aria-expanded={themeOpen} onClick={e => { e.stopPropagation(); setThemeOpen(o => !o); setMenuOpen(false); }}><svg viewBox="0 0 24 24"><path d="M12 3a9 9 0 1 0 0 18c1.5 0 2-1.2 2-2s-.5-1.8-.5-3 .8-2 2.5-2H18a3 3 0 0 0 0-6 9 9 0 0 0-6-5z" /><circle cx="7.5" cy="10" r="1" /><circle cx="11" cy="6.8" r="1" /><circle cx="16" cy="8" r="1" /></svg></button>
          <div className={'theme-pop' + (themeOpen ? ' on' : '')} role="dialog" aria-label="Dashboard theme" onClick={e => e.stopPropagation()}><b>Dashboard theme</b><div className="theme-options">{THEMES.map(([k, l, bg]) => <button key={k} className="theme-option" aria-pressed={theme === k} onClick={() => { setThemeState(k); setThemeOpen(false); }}><i className="theme-swatch" style={{ background: bg }} />{l}</button>)}</div></div></div>
        <div className="acct" onClick={e => e.stopPropagation()}><button type="button" aria-haspopup="menu" aria-expanded={menuOpen} aria-label="Account menu" onClick={() => { setMenuOpen(o => !o); setThemeOpen(false); }}>{(S.name || S.email || '?')[0]}</button>
          <div className="menu" role="menu" hidden={!menuOpen}><div className="me"><b>{S.name || S.email}</b><small>{S.email}</small></div>
            <a href="/account" role="menuitem"><Icon d="M12 3 5 6v5c0 4.5 3 7.7 7 9 4-1.3 7-4.5 7-9V6z" />My security</a>
            <a href="#" role="menuitem" onClick={e => { e.preventDefault(); setMenuOpen(false); window.IBX && window.IBX.open(); }}><Icon d="M12 3a9 9 0 1 0 0 18c1.5 0 2-1.2 2-2s-.5-1.8-.5-3 .8-2 2.5-2H18a3 3 0 0 0 0-6 9 9 0 0 0-6-5z" />Appearance</a>
            <a className="out" href={OUT} role="menuitem"><Icon d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4M16 17l5-5-5-5M21 12H9" />Sign out</a>
            <div style={{ padding: '8px 10px 4px', textAlign: 'center', fontSize: 12, color: 'var(--mute)' }}><a href="/privacy">Privacy</a>{'  ·  '}<a href="/terms">Terms</a></div></div></div></div>
      <V key={route.view} />
    </main>
    <div className={'scrim' + (scrimOn ? ' on' : '')} onClick={onScrim} />
    <aside className={'drawer' + (route.view === 'people' && route.id ? ' on' : '')} aria-hidden={!(route.view === 'people' && route.id)}>{route.view === 'people' && route.id && <Drawer key={route.id + tick} id={route.id} />}</aside>
    <div className={'dialog' + (dialog ? ' on' : '')} role="dialog" aria-modal="true">
      {dialog?.kind === 'ask' && <><h3>{dialog.title}</h3><p>{dialog.body}</p><div className="acts"><button className="btn" onClick={() => closeAsk(false)}>Cancel</button><button className={'btn ' + (dialog.danger ? 'danger' : 'primary')} autoFocus onClick={() => closeAsk(true)}>{dialog.ok}</button></div></>}
      {dialog?.kind === 'reauth' && <ReauthDialog S={Sref.current} onDone={dialog.res} onCancel={dialog.rej} />}</div>
    <Palette open={pal} onClose={() => setPal(false)} />
    <div className="toasts" aria-live="polite">{toasts.map(t => <div key={t.id} className={'toast' + (t.bad ? ' bad' : '')}>{t.m}</div>)}</div>
  </Ctx.Provider>;
}
