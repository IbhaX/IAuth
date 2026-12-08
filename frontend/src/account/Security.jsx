import { useCallback, useEffect, useState } from 'react';
import { ago, api } from '../account-api.js';
import { Panel, Sk, useAcct } from './ui.jsx';

export default function Security() {
  const { S, refresh, toast, safe, setModal } = useAcct(); const s = S || {};
  const [passkeys, setPasskeys] = useState(null);
  const loadPasskeys = useCallback(async () => setPasskeys((await api('/api/v1/security/passkeys')).passkeys), []);
  useEffect(() => {
    loadPasskeys().catch(() => {});
    if (location.hash) { const t = document.querySelector(location.hash); if (t) setTimeout(() => t.scrollIntoView({ behavior: 'smooth', block: 'center' }), 500); }
  }, [loadPasskeys]);

  const rmPasskey = safe(async p => { if (!confirm('Remove “' + p.label + '”?')) return; await api('/api/v1/passkeys/' + encodeURIComponent(p.id), { method: 'DELETE' }); toast('Passkey removed'); await refresh(); loadPasskeys(); });
  const addPasskey = () => { if (!window.PublicKeyCredential) return toast("This browser doesn't support passkeys"); setModal({ kind: 'passkey', after: async () => { toast('Passkey added'); await refresh(); loadPasskeys(); } }); };
  const totpOn = safe(async () => { const d = await api('/api/v1/security/totp/begin', { method: 'POST' }); setModal({ kind: 'totp', d, after: async codes => { await refresh(); setModal({ kind: 'codes', codes }); } }); });
  const totpOff = safe(async () => { if (!confirm('Turn off the authenticator app? Your other devices will be signed out.')) return; await api('/api/v1/security/totp/disable', { method: 'POST' }); toast('Authenticator app turned off'); await refresh(); });
  const regen = safe(async () => { if (!confirm('Create new recovery codes? Old ones stop working.')) return; const r = await api('/api/v1/security/recovery/regenerate', { method: 'POST' }); await refresh(); setModal({ kind: 'codes', codes: r.recovery_codes }); });
  const badge = (on, a, b) => <span className={'badge ' + (on ? 'on' : 'off')}>{S ? (on ? a : b) : '…'}</span>;

  return <>
    <div className="g2" style={{ alignItems: 'start' }}>
      <Panel id="passkeys" title="Passkeys" badge={badge(s.passkeys, s.passkeys + ' active', 'none')} sub="Sign in with your fingerprint, face, screen lock or a hardware key. Phishing-proof.">
        {passkeys === null ? <Sk n={1} /> : <ul className="list">{!passkeys.length && <li><div className="t"><small>No passkeys yet.</small></div></li>}{passkeys.map(p => <li key={p.id}><div className="t"><b>{p.label}{p.synced && <span className="pill">synced</span>}</b><small>Added {ago(p.created_at)} · last used {ago(p.last_used_at)}</small></div><button className="btn danger sm" onClick={() => rmPasskey(p)}>Remove</button></li>)}</ul>}
        <div className="actions"><button className="btn primary" onClick={addPasskey}>Add a passkey</button></div>
      </Panel>
      <Panel id="totp" title="Authenticator app" badge={badge(s.totp_enabled, 'on', 'off')} sub={s.totp_enabled ? `Password sign-ins ask for a 6-digit code. ${s.recovery_remaining} recovery code${s.recovery_remaining === 1 ? '' : 's'} left.` : 'Adds a one-time code from an app like Google Authenticator, 1Password or Authy to password sign-ins.'}>
        <div className="actions">{S && (s.totp_enabled ? <><button className="btn" onClick={regen}>New recovery codes</button><button className="btn danger" onClick={totpOff}>Turn off</button></> : <button className="btn primary" onClick={totpOn}>Set up</button>)}</div>
      </Panel>
      <Panel id="password" title="Password" badge={badge(s.has_password, s.password_modern ? 'scrypt' : 'upgrade pending', 'not set')} sub={s.has_password ? (s.password_modern ? 'Stored with memory-hard hashing. Changing it signs out your other devices.' : 'Your password will be upgraded to stronger hashing the next time you sign in with it.') : 'Optional. Google, GitHub and passkeys work without one.'}>
        <div className="actions"><button className="btn" onClick={() => setModal({ kind: 'password', after: async m => { toast(m); await refresh(); } })}>{s.has_password ? 'Change password' : 'Set a password'}</button></div>
      </Panel>
      <Panel id="linked" title="Linked sign-ins" sub="Services you can use to sign in to IbhaX.">
        <ul className="list">
          <li><div className="t"><b>Google</b><small>{s.google_linked ? 'Linked' : 'Not linked yet - sign in with Google once to link'}</small></div><span className={'badge ' + (s.google_linked ? 'on' : '')}>{s.google_linked ? 'linked' : ''}</span></li>
          <li><div className="t"><b>GitHub</b><small>{s.github_linked ? 'Linked' : s.github_enabled ? 'Not linked yet' : 'Not enabled by the administrator yet'}</small></div>{s.github_linked ? <span className="badge on">linked</span> : s.github_enabled ? <a className="btn sm" href={'/sso/github/start?next=' + encodeURIComponent(location.href)}>Link GitHub</a> : null}</li>
        </ul>
      </Panel>
    </div>
  </>;
}
