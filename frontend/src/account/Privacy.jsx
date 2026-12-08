import { useState } from 'react';
import { api } from '../account-api.js';
import { Panel, useAcct } from './ui.jsx';

export default function Privacy() {
  const { toast, safe, S, setModal } = useAcct(); const [busy, setBusy] = useState(false);
  const download = safe(async () => {
    setBusy(true);
    try {
      // the file needs a recent "confirm it's you"; ask for it, then fetch the raw file
      const get = () => fetch('/api/v1/me/export', { credentials: 'same-origin', cache: 'no-store' });
      let r = await get();
      if (r.status === 403) { await new Promise((resolve, reject) => setModal({ kind: 'reauth', resolve, reject })); r = await get(); }
      if (!r.ok) throw new Error('Could not prepare your data');
      const url = URL.createObjectURL(await r.blob()); const a = document.createElement('a');
      a.href = url; a.download = 'ibhax-account-export.json'; document.body.appendChild(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(url), 2000);
      toast('Your data was downloaded');
    } finally { setBusy(false); }
  });
  const everywhere = safe(async () => { if (!confirm('Sign out of every device, including this one?')) return; await api('/api/v1/security/sessions/revoke-others', { method: 'POST' }); location.assign('/sso/logout?return=https%3A%2F%2Fibhax.com%2F'); });
  return <div className="g2" style={{ alignItems: 'start' }}>
    <Panel title="Download your data" sub="A JSON file with your profile, linked sign-ins, connected apps, passkey names, devices, sessions and recent activity. Passwords and secret keys are never included.">
      <div className="actions"><button className="btn primary" disabled={busy} onClick={download}>{busy ? 'Preparing…' : 'Download my data'}</button></div>
      <p className="empty" style={{ marginTop: 10 }}>We ask you to confirm it's you first, because the file contains IP addresses and sign-in history.</p>
    </Panel>
    <Panel title="Sign out everywhere" sub="Ends every session on every device, including this one. Use it if you lose a phone or think someone has access.">
      <div className="actions"><button className="btn danger" onClick={everywhere}>Sign out of all devices</button></div>
      {S && <p className="empty" style={{ marginTop: 10 }}>{S.active_sessions} active session{S.active_sessions === 1 ? '' : 's'} right now.</p>}
    </Panel>
    <Panel title="How your data is protected">
      <ul className="list"><li><div className="t"><b>Passwords</b><small>Stored only as memory-hard hashes (scrypt).</small></div></li><li><div className="t"><b>Passkeys</b><small>We keep the public key only; the private key never leaves your device.</small></div></li><li><div className="t"><b>Authenticator secret</b><small>Encrypted at rest. Recovery codes are stored hashed.</small></div></li></ul>
    </Panel>
    <Panel title="Policies"><ul className="list"><li><div className="t"><b>Privacy Policy</b></div><a className="btn sm" href="/privacy">Read</a></li><li><div className="t"><b>Terms and Conditions</b></div><a className="btn sm" href="/terms">Read</a></li></ul></Panel>
  </div>;
}
