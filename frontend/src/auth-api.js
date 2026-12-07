export async function authRequest(path, options = {}) {
  const response = await fetch(path, {
    credentials: 'same-origin',
    cache: 'no-store',
    ...options,
    headers: { ...(options.body ? { 'Content-Type': 'application/json' } : {}), ...(options.headers || {}) },
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(data.detail || `Request failed (${response.status})`);
  return data;
}

const decode = value => {
  const raw = value.replace(/-/g, '+').replace(/_/g, '/');
  return Uint8Array.from(atob(raw + '='.repeat((4 - raw.length % 4) % 4)), c => c.charCodeAt(0));
};
const encode = value => {
  let raw = '';
  new Uint8Array(value).forEach(byte => { raw += String.fromCharCode(byte); });
  return btoa(raw).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
};

export async function signInWithPasskey() {
  const challenge = await authRequest('/sso/passkey/auth/options', { method: 'POST', body: '{}' });
  const publicKey = { ...challenge.publicKey, challenge: decode(challenge.publicKey.challenge) };
  publicKey.allowCredentials = (publicKey.allowCredentials || []).map(item => ({ ...item, id: decode(item.id) }));
  const credential = await navigator.credentials.get({ publicKey });
  const response = {
    id: credential.id,
    rawId: encode(credential.rawId),
    type: credential.type,
    authenticatorAttachment: credential.authenticatorAttachment,
    clientExtensionResults: credential.getClientExtensionResults(),
    response: {
      authenticatorData: encode(credential.response.authenticatorData),
      clientDataJSON: encode(credential.response.clientDataJSON),
      signature: encode(credential.response.signature),
      userHandle: credential.response.userHandle ? encode(credential.response.userHandle) : null,
    },
  };
  return authRequest('/sso/passkey/auth/verify', {
    method: 'POST', body: JSON.stringify({ challenge_id: challenge.challenge_id, credential: response }),
  });
}

export async function enablePushAfterSignIn(permissionPromise) {
  try {
    if (permissionPromise) await permissionPromise;
    if (!window.isSecureContext || !('Notification' in window) || Notification.permission !== 'granted' || !('serviceWorker' in navigator) || !('PushManager' in window)) return;
    const registration = await navigator.serviceWorker.register('/sw.js', { scope: '/' }).then(() => navigator.serviceWorker.ready);
    let subscription = await registration.pushManager.getSubscription();
    if (!subscription) {
      const { key } = await authRequest('/api/v1/push/key');
      subscription = await registration.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: decode(key) });
    }
    await authRequest('/api/v1/push/subscribe', { method: 'POST', body: JSON.stringify(subscription.toJSON()) });
  } catch (error) { console.warn('Push setup was not completed:', error); }
}
