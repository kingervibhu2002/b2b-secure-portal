// App-level wiring: holds the JWT in memory and builds the secure client around it.
//
// The access token lives only in this module's memory: not localStorage, sessionStorage or cookies, so an XSS
// payload can't lift it from storage, and a reload simply means logging in again.

import { createSecureClient } from './secureClient';

export function readTrustedKeys(env = import.meta.env) {
  return (env.VITE_SIGNING_PUBLIC_KEYS || '')
    .split(',')
    .map((k) => k.trim())
    .filter(Boolean);
}

export function createPortal({ trustedSigningKeys, baseURL = '', onUnauthorized, onTrace }) {
  let accessToken = null;

  const client = createSecureClient({
    baseURL,
    trustedSigningKeys,
    getAccessToken: () => accessToken,
    onUnauthorized: () => {
      accessToken = null;
      onUnauthorized?.();
    },
    onTrace,
  });

  async function login(username, password) {
    const { data } = await client.api.post('/auth/login', { username, password }, { skipEncryption: true });
    accessToken = data.accessToken;
    // Handshake right after login (and only then), so the first data call doesn't wait for it.
    await client.ensureSession();
    return data.user;
  }

  async function logout() {
    try {
      if (accessToken) await client.api.post('/auth/logout', null, { skipEncryption: true });
    } finally {
      accessToken = null;
      client.clearSession();
    }
  }

  return { ...client, login, logout };
}
