// Minimal glue between the server's JSON (base64url-encoded binary fields) and
// the browser's WebAuthn API (ArrayBuffers).

import { api } from './api'

const b64urlToBuf = (s: string): ArrayBuffer => {
  const pad = '='.repeat((4 - (s.length % 4)) % 4)
  const bin = atob((s + pad).replace(/-/g, '+').replace(/_/g, '/'))
  const out = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i)
  return out.buffer
}

const bufToB64url = (buf: ArrayBuffer | null | undefined): string | undefined => {
  if (!buf) return undefined
  const bytes = new Uint8Array(buf)
  let bin = ''
  for (const b of bytes) bin += String.fromCharCode(b)
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

/* eslint-disable @typescript-eslint/no-explicit-any */
function toCreationOptions(o: any): PublicKeyCredentialCreationOptions {
  return {
    ...o,
    challenge: b64urlToBuf(o.challenge),
    user: { ...o.user, id: b64urlToBuf(o.user.id) },
    excludeCredentials: (o.excludeCredentials ?? []).map((c: any) => ({ ...c, id: b64urlToBuf(c.id) })),
  }
}

function toRequestOptions(o: any): PublicKeyCredentialRequestOptions {
  return {
    ...o,
    challenge: b64urlToBuf(o.challenge),
    allowCredentials: (o.allowCredentials ?? []).map((c: any) => ({ ...c, id: b64urlToBuf(c.id) })),
  }
}

export const passkeysSupported = () =>
  typeof window !== 'undefined' && !!window.PublicKeyCredential && !!navigator.credentials

function friendly(err: unknown): Error {
  if (err instanceof DOMException) {
    if (err.name === 'NotAllowedError') return new Error('The passkey prompt was cancelled or timed out.')
    if (err.name === 'InvalidStateError') return new Error('This device already has a passkey for Tidemark.')
    if (err.name === 'SecurityError')
      return new Error('Passkeys need a secure origin (https or localhost) matching the server configuration.')
  }
  return err instanceof Error ? err : new Error(String(err))
}

export async function registerPasskey(opts: {
  username?: string
  display_name?: string
  setup_token?: string
  name?: string
}) {
  const { challenge_id, options } = await api.registerStart(opts)
  let cred: PublicKeyCredential
  try {
    cred = (await navigator.credentials.create({
      publicKey: toCreationOptions((options as any).publicKey),
    })) as PublicKeyCredential
  } catch (e) {
    throw friendly(e)
  }
  const r = cred.response as AuthenticatorAttestationResponse
  const credential = {
    id: cred.id,
    rawId: bufToB64url(cred.rawId),
    type: cred.type,
    extensions: cred.getClientExtensionResults?.() ?? {},
    response: {
      attestationObject: bufToB64url(r.attestationObject),
      clientDataJSON: bufToB64url(r.clientDataJSON),
      transports: r.getTransports?.() ?? undefined,
    },
  }
  return api.registerFinish({ challenge_id, credential, name: opts.name ?? guessDeviceName() })
}

export async function loginWithPasskey() {
  const { challenge_id, options } = await api.loginStart()
  let cred: PublicKeyCredential
  try {
    cred = (await navigator.credentials.get({
      publicKey: toRequestOptions((options as any).publicKey),
    })) as PublicKeyCredential
  } catch (e) {
    throw friendly(e)
  }
  const r = cred.response as AuthenticatorAssertionResponse
  const credential = {
    id: cred.id,
    rawId: bufToB64url(cred.rawId),
    type: cred.type,
    extensions: cred.getClientExtensionResults?.() ?? {},
    response: {
      authenticatorData: bufToB64url(r.authenticatorData),
      clientDataJSON: bufToB64url(r.clientDataJSON),
      signature: bufToB64url(r.signature),
      userHandle: bufToB64url(r.userHandle),
    },
  }
  return api.loginFinish({ challenge_id, credential })
}

export function guessDeviceName(): string {
  const ua = navigator.userAgent
  if (/iPhone/.test(ua)) return 'iPhone'
  if (/iPad/.test(ua)) return 'iPad'
  if (/Android/.test(ua)) return 'Android'
  if (/Mac OS X/.test(ua)) return 'Mac'
  if (/Windows/.test(ua)) return 'Windows PC'
  if (/Linux/.test(ua)) return 'Linux'
  return 'Passkey'
}
