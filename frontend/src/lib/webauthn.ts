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

// PRF inputs arrive base64url-encoded; the browser wants buffers. Keys of
// `evalByCredential` stay base64url credential ids, as the spec says.
function toPrfInputs(prf: any): any {
  if (!prf) return prf
  const values = (v: any) => ({ first: b64urlToBuf(v.first), ...(v.second ? { second: b64urlToBuf(v.second) } : {}) })
  return {
    ...(prf.eval ? { eval: values(prf.eval) } : {}),
    ...(prf.evalByCredential
      ? { evalByCredential: Object.fromEntries(Object.entries(prf.evalByCredential).map(([k, v]) => [k, values(v)])) }
      : {}),
  }
}

function toRequestOptions(o: any): PublicKeyCredentialRequestOptions {
  const extensions = o.extensions?.prf ? { ...o.extensions, prf: toPrfInputs(o.extensions.prf) } : o.extensions
  return {
    ...o,
    challenge: b64urlToBuf(o.challenge),
    allowCredentials: (o.allowCredentials ?? []).map((c: any) => ({ ...c, id: b64urlToBuf(c.id) })),
    ...(extensions ? { extensions } : {}),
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
  const results: any = cred.getClientExtensionResults?.() ?? {}
  const credential = {
    id: cred.id,
    rawId: bufToB64url(cred.rawId),
    type: cred.type,
    // The server doesn't need the PRF result here; keep the credential plain.
    extensions: {},
    response: {
      attestationObject: bufToB64url(r.attestationObject),
      clientDataJSON: bufToB64url(r.clientDataJSON),
      transports: r.getTransports?.() ?? undefined,
    },
  }
  const done = await api.registerFinish({ challenge_id, credential, name: opts.name ?? guessDeviceName() })
  /** `false` when the authenticator said no to PRF; `undefined` if the browser didn't say. */
  const prfEnabled: boolean | undefined = results.prf?.enabled
  return { ...done, prfEnabled }
}

/**
 * Enrol a passkey as a way to unlock the diary (`passkeyId`), or unlock with
 * any passkey that can (no `passkeyId`). Uses the WebAuthn PRF extension: the
 * passkey derives a secret that only it can produce, see docs/encryption-design.md.
 */
export async function vaultWithPasskey(passkeyId?: string) {
  const { challenge_id, options } = await api.vaultPasskeyStart(passkeyId)
  let cred: PublicKeyCredential
  try {
    cred = (await navigator.credentials.get({
      publicKey: toRequestOptions((options as any).publicKey),
    })) as PublicKeyCredential
  } catch (e) {
    throw friendly(e)
  }
  const r = cred.response as AuthenticatorAssertionResponse
  const results: any = cred.getClientExtensionResults?.() ?? {}
  // Browsers return an ArrayBuffer; `new Uint8Array` in bufToB64url also copes with a view.
  const prf = bufToB64url(results.prf?.results?.first)
  const credential = {
    id: cred.id,
    rawId: bufToB64url(cred.rawId),
    type: cred.type,
    extensions: {},
    response: {
      authenticatorData: bufToB64url(r.authenticatorData),
      clientDataJSON: bufToB64url(r.clientDataJSON),
      signature: bufToB64url(r.signature),
      userHandle: bufToB64url(r.userHandle),
    },
  }
  return api.vaultPasskeyFinish({ challenge_id, credential, prf })
}

/** `addUnlockPasskey` couldn't make the passkey unlock. `kept`: it exists anyway. */
export class UnlockPasskeyError extends Error {
  readonly kept: boolean
  constructor(message: string, kept: boolean) {
    super(message)
    this.kept = kept
  }
}

/**
 * Create a passkey and make it unlock the diary (two touches). If that fails
 * (no PRF, or the second touch is cancelled), the new passkey is removed again,
 * unless passkeys also sign in here (`signsIn`): then it's useful, and stays.
 */
export async function addUnlockPasskey(signsIn: boolean) {
  const created = await registerPasskey({})
  try {
    if (created.prfEnabled === false) throw new Error("It doesn't support the PRF extension.")
    return await vaultWithPasskey(created.passkey_id)
  } catch (e) {
    const why = e instanceof Error ? e.message : String(e)
    const advice = 'Use a passphrase instead, or try another browser or security key.'
    if (signsIn) {
      throw new UnlockPasskeyError(`The passkey was added for signing in, but it doesn't unlock your diary. ${why} ${advice}`, true)
    }
    const removed = await api.deletePasskey(created.passkey_id).then(
      () => true,
      () => false,
    )
    throw new UnlockPasskeyError(
      removed
        ? `The new passkey couldn't unlock your diary, so it wasn't kept. ${why} ${advice}`
        : `The new passkey doesn't unlock your diary, and it couldn't be removed again. ${why} ${advice}`,
      !removed,
    )
  }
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
