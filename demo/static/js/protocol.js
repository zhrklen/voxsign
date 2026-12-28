// VoxSign canonical encoding and Ed25519 (WebCrypto). Must match demo/protocol.py.
//   canonical = item(DOMAIN) || item(f1) || ...,  item(x) = u32be(len(x)) || x
//   integers (timestamp ms, seq) are u64 big-endian inside an item.

const te = new TextEncoder();
export const MSG_DOMAIN = "VoxSign/msg/v1";
export const ENROLL_DOMAIN = "VoxSign/enroll/v1";
export const REKEY_DOMAIN = "VoxSign/rekey/v1";

function item(bytes) {
  const out = new Uint8Array(4 + bytes.length);
  new DataView(out.buffer).setUint32(0, bytes.length, false);
  out.set(bytes, 4);
  return out;
}

function u64(n) {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, BigInt(n), false);
  return b;
}

function concat(parts) {
  const len = parts.reduce((a, p) => a + p.length, 0);
  const out = new Uint8Array(len);
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}

const s = (x) => te.encode(x);

export function messageBytes(sender, recipient, chat, timestampMs, seq, opus) {
  return concat([s(MSG_DOMAIN), s(sender), s(recipient), s(chat), u64(timestampMs), u64(seq), opus].map(item));
}

export function enrollmentBytes(userId, publicKeyRaw, timestampMs, opus) {
  return concat([s(ENROLL_DOMAIN), s(userId), publicKeyRaw, u64(timestampMs), opus].map(item));
}

export function rekeyBytes(userId, publicKeyRaw, timestampMs) {
  return concat([s(REKEY_DOMAIN), s(userId), publicKeyRaw, u64(timestampMs)].map(item));
}

// ---------- Ed25519 via WebCrypto ----------
export async function ed25519Supported() {
  try {
    if (!window.crypto || !crypto.subtle) return false;
    const k = await crypto.subtle.generateKey({ name: "Ed25519" }, false, ["sign", "verify"]);
    const sig = await crypto.subtle.sign({ name: "Ed25519" }, k.privateKey, new Uint8Array([1]));
    return new Uint8Array(sig).length === 64;
  } catch (e) {
    return false;
  }
}

// The private key is generated NON-extractable: page scripts can use it to sign
// but cannot read its bytes. (Still not secure hardware: assumption V3 is simulated.)
export async function generateKeyPair() {
  const kp = await crypto.subtle.generateKey({ name: "Ed25519" }, false, ["sign", "verify"]);
  const raw = new Uint8Array(await crypto.subtle.exportKey("raw", kp.publicKey));
  return { privateKey: kp.privateKey, publicKeyRaw: raw };
}

export async function sign(privateKey, data) {
  return new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, privateKey, data));
}

export async function verify(publicKeyRaw, data, signature) {
  try {
    const k = await crypto.subtle.importKey("raw", publicKeyRaw, { name: "Ed25519" }, false, ["verify"]);
    return await crypto.subtle.verify({ name: "Ed25519" }, k, signature, data);
  } catch (e) {
    return false;
  }
}

export async function fingerprint(publicKeyRaw) {
  const h = new Uint8Array(await crypto.subtle.digest("SHA-256", publicKeyRaw));
  const hex = Array.from(h.slice(0, 8), (b) => b.toString(16).padStart(2, "0")).join("");
  return hex.match(/.{4}/g).join(" ");
}

export function b64e(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

export function b64d(str) {
  const bin = atob(str);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function defaultChatId(a, b) {
  const [x, y] = [a, b].sort();
  return `dm:${x}:${y}`;
}
