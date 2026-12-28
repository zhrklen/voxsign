// Browser-side key storage (simulated device). Private keys are non-extractable
// CryptoKey objects kept in IndexedDB; falls back to memory if IndexedDB fails.
// Slots: "<user>" = the real user's device key, "attacker:<user>" = the key an
// attacker registered for that account (S2a).

const DB_NAME = "voxsign-demo";
const STORE = "keys";
const memory = new Map();
let dbPromise = null;
export let usingMemoryOnly = false;

function openDb() {
  if (!dbPromise) {
    dbPromise = new Promise((resolve, reject) => {
      const req = indexedDB.open(DB_NAME, 1);
      req.onupgradeneeded = () => req.result.createObjectStore(STORE);
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
    });
  }
  return dbPromise;
}

async function tx(mode, fn) {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const t = db.transaction(STORE, mode);
    const st = t.objectStore(STORE);
    const req = fn(st);
    t.oncomplete = () => resolve(req ? req.result : undefined);
    t.onerror = () => reject(t.error);
    t.onabort = () => reject(t.error);
  });
}

export async function putKey(slot, entry) {
  memory.set(slot, entry);
  try { await tx("readwrite", (st) => st.put(entry, slot)); }
  catch (e) { usingMemoryOnly = true; }
}

export async function getKey(slot) {
  if (memory.has(slot)) return memory.get(slot);
  try {
    const v = await tx("readonly", (st) => st.get(slot));
    if (v) memory.set(slot, v);
    return v || null;
  } catch (e) { usingMemoryOnly = true; return null; }
}

export async function listSlots() {
  try {
    const keys = await tx("readonly", (st) => st.getAllKeys());
    return Array.from(new Set([...(keys || []), ...memory.keys()]));
  } catch (e) { return Array.from(memory.keys()); }
}

export async function clearAll() {
  memory.clear();
  try { await tx("readwrite", (st) => st.clear()); } catch (e) { /* memory only */ }
  for (const k of Object.keys(localStorage)) if (k.startsWith("voxsign.")) localStorage.removeItem(k);
}

// Sequence numbers are scoped to (sender key fingerprint, chat), like a device session.
export function nextSeq(fp, chat) {
  const k = `voxsign.seq.${fp}.${chat}`;
  const n = parseInt(localStorage.getItem(k) || "0", 10) + 1;
  localStorage.setItem(k, String(n));
  return n;
}

// After a server "reset demo" the epoch changes; local keys and counters are wiped.
export async function syncEpoch(epoch) {
  const k = "voxsign.epoch";
  const old = localStorage.getItem(k);
  if (old !== epoch) {
    await clearAll();
    localStorage.setItem(k, epoch);
    return old !== null;
  }
  return false;
}

// Receiver-side TOFU pins kept by THIS browser (independent of the server's device
// state): slot "pin:<receiver>:<sender>" holds the list of sender public keys (base64)
// this receiver has accepted, first-seen key first. ':' cannot occur in user ids.
export async function getPins(receiver, sender) {
  return (await getKey(`pin:${receiver}:${sender}`)) || [];
}

export async function addPin(receiver, sender, publicKeyB64) {
  const pins = await getPins(receiver, sender);
  if (!pins.includes(publicKeyB64)) await putKey(`pin:${receiver}:${sender}`, [...pins, publicKeyB64]);
}
