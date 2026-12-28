// Used by test_protocol.py: runs the browser protocol module under Node (WebCrypto)
// and prints canonical bytes and signatures as JSON.
import * as P from "../static/js/protocol.js";

const toHex = (b) => Buffer.from(b).toString("hex");
const opus = new Uint8Array(768);
for (let i = 0; i < 768; i++) opus[i] = i % 256;

const kp = await P.generateKeyPair();
const msg = P.messageBytes("alice", "bob", "dm:alice:bob", 1731600000123, 7, opus);
const sig = await P.sign(kp.privateKey, msg);
const enr = P.enrollmentBytes("alice", kp.publicKeyRaw, 1731600000123, opus);
const enrSig = await P.sign(kp.privateKey, enr);
const rk = P.rekeyBytes("alice", kp.publicKeyRaw, 1731600000123);
if (!(await P.verify(kp.publicKeyRaw, msg, sig))) throw new Error("JS self-verify failed");
const bad = msg.slice(); bad[bad.length - 1] ^= 1;
if (await P.verify(kp.publicKeyRaw, bad, sig)) throw new Error("JS verify accepted tampered data");

console.log(JSON.stringify({
  canonical_hex: toHex(msg), sig: P.b64e(sig), pub: P.b64e(kp.publicKeyRaw),
  fingerprint: await P.fingerprint(kp.publicKeyRaw),
  enroll_hex: toHex(enr), enroll_sig: P.b64e(enrSig), rekey_hex: toHex(rk),
}));
