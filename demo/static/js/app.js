// VoxSign demo frontend. Plain ES modules, no build step, no CDN.
// All dynamic data is rendered with textContent / setAttribute (see el()), never innerHTML.
import * as P from "./protocol.js?v=5";
import * as K from "./keystore.js?v=5";

const S = {
  status: null,
  accounts: [],
  deliveries: [],
  slots: new Set(),
  localFp: {},         // user -> fingerprint of the key this browser holds
  serverOffset: 0,
  panels: [],
  lastOpus: {},        // user -> last recorded/encoded Opus bytes (used by S3 when no file is chosen)
  logAfter: 0,
  logCount: 0,
  encodeCache: null,   // {key, bytes}
  expect: [],          // attack outcomes waiting for the recipient's device
};
let uid = 0;

// ---------------------------------------------------------------- helpers
const $ = (id) => document.getElementById(id);
const nowMs = () => Date.now() + S.serverOffset;

function el(tag, attrs = {}, ...children) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "class") e.className = v;
    else if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
    else if (v !== undefined && v !== null && v !== false) e.setAttribute(k, v === true ? "" : v);
  }
  for (const c of children.flat(Infinity)) {
    if (c === null || c === undefined || c === false) continue;
    e.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return e;
}

const SVG_NS = "http://www.w3.org/2000/svg";
const ICONS = {
  check: ["M5 12.5l4.5 4.5L19 7"],
  cross: ["M6.5 6.5l11 11", "M17.5 6.5l-11 11"],
  shield: ["M12 3l8 3v6c0 5-3.4 8.2-8 9c-4.6-.8-8-4-8-9V6z", "M8.5 12l2.5 2.5 4.5-5"],
  alert: ["M12 3.5L22 20.5H2z", "M12 10v4.5", "M12 17.5v.5"],
  octagon: ["M8 3h8l5 5v8l-5 5H8l-5-5V8z", "M9.5 9.5l5 5", "M14.5 9.5l-5 5"],
  ban: ["M12 3a9 9 0 1 0 0 18a9 9 0 1 0 0-18z", "M5.7 5.7l12.6 12.6"],
  mic: ["M12 3a3 3 0 0 1 3 3v6a3 3 0 0 1-6 0V6a3 3 0 0 1 3-3z", "M5 11a7 7 0 0 0 14 0", "M12 18v3"],
  stop: ["M7 7h10v10H7z"],
  upload: ["M12 16V4", "M7 9l5-5 5 5", "M4 16v4h16v-4"],
  send: ["M4 12l16-8-6 16-3-7z"],
  key: ["M14.5 9.5a4 4 0 1 1-8 0a4 4 0 1 1 8 0z", "M13.5 12.5L20 19", "M17 16l2-2"],
  swap: ["M7 7h11l-3-3", "M17 17H6l3 3"],
  close: ["M6 6l12 12", "M18 6L6 18"],
  dots: ["M6 12h.01", "M12 12h.01", "M18 12h.01"],
};
function icon(name, size = 16) {
  const s = document.createElementNS(SVG_NS, "svg");
  for (const [k, v] of Object.entries({ viewBox: "0 0 24 24", width: size, height: size, fill: "none",
    stroke: "currentColor", "stroke-width": "2.2", "stroke-linecap": "round", "stroke-linejoin": "round",
    "aria-hidden": "true", focusable: "false" })) s.setAttribute(k, String(v));
  for (const d of ICONS[name]) {
    const p = document.createElementNS(SVG_NS, "path");
    p.setAttribute("d", d);
    s.append(p);
  }
  return s;
}

function toast(msg, isError = false) {
  const t = el("div", { class: "toast" + (isError ? " error" : "") }, msg);
  $("toasts").append(t);
  setTimeout(() => t.remove(), isError ? 9000 : 5000);
}

function announce(msg) {
  const a = $("sr-announce");
  a.textContent = "";
  setTimeout(() => { a.textContent = msg; }, 50);
}

async function api(path, opts = {}) {
  const r = await fetch(path, opts);
  if (!r.ok) {
    let msg = r.statusText;
    try { const j = await r.json(); msg = typeof j.detail === "string" ? j.detail : JSON.stringify(j.detail); }
    catch (e) { /* not json */ }
    throw new Error(`${r.status}: ${msg}`);
  }
  return r;
}
const getJson = async (p) => (await api(p)).json();
const postJson = async (p, body) => (await api(p, {
  method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) })).json();
const postForm = async (p, fields) => {
  const fd = new FormData();
  for (const [k, v] of Object.entries(fields)) fd.append(k, v);
  return (await api(p, { method: "POST", body: fd })).json();
};

function guard(fn) {
  return async (...a) => {
    try { await fn(...a); } catch (e) { console.error(e); toast(e.message || String(e), true); }
  };
}

const fmt = (v, d = 3) => (v === null || v === undefined ? "n/a" : Number(v).toFixed(d));
const kb = (n) => `${(n / 1024).toFixed(1)} kB`;
const sanitizeId = (s) => (s || "").toLowerCase().replace(/[^a-z0-9_-]/g, "").slice(0, 32);
const opusBlob = (bytes) => new Blob([bytes], { type: "application/octet-stream" });
const shortFp = (fp) => (fp || "").split(" ").slice(0, 2).join(" ");
const mmss = (s) => `${Math.floor(s / 60)}:${String(Math.floor(s % 60)).padStart(2, "0")}`;
const sniffType = (b) => (b[0] === 0x4f && b[1] === 0x67 ? "audio/ogg" : b[0] === 0x1a && b[1] === 0x45 ? "audio/webm" : "");
const account = (u) => S.accounts.find((a) => a.user_id === u) || null;
const NEW_USER = "__new_user__";
const NAME_POOL = ["alice", "bob", "carol", "dave", "erin", "frank", "grace", "heidi"];

// A free name for a new user: not an account and not shown in another panel.
function suggestName() {
  const taken = (u) => account(u) || S.panels.some((p) => p.user === u);
  return NAME_POOL.find((u) => !taken(u)) || `user${Date.now() % 10000}`;
}

function micErrorText(e) {
  const n = e && e.name;
  const why = n === "NotAllowedError" || n === "SecurityError" ? "microphone permission was denied"
    : n === "NotFoundError" || n === "OverconstrainedError" ? "no microphone was found"
    : n === "NotReadableError" ? "the microphone is in use by another app"
    : !navigator.mediaDevices ? "this page cannot access a microphone"
    : (e && e.message) || "unknown error";
  return `Microphone not available (${why}). Use "Upload wav/flac" instead, ` +
    "e.g. ~/voxsign_data/release_in_the_wild/11.wav.";
}

// Visible error banner instead of a silent stop. key: one banner line per source.
const errors = new Map();
function showError(key, msg) {
  errors.set(key, msg);
  renderErrors();
}
function clearError(key) {
  if (errors.delete(key)) renderErrors();
}
function renderErrors() {
  const b = $("app-error");
  if (!b) return;
  b.classList.toggle("hidden", errors.size === 0);
  b.replaceChildren(...[...errors.values()].map((m) => el("div", {}, m)));
}
window.addEventListener("error", (e) => showError("js", `Something went wrong in the page: ${e.message}. ` +
  "Try a hard reload (Cmd+Shift+R)."));
window.addEventListener("unhandledrejection", (e) => showError("js", `Something went wrong in the page: ` +
  `${(e.reason && e.reason.message) || e.reason}. Try a hard reload (Cmd+Shift+R).`));

function avatar(name, small = false) {
  let h = 0;
  for (const ch of name || "?") h = (h * 31 + ch.charCodeAt(0)) % 360;
  return el("span", { class: "avatar" + (small ? " sm" : ""), style: `background:hsl(${h} 52% 38%)`,
    "aria-hidden": "true" }, (name || "?")[0]);
}

function chip(text, kind = "", attrs = {}) {
  return el("span", { class: `chip ${kind ? "chip-" + kind : ""}`, ...attrs },
    kind && kind !== "info" && kind !== "solid-bad" ? el("span", { class: "dot" }) : null, text);
}

function fillSelect(sel, options, keep = true) {
  const prev = sel.value;
  const sig = JSON.stringify(options);
  if (sel.dataset.sig === sig) return;
  sel.dataset.sig = sig;
  sel.replaceChildren();
  for (const o of options) sel.append(el("option", { value: o.value }, o.label));
  if (keep && options.some((o) => o.value === prev)) sel.value = prev;
}

function bitrateOptions(sel) {
  fillSelect(sel, (S.status?.bitrates || [24000, 8000]).map((b) => ({
    value: String(b), label: `${b / 1000} kbit/s${b === 8000 ? " (low bit rate)" : " (normal)"}` })));
}

// Segmented control built from native radio buttons (keyboard accessible by default).
function segmented(label, current) {
  const name = `br-${++uid}`;
  const group = el("div", { class: "segmented", role: "radiogroup", "aria-label": label });
  for (const b of S.status?.bitrates || [24000, 8000]) {
    const inp = el("input", { type: "radio", name, value: String(b), checked: String(b) === String(current) });
    group.append(el("label", {}, inp, el("span", {}, `${b / 1000} kbit/s${b === 8000 ? " low" : ""}`)));
  }
  return { el: group, get value() { return group.querySelector("input:checked")?.value || "24000"; },
    set value(v) { const i = group.querySelector(`input[value="${Number(v)}"]`); if (i) i.checked = true; } };
}

// File picker styled as a button; the real input stays focusable for keyboard users.
function filePicker(text, role) {
  const input = el("input", { type: "file", class: "visually-hidden", accept: ".wav,.flac,audio/*", "data-role": role });
  const lab = el("label", { class: "btn btn-secondary file-btn" }, input, icon("upload"), el("span", {}, text));
  return { el: lab, input };
}

// ---------------------------------------------------------------- audio
function pickMime() {
  if (!window.MediaRecorder) return null;
  for (const m of ["audio/webm;codecs=opus", "audio/ogg;codecs=opus", "audio/mp4;codecs=opus"]) {
    if (MediaRecorder.isTypeSupported(m)) return m;
  }
  return null;
}

class Recorder {
  // onTick(seconds) while recording; onDone(bytes) once, after a manual or automatic stop.
  async start(bitrate, maxSeconds, onTick, onDone) {
    const mime = pickMime();
    if (!mime) throw new Error("This browser cannot record Opus with MediaRecorder. Use the upload (testing) path.");
    this.stream = await navigator.mediaDevices.getUserMedia({ audio: { channelCount: 1 } });
    this.chunks = [];
    this.mime = mime;
    this.max = maxSeconds;
    this.mr = new MediaRecorder(this.stream, { mimeType: mime, audioBitsPerSecond: Number(bitrate) });
    this.mr.ondataavailable = (e) => { if (e.data.size) this.chunks.push(e.data); };
    this.mr.onstop = async () => {
      clearInterval(this.iv);
      clearTimeout(this.timer);
      this.stream.getTracks().forEach((t) => t.stop());
      const bytes = new Uint8Array(await new Blob(this.chunks, { type: mime }).arrayBuffer());
      onDone(bytes);
    };
    const t0 = Date.now();
    this.mr.start();
    onTick(0);
    this.iv = setInterval(() => onTick((Date.now() - t0) / 1000), 250);
    this.timer = setTimeout(() => this.stop(), maxSeconds * 1000);
  }
  stop() { if (this.mr && this.mr.state !== "inactive") this.mr.stop(); }
  get active() { return !!this.mr && this.mr.state === "recording"; }
}

// ATTACK / TESTING PATH: wav/flac -> server-side Opus (audio_utils.opus_encode) -> bytes to sign here.
async function encodeFile(file, bitrate) {
  const key = `${file.name}|${file.size}|${file.lastModified}|${bitrate}`;
  if (S.encodeCache && S.encodeCache.key === key) return S.encodeCache.bytes;
  const fd = new FormData();
  fd.append("file", file);
  fd.append("bitrate", String(bitrate));
  const r = await api("/api/encode", { method: "POST", body: fd });
  const bytes = new Uint8Array(await r.arrayBuffer());
  S.encodeCache = { key, bytes };
  return bytes;
}

// ---------------------------------------------------------------- protocol actions
async function enrollAccount(userId, slot, opus, bitrate, source) {
  const kp = await P.generateKeyPair();
  const ts = nowMs();
  const sig = await P.sign(kp.privateKey, P.enrollmentBytes(userId, kp.publicKeyRaw, ts, opus));
  const acct = await postForm("/api/enroll", {
    user_id: userId, public_key: P.b64e(kp.publicKeyRaw), timestamp_ms: String(ts),
    signature: P.b64e(sig), bitrate: String(bitrate), source, audio: opusBlob(opus),
  });
  await K.putKey(slot, { userId, privateKey: kp.privateKey, publicKeyRaw: kp.publicKeyRaw, created: ts });
  return acct;
}

async function rekeyAccount(userId, slot, reason) {
  const kp = await P.generateKeyPair();
  const ts = nowMs();
  const sig = await P.sign(kp.privateKey, P.rekeyBytes(userId, kp.publicKeyRaw, ts));
  const r = await postForm("/api/rekey", {
    user_id: userId, public_key: P.b64e(kp.publicKeyRaw), timestamp_ms: String(ts),
    signature: P.b64e(sig), reason,
  });
  await K.putKey(slot, { userId, privateKey: kp.privateKey, publicKeyRaw: kp.publicKeyRaw, created: ts });
  return r;
}

// Signs Opus bytes + timestamp + seq + sender/recipient/chat ids, then (only for S3)
// modifies the payload AFTER signing, as a network attacker would.
async function sendSigned({ sender, slot, recipient, chat, opus, bitrate, tag = "normal", tamper = null }) {
  const entry = await K.getKey(slot);
  if (!entry) throw new Error(`no local key for '${slot}' in this browser`);
  const fp = await P.fingerprint(entry.publicKeyRaw);
  const seq = K.nextSeq(fp, chat);
  const ts = nowMs();
  const sig = await P.sign(entry.privateKey, P.messageBytes(sender, recipient, chat, ts, seq, opus));
  let payload = opus;
  if (tamper === "flip") {
    payload = opus.slice();
    payload[Math.floor(payload.length / 2)] ^= 0x01;
  } else if (tamper === "truncate") {
    payload = opus.slice(0, Math.floor(opus.length * 0.6));
  }
  return postForm("/api/messages", {
    sender_id: sender, recipient_id: recipient, chat_id: chat, timestamp_ms: String(ts),
    seq: String(seq), signature: P.b64e(sig), bitrate: String(bitrate || 0), tag, audio: opusBlob(payload),
  });
}

// ---------------------------------------------------------------- message cards
const LABEL_ICON = { Safe: "shield", Suspicious: "alert", Dangerous: "octagon", Rejected: "ban" };
const BADGE = {
  first_contact: ["New contact (unverified)", "info"],
  key_changed: ["KEY CHANGED", "solid-bad"],
  flagged_account: ["Flagged account", "warn"],
};
const CHECKS = [
  ["sender_key", "Sender key"], ["signature", "Signature"], ["sender_binding", "Sender"],
  ["recipient_binding", "Recipient"], ["chat_binding", "Chat"], ["timestamp", "Time"], ["sequence", "Sequence"],
];
const CHECK_NAME = Object.fromEntries(CHECKS);
const reasonText = (reasons) => reasons.map((r) => (CHECK_NAME[r] || r).toLowerCase()).join(", ");

function labelBadge(label) {
  return el("span", { class: "label", "data-label": label }, icon(LABEL_ICON[label] || "ban"), label);
}

// Horizontal risk meter: value bar with the threshold marked. Server decides "above".
function riskMeter(name, r, lo, hi, digits) {
  const pos = (v) => Math.min(100, Math.max(0, ((v - lo) / (hi - lo)) * 100));
  const has = r.value !== null && r.value !== undefined;
  const above = !!r.above;
  const desc = has ? `${name} ${fmt(r.value, digits)}, threshold ${fmt(r.threshold, digits)}, ` +
    (above ? "above threshold" : "below threshold") : `${name} not available, counted as above threshold`;
  return el("div", { class: "meter" + (above ? " is-above" : ""), role: "meter", "aria-label": desc,
    "aria-valuemin": String(lo), "aria-valuemax": String(hi), "aria-valuenow": has ? String(r.value) : String(hi) },
    el("div", { class: "meter-top" }, el("span", { class: "name" }, name),
      el("span", { class: "val" }, has ? fmt(r.value, digits) : "n/a")),
    el("div", { class: "meter-track", "aria-hidden": "true" },
      el("div", { class: "meter-fill", style: `width:${has ? pos(r.value) : 100}%` }),
      el("div", { class: "meter-mark", style: `left:${pos(r.threshold)}%`, title: `threshold ${fmt(r.threshold, digits)}` })),
    el("div", { class: "meter-foot" }, above ? el("b", {}, "Above") : "Below",
      ` threshold ${fmt(r.threshold, digits)}`, r.provisional ? " (provisional)" : "",
      r.note ? `, ${r.note}` : ""));
}

function checkChip(text, state, title) {
  const cls = state === true ? "is-ok" : state === false ? "is-fail" : "is-pending";
  const ic = state === true ? "check" : state === false ? "cross" : "dots";
  return el("span", { class: `check ${cls}`, title: title || "",
    "aria-label": `${text}: ${state === true ? "pass" : state === false ? "fail" : "checking"}` }, icon(ic, 12), text);
}

// ---------------------------------------------------------------- panels
class Panel {
  constructor(user) {
    this.user = user;
    this.root = el("article", { class: "panel card", "aria-label": `User panel ${user}` });
    this.recorder = new Recorder();
    this.reset();
  }

  reset() {
    this.mode = null;
    this.rendered = new Set();
    this.browserRejected = new Set();
    this.serverRejected = 0;
    this.shownCount = 0;
    this.sample = null;    // {opus, bitrate, source}
    this.primed = false;
    this.brInit = false;
  }

  switchTo(user) {
    if (!user) return;
    this.user = user;
    this.root.setAttribute("aria-label", `User panel ${user}`);
    this.reset();
    savePanels();
    this.refresh();
  }

  async computeMode() {
    const acct = account(this.user);
    if (!acct) return "enroll";
    return (await K.getKey(this.user)) ? "main" : "nokey";
  }

  async refresh() {
    if (this.busy) return;
    this.busy = true;
    try { await this.refreshInner(); } finally { this.busy = false; }
  }

  async refreshInner() {
    const mode = await this.computeMode();
    if (mode !== this.mode) {
      if (this.recorder.active) this.recorder.stop();
      this.mode = mode;
      this.rendered = new Set();
      this.browserRejected = new Set();
      this.root.replaceChildren(this.buildHead());
      if (mode === "enroll") this.buildEnroll();
      else this.buildMain(mode);
    }
    this.updateUserSelect();
    if (mode === "enroll" && this.updateEnroll) this.updateEnroll();
    await this.updateChips();
    if (mode !== "enroll") {
      this.updateSendState();
      await this.pollInbox();
    }
  }

  // ---------- header: avatar, user dropdown, status chips, close ----------
  buildHead() {
    this.userSel = el("select", { class: "user-select", "aria-label": "User shown in this panel" });
    this.userSel.onchange = () => {
      const v = this.userSel.value;
      if (v === NEW_USER) this.switchTo(suggestName());
      else this.switchTo(v);
    };
    this.updateUserSelect();
    const closeBtn = el("button", { class: "icon-btn", type: "button", "aria-label": `Close ${this.user}'s panel`,
      title: "Close panel" }, icon("close", 18));
    closeBtn.onclick = () => removePanel(this);
    this.chipsEl = el("div", { class: "chips" });
    return el("div", { class: "panel-head" }, avatar(this.user),
      el("div", { class: "grow" },
        el("label", { class: "user-pick" }, el("span", { class: "visually-hidden" }, "Show user"), this.userSel),
        this.chipsEl),
      el("div", { class: "panel-actions" }, closeBtn));
  }

  updateUserSelect() {
    if (!this.userSel) return;
    const opts = S.accounts.map((a) => ({ value: a.user_id, label: a.user_id }));
    if (!account(this.user)) opts.push({ value: this.user, label: `${this.user} (new, not created yet)` });
    opts.push({ value: NEW_USER, label: "+ New user..." });
    fillSelect(this.userSel, opts, false);
    this.userSel.value = this.user;
  }

  async updateChips() {
    const a = account(this.user);
    const chips = [];
    if (!a) {
      chips.push(chip("Not registered yet", "warn"));
    } else {
      const key = await K.getKey(this.user);
      const localFp = key ? await P.fingerprint(key.publicKeyRaw) : null;
      chips.push(chip(`Key ${shortFp(a.fingerprint)}`, "", { title: `Directory key v${a.key_version}: ${a.fingerprint}` }));
      chips.push(chip(`Opus ${a.enroll_bitrate / 1000} kbit/s`));
      const thr = S.status?.thresholds?.aasist_spoof_risk?.value;
      const det = `enrollment spoof risk ${fmt(a.enroll_spoof_risk, 2)}, threshold ${fmt(thr, 2)}`;
      chips.push(a.flagged ? chip("Flagged at enrollment", "warn", { title: det })
        : chip("Enrollment passed detector", "ok", { title: det }));
      if (a.has_template) chips.push(chip("Protected template", "info", { title: "Only the 192-bit protected template is stored" }));
      if (!localFp) chips.push(chip("No key in this browser", "bad"));
      else if (localFp !== a.fingerprint) {
        chips.push(chip("Browser key replaced in directory", "bad",
          { title: `This browser holds ${localFp}; the directory now lists ${a.fingerprint}` }));
        const rk = el("button", { class: "btn btn-secondary btn-sm", type: "button" }, icon("key", 14), "Register a new key");
        rk.onclick = guard(async () => {
          await rekeyAccount(this.user, this.user, "re-registration from this browser");
          toast(`New key registered for '${this.user}'. Contacts will see a key-change warning.`);
          await refreshAccounts();
          this.refresh();
        });
        chips.push(rk);
      }
    }
    const sig = JSON.stringify(chips.map((c) => [c.textContent, c.className, c.title || ""]));
    if (this.chipsSig !== sig) { this.chipsSig = sig; this.chipsEl.replaceChildren(...chips); }
  }

  // ---------- shared recording / upload block ----------
  audioSource({ maxSeconds, recordLabel, onReady, getBitrate }) {
    const recBtn = el("button", { class: "btn btn-record", type: "button" }, icon("mic"), recordLabel);
    const status = el("span", { class: "rec-status", "aria-live": "polite" });
    const fp = filePicker("Upload wav/flac", "upload");
    const preview = el("div", { class: "sample hidden" });
    const setReady = (opus, bitrate, source, note) => {
      this.sample = { opus, bitrate, source };
      preview.classList.remove("hidden");
      preview.replaceChildren(
        el("span", { class: "hint" }, note),
        el("audio", { controls: true, src: URL.createObjectURL(new Blob([opus], { type: sniffType(opus) })),
          "aria-label": "Preview of the sample" }));
      onReady();
    };
    recBtn.onclick = guard(async () => {
      if (this.recorder.active) { this.recorder.stop(); return; }
      const br = getBitrate();
      status.classList.remove("rec-error");
      try {
        await this.recorder.start(br, maxSeconds,
        (s) => { status.replaceChildren(el("span", { class: "rec-dot", "aria-hidden": "true" }),
          `Recording ${mmss(s)} / ${mmss(maxSeconds)}`); },
        (opus) => {
          recBtn.replaceChildren(icon("mic"), recordLabel);
          status.replaceChildren();
          setReady(opus, br, "microphone", `Recorded ${kb(opus.length)} of Opus (${this.recorder.mime}).`);
          announce("Recording stopped, sample ready.");
        });
      } catch (e) {
        status.classList.add("rec-error");
        status.textContent = micErrorText(e);
        announce(status.textContent);
        return;
      }
      recBtn.replaceChildren(icon("stop"), "Stop recording");
      announce("Recording started.");
    });
    fp.input.onchange = guard(async () => {
      const f = fp.input.files[0];
      if (!f) return;
      status.textContent = "Converting to Opus on the server...";
      const br = getBitrate();
      const opus = await encodeFile(f, br);
      status.textContent = "";
      setReady(opus, br, `upload (testing path): ${f.name}`,
        `${f.name} converted to ${kb(opus.length)} of Opus at ${br / 1000} kbit/s (testing path).`);
    });
    return el("div", { class: "body" },
      el("div", { class: "row" }, recBtn, fp.el),
      el("span", { class: "hint" }, "Upload is the testing path: the wav/flac is converted to Opus on the server."),
      status, preview);
  }

  // ---------- enrollment view ----------
  buildEnroll() {
    const nameIn = el("input", { type: "text", size: 16, value: this.user, "data-role": "name",
      "aria-label": "Name of the new user" });
    const br = segmented("Opus bit rate for the enrollment sample", S.status?.default_bitrate || 24000);
    const create = el("button", { class: "btn btn-primary", type: "button", disabled: true, "data-role": "create" },
      icon("key"), "Create account");
    const hint = el("span", { class: "hint", "aria-live": "polite" });
    const update = () => {
      const name = sanitizeId(nameIn.value);
      let h = "";
      if (!name) h = "Type a name (a-z, 0-9, _ or -).";
      else if (account(name)) h = `'${name}' already exists: pick it from the list above.`;
      else if (!this.sample) h = "Record or upload a voice sample first.";
      else h = `Ready: creates '${name}' with this sample.`;
      create.disabled = !(name && !account(name) && this.sample);
      if (hint.textContent !== h) hint.textContent = h;
    };
    this.updateEnroll = update;
    nameIn.oninput = update;
    const source = this.audioSource({ maxSeconds: 12, recordLabel: "Record voice sample", getBitrate: () => br.value,
      onReady: update });
    create.onclick = guard(async () => {
      const name = sanitizeId(nameIn.value);
      if (!this.sample || !name) return;
      create.disabled = true;
      hint.textContent = "Generating the key pair in the browser, signing and enrolling...";
      try {
        const a = await enrollAccount(name, name, this.sample.opus, this.sample.bitrate, this.sample.source);
        S.lastOpus[name] = this.sample.opus;
        toast(`Account '${name}' created. Key ${a.fingerprint}. Enrollment spoof risk ` +
          `${fmt(a.enroll_spoof_risk, 2)}${a.flagged ? ": account FLAGGED (not rejected)" : ""}.`);
        await refreshAccounts();
        this.switchTo(name);
      } finally {
        update();
      }
    });
    update();
    this.root.append(el("section", { class: "subcard", "aria-label": "Create a new account" },
      el("h3", {}, "Create a new account"),
      el("div", { class: "field-row" },
        el("label", { class: "field" }, el("span", { class: "field-label" }, "Name"), nameIn),
        el("div", { class: "field" }, el("span", { class: "field-label" }, "Opus bit rate"), br.el)),
      el("div", { class: "field" }, el("span", { class: "field-label" }, "Voice sample (5 to 10 seconds)"), source),
      el("div", { class: "row" }, create, hint),
      el("details", { class: "msg-details" }, el("summary", {}, "What happens when I press Create account?"),
        el("p", { class: "hint" }, "The browser generates an Ed25519 key pair. The private key stays in this browser; " +
          "the public key goes to the key directory. The sample is sent as Opus. The server runs AASIST on it " +
          "(the account is flagged, not rejected, if it looks spoofed), extracts an ECAPA-TDNN embedding and stores " +
          "only the protected 192-bit template. The projection key is kept in a separate KMS store."))));
  }

  // ---------- main view ----------
  buildMain(mode) {
    if (mode === "nokey") {
      const rk = el("button", { class: "btn btn-secondary", type: "button" }, icon("key"), "Register a new key here");
      rk.onclick = guard(async () => {
        await rekeyAccount(this.user, this.user, "re-registration from this browser");
        toast(`New key registered for '${this.user}'. Contacts will see a key-change warning.`);
        await refreshAccounts();
        this.refresh();
      });
      this.root.append(el("div", { class: "banner-inline" },
        el("p", {}, "This account exists, but this browser holds no private key for it (another browser, or the " +
          "local data was cleared). You can read the inbox; to send, register a new key."), el("div", { class: "row" }, rk)));
    } else {
      this.root.append(this.buildSendBox());
    }
    this.keyWarnEl = el("div", { class: "inbox" });
    this.inboxEl = el("div", { class: "inbox" });
    this.emptyEl = el("div", { class: "empty" });
    this.inboxCount = chip("0");
    this.rejectedEl = el("div", { class: "inbox" });
    this.rejectedCount = el("span", {}, "0");
    this.rejectedBox = el("details", { class: "rejected" },
      el("summary", {}, "Rejected messages (", this.rejectedCount, "), hidden from the user, listed here for the demo"),
      this.rejectedEl);
    this.root.append(this.keyWarnEl,
      el("div", { class: "inbox-head" }, el("h3", {}, "Inbox"), this.inboxCount),
      this.emptyEl, this.inboxEl, this.rejectedBox);
  }

  buildSendBox() {
    this.toSel = el("select", { "aria-label": "Recipient" });
    this.chatIn = el("input", { type: "text", size: 18, "aria-label": "Chat id" });
    this.brSeg = segmented("Opus bit rate for messages", S.status?.default_bitrate || 24000);
    this.sendBtn = el("button", { class: "btn btn-primary", type: "button", disabled: true, "data-role": "send" },
      icon("send"), "Sign and send");
    this.sendHint = el("span", { class: "hint", "aria-live": "polite" });
    const source = this.audioSource({ maxSeconds: 15, recordLabel: "Record message", getBitrate: () => this.brSeg.value,
      onReady: () => this.updateSendState() });
    this.toSel.onchange = () => {
      delete this.chatIn.dataset.touched;
      this.chatIn.value = P.defaultChatId(this.user, this.toSel.value);
    };
    this.chatIn.oninput = () => { this.chatIn.dataset.touched = "1"; };
    this.sendBtn.onclick = guard(async () => {
      if (!this.sample || !this.toSel.value) return;
      this.sendBtn.disabled = true;
      const r = await sendSigned({ sender: this.user, slot: this.user, recipient: this.toSel.value,
        chat: this.chatIn.value, opus: this.sample.opus, bitrate: this.sample.bitrate });
      S.lastOpus[this.user] = this.sample.opus;
      toast(`Sent #${r.delivery_id} to ${this.toSel.value}: ${kb(r.opus_size)} Opus + ${r.signature_size} B signature.`);
      this.sample = null;
      source.querySelector(".sample").classList.add("hidden");
      this.updateSendState();
      await refreshDeliveries();
    });
    return el("section", { class: "subcard", "aria-label": "Send a voice message" },
      el("h3", {}, "Send a voice message"),
      el("div", { class: "field-row" },
        el("label", { class: "field" }, el("span", { class: "field-label" }, "To"), this.toSel),
        el("label", { class: "field" }, el("span", { class: "field-label" }, "Chat id (signed)"), this.chatIn),
        el("div", { class: "field" }, el("span", { class: "field-label" }, "Opus bit rate"), this.brSeg.el)),
      source,
      el("div", { class: "row" }, this.sendBtn, this.sendHint));
  }

  updateSendState() {
    if (!this.toSel) return;
    const opts = S.accounts.filter((a) => a.user_id !== this.user).map((a) => ({ value: a.user_id, label: a.user_id }));
    fillSelect(this.toSel, opts);
    if (this.toSel.value && (!this.chatIn.value || !this.chatIn.dataset.touched)) {
      this.chatIn.value = P.defaultChatId(this.user, this.toSel.value);
    }
    const a = account(this.user);
    if (a && !this.brInit) { this.brSeg.value = a.enroll_bitrate; this.brInit = true; }
    let hint = "";
    if (!opts.length) hint = "Create another user first, so there is someone to send to.";
    else if (!this.sample) hint = "Record or upload a message first.";
    else hint = `Ready: signs the Opus bytes with ${this.user}'s key and sends to ${this.toSel.value}.`;
    this.sendBtn.disabled = !(opts.length && this.sample);
    if (this.sendHint.textContent !== hint) this.sendHint.textContent = hint;
  }

  otherUserName() {
    const p = S.panels.find((x) => x !== this && account(x.user));
    if (p) return p.user;
    const a = S.accounts.find((x) => x.user_id !== this.user);
    return a ? a.user_id : null;
  }

  async pollInbox() {
    let data;
    try { data = await getJson(`/api/inbox/${this.user}`); } catch (e) { return; }
    this.renderKeyWarnings(data);
    let nRej = 0;
    let shown = 0;
    for (const m of data.messages) {
      if (!m.shown) nRej++;
      else if (!this.browserRejected.has(m.delivery_id)) shown++;
      if (this.rendered.has(m.delivery_id)) continue;
      this.rendered.add(m.delivery_id);
      const card = this.messageCard(m);
      (m.shown ? this.inboxEl : this.rejectedEl).prepend(card);
      if (this.primed) {
        announce(m.shown ? `${this.user} received a message from ${m.from}: ${m.label}.`
          : `A message to ${this.user} was rejected: ${reasonText(m.reasons)}.`);
      }
    }
    this.primed = true;
    this.serverRejected = nRej;
    this.shownCount = shown;
    this.updateCounts();
  }

  updateCounts() {
    const shown = this.shownCount;
    this.inboxCount.replaceChildren(`${shown} shown`);
    this.rejectedCount.textContent = String(this.serverRejected + this.browserRejected.size);
    const other = this.otherUserName();
    this.emptyEl.textContent = other ? `No messages yet. Send one from ${other}'s panel.`
      : `No messages yet. Create a second user, then send a message to ${this.user}.`;
    this.emptyEl.classList.toggle("hidden", shown > 0);
  }

  renderKeyWarnings(data) {
    const warn = new Map();
    for (const m of data.messages) {
      if (!m.shown) continue;
      if (m.key.pin_status === "changed" && data.contacts[m.from] !== m.key.fingerprint) warn.set(m.from, m);
      else warn.delete(m.from);
    }
    const sig = JSON.stringify([...warn.keys()]);
    if (this.warnSig === sig) return;
    this.warnSig = sig;
    this.keyWarnEl.replaceChildren();
    for (const [from, m] of warn) {
      const b = el("button", { class: "btn", type: "button" }, "Accept new key");
      b.onclick = guard(async () => {
        await postJson(`/api/device/${this.user}/accept_key`, { sender_id: from });
        if (m.sender_public_key_b64) await K.addPin(this.user, from, m.sender_public_key_b64);
        toast(`${this.user} now trusts the new key of ${from}.`);
        this.warnSig = null;
        this.pollInbox();
      });
      this.keyWarnEl.append(el("div", { class: "keywarn", role: "alert" }, icon("alert", 20),
        el("span", { class: "grow" }, `${from}'s key changed (was ${shortFp(m.key.pinned_fingerprint)}, ` +
          `now ${shortFp(m.key.fingerprint)}). This can be a new phone or an account takeover (S2a). ` +
          "Verify through another channel before trusting it."), b));
    }
  }

  messageCard(m) {
    const t = new Date(m.signed.timestamp_ms).toLocaleTimeString();
    const kbps = m.seconds ? (m.opus_size * 8 / m.seconds / 1000).toFixed(1) : "n/a";
    const browserChip = checkChip("Browser check", null, "Signature re-checked in this browser with WebCrypto");
    const browserDetail = el("dd", {}, "checking...");
    const audio = el("audio", { controls: true, preload: "none", "aria-label": `Voice message from ${m.from}` });
    const checks = CHECKS.filter(([k]) => k !== "sender_key" || !m.checks[k].ok)
      .map(([k, name]) => checkChip(name, m.checks[k].ok, m.checks[k].detail));
    const head = el("div", { class: "msg-head" },
      labelBadge(m.label),
      el("span", { class: "msg-from" }, avatar(m.from, true), m.from),
      el("span", { class: "msg-meta" }, `${t}, seq ${m.signed.seq}`),
      m.badges.map((b) => chip(BADGE[b]?.[0] || b, BADGE[b]?.[1] || "")),
      m.kind !== "normal" ? chip(m.kind) : null,
      m.tag && m.tag !== "normal" ? chip(`sent as ${m.tag}`) : null);
    const details = el("details", { class: "msg-details" }, el("summary", {}, "Details"),
      el("dl", { class: "kv" },
        el("dt", {}, "Delivery"), el("dd", {}, `#${m.delivery_id} (envelope #${m.envelope_id}), ${m.kind}`),
        el("dt", {}, "Chat"), el("dd", { class: "mono" }, m.chat),
        el("dt", {}, "Signed fields"), el("dd", { class: "mono" },
          `${m.signed.sender_id} -> ${m.signed.recipient_id} [${m.signed.chat_id}] ts ${m.signed.timestamp_ms} seq ${m.signed.seq}`),
        el("dt", {}, "Opus"), el("dd", {}, `${m.opus_size} B (${kb(m.opus_size)}), ${m.codec || "?"}, ${fmt(m.seconds, 1)} s, ~${kbps} kbit/s`),
        el("dt", {}, "Signature"), el("dd", {}, `${m.signature_size} B Ed25519`),
        el("dt", {}, "Sender key"), el("dd", { class: "mono" }, `${m.key.fingerprint} (v${m.key.version}, ${m.key.pin_status})`),
        m.key.pinned_fingerprint ? [el("dt", {}, "Pinned key"), el("dd", { class: "mono" }, m.key.pinned_fingerprint)] : null,
        el("dt", {}, "Voiceprint"), el("dd", { class: "mono" }, `Hamming ${fmt(m.risks.hamming.value, 4)} vs ${fmt(m.risks.hamming.threshold, 4)}`),
        el("dt", {}, "Detector"), el("dd", { class: "mono" }, `spoof risk ${fmt(m.risks.spoof_risk.value, 3)} vs ${fmt(m.risks.spoof_risk.threshold, 3)}`),
        Object.entries(m.checks).map(([k, c]) => [el("dt", {}, `Check: ${CHECK_NAME[k] || k}`),
          el("dd", {}, `${c.ok ? "pass" : "FAIL"}, ${c.detail}`)]),
        el("dt", {}, "Browser check"), browserDetail,
        el("dt", {}, "SHA-256"), el("dd", { class: "mono" }, `${m.sha256.slice(0, 32)}...`)));
    const card = el("article", { class: "msg", "data-label": m.label, "aria-label": `${m.label} message from ${m.from}` },
      head,
      m.label === "Rejected" ? el("div", { class: "reason" }, `Rejected: ${reasonText(m.reasons)} check failed`) : null,
      audio,
      el("div", { class: "meters" },
        riskMeter("Voiceprint distance", m.risks.hamming, 0, 0.6, 3),
        riskMeter("Spoof risk (AASIST)", m.risks.spoof_risk, -8, 8, 2)),
      el("div", { class: "checks", "aria-label": "Checks" }, checks, browserChip),
      details);
    this.browserVerify(m, card, { chip: browserChip, detail: browserDetail }, audio);
    return card;
  }

  // Independent check on the receiving device: rebuild the canonical bytes and verify
  // the Ed25519 signature with WebCrypto over the delivered (byte-exact) Opus file.
  // The key comes from THIS browser's own TOFU pins (IndexedDB) when it has any for the
  // sender; the server-presented key is only trusted on first contact or after an explicit
  // key-change warning. An INVALID result here overrides the server label (Rejected).
  async browserVerify(m, card, ui, audio) {
    const show = (ok, text) => {
      const fresh = checkChip("Browser check", ok, text);
      ui.chip.replaceWith(fresh);
      ui.chip = fresh;
      ui.detail.textContent = text;
    };
    try {
      const r = await api(`/api/deliveries/${m.delivery_id}/audio`);
      const bytes = new Uint8Array(await r.arrayBuffer());
      audio.src = URL.createObjectURL(new Blob([bytes], { type: r.headers.get("content-type") || "" }));
      const s = m.signed;
      const data = P.messageBytes(s.sender_id, s.recipient_id, s.chat_id, s.timestamp_ms, s.seq, bytes);
      const sig = P.b64d(m.signature_b64);
      const presented = m.sender_public_key_b64;
      const pins = await K.getPins(this.user, m.from);
      let ok = false;
      let text;
      if (!presented && !pins.length) {
        text = "no sender key";
      } else if (pins.length && (!presented || !pins.includes(presented))) {
        // This browser pinned other key(s): first try them (the server may present a wrong key).
        for (const k of pins) if (await P.verify(P.b64d(k), data, sig)) { ok = true; break; }
        if (ok) {
          text = "signature valid under this browser's pinned key";
        } else if (presented && await P.verify(P.b64d(presented), data, sig)) {
          if (m.key.pin_status === "changed") {
            ok = true;
            text = "signature valid under a NEW key that this browser has not pinned (key change)";
          } else {
            text = "INVALID: server presented a key this browser never pinned, without a key-change warning";
          }
        } else {
          text = "signature INVALID under the pinned key(s)";
        }
      } else {
        ok = await P.verify(P.b64d(presented), data, sig);
        const how = pins.length ? "this browser's pinned key" : "the directory key (first contact)";
        text = ok ? `signature valid under ${how}` : `signature INVALID under ${how}`;
        // TOFU in the browser: pin on the first accepted message from this sender.
        if (ok && !pins.length && m.shown) await K.addPin(this.user, m.from, presented);
      }
      show(ok, text);
      if (!ok && m.shown) this.forceReject(m, card, "browser signature check");
    } catch (e) {
      show(false, `could not run (${e.message})`);
      if (m.shown) this.forceReject(m, card, "browser signature check could not run");
    }
  }

  // The receiving browser overrides the server label: the message becomes Rejected and
  // moves to the rejected list.
  forceReject(m, card, reason) {
    card.setAttribute("data-label", "Rejected");
    card.setAttribute("aria-label", `Rejected message from ${m.from}`);
    card.querySelector(".label").replaceWith(labelBadge("Rejected"));
    card.insertBefore(el("div", { class: "reason" },
      `Rejected by this browser (${reason}); the server label was ${m.label}`), card.children[1] || null);
    this.browserRejected.add(m.delivery_id);
    this.shownCount = Math.max(0, this.shownCount - 1);
    this.rejectedEl.prepend(card);
    this.updateCounts();
  }
}

function savePanels() {
  if (new URLSearchParams(location.search).get("user")) return;
  localStorage.setItem("voxsign.panels", JSON.stringify(S.panels.map((p) => p.user)));
}

function addPanel(user) {
  const p = new Panel(user);
  S.panels.push(p);
  $("panels").append(p.root);
  savePanels();
  p.refresh();
  return p;
}

function removePanel(p) {
  S.panels = S.panels.filter((x) => x !== p);
  p.root.remove();
  savePanels();
}

// ---------------------------------------------------------------- threshold bar
function renderStatus() {
  const st = S.status;
  const th = st.thresholds;
  const src = (x) => x.provisional ? chip("provisional", "warn", { title: x.source })
    : chip("from results", "ok", { title: x.source });
  const item = (label, value, extra) => el("span", { class: "thr-item" }, label, el("b", {}, value), extra);
  const nodes = [
    item("Voiceprint distance flags above", fmt(th.hamming.value, 3), src(th.hamming)),
    item("Spoof risk flags above", fmt(th.aasist_spoof_risk.value, 2), src(th.aasist_spoof_risk)),
    item("Freshness window", `${st.freshness.max_age_s} s`),
    st.scorer === "stub" ? chip("STUB scorer: fixed scores, no models", "bad")
      : item("Scorer", "AASIST + ECAPA-TDNN"),
  ];
  if (th.error) nodes.push(chip(th.error, "bad"));
  else if (!th.file_found) nodes.push(el("span", { class: "muted" }, "results/thresholds.json not found"));
  const sig = JSON.stringify([th, st.scorer, st.freshness]);
  if ($("status").dataset.sig !== sig) { $("status").dataset.sig = sig; $("status").replaceChildren(...nodes); }
}

// ---------------------------------------------------------------- global refresh
async function refreshStatus() {
  const t0 = Date.now();
  const st = await getJson("/api/status");
  S.serverOffset = st.server_time_ms - Math.round((t0 + Date.now()) / 2);
  const wiped = await K.syncEpoch(st.epoch);
  S.status = st;
  if (wiped) { location.reload(); return; }
  renderStatus();
}

async function refreshAccounts() {
  S.accounts = await getJson("/api/accounts");
  S.slots = new Set(await K.listSlots());
  S.localFp = {};
  for (const a of S.accounts) {
    const k = S.slots.has(a.user_id) ? await K.getKey(a.user_id) : null;
    if (k) S.localFp[a.user_id] = await P.fingerprint(k.publicKeyRaw);
  }
  const all = S.accounts.map((a) => ({ value: a.user_id, label: a.user_id + (a.flagged ? " (flagged)" : "") }));
  const local = S.accounts.filter((a) => S.slots.has(a.user_id)).map((a) => ({ value: a.user_id, label: a.user_id }));
  fillSelect($("atk-victim"), local);
  fillSelect($("atk-target"), all.filter((o) => o.value !== $("atk-victim").value));
  const s2b = $("s2b-name");
  if (s2b && !s2b.value && $("atk-victim").value) s2b.value = `${$("atk-victim").value}-new`;
  refreshS1To();
}

async function refreshDeliveries() {
  S.deliveries = await getJson("/api/deliveries");
  const opts = S.deliveries.filter((d) => d.kind === "normal").map((d) => ({
    value: String(d.id), label: `#${d.id} ${d.routed_from} -> ${d.routed_to}, seq ${d.seq}` +
      (d.tag && d.tag !== "normal" ? ` (${d.tag})` : "") }));
  fillSelect($("s1-msg"), opts);
  refreshS1To();
}

function deliveryById(id) { return S.deliveries.find((x) => String(x.id) === String(id)) || null; }

function refreshS1To() {
  const d = deliveryById($("s1-msg").value);
  const sel = $("s1-to");
  if (!sel) return;
  const opts = S.accounts.filter((a) => !d || (a.user_id !== d.routed_to && a.user_id !== d.routed_from))
    .map((a) => ({ value: a.user_id, label: a.user_id }));
  fillSelect(sel, opts);
}

async function pollLog() {
  const rows = await getJson(`/api/log?after=${S.logAfter}`);
  const box = $("log");
  for (const r of rows) {
    S.logAfter = Math.max(S.logAfter, r.id);
    S.logCount++;
    box.prepend(el("div", { class: `log-row k-${r.kind}` },
      el("span", { class: "log-time" }, new Date(r.ts_ms).toLocaleTimeString()),
      el("span", { class: "log-kind" }, r.kind),
      el("span", { class: "log-text" }, r.text)));
  }
  $("log-count").textContent = `${S.logCount} events`;
}

let ticking = false;
async function tick() {
  if (ticking) return;
  ticking = true;
  try {
    await refreshStatus();
    await refreshAccounts();
    await refreshDeliveries();
    for (const p of S.panels) await p.refresh();
    updateScenarioStates();
    await checkOutcomes();
    await pollLog();
    clearError("tick");
  } catch (e) {
    console.error(e);
    showError("tick", `Cannot update from the server (${e.message}). Is python demo/server.py still running?`);
  } finally {
    ticking = false;
  }
}

// ---------------------------------------------------------------- attacker console
function selectedDelivery() {
  const id = Number($("s1-msg").value);
  if (!id) throw new Error("No message to replay yet: send a normal message first.");
  return id;
}

async function attackAudio(fallbackUser) {
  const f = $("atk-file").files[0];
  const br = $("atk-bitrate").value;
  if (f) return { opus: await encodeFile(f, br), bitrate: br };
  if (fallbackUser && S.lastOpus[fallbackUser]) return { opus: S.lastOpus[fallbackUser], bitrate: 0 };
  throw new Error("Choose an attack audio file (wav/flac) first.");
}

function victimAndTarget() {
  const v = $("atk-victim").value;
  const t = $("atk-target").value;
  if (!v) throw new Error("No victim: this browser holds no account key yet. Create an account first.");
  if (!t || t === v) throw new Error("Choose a target recipient different from the victim.");
  return [v, t];
}

const shownWith = (m, ...labels) => m.shown && labels.includes(m.label);
const SCENARIOS = [
  { id: "s1-same", code: "S1", title: "Replay to the same chat",
    attack: "An eavesdropper re-delivers an old signed message, byte for byte, to the same chat.",
    expected: "Rejected (sequence)", needs: ["msg"],
    run: async () => {
      const d = deliveryById($("s1-msg").value);
      const r = await postJson("/api/attack/replay", { delivery_id: selectedDelivery() });
      return { delivery_id: r.delivery_id, recipient: d.routed_to };
    },
    check: (m) => m.label === "Rejected" && m.reasons.includes("sequence") },
  { id: "s1-chat-btn", code: "S1", title: "Forward to another chat",
    attack: "The same signed message is delivered into a different chat.",
    expected: "Rejected (chat)", needs: ["msg"],
    extra: () => el("label", { class: "field" }, el("span", { class: "field-label" }, "Other chat id"),
      el("input", { id: "s1-chat", type: "text", value: "group:family", size: 16 })),
    run: async () => {
      const d = deliveryById($("s1-msg").value);
      const r = await postJson("/api/attack/replay", { delivery_id: selectedDelivery(), chat_id: $("s1-chat").value });
      return { delivery_id: r.delivery_id, recipient: d.routed_to };
    },
    check: (m) => m.label === "Rejected" && m.reasons.includes("chat_binding") },
  { id: "s1-to-btn", code: "S1", title: "Forward to another recipient",
    attack: "The same signed message is delivered to a third person.",
    expected: "Rejected (recipient)", needs: ["msg", "third"],
    extra: () => el("label", { class: "field" }, el("span", { class: "field-label" }, "Other recipient"),
      el("select", { id: "s1-to" })),
    run: async () => {
      const to = $("s1-to").value;
      const r = await postJson("/api/attack/replay", { delivery_id: selectedDelivery(), recipient_id: to });
      return { delivery_id: r.delivery_id, recipient: to };
    },
    check: (m) => m.label === "Rejected" && m.reasons.includes("recipient_binding") },
  { id: "s3-flip", code: "S3", title: "Flip one byte after signing",
    attack: "The victim signs a fresh message; an attacker on the network changes one byte of the audio.",
    expected: "Rejected (signature)", needs: ["victim", "victim-key", "audio-or-last"],
    run: async () => s3("flip"), check: (m) => m.label === "Rejected" && m.reasons.includes("signature") },
  { id: "s3-trunc", code: "S3", title: "Truncate after signing",
    attack: "The victim signs a fresh message; an attacker cuts the end off the audio file.",
    expected: "Rejected (signature)", needs: ["victim", "victim-key", "audio-or-last"],
    run: async () => s3("truncate"), check: (m) => m.label === "Rejected" && m.reasons.includes("signature") },
  { id: "s4", code: "S4", title: "Device compromise + cloned voice",
    attack: "The cloned audio is signed with the victim's real key, so signature and freshness pass.",
    expected: "Suspicious or Dangerous (only the risk scores can catch it)", needs: ["victim", "victim-key", "audio"],
    run: async () => {
      const [v, t] = victimAndTarget();
      const a = await attackAudio(null);
      const r = await sendSigned({ sender: v, slot: v, recipient: t, chat: P.defaultChatId(v, t), opus: a.opus,
        bitrate: a.bitrate, tag: "S4" });
      return { delivery_id: r.delivery_id, recipient: t };
    },
    check: (m) => shownWith(m, "Suspicious", "Dangerous"),
    why: (m) => m.label === "Safe"
      ? "Both risk scores stayed below their thresholds: the clone got through. S4 measures how often this happens."
      : m.label === "Rejected" ? "The victim's real key no longer matches the directory (for example after S2a), so it " +
        "cannot sign for this account. Register a new key in the victim's panel or reset the demo." : "" },
  { id: "s2a", code: "S2a", title: "Same account, new key",
    attack: "SIM swap: the attacker registers a new key for the victim's account and sends the attack audio.",
    expected: "Shown with a KEY CHANGED warning (the recipient must have accepted one earlier message from the victim)",
    needs: ["victim", "audio"],
    run: async () => {
      const [v, t] = victimAndTarget();
      const a = await attackAudio(null);
      const slot = `attacker:${v}`;
      await rekeyAccount(v, slot, "S2a attacker re-registration");
      const r = await sendSigned({ sender: v, slot, recipient: t, chat: P.defaultChatId(v, t), opus: a.opus,
        bitrate: a.bitrate, tag: "S2a" });
      await refreshAccounts();
      return { delivery_id: r.delivery_id, recipient: t };
    },
    check: (m) => m.shown && m.badges.includes("key_changed"),
    why: (m) => m.key.pin_status === "first_contact"
      ? "The recipient had not pinned this sender yet, so there was no old key to compare. Send a normal message first." : "" },
  { id: "s2b", code: "S2b", title: "Entirely new account",
    attack: "\"Mom, this is my new number\": a new account, enrolled with the attacker's own cloned audio.",
    expected: "Shown with a New contact badge and no key warning; the detector may flag it", needs: ["target", "audio", "name"],
    extra: () => el("label", { class: "field" }, el("span", { class: "field-label" }, "New account name"),
      el("input", { id: "s2b-name", type: "text", size: 14, placeholder: "e.g. alice-new" })),
    run: async () => {
      const t = $("atk-target").value;
      const name = sanitizeId($("s2b-name").value);
      if (!name) throw new Error("Give the new account a name (a-z 0-9 _ -).");
      if (!t || t === name) throw new Error("Choose a target recipient.");
      const a = await attackAudio(null);
      const br = a.bitrate || $("atk-bitrate").value;
      await enrollAccount(name, name, a.opus, br, "attack upload (S2b)");
      const r = await sendSigned({ sender: name, slot: name, recipient: t, chat: P.defaultChatId(name, t),
        opus: a.opus, bitrate: br, tag: "S2b" });
      await refreshAccounts();
      return { delivery_id: r.delivery_id, recipient: t };
    },
    check: (m) => m.shown && m.badges.includes("first_contact") && !m.badges.includes("key_changed") },
];

async function s3(mode) {
  const [v, t] = victimAndTarget();
  const a = await attackAudio(v);
  const r = await sendSigned({ sender: v, slot: v, recipient: t, chat: P.defaultChatId(v, t), opus: a.opus,
    bitrate: a.bitrate, tag: `S3-${mode}`, tamper: mode });
  return { delivery_id: r.delivery_id, recipient: t };
}

function buildScenarios() {
  const box = $("scenarios");
  for (const sc of SCENARIOS) {
    const btn = el("button", { id: sc.id, class: "btn btn-attack", type: "button" }, `Run ${sc.code}`);
    const hint = el("span", { class: "hint hint-warn" });
    const outcome = el("div", { class: "outcome", "aria-live": "polite" },
      el("span", { class: "muted" }, "Result: not run yet"));
    sc.ui = { btn, hint, outcome };
    btn.onclick = guard(async () => {
      btn.disabled = true;
      outcome.className = "outcome";
      outcome.replaceChildren(el("span", { class: "muted" }, "Running..."));
      try {
        const r = await sc.run();
        outcome.replaceChildren(el("span", { class: "muted" }, `Sent #${r.delivery_id}; waiting for ${r.recipient}'s device...`));
        S.expect.push({ sc, at: Date.now(), ...r });
        await refreshDeliveries();
        await checkOutcomes();
      } catch (e) {
        outcome.replaceChildren(el("span", { class: "muted" }, "Result: not run (see the error message)"));
        throw e;
      } finally {
        updateScenarioStates();
      }
    });
    box.append(el("article", { class: "scenario", "aria-labelledby": `${sc.id}-title` },
      el("div", { class: "scenario-head" }, el("span", { class: "code" }, sc.code),
        el("h3", { id: `${sc.id}-title` }, sc.title)),
      el("p", {}, sc.attack),
      el("p", { class: "expected muted" }, el("b", {}, "Expected: "), sc.expected),
      sc.extra ? sc.extra() : null,
      el("div", { class: "spacer" }),
      el("div", { class: "row" }, btn, hint),
      outcome));
  }
}

function scenarioBlocker(sc) {
  const v = $("atk-victim").value;
  const t = $("atk-target").value;
  const file = $("atk-file").files[0];
  for (const n of sc.needs) {
    if (n === "msg" && !$("s1-msg").value) return "Send a normal message first.";
    if (n === "third" && !$("s1-to").value) return "Needs a third user: press + Add user and create one.";
    if (n === "victim" && !v) return "Create an account in a panel first.";
    if ((n === "victim" || n === "target") && (!t || t === v)) return "Needs a recipient other than the victim.";
    if (n === "victim-key" && S.localFp[v] && account(v) && S.localFp[v] !== account(v).fingerprint) {
      return `${v}'s key was replaced in the directory (S2a). Register a new key in ${v}'s panel, or reset.`;
    }
    if (n === "audio" && !file) return "Choose an attack audio file above.";
    if (n === "audio-or-last" && !file && !S.lastOpus[v]) return "Choose an attack audio file above (or record as the victim first).";
    if (n === "name") {
      const name = sanitizeId($("s2b-name").value);
      if (!name) return "Give the new account a name.";
      if (account(name)) return `Account '${name}' already exists; pick another name.`;
    }
  }
  return "";
}

function updateScenarioStates() {
  for (const sc of SCENARIOS) {
    if (!sc.ui) continue;
    const block = scenarioBlocker(sc);
    const running = S.expect.some((x) => x.sc === sc);
    sc.ui.btn.disabled = !!block || running;
    if (sc.ui.hint.textContent !== block) sc.ui.hint.textContent = block;
  }
}

function outcomeDetail(m) {
  const extra = [];
  if (m.label === "Rejected") extra.push(`${reasonText(m.reasons)} check failed`);
  for (const b of m.badges) extra.push(BADGE[b]?.[0] || b);
  return extra.join(", ");
}
const outcomeText = (m) => (outcomeDetail(m) ? `${m.label} (${outcomeDetail(m)})` : m.label);

async function checkOutcomes() {
  if (!S.expect.length) return;
  const byUser = new Map();
  for (const x of [...S.expect]) {
    if (!byUser.has(x.recipient)) {
      try { byUser.set(x.recipient, (await getJson(`/api/inbox/${x.recipient}`)).messages); }
      catch (e) { byUser.set(x.recipient, []); }
    }
    const m = byUser.get(x.recipient).find((y) => y.delivery_id === x.delivery_id);
    if (!m) {
      if (Date.now() - x.at > 20000) {
        S.expect = S.expect.filter((y) => y !== x);
        x.sc.ui.outcome.replaceChildren(el("span", { class: "muted" }, `No result from ${x.recipient}'s device after 20 s.`));
      }
      continue;
    }
    S.expect = S.expect.filter((y) => y !== x);
    const ok = x.sc.check(m);
    const note = !ok && x.sc.why ? x.sc.why(m) : "";
    const o = x.sc.ui.outcome;
    o.className = "outcome " + (ok ? "is-match" : "is-mismatch");
    o.replaceChildren(el("span", { class: "row" }, "Result:", labelBadge(m.label), outcomeDetail(m)),
      el("span", { class: `chip verdict ${ok ? "chip-ok" : "chip-warn"}` }, icon(ok ? "check" : "alert", 12),
        ok ? "Matches expected" : "Differs from expected"),
      ...(note ? [el("span", { class: "hint" }, note)] : []));
    announce(`${x.sc.code} ${x.sc.title}: ${outcomeText(m)}, ${ok ? "matches" : "does not match"} the expected outcome.`);
  }
  updateScenarioStates();
}

function wireConsole() {
  bitrateOptions($("atk-bitrate"));
  buildScenarios();
  $("s1-msg").onchange = () => { refreshS1To(); updateScenarioStates(); };
  $("atk-victim").onchange = () => { refreshAccounts(); $("s2b-name").value = `${$("atk-victim").value}-new`; updateScenarioStates(); };
  $("atk-target").onchange = updateScenarioStates;
  $("s2b-name").oninput = updateScenarioStates;
  $("s1-to").onchange = updateScenarioStates;
  $("atk-file").onchange = () => {
    const f = $("atk-file").files[0];
    $("atk-file-name").textContent = f ? f.name : "No file chosen";
    updateScenarioStates();
  };
}

// ---------------------------------------------------------------- start
function wireButtons() {
  $("reset").onclick = guard(async () => {
    if (!confirm("Delete all accounts, keys, templates, messages and device state?")) return;
    const r = await postJson("/api/reset", {});
    await K.clearAll();
    localStorage.setItem("voxsign.epoch", r.epoch);
    location.reload();
  });
  // Opens one more user panel with the account-creation form and a free name filled in.
  $("add-panel").onclick = () => {
    const p = addPanel(suggestName());
    p.root.scrollIntoView({ behavior: "smooth", block: "nearest" });
    setTimeout(() => p.root.querySelector("[data-role=name]")?.focus(), 300);
  };
}

async function main() {
  window.__voxsignStarted = true;      // the boot check in index.html looks for this
  wireButtons();
  const warnings = [];
  if (!(await P.ed25519Supported())) {
    warnings.push("This browser does not support Ed25519 in WebCrypto. Use a current Chrome, Firefox or Safari, " +
      "and open the demo at http://127.0.0.1:8000.");
  }
  if (!pickMime()) warnings.push("MediaRecorder cannot record Opus here; use the upload (testing) path.");
  if (warnings.length) { $("support-warning").textContent = warnings.join(" "); $("support-warning").classList.remove("hidden"); }
  try {
    await refreshStatus();
    wireConsole();
    await refreshAccounts();
  } catch (e) {
    showError("start", `The demo could not start (${e.message}). Is the server running? Reload the page to retry.`);
    return;
  }
  const single = sanitizeId(new URLSearchParams(location.search).get("user"));
  let users = ["alice", "bob"];
  if (single) users = [single];
  else {
    try { const saved = JSON.parse(localStorage.getItem("voxsign.panels")); if (Array.isArray(saved) && saved.length) users = saved; }
    catch (e) { /* default */ }
  }
  for (const u of users) addPanel(u);
  await tick();
  setInterval(tick, 2000);
}

main();
