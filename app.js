/* TypX Pro Licence Portal. A static page that talks only to the GitHub API.
 * - The portal's GitHub access key (and the request inbox's private key) are kept encrypted in vault.json next
 *   to this page (AES-GCM, key from the portal password with PBKDF2), so any browser only needs the password.
 * - Customers: approvals/*.json in the private repository typx-activation. GitHub Actions there signs every
 *   change and publishes the key; the customer's TypX Pro picks it up by itself.
 * - Every change is added to the approval's "history" (who, when, each value before and after); it is never
 *   rewritten. Older changes stay readable from the GitHub commit list.
 * - Modules: modules.json next to this page lists every module and submodule of TypX Pro (written from the app
 *   by scripts/licence-catalogue.ts). A licence lists the ones switched off in "modulesOff".
 * - Requests: customers' TypX Pro files sealed requests (ECDH P-256 + AES-GCM) as issues in the private
 *   repository typx-requests; only this portal can open them. Usage reports (users and branches in use) arrive
 *   as a sealed comment on each installation's registration. */
"use strict";
(() => {
  const REPO = "typxprouae/typx-activation";
  const PORTAL_REPO = "typxprouae/typx-portal";
  const INBOX_REPO = "typxprouae/typx-requests";
  const API = "https://api.github.com";
  const ITER = 600000;
  const IDLE_MS = 20 * 60 * 1000;
  const PAGE = 20;
  const KINDS = { new: "New activation", move: "Moved to a new PC", renew: "Renewal / AMC", upgrade: "More users or branches", "owner-reset": "Owner password reset" };
  const LIFETIME = "9999-12-31";
  const AMC_DUE = 30;
  // Used until modules.json loads (and by licences made before it): the five modules older licences could limit.
  const LEGACY = { queue: "queue", wallets: "finance/wallets", commission: "people/commission", attendance: "people/attendance", leave: "people/leave" };
  const FALLBACK_CATALOG = { v: 1, legacy: LEGACY, groups: [{ key: "optional", en: "Optional modules", items: [["queue", "Queue and tokens"], ["finance/wallets", "Customer wallets"], ["people/commission", "Commission"], ["people/attendance", "Attendance"], ["people/leave", "Leave"]].map(([key, en]) => ({ key, en })) }] };
  const $ = (id) => document.getElementById(id);
  const enc = new TextEncoder();
  const dec = new TextDecoder();
  const subtle = crypto.subtle;

  let secrets = null; // { gh, inboxPriv (JWK), inboxPub }
  let pw = null;
  let vault = null;
  let customers = [];
  let requests = [];
  let trials = [];
  let catalog = FALLBACK_CATALOG;
  let inboxCfg = null;
  let loaded = false;
  let filter = "all", page = 1;
  let trialFilter = "active", trialPage = 1;
  let actFilter = "all", actPage = 1;
  let view = "home";
  let current = null; // the customer page's path
  let editing = null; // { mode, c, req }
  let idleTimer = 0, pollTimer = 0, fastTimer = 0;
  let syncedAt = 0;
  const usageCache = new Map();
  // Daily check-ins (2.43): the newest sealed usage report of each installation, by installation id and by issue.
  let checkins = { byInstall: new Map(), byIssue: new Map() };
  const checkinOpened = new Map();
  let latestVer = null; // newest TypX Pro release (typx-download)
  let messages = []; // messages/*.json in typx-activation
  const DOWNLOAD_REPO = "typxprouae/typx-download";
  const NOT_SEEN_DAYS = 3;
  const token = () => secrets && secrets.gh;

  /* ---------- helpers ---------- */
  const el = (tag, props = {}, ...kids) => {
    const n = document.createElement(tag);
    for (const [k, v] of Object.entries(props)) {
      if (v == null || v === false) continue;
      if (k === "class") n.className = v;
      else if (k === "text") n.textContent = v;
      else if (k.startsWith("on")) n.addEventListener(k.slice(2), v);
      else n.setAttribute(k, v === true ? "" : v);
    }
    for (const k of kids.flat()) if (k != null && k !== false) n.append(k);
    return n;
  };
  const svg = (name) => { const s = document.createElementNS("http://www.w3.org/2000/svg", "svg"); const u = document.createElementNS("http://www.w3.org/2000/svg", "use"); u.setAttribute("href", `#i-${name}`); s.append(u); return s; };
  const b64 = (buf) => { let s = ""; for (const x of new Uint8Array(buf)) s += String.fromCharCode(x); return btoa(s); };
  const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
  const utf8ToB64 = (s) => b64(enc.encode(s));
  const b64ToUtf8 = (s) => dec.decode(unb64(s.replace(/\s/g, "")));
  const b64url = (s) => { s = s.replace(/-/g, "+").replace(/_/g, "/"); while (s.length % 4) s += "="; return s; };
  const today = () => new Date(Date.now() + 4 * 3600e3).toISOString().slice(0, 10); // UAE date
  const addMonths = (iso, m) => { const d = new Date(iso + "T00:00:00Z"); d.setUTCMonth(d.getUTCMonth() + m); return d.toISOString().slice(0, 10); };
  const days = (a, b) => Math.round((Date.parse(b + "T00:00:00Z") - Date.parse(a + "T00:00:00Z")) / 864e5);
  const fmt = (iso) => (iso ? new Date(iso.slice(0, 10) + "T00:00:00Z").toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" }) : "—");
  const fmtTime = (iso) => (iso ? new Date(iso).toLocaleString("en-GB", { dateStyle: "medium", timeStyle: "short" }) : "—");
  const ago = (iso) => {
    const s = Math.max(0, (Date.now() - Date.parse(iso)) / 1000);
    if (s < 60) return "just now";
    if (s < 3600) return `${Math.round(s / 60)} min ago`;
    if (s < 86400) return `${Math.round(s / 3600)} h ago`;
    if (s < 86400 * 7) return `${Math.round(s / 86400)} days ago`;
    return fmt(iso);
  };
  const toast = (msg) => { const t = $("toast"); t.textContent = msg; t.classList.add("on"); clearTimeout(toast.h); toast.h = setTimeout(() => t.classList.remove("on"), 3400); };
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  async function sha256(s) { return new Uint8Array(await subtle.digest("SHA-256", enc.encode(s))); }
  const hex = (u8) => [...u8].map((x) => x.toString(16).padStart(2, "0")).join("");
  const keyIdOf = async (installId) => hex(await sha256(`typx-activation:${installId}`)).slice(0, 40);
  function parseRequest(code) {
    try {
      const r = JSON.parse(dec.decode(unb64(b64url(String(code).trim()))));
      return r && r.c && r.i ? r : null;
    } catch { return null; }
  }
  /** Light encoding of the inbox key on the public key site (same as TypX Pro's request.ts). */
  async function mask(text) {
    const k = await sha256("typx-inbox-v1");
    const b = enc.encode(text).map((x, i) => x ^ k[i % k.length]);
    return b64(b).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }
  const me = () => (localStorage.getItem("typx-portal-name") || "typxprouae").slice(0, 60);
  const unlimited = (n) => (n ? String(n) : "Unlimited");
  function bar(key, pct) {
    const f = el("div", { class: `fill ${key}` });
    f.style.width = `${pct}%`; // through the style object: allowed by the page's security policy
    return f;
  }
  function pager(box, total, cur, set) {
    const pages = Math.max(1, Math.ceil(total / PAGE));
    if (pages <= 1) return box.replaceChildren();
    const b = (label, p, dis, aria) => el("button", { type: "button", disabled: dis, "aria-label": aria, "aria-current": p === cur && !aria ? "page" : null, onclick: () => set(p) }, label);
    const nums = [];
    for (let p = 1; p <= pages; p++) if (p === 1 || p === pages || Math.abs(p - cur) <= 1) nums.push(p); else if (nums[nums.length - 1] !== "…") nums.push("…");
    box.replaceChildren(
      el("span", { class: "pager-info", text: `${(cur - 1) * PAGE + 1}–${Math.min(total, cur * PAGE)} of ${total}` }),
      b("‹", cur - 1, cur === 1, "Previous page"),
      ...nums.map((p) => (p === "…" ? el("span", { class: "gap", text: "…" }) : b(String(p), p, false))),
      b("›", cur + 1, cur === pages, "Next page"));
  }
  const skeletonRows = (n, cols) => Array.from({ length: n }, () => el("tr", { class: "skel" }, ...Array.from({ length: cols }, () => el("td", {}, el("span", { class: "sk" })))));

  /* ---------- the vault: secrets locked with the portal password ---------- */
  async function deriveKey(password, salt, iter = ITER) {
    const base = await subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveKey"]);
    return subtle.deriveKey({ name: "PBKDF2", salt, iterations: iter, hash: "SHA-256" }, base, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
  }
  async function saveSecrets(next, password) {
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = await subtle.encrypt({ name: "AES-GCM", iv }, await deriveKey(password, salt), enc.encode(JSON.stringify(next)));
    const blob = { v: 1, iter: ITER, salt: b64(salt), iv: b64(iv), ct: b64(ct) };
    const cur = await gh(`/repos/${PORTAL_REPO}/contents/vault.json`, {}, next.gh);
    const r = await gh(`/repos/${PORTAL_REPO}/contents/vault.json`, { method: "PUT", body: JSON.stringify({ message: "Portal secrets (encrypted)", content: utf8ToB64(JSON.stringify(blob) + "\n"), ...(cur ? { sha: cur.sha } : {}) }) }, next.gh);
    if (!r) throw new Error("The access key cannot write to typx-portal. Add typx-portal to its repositories (Contents: Read and write).");
    vault = blob;
  }
  async function openVault(password) {
    if (!vault) return null;
    try {
      const pt = dec.decode(await subtle.decrypt({ name: "AES-GCM", iv: unb64(vault.iv) }, await deriveKey(password, unb64(vault.salt), vault.iter || ITER), unb64(vault.ct)));
      return pt.startsWith("{") ? JSON.parse(pt) : { gh: pt };
    } catch { return null; }
  }
  async function loadVault() {
    try {
      const r = await fetch(`vault.json?t=${Date.now()}`, { cache: "no-store" });
      vault = r.ok ? await r.json() : null;
    } catch { vault = null; }
  }

  /* ---------- sealed requests ---------- */
  async function newInboxKeys() {
    const kp = await subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
    return { inboxPriv: await subtle.exportKey("jwk", kp.privateKey), inboxPub: b64(await subtle.exportKey("raw", kp.publicKey)) };
  }
  async function openSealed(sealed) {
    const priv = await subtle.importKey("jwk", secrets.inboxPriv, { name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
    const epk = await subtle.importKey("raw", unb64(sealed.epk), { name: "ECDH", namedCurve: "P-256" }, false, []);
    const bits = await subtle.deriveBits({ name: "ECDH", public: epk }, priv, 256);
    const hk = await subtle.importKey("raw", bits, "HKDF", false, ["deriveKey"]);
    const aes = await subtle.deriveKey({ name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info: enc.encode("typx-request-v1") }, hk, { name: "AES-GCM", length: 256 }, false, ["decrypt"]);
    return JSON.parse(dec.decode(await subtle.decrypt({ name: "AES-GCM", iv: unb64(sealed.iv) }, aes, unb64(sealed.ct))));
  }

  /* ---------- GitHub ---------- */
  async function gh(path, opts = {}, tok = token()) {
    const res = await fetch(API + path, {
      ...opts,
      cache: "no-store",
      headers: { Accept: "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28", Authorization: `Bearer ${tok}`, ...(opts.body ? { "Content-Type": "application/json" } : {}) },
    });
    if (res.status === 404) return null;
    if (res.status === 401) throw new Error("GitHub refused the access key (it may have expired). Use Account → Remove portal access and set it up again.");
    if (res.status === 403) throw new Error("The access key has no permission for this. It needs Contents and Issues: Read and write.");
    if (!res.ok) throw new Error(`GitHub error ${res.status}: ${(await res.text()).slice(0, 160)}`);
    return res.status === 204 ? {} : res.json();
  }
  const readFile = async (path) => {
    const f = await gh(`/repos/${REPO}/contents/${path}`);
    return f ? { sha: f.sha, text: b64ToUtf8(f.content) } : null;
  };
  const writeFile = (path, text, message, sha) => gh(`/repos/${REPO}/contents/${path}`, { method: "PUT", body: JSON.stringify({ message, content: utf8ToB64(text), ...(sha ? { sha } : {}) }) });

  /* ---------- modules (every module and submodule of TypX Pro) ---------- */
  async function loadCatalog() {
    try {
      const r = await fetch(`modules.json?t=${Date.now()}`, { cache: "no-store" });
      const j = r.ok ? await r.json() : null;
      if (j && Array.isArray(j.groups) && j.groups.length) catalog = j;
    } catch { /* keep the built-in list */ }
  }
  const catItems = () => catalog.groups.flatMap((g) => g.items.map((i) => ({ ...i, group: g })));
  const optional = () => catItems().filter((i) => !i.core);
  const itemName = (key) => { const i = catItems().find((x) => x.key === key); return i ? i.en : key; };
  const legacyMap = () => catalog.legacy || LEGACY;
  /** Submodules a licence leaves out (same rule as TypX Pro: modulesOff, plus older licences' module list). */
  function offOf(a) {
    const off = new Set((a.modulesOff || []).filter((k) => typeof k === "string"));
    const mods = a.modules || ["all"];
    if (!mods.includes("all")) for (const [old, key] of Object.entries(legacyMap())) if (!mods.includes(old)) off.add(key);
    for (const i of catItems()) if (i.core) off.delete(i.key);
    return off;
  }
  /** The "modules" field older TypX Pro builds read: "all", or the optional modules they know that are on. */
  function legacyModules(off) {
    const on = Object.entries(legacyMap()).filter(([, key]) => !off.has(key)).map(([old]) => old);
    return on.length === Object.keys(legacyMap()).length ? ["all"] : on;
  }
  const modsText = (a) => { const off = offOf(a); const n = optional().length; return off.size ? `${n - [...off].filter((k) => optional().some((i) => i.key === k)).length} of ${n}` : "All modules"; };

  /** A module picker (grouped switches). `off` is a Set it changes; onChange runs after each change. */
  function modulePicker(box, off, onChange = () => {}, locked = false) {
    const total = optional().length;
    const sync = () => {
      for (const inp of box.querySelectorAll("input[data-key]")) inp.checked = !off.has(inp.dataset.key);
      for (const g of box.querySelectorAll("[data-group]")) {
        const keys = [...g.querySelectorAll("input[data-key]")].map((x) => x.dataset.key);
        const on = keys.filter((k) => !off.has(k)).length;
        const gi = g.querySelector("input[data-all]");
        gi.checked = on === keys.length; gi.indeterminate = on > 0 && on < keys.length;
        g.querySelector(".g-n").textContent = `${on}/${keys.length}`;
      }
      const all = box.querySelector("input[data-every]");
      const offCount = [...off].filter((k) => optional().some((i) => i.key === k)).length;
      all.checked = offCount === 0; all.indeterminate = offCount > 0 && offCount < total;
      const sum = box.querySelector(".mods-sum");
      sum.textContent = offCount ? `${total - offCount} of ${total} included` : `All ${total} included`;
      onChange();
    };
    const every = el("label", { class: "check every" }, el("input", { type: "checkbox", "data-every": "1", disabled: locked, onchange: (e) => { off.clear(); if (!e.target.checked) for (const i of optional()) off.add(i.key); sync(); } }), el("b", { text: "All modules" }), el("span", { class: "mods-sum" }));
    const groups = catalog.groups.map((g) => {
      const items = g.items.filter((i) => !i.core);
      const always = g.items.filter((i) => i.core);
      if (!items.length) return null;
      return el("details", { class: "mgroup", "data-group": g.key },
        el("summary", {},
          el("label", { class: "check", onclick: (e) => e.stopPropagation() }, el("input", { type: "checkbox", "data-all": "1", disabled: locked, onchange: (e) => { for (const i of items) (e.target.checked ? off.delete(i.key) : off.add(i.key)); sync(); } }), el("span", { text: g.en })),
          el("span", { class: "g-n" })),
        el("div", { class: "mitems" },
          ...items.map((i) => el("label", { class: "check sw" }, el("input", { type: "checkbox", "data-key": i.key, disabled: locked, onchange: (e) => { e.target.checked ? off.delete(i.key) : off.add(i.key); sync(); } }), el("span", { text: i.en }), i.typing ? el("small", { text: "Typing centres" }) : null)),
          always.length ? el("p", { class: "always", text: `Always included: ${always.map((i) => i.en).join(", ")}` }) : null));
    });
    box.replaceChildren(every, ...groups.filter(Boolean));
    sync();
  }

  /* ---------- change history (append-only, in each approval) ---------- */
  const FIELDS = [
    ["licensee", "Company name"], ["companyCode", "Client ID"], ["contact", "Contact"], ["phone", "Mobile"], ["email", "Email"],
    ["edition", "Edition"], ["term", "Licence"], ["graceDays", "Grace days"], ["amcStart", "AMC start"], ["amcEnd", "AMC end"],
    ["maxUsers", "Users"], ["maxBranches", "Branches"], ["suspended", "Suspended"], ["pc", "PC"], ["note", "Private note"],
  ];
  function valueOf(a, f) {
    if (!a) return "";
    switch (f) {
      case "term": return a.lifetime ? "Lifetime" : a.expiresAt ? `Until ${fmt(a.expiresAt)}` : "";
      case "edition": return a.edition === "premium" ? "Premium" : a.edition ? "Standard" : "";
      case "maxUsers": case "maxBranches": return a.licensee ? unlimited(a[f]) : "";
      case "amcStart": case "amcEnd": return a[f] ? fmt(a[f]) : "";
      case "graceDays": return a.lifetime || !a.licensee ? "" : String(a.graceDays ?? 7);
      case "suspended": return a.suspended ? "Yes" : a.issued || a.history ? "No" : "";
      case "pc": { const r = parseRequest(a.request || ""); return r ? `PC ${r.i.slice(0, 8)}` : ""; }
      default: return a[f] == null ? "" : String(a[f]);
    }
  }
  /** Every value that differs, plus each module switched on or off. */
  function diff(before, after) {
    const out = [];
    for (const [f, label] of FIELDS) {
      const x = valueOf(before, f), y = valueOf(after, f);
      if (x !== y) out.push({ field: f, label, from: x || "—", to: y || "—" });
    }
    const was = before ? offOf(before) : new Set(), now = offOf(after);
    for (const i of optional()) {
      const a = !was.has(i.key), b = !now.has(i.key);
      if (before && a !== b) out.push({ field: `module:${i.key}`, label: `Module: ${i.en}`, from: a ? "Included" : "Not included", to: b ? "Included" : "Not included" });
    }
    if (!before && now.size) out.push({ field: "modules", label: "Modules", from: "—", to: `${modsText(after)} included` });
    return out;
  }
  function withHistory(before, after, action, extra = {}) {
    const entry = { at: new Date().toISOString(), by: me(), action, changes: diff(before, after), ...extra };
    return { ...after, history: [...((before && before.history) || []), entry] };
  }

  /* ---------- status of one customer ---------- */
  function statusOf(a) {
    if (a.signError && a.signError.revision === (a.revision ?? 1)) return { key: "problem", label: "Problem" };
    if (!a.issued || (a.revision ?? 1) !== (a.issuedRevision ?? 1)) return { key: "pending", label: "Signing…" };
    if (a.suspended) return { key: "suspended", label: "Suspended", left: a.lifetime ? null : days(today(), a.expiresAt) };
    if (a.lifetime) return { key: "active", label: "Active", left: null };
    const left = days(today(), a.expiresAt);
    if (left < 0) return -left <= (a.graceDays ?? 7) ? { key: "grace", label: "In grace", left } : { key: "expired", label: "Expired", left };
    if (left <= 30) return { key: "expiring", label: "Expiring soon", left };
    return { key: "active", label: "Active", left };
  }
  /** The AMC: none, active, due (last 30 days) or expired. */
  function amcOf(a) {
    if (!a.amcEnd) return { key: "none" };
    const left = days(today(), a.amcEnd);
    return { key: left < 0 ? "expired" : left <= AMC_DUE ? "due" : "active", left };
  }
  const pill = (st) => el("span", { class: `pill s-${st.key}`, text: st.label });
  /** One icon per kind of change, used in every history list. */
  const ACT_ICON = { Activated: "check", Updated: "edit", Renewed: "renew", "AMC updated": "shield", "Modules changed": "grid", Suspended: "pause", Resumed: "play", "Moved to a new PC": "swap", "Key issued": "key" };
  const actIcon = (action) => ACT_ICON[action] || "edit";
  const ic = (name, cls = "") => el("span", { class: `ic ${cls}`.trim(), "aria-hidden": "true" }, svg(name));
  /**
   * Client IDs. A demo (trial) company is "Demo:100042" (100000 + its registration number here, so unique); when it
   * goes live it becomes "TXP:100042", the same number. Offline demos carry "Demo:5xxxxx" until they register.
   * Older IDs stay as they are: TRL-…, Demo-… (trial) and TPX-…, TRXN-… (live).
   */
  const isTrialId = (code) => /^(demo|trl)[-:]/i.test(String(code || ""));
  const demoNum = (id) => { const m = /^demo:(\d+)$/i.exec(String(id || "")); return m ? Number(m[1]) : null; };
  const demoIdOf = (t) => (t.body && /^demo:\d+$/i.test(t.body.trialId || "") ? t.body.trialId : `Demo:${100000 + t.number}`);
  function nextClientId(demo) {
    const taken = new Set(customers.map((c) => c.code.toUpperCase()));
    const n = demoNum(demo);
    if (n && !taken.has(`TXP:${n}`)) return `TXP:${n}`;
    // A new number: after every TXP and registered Demo number (the offline 5xxxxx range is left aside).
    let max = 100000;
    for (const c of customers) { const m = /^TXP:(\d+)$/i.exec(c.code); if (m && Number(m[1]) < 500000) max = Math.max(max, Number(m[1])); }
    for (const t of trials) { const k = demoNum(demoIdOf(t)); if (k && k < 500000) max = Math.max(max, k); }
    while (taken.has(`TXP:${max + 1}`)) max++;
    return `TXP:${max + 1}`;
  }
  /** The demo registration of a customer (same PC, or its Demo number went live as TXP:<same number>). */
  function trialOf(c) {
    const n = /^TXP:(\d+)$/i.exec(c.code);
    return trials.find((t) => (t.installId && t.installId === c.installId) || (n && demoNum(demoIdOf(t)) === Number(n[1])) || (c.a.fromDemo && c.a.fromDemo.issue === t.number)) || null;
  }
  /** Demo companies that went live: Demo ID, demo name, Live Client ID, activation date, current status. */
  function conversions() {
    return customers
      .map((c) => {
        const t = trialOf(c);
        const demo = (c.a.fromDemo && c.a.fromDemo.id) || c.a.trialId || (t ? demoIdOf(t) : null);
        if (!demo) return null;
        return { c, demo, name: (c.a.fromDemo && c.a.fromDemo.company) || (t && t.body && t.body.company) || c.a.licensee, at: c.a.createdAt || c.a.issued, installed: (c.a.fromDemo && c.a.fromDemo.installed) || (t && t.body && t.body.trialStart) };
      })
      .filter(Boolean)
      .sort((x, y) => String(y.at || "").localeCompare(String(x.at || "")));
  }

  /* ---------- navigation (hash routes, so Back works in the installed app) ---------- */
  const TITLES = { home: "Home", customers: "Customers", customer: "Customer", demos: "Demo companies", requests: "Requests", activity: "Activity" };
  const VIEW_ID = { home: "viewHome", customers: "viewCustomers", customer: "viewCustomer", demos: "viewTrials", requests: "viewRequests", activity: "viewActivity" };
  function show(id) {
    for (const v of ["viewSetup", "viewLogin", ...Object.values(VIEW_ID)]) $(v).hidden = v !== id;
    const inside = !!secrets;
    $("rail").hidden = $("top").hidden = $("tabbar").hidden = !inside;
    document.body.classList.toggle("locked", !inside);
  }
  function route() {
    if (!secrets) return;
    if (sheetOpen()) closeDrawers(true);
    const h = location.hash.replace(/^#\/?/, "");
    const [name, rest] = h.split("?");
    const parts = name.split("/");
    const v = TITLES[parts[0]] ? parts[0] : "home";
    const params = new URLSearchParams(rest || "");
    view = v;
    current = v === "customer" ? decodeURIComponent(parts.slice(1).join("/")) : null;
    if (v === "demos" && params.get("tab")) { trialFilter = params.get("tab"); trialPage = 1; }
    if (v === "customers" && params.get("f")) { filter = params.get("f"); page = 1; }
    for (const a of document.querySelectorAll("[data-view]")) {
      const on = a.dataset.view === (v === "customer" ? "customers" : v);
      if (on) a.setAttribute("aria-current", "page"); else a.removeAttribute("aria-current");
    }
    $("btnBack").hidden = v !== "customer";
    const sec = $(VIEW_ID[v]);
    show(VIEW_ID[v]);
    sec.classList.remove("enter", "push"); void sec.offsetWidth; sec.classList.add(v === "customer" ? "push" : "enter");
    document.body.dataset.view = v;
    renderView();
    $("app").scrollTop = 0; window.scrollTo(0, 0);
  }
  const go = (hash) => { if (location.hash === hash) route(); else location.hash = hash; };
  window.addEventListener("hashchange", route);
  // Phones: the large page title scrolls away and the small one appears in the bar (as in iOS).
  const onScroll = () => document.body.classList.toggle("scrolled", window.scrollY > 36);
  window.addEventListener("scroll", onScroll, { passive: true });
  $("btnBack").addEventListener("click", () => (history.length > 1 ? history.back() : go("#/customers")));
  function renderView() {
    if (!secrets) return;
    $("pageTitle").textContent = view === "customer" ? (customerAt(current) ? customerAt(current).a.licensee : "Customer") : TITLES[view];
    $("largeTitle").textContent = view === "home" ? "Home" : TITLES[view];
    if (view === "home") renderHome();
    else if (view === "customers") render();
    else if (view === "customer") renderCustomer();
    else if (view === "demos") renderTrials();
    else if (view === "requests") renderRequests();
    else if (view === "activity") renderActivity();
    renderCounts();
  }
  const customerAt = (path) => customers.find((c) => c.path === path) || null;
  const openCustomer = (c) => go(`#/customer/${encodeURIComponent(c.path)}`);

  async function start() {
    await loadVault();
    show(vault ? "viewLogin" : "viewSetup");
    if (!vault) { $("setupToken").focus(); return; }
    $("loginPw").value = "";
    $("loginPw").focus();
  }
  function lock(msg) {
    secrets = null; pw = null; customers = []; requests = []; trials = []; loaded = false;
    usageCache.clear();
    clearInterval(pollTimer); clearTimeout(fastTimer);
    $("rows").replaceChildren(); $("reqList").replaceChildren(); $("trialRows").replaceChildren(); $("viewCustomer").replaceChildren(); $("actList").replaceChildren();
    closeDrawers();
    start().then(() => { if (msg) $("loginErr").textContent = msg; });
  }
  function bumpIdle() {
    clearTimeout(idleTimer);
    if (secrets) idleTimer = setTimeout(() => lock("Locked after 20 minutes without activity."), IDLE_MS);
  }
  ["click", "keydown", "touchstart"].forEach((e) => document.addEventListener(e, bumpIdle, { passive: true }));

  $("formSetup").addEventListener("submit", async (e) => {
    e.preventDefault();
    const tok = $("setupToken").value.trim(), p1 = $("setupPw").value, p2 = $("setupPw2").value;
    $("setupErr").textContent = "";
    if (p1.length < 12) return ($("setupErr").textContent = "Choose a password of at least 12 characters.");
    if (p1 !== p2) return ($("setupErr").textContent = "The two passwords are not the same.");
    $("setupBtn").disabled = true;
    try {
      if (!(await gh(`/repos/${REPO}`, {}, tok))) throw new Error("This access key cannot see typx-activation. Check that you chose that repository.");
      if (!(await gh(`/repos/${PORTAL_REPO}`, {}, tok))) throw new Error("This access key cannot see typx-portal. Add it under Repository access.");
      const next = { gh: tok };
      await saveSecrets(next, p1);
      $("setupToken").value = $("setupPw").value = $("setupPw2").value = "";
      secrets = next; pw = p1;
      enter();
    } catch (err) {
      $("setupErr").textContent = err.message;
    } finally {
      $("setupBtn").disabled = false;
    }
  });

  let failures = 0;
  $("formLogin").addEventListener("submit", async (e) => {
    e.preventDefault();
    $("loginErr").textContent = "";
    $("loginBtn").disabled = true;
    $("loginBtn").textContent = "Opening…";
    const p = $("loginPw").value;
    const s = await openVault(p);
    $("loginBtn").disabled = false;
    $("loginBtn").textContent = "Sign in";
    if (!s) {
      failures++;
      $("loginErr").textContent = failures >= 5 ? "Wrong password. Wait a moment before trying again." : "Wrong password.";
      if (failures >= 5) { $("loginBtn").disabled = true; setTimeout(() => ($("loginBtn").disabled = false), 30000); failures = 0; }
      return;
    }
    failures = 0;
    secrets = s; pw = p;
    $("loginPw").value = "";
    enter();
  });

  async function enter() {
    renderMe();
    if (!location.hash || location.hash === "#") history.replaceState(null, "", "#/home");
    route();
    bumpIdle();
    await load();
    clearInterval(pollTimer);
    // Live: requests and demo registrations every 15 seconds; customers too, so a signed key shows at once.
    pollTimer = setInterval(() => { if (secrets && !document.hidden) refresh(false); }, 15000);
  }
  async function load() {
    await Promise.all([loadCustomers(), loadInboxCfg(), loadCatalog()]);
    renderView();
    await loadRequests();
    await Promise.all([loadCheckins(), loadLatest(), loadMessages()]);
    loaded = true;
    syncedAt = Date.now();
    $("sync").textContent = "Live · updated just now";
    renderView();
    watchSigning();
  }
  /** Reloads everything (quietly, or with a toast when asked). */
  async function refresh(loud) {
    $("btnRefresh").classList.add("spin");
    try {
      await loadCustomers(true);
      await loadRequests();
      await Promise.all([loadCheckins(), loadLatest(), loadMessages()]);
      syncedAt = Date.now();
      renderView();
      watchSigning();
      if (loud) toast("Up to date");
    } finally { $("btnRefresh").classList.remove("spin"); }
  }
  $("btnRefresh").addEventListener("click", () => refresh(true));
  document.addEventListener("visibilitychange", () => { if (!document.hidden && secrets && loaded && Date.now() - syncedAt > 10000) refresh(false); });
  /** While a key is being signed, the list checks every 5 seconds, so "Signing…" turns into the new state by itself. */
  function watchSigning(round = 0) {
    clearTimeout(fastTimer);
    if (!secrets || !customers.some((c) => statusOf(c.a).key === "pending") || round > 40) return;
    fastTimer = setTimeout(async () => {
      if (!secrets) return;
      if (!document.hidden) { await loadCustomers(true); syncedAt = Date.now(); renderView(); }
      watchSigning(round + 1);
    }, 5000);
  }
  setInterval(() => { if (secrets && syncedAt) $("sync").textContent = `Live · updated ${ago(new Date(syncedAt).toISOString())}`; }, 5000);

  /* ---------- customers ---------- */
  async function loadCustomers(quiet = false) {
    $("mainErr").textContent = "";
    try {
      const list = (await gh(`/repos/${REPO}/contents/approvals`)) || [];
      const files = list.filter((f) => f.type === "file" && f.name.endsWith(".json"));
      const old = new Map(customers.map((c) => [c.path, c]));
      customers = (await Promise.all(files.map(async (f) => {
        // Unchanged files (same sha) are not downloaded again.
        const was = old.get(f.path);
        if (was && f.sha && was.sha === f.sha) return was;
        const r = await readFile(f.path);
        if (!r) return null;
        try {
          const a = JSON.parse(r.text);
          const req = parseRequest(a.request || "");
          return { path: f.path, sha: r.sha, a, code: a.companyCode || (req && req.c) || "—", installId: a.installId || (req && req.i) || "" };
        } catch { return null; }
      }))).filter(Boolean);
    } catch (err) {
      if (!quiet) $("mainErr").textContent = err.message;
    }
  }

  const TABS = [["all", "All"], ["attention", "Needs attention"], ["problem", "Problem"], ["active", "Active"], ["lifetime", "Lifetime"], ["amcDue", "AMC due"], ["amcExpired", "AMC expired"], ["noAmc", "No AMC"], ["expiring", "Expiring soon"], ["grace", "In grace"], ["expired", "Expired"], ["suspended", "Suspended"], ["pending", "Signing"], ["updateDue", "Update due"], ["notSeen", "Not seen"]];
  /** Every filter a customer falls under (a customer can be Lifetime and AMC due at once). */
  function keysOf(c) {
    const st = statusOf(c.a).key, amc = amcOf(c.a).key;
    const k = new Set(["all", st]);
    if (["problem", "expired", "grace", "expiring"].includes(st)) k.add("attention");
    if (c.a.lifetime) k.add("lifetime");
    if (amc === "due") k.add("amcDue");
    if (amc === "expired") k.add("amcExpired");
    if (amc === "none") k.add("noAmc");
    const ci = checkinOf(c);
    if (ci && updateDue(ci.app)) k.add("updateDue");
    if (ci && notSeen(ci)) k.add("notSeen");
    return k;
  }
  const chip = (label, n, on, onclick) => el("button", { type: "button", role: "tab", "aria-selected": String(on), onclick }, label, n == null ? null : el("span", { class: "n", text: String(n) }));
  function render() {
    if (!loaded && !customers.length) { $("rows").replaceChildren(...skeletonRows(6, 8)); $("empty").hidden = true; return; }
    const counts = {};
    for (const c of customers) for (const k of keysOf(c)) counts[k] = (counts[k] || 0) + 1;
    if (filter !== "all" && !counts[filter]) filter = "all";
    $("tabs").replaceChildren(...TABS.filter(([k]) => k === "all" || counts[k]).map(([k, label]) => chip(label, counts[k] || 0, filter === k, () => { filter = k; page = 1; render(); })));
    const q = $("search").value.trim().toLowerCase();
    // Soonest date that needs attention first: the AMC end, or a dated licence's expiry.
    const soon = (a) => [a.amcEnd, a.lifetime ? null : a.expiresAt].filter(Boolean).sort()[0] || LIFETIME;
    const shown = customers
      .filter((c) => keysOf(c).has(filter))
      .filter((c) => !q || [c.a.licensee, c.code, c.a.trialId, c.a.phone, c.a.email, c.a.contact].some((x) => (x || "").toLowerCase().includes(q)))
      .sort((x, y) => soon(x.a).localeCompare(soon(y.a)));
    page = Math.min(page, Math.max(1, Math.ceil(shown.length / PAGE)));
    $("rows").replaceChildren(...shown.slice((page - 1) * PAGE, page * PAGE).map(row));
    $("empty").hidden = shown.length > 0;
    $("empty").textContent = customers.length ? "No customers match." : "No customers yet. Demo companies and requests from TypX Pro appear under Demo companies and Requests.";
    pager($("pager"), shown.length, page, (p) => { page = p; render(); });
  }
  function lifeCell(a, st) {
    if (a.lifetime) return el("span", { class: "badge-life", text: "Lifetime" });
    if (st.key === "pending" && !a.issued) return el("span", { class: "dated", text: "Waiting for GitHub" });
    return el("span", { class: "dated" }, `Until ${fmt(a.expiresAt)}`, el("small", { text: st.left == null ? "" : st.left >= 0 ? `${st.left} days left` : `${-st.left} days ago` }));
  }
  function amcCell(a) {
    const m = amcOf(a);
    if (m.key === "none") return el("span", { class: "no-amc", text: "No AMC" });
    const total = Math.max(1, a.amcStart ? days(a.amcStart, a.amcEnd) : 365);
    const pct = Math.max(0, Math.min(100, Math.round((Math.max(0, m.left) / total) * 100)));
    const leftText = m.left >= 0 ? `${m.left} days left` : `ended ${-m.left} days ago`;
    return el("div", { class: "life" },
      el("div", { class: "life-top" }, el("span", { class: "d", text: `Until ${fmt(a.amcEnd)}` }), el("span", { class: `left a-${m.key}-text`, text: leftText })),
      el("div", { class: "track" }, bar(`a-${m.key}`, pct)));
  }
  function versionCell(ci) {
    if (!ci || !ci.app) return el("td", { "data-l": "Version", class: "muted", text: "—" });
    return el("td", { "data-l": "Version" }, updateDue(ci.app) ? el("span", { class: "ver-due", title: `Latest is ${latestVer}`, text: ci.app }) : el("span", { text: ci.app }));
  }
  function seenCell(ci) {
    if (!ci) return el("td", { "data-l": "Last seen", class: "muted", text: "Not reported" });
    return el("td", { "data-l": "Last seen", class: notSeen(ci) ? "seen-old" : "", title: fmtTime(ci.seen || ci.at), text: ago(ci.seen || ci.at) });
  }
  function row(c) {
    const a = c.a, st = statusOf(a);
    const stop = (fn) => (e) => { e.stopPropagation(); fn(); };
    return el("tr", { onclick: () => openCustomer(c), tabindex: "0", onkeydown: (e) => { if (e.key === "Enter") openCustomer(c); } },
      el("td", { class: "who", "data-l": "Customer" }, el("b", { text: a.licensee || "—" }), el("span", { class: "code", text: `${c.code} · ${a.edition === "premium" ? "Premium" : "Standard"}` })),
      el("td", { "data-l": "Status" }, pill(st)),
      versionCell(checkinOf(c)),
      seenCell(checkinOf(c)),
      el("td", { "data-l": "Licence" }, lifeCell(a, st)),
      el("td", { "data-l": "AMC" }, amcCell(a)),
      el("td", { class: "num", "data-l": "Users", text: unlimited(a.maxUsers) }),
      el("td", { class: "num", "data-l": "Branches", text: unlimited(a.maxBranches) }),
      el("td", { class: "mods-cell", "data-l": "Modules", text: modsText(a) }),
      el("td", { class: "row-actions" },
        el("button", { type: "button", onclick: stop(() => openDrawer("amc", c)) }, "AMC"),
        el("button", { type: "button", onclick: stop(() => openDrawer("change", c)) }, "Change")));
  }
  $("search").addEventListener("input", () => { page = 1; render(); });

  /* ---------- check-ins, latest release, messages (2.43) ---------- */
  /** "2.43.1" vs "2.43.0": positive when a is newer (same rule as TypX Pro). */
  function cmpVer(a, b) {
    const p = (s) => ((String(s || "").match(/\d+(\.\d+)*/) || ["0"])[0]).split(".").map(Number);
    const x = p(a), y = p(b);
    for (let i = 0; i < Math.max(x.length, y.length); i++) { const d = (x[i] || 0) - (y[i] || 0); if (d) return d; }
    return 0;
  }
  const updateDue = (v) => !!(latestVer && v && cmpVer(v, latestVer) < 0);
  const notSeen = (ci) => Date.now() - Date.parse(ci.seen || ci.at || 0) > NOT_SEEN_DAYS * 86400e3;
  function checkinOf(c) {
    const t = trialOf(c);
    return (c.installId && checkins.byInstall.get(c.installId)) || (t && checkins.byIssue.get(t.number)) || null;
  }
  /**
   * Every installation's newest check-in in a few calls: the whole inbox's comments updated in the last 35 days
   * (newest first), not one call per customer. Each sealed report is opened once (kept by comment and update time).
   */
  async function loadCheckins() {
    if (!inboxOpen()) return;
    const since = new Date(Date.now() - 35 * 86400e3).toISOString();
    const byInstall = new Map(), byIssue = new Map();
    try {
      for (let page = 1; page <= 10; page++) {
        const part = (await gh(`/repos/${INBOX_REPO}/issues/comments?sort=updated&direction=desc&since=${since}&per_page=100&page=${page}`)) || [];
        for (const cm of part) {
          const m = /```typx-usage\n([\s\S]*?)\n```/.exec(cm.body || "");
          if (!m) continue;
          const key = `${cm.id}:${cm.updated_at}`;
          let u = checkinOpened.get(key);
          if (u === undefined) {
            try { u = await openSealed(JSON.parse(m[1])); } catch { u = null; }
            checkinOpened.set(key, u);
          }
          if (!u) continue;
          const issue = Number(String(cm.issue_url || "").split("/").pop());
          u = { ...u, seen: u.seen || u.at || cm.updated_at, issue };
          if (issue && !byIssue.has(issue)) byIssue.set(issue, u);
          if (u.installId && !byInstall.has(u.installId)) byInstall.set(u.installId, u);
        }
        if (part.length < 100) break;
      }
      checkins = { byInstall, byIssue };
    } catch { /* keep the last list */ }
  }
  /** Newest release on typx-download (its tag, e.g. v2.43.0). */
  async function loadLatest() {
    try {
      let r = await gh(`/repos/${DOWNLOAD_REPO}/releases/latest`).catch(() => null);
      if (!r) r = await fetch(`${API}/repos/${DOWNLOAD_REPO}/releases/latest`).then((x) => (x.ok ? x.json() : null)).catch(() => null);
      const v = r && /(\d+\.\d+\.\d+)/.exec(r.tag_name || r.name || "");
      if (v) latestVer = v[1];
    } catch { /* unknown: nobody is marked as due */ }
    const info = $("latestInfo");
    if (info) info.textContent = latestVer ? `Latest TypX Pro: ${latestVer}` : "";
  }
  async function loadMessages() {
    try {
      const list = (await gh(`/repos/${REPO}/contents/messages`)) || [];
      const files = list.filter((f) => f.type === "file" && f.name.endsWith(".json"));
      messages = (await Promise.all(files.map(async (f) => {
        const r = await readFile(f.path).catch(() => null);
        try { return r ? { path: f.path, sha: r.sha, m: JSON.parse(r.text) } : null; } catch { return null; }
      }))).filter(Boolean).sort((x, y) => String(y.m.createdAt).localeCompare(String(x.m.createdAt)));
    } catch { messages = []; }
  }
  const addDays = (d, n) => new Date(Date.parse(d + "T00:00:00Z") + n * 86400e3).toISOString().slice(0, 10);
  function toText(m) {
    if (m.to === "all") return "All customers";
    if (m.to && m.to.below) return `Older than ${m.to.below}`;
    return (m.to && m.to.customer) || "One customer";
  }
  function renderMsgList() {
    const now = today();
    $("msgList").replaceChildren(...(messages.length ? messages.slice(0, 30).map((x) => {
      const m = x.m, live = !m.withdrawn && m.expiresAt >= now;
      return el("div", { class: `msg-item${live ? "" : " off"}` },
        el("div", {}, el("b", { text: m.titleEn }), el("small", { text: `${m.kind === "update" ? "Update notice" : "Notice"} · ${toText(m)} · ${fmt(m.createdAt)} → ${fmt(m.expiresAt)}${m.withdrawn ? " · withdrawn" : !live ? " · ended" : ""}` })),
        live ? el("button", { type: "button", class: "ghost danger-text", onclick: () => withdraw(x) }, "Withdraw") : null);
    }) : [el("p", { class: "muted small", text: "No messages sent yet." })]));
  }
  function syncMsgForm() {
    const to = $("mTo").value, kind = $("mKind").value;
    $("mOneWrap").hidden = to !== "one";
    const n = to === "all" ? customers.length : to === "due" ? customers.filter((c) => { const ci = checkinOf(c); return ci && updateDue(ci.app); }).length : 1;
    $("mHint").textContent = (to === "due" && !latestVer ? "The latest release is not known yet. " : "") + (kind === "update" ? `TypX Pro shows an Update button (to ${latestVer || "the latest release"}); the update itself is still checked against the signed release file. ` : "") + (to === "one" ? "" : `About ${n} customer${n === 1 ? "" : "s"} now; installations that are offline see it when they come online, until the date above.`);
  }
  function openMessages(c = null) {
    $("msgErr").textContent = "";
    $("formMsg").reset();
    $("mUntil").value = addDays(today(), 14);
    const opts = customers.filter((x) => x.installId).sort((x, y) => String(x.a.licensee).localeCompare(String(y.a.licensee)));
    $("mOne").replaceChildren(...opts.map((x) => el("option", { value: x.path, text: `${x.a.licensee || "—"} · ${x.code}` })));
    if (c) { $("mTo").value = "one"; $("mOne").value = c.path; }
    syncMsgForm();
    renderMsgList();
    $("msgSend").disabled = false;
    openSheet("msgDrawer");
  }
  for (const id of ["mTo", "mKind"]) $(id).addEventListener("change", syncMsgForm);
  $("btnMessages").addEventListener("click", () => openMessages());
  $("formMsg").addEventListener("submit", async (e) => {
    e.preventDefault();
    $("msgErr").textContent = "";
    const toSel = $("mTo").value, kind = $("mKind").value;
    let to;
    if (toSel === "all") to = "all";
    else if (toSel === "due") { if (!latestVer) { $("msgErr").textContent = "The latest release is not known, so customers who need an update cannot be found."; return; } to = { below: latestVer }; }
    else {
      const c = customers.find((x) => x.path === $("mOne").value);
      if (!c || !c.installId) { $("msgErr").textContent = "Choose a customer (with an installation)."; return; }
      to = { installId: c.installId, customer: `${c.a.licensee || ""} · ${c.code}` };
    }
    if (kind === "update" && !latestVer) { $("msgErr").textContent = "The latest release is not known yet."; return; }
    const until = $("mUntil").value;
    if (!until || until < today()) { $("msgErr").textContent = "Choose a date from today on."; return; }
    const id = `${today().replace(/-/g, "")}-${Math.random().toString(36).slice(2, 8)}`;
    const m = { v: 1, id, kind, to, titleEn: $("mTitleEn").value.trim(), titleAr: $("mTitleAr").value.trim(), bodyEn: $("mBodyEn").value.trim(), bodyAr: $("mBodyAr").value.trim(), version: kind === "update" ? latestVer : undefined, createdAt: new Date().toISOString(), expiresAt: until };
    if (!m.titleEn || !m.titleAr) { $("msgErr").textContent = "Write the title in English and Arabic."; return; }
    $("msgSend").disabled = true;
    try {
      await writeFile(`messages/${id}.json`, JSON.stringify(m, null, 2) + "\n", `Message: ${m.titleEn.slice(0, 60)}`);
      await loadMessages();
      renderMsgList();
      $("formMsg").reset();
      $("mUntil").value = addDays(today(), 14);
      syncMsgForm();
      toast("Sent. GitHub signs it in about a minute; TypX Pro 2.43.1 and later show it within about 5 minutes (2.43.0 within the hour).");
    } catch (err) {
      $("msgErr").textContent = err.message;
    } finally { $("msgSend").disabled = false; }
  });
  async function withdraw(x) {
    if (!confirm(`Withdraw "${x.m.titleEn}"? It disappears from TypX Pro within a few minutes (2.43.0: within the hour).`)) return;
    try {
      const cur = await readFile(x.path);
      const m = { ...JSON.parse(cur.text), withdrawn: true, withdrawnAt: new Date().toISOString() };
      await writeFile(x.path, JSON.stringify(m, null, 2) + "\n", `Withdraw message ${m.id}`, cur.sha);
      await loadMessages();
      renderMsgList();
      toast("Withdrawn");
    } catch (err) { $("msgErr").textContent = err.message; }
  }

  /* ---------- home ---------- */
  function renderHome() {
    const h = new Date(Date.now() + 4 * 3600e3).getUTCHours();
    $("hello").textContent = `${h < 12 ? "Good morning" : h < 17 ? "Good afternoon" : "Good evening"}, ${me()}.`;
    renderInstall();
    if (!loaded && !customers.length) {
      $("kpis").replaceChildren(...Array.from({ length: 5 }, () => el("div", { class: "kpi skel" }, el("span", { class: "sk circle" }), el("span", { class: "sk big" }), el("span", { class: "sk" }))));
      $("attention").replaceChildren(...Array.from({ length: 3 }, () => el("li", { class: "att skel" }, el("span", { class: "sk circle" }), el("div", {}, el("span", { class: "sk" }), el("span", { class: "sk short" })))));
      $("homeFeed").replaceChildren();
      $("homeConv").replaceChildren(...skeletonRows(2, 5));
      return;
    }
    const st = customers.map((c) => ({ c, s: statusOf(c.a), m: amcOf(c.a) }));
    const live = st.filter((x) => ["active", "expiring", "grace"].includes(x.s.key)).length;
    const onTrial = trials.filter((t) => trialState(t).key === "trial").length;
    const waiting = requests.filter((r) => r.body).length;
    const amcDue = st.filter((x) => x.m.key === "due").length;
    const problems = st.filter((x) => ["problem", "expired", "grace", "expiring"].includes(x.s.key)).length;
    const kpi = (v, l, sub, tone, href, icon) => el("a", { class: `kpi t-${tone}`, href }, el("span", { class: "kpi-top" }, ic(icon, "kpi-ic"), svg("chev")), el("span", { class: "v", text: String(v) }), el("span", { class: "l", text: l }), sub ? el("span", { class: "s", text: sub }) : null);
    $("kpis").replaceChildren(
      kpi(live, "Active customers", `${customers.length} in total`, "blue", "#/customers", "users"),
      kpi(waiting, "Requests waiting", waiting ? "Review and approve" : "Nothing to review", waiting ? "warn" : "calm", "#/requests", "inbox"),
      kpi(onTrial, "Demos on trial", `${conversions().length} went live`, "teal", "#/demos", "demo"),
      kpi(amcDue, `AMC due in ${AMC_DUE} days`, st.filter((x) => x.m.key === "expired").length ? `${st.filter((x) => x.m.key === "expired").length} expired` : "Support and updates", amcDue ? "gold" : "calm", "#/customers?f=amcDue", "shield"),
      kpi(problems, "Need attention", "Expiring, expired or a problem", problems ? "bad" : "calm", "#/customers?f=attention", "alert"));
    // Needs attention: what to act on, most urgent first.
    const items = [];
    for (const r of requests.filter((x) => x.body).slice(0, 4)) items.push({ tone: "warn", icon: "inbox", t: `${KINDS[r.body.kind] || "Request"}: ${r.body.company || "—"}`, s: `Sent ${ago(r.body.sentAt || r.created)}`, act: () => reviewRequest(r), btn: "Review" });
    for (const x of st.filter((y) => y.s.key === "problem")) items.push({ tone: "bad", icon: "alert", t: `${x.c.a.licensee}: GitHub could not issue the key`, s: x.c.a.signError ? x.c.a.signError.message : "", act: () => openCustomer(x.c), btn: "Open" });
    for (const x of st.filter((y) => y.s.key === "pending")) items.push({ tone: "calm", icon: "clock", t: `${x.c.a.licensee}: signing the new key`, s: "Takes about a minute", act: () => openCustomer(x.c), btn: "Open" });
    for (const x of st.filter((y) => ["expired", "grace", "expiring"].includes(y.s.key)).sort((p, q) => (p.s.left ?? 0) - (q.s.left ?? 0))) items.push({ tone: x.s.key === "expiring" ? "warn" : "bad", icon: "calendar", t: `${x.c.a.licensee}: ${x.s.label.toLowerCase()}`, s: x.s.left >= 0 ? `${x.s.left} days left` : `${-x.s.left} days ago`, act: () => openDrawer("renew", x.c), btn: "Renew" });
    for (const x of st.filter((y) => y.m.key === "due").sort((p, q) => p.m.left - q.m.left)) items.push({ tone: "gold", icon: "shield", t: `${x.c.a.licensee}: AMC ends ${fmt(x.c.a.amcEnd)}`, s: `${x.m.left} days left`, act: () => openDrawer("amc", x.c), btn: "Renew AMC" });
    $("attention").replaceChildren(...(items.length ? items.slice(0, 8).map((i) => el("li", { class: `att t-${i.tone}` }, ic(i.icon, "att-ic"), el("div", {}, el("b", { text: i.t }), i.s ? el("span", { text: i.s }) : null), el("button", { type: "button", class: "mini", onclick: i.act }, i.btn))) : [el("li", { class: "all-good" }, ic("check", "att-ic"), el("div", {}, el("b", { text: "Everything is in order" }), el("span", { text: "Nothing needs you right now." })))]));
    $("homeFeed").replaceChildren(...feed().slice(0, 7).map(feedItem));
    if (!feed().length) $("homeFeed").replaceChildren(el("li", { class: "feed-empty", text: "Changes you make appear here, with who made them." }));
    const conv = conversions().slice(0, 5);
    $("homeConv").replaceChildren(...conv.map(convRow));
    $("homeConvEmpty").hidden = conv.length > 0;
  }
  function convRow(x) {
    return el("tr", { onclick: () => openCustomer(x.c) },
      el("td", { class: "tid", "data-l": "Demo ID", text: x.demo }),
      el("td", { "data-l": "Demo company", text: x.name || "—" }),
      el("td", { class: "tid strong", "data-l": "Live Client ID", text: x.c.code }),
      el("td", { "data-l": "Activated", text: fmt(x.at) }),
      el("td", { "data-l": "Status" }, pill(statusOf(x.c.a))));
  }

  /* ---------- activity (every change to every licence) ---------- */
  function feed() {
    const out = [];
    for (const c of customers) for (const h of c.a.history || []) out.push({ c, h });
    return out.sort((x, y) => String(y.h.at).localeCompare(String(x.h.at)));
  }
  function feedItem({ c, h }) {
    return el("li", { onclick: () => openCustomer(c) },
      ic(actIcon(h.action), `f-ic a-${(h.action || "").split(" ")[0].toLowerCase()}`),
      el("div", { class: "f-body" },
        el("div", { class: "m" }, el("b", { text: h.action }), ` · ${c.a.licensee}`),
        el("div", { class: "t", text: `${ago(h.at)} · ${h.by || "—"}` })));
  }
  const ACT_TABS = [["all", "All"], ["Activated", "Activations"], ["Updated", "Changes"], ["AMC updated", "AMC"], ["Renewed", "Renewals"], ["Modules changed", "Modules"], ["Suspended", "Suspend / resume"], ["Moved to a new PC", "PC moves"], ["Key issued", "Keys issued"]];
  function renderActivity() {
    const all = feed();
    const of = (k) => (k === "all" ? all : k === "Suspended" ? all.filter((x) => x.h.action === "Suspended" || x.h.action === "Resumed") : all.filter((x) => x.h.action === k));
    $("actTabs").replaceChildren(...ACT_TABS.filter(([k]) => k === "all" || of(k).length).map(([k, label]) => chip(label, of(k).length, actFilter === k, () => { actFilter = k; actPage = 1; renderActivity(); })));
    const q = $("actSearch").value.trim().toLowerCase();
    const shown = of(actFilter).filter(({ c, h }) => !q || [c.a.licensee, c.code, h.by, h.action, ...(h.changes || []).map((x) => `${x.label} ${x.from} ${x.to}`)].some((x) => String(x || "").toLowerCase().includes(q)));
    actPage = Math.min(actPage, Math.max(1, Math.ceil(shown.length / PAGE)));
    $("actList").replaceChildren(...shown.slice((actPage - 1) * PAGE, actPage * PAGE).map(({ c, h }) => historyEntry(h, c)));
    $("actEmpty").hidden = shown.length > 0;
    $("actEmpty").textContent = loaded ? (all.length ? "No changes match." : "No changes recorded yet. From now on every change is kept here with who made it, and the values before and after.") : "Loading…";
    pager($("actPager"), shown.length, actPage, (p) => { actPage = p; renderActivity(); });
  }
  $("actSearch").addEventListener("input", () => { actPage = 1; renderActivity(); });
  $("olderBox").addEventListener("toggle", async () => {
    if (!$("olderBox").open || $("olderList").childElementCount) return;
    $("olderList").replaceChildren(el("li", { class: "muted", text: "Loading…" }));
    try {
      const commits = (await gh(`/repos/${REPO}/commits?path=approvals&per_page=100`)) || [];
      $("olderList").replaceChildren(...commits.map((x) => el("li", {}, el("div", { class: "m", text: x.commit.message.split("\n")[0].replace(/^Issue licence keys$/, "GitHub signed the licence keys") }), el("div", { class: "t", text: fmtTime(x.commit.author.date) }))));
    } catch (err) { $("olderList").replaceChildren(el("li", { class: "m", text: err.message })); }
  });
  /** One change: what, who, when, and every value before and after. */
  function historyEntry(h, c) {
    const ch = h.changes || [];
    return el("li", { class: `entry a-${(h.action || "").split(" ")[0].toLowerCase()}` },
      el("span", { class: "node" }, svg(actIcon(h.action))),
      el("div", { class: "entry-body" },
        el("div", { class: "entry-head" },
          el("b", { text: h.action || "Change" }),
          c ? el("a", { href: `#/customer/${encodeURIComponent(c.path)}`, text: `${c.a.licensee} · ${c.code}` }) : null,
          el("span", { class: "when", title: fmtTime(h.at), text: `${fmtTime(h.at)} · ${h.by || "—"}` })),
        h.request ? el("div", { class: "entry-note", text: `From request #${h.request}${h.requestKind ? ` (${KINDS[h.requestKind] || h.requestKind})` : ""}` }) : null,
        h.reason ? el("div", { class: "entry-note", text: h.reason }) : null,
        ch.length ? el("table", { class: "changes" }, el("thead", {}, el("tr", {}, el("th", { text: "Field" }), el("th", { text: "Before" }), el("th", { text: "After" }))),
          el("tbody", {}, ...ch.map((x) => el("tr", {}, el("td", { text: x.label }), el("td", { class: "from", text: x.from }), el("td", { class: "to", text: x.to }))))) : null));
  }

  /* ---------- one customer: configuration, modules, history ---------- */
  async function usageOf(c) {
    const ci = checkinOf(c);
    if (ci) return ci;
    const t = trialOf(c);
    if (!t || !inboxOpen()) return null;
    if (usageCache.has(t.number)) return usageCache.get(t.number);
    let u = null;
    try {
      const cs = (await gh(`/repos/${INBOX_REPO}/issues/${t.number}/comments?per_page=100`)) || [];
      const last = cs.map((x) => x.body || "").reverse().find((x) => /```typx-usage\n/.test(x));
      const m = last ? /```typx-usage\n([\s\S]*?)\n```/.exec(last) : null;
      if (m) u = await openSealed(JSON.parse(m[1]));
    } catch { u = null; }
    usageCache.set(t.number, u);
    return u;
  }
  /**
   * 2.44: the customer's backup password (recovery copy). TypX Pro keeps it as a sealed typx-backup comment on its
   * check-in issue (sent only when it changes); an activation request may also carry it. Opened here only.
   */
  const backupCache = new Map();
  async function backupOf(c) {
    if (!inboxOpen() || !c.installId) return null;
    if (backupCache.has(c.installId)) return backupCache.get(c.installId);
    let best = null;
    const issues = [...new Set([checkinOf(c) && checkinOf(c).issue, trialOf(c) && trialOf(c).number].filter(Boolean))];
    for (const n of issues) {
      try {
        const cs = (await gh(`/repos/${INBOX_REPO}/issues/${n}/comments?per_page=100`)) || [];
        for (const cm of cs.slice().reverse()) {
          const m = /```typx-backup\n([\s\S]*?)\n```/.exec(cm.body || "");
          if (!m) continue;
          const b = await openSealed(JSON.parse(m[1])).catch(() => null);
          if (b && b.backupKey && b.installId === c.installId && (!best || b.at > best.at)) best = { pass: b.backupKey, at: b.at };
          break;
        }
      } catch { /* try the next */ }
    }
    if (!best) for (const { r } of opened.values()) {
      const q = r.body && r.body.backupKey ? parseRequest(r.body.request || "") : null;
      if (q && q.i === c.installId && (!best || r.body.sentAt > best.at)) best = { pass: r.body.backupKey, at: r.body.sentAt };
    }
    backupCache.set(c.installId, best);
    return best;
  }
  function backupRow(c) {
    const val = el("span", { text: "Checking…" });
    const showB = el("button", { type: "button", class: "link-btn", hidden: true }, "Show");
    const copyB = el("button", { type: "button", class: "link-btn", hidden: true }, "Copy");
    const row = el("div", { class: "c-row" }, ic("shield", "c-ic"), el("span", { class: "c-text" }, el("small", { text: "Backup password" }), val), showB, copyB);
    backupOf(c).then((b) => {
      if (!b) { val.textContent = "Not received yet"; return; }
      let shown = false;
      val.textContent = "••••••••••";
      val.title = `Received ${ago(b.at)}`;
      showB.hidden = copyB.hidden = false;
      showB.onclick = () => { shown = !shown; val.textContent = shown ? b.pass : "••••••••••"; val.style.fontFamily = shown ? "monospace" : ""; showB.textContent = shown ? "Hide" : "Show"; };
      copyB.onclick = async () => { await navigator.clipboard.writeText(b.pass); toast("Backup password copied"); };
    });
    return row;
  }
  function renderCustomer() {
    const box = $("viewCustomer");
    const c = customerAt(current);
    if (!c) {
      box.replaceChildren(loaded ? el("div", { class: "card empty-card" }, el("p", { text: "This customer was not found. It may have been renamed." }), el("a", { href: "#/customers", text: "Back to customers" })) : el("div", { class: "card skel tall" }, el("span", { class: "sk big" }), el("span", { class: "sk" }), el("span", { class: "sk" })));
      return;
    }
    const a = c.a, st = statusOf(a), m = amcOf(a);
    const t = trialOf(c);
    const btn = (label, fn, icon, cls = "") => el("button", { type: "button", class: `act ${cls}`, onclick: fn }, ic(icon, "act-ic"), el("span", { text: label }));
    const total = a.amcStart && a.amcEnd ? Math.max(1, days(a.amcStart, a.amcEnd)) : 365;
    // The licence card: who, which Client ID, the licence and the AMC at a glance.
    const card = el("section", { class: "lic-card" },
      el("div", { class: "lic-top" },
        el("div", {}, el("div", { class: "lic-name", text: a.licensee || "—" }), el("div", { class: "lic-sub" }, `${a.edition === "premium" ? "Premium" : "Standard"} edition`, t || a.trialId ? ` · from demo ${(a.fromDemo && a.fromDemo.id) || a.trialId || demoIdOf(t)}` : "")),
        pill(st)),
      el("div", { class: "lic-id" }, el("span", { text: "Client ID" }), el("b", { text: c.code })),
      el("div", { class: "lic-grid" },
        el("div", {}, el("span", { text: "Licence" }), el("b", { text: a.lifetime ? "Lifetime" : `Until ${fmt(a.expiresAt)}` }), el("small", { text: a.lifetime ? "Never expires" : st.left == null ? "" : st.left >= 0 ? `${st.left} days left` : `${-st.left} days ago` })),
        el("div", {}, el("span", { text: "AMC" }), el("b", { text: a.amcEnd ? `Until ${fmt(a.amcEnd)}` : "No AMC" }), a.amcEnd ? el("div", { class: "track light" }, bar(`a-${m.key}`, Math.max(0, Math.min(100, Math.round((Math.max(0, m.left) / total) * 100))))) : null, el("small", { text: m.key === "none" ? "Support and updates not covered" : m.left >= 0 ? `${m.left} days left` : `Ended ${-m.left} days ago` }))));
    const actions = el("div", { class: "cust-actions" },
      btn("AMC", () => openDrawer("amc", c), "shield", "main"),
      a.lifetime ? null : btn("Renew", () => openDrawer("renew", c), "renew"),
      btn("Change", () => openDrawer("change", c), "edit"),
      btn("New PC", () => openDrawer("move", c), "swap"),
      btn("Copy key", () => copyKey(c), "copy"),
      btn("Message", () => openMessages(c), "mail"),
      a.suspended ? btn("Resume", () => setSuspended(c, false), "play") : btn("Suspend", () => setSuspended(c, true), "pause", "danger"));
    const problem = st.key === "problem" ? el("div", { class: "issue fail" }, el("b", { text: "GitHub could not issue the key. " }), a.signError.message, " Fix it with Change, then save again.")
      : st.key === "pending" ? el("div", { class: "issue" }, el("span", { class: "spinner" }), "GitHub is signing the new key. This page updates by itself.") : null;
    // Current configuration: what is licensed and, when TypX Pro reports it, what is in use.
    const fact = (label, value, sub, id, icon) => el("div", { class: "fact", id }, el("span", { class: "fact-l" }, icon ? svg(icon) : null, label), el("b", {}, value), sub ? el("small", {}, sub) : null);
    const usersFact = fact("Users", unlimited(a.maxUsers), "Active users: checking…", "fUsersFact", "user");
    const branchesFact = fact("Branches", unlimited(a.maxBranches), "Active branches: checking…", "fBranchesFact", "building");
    const off = offOf(a);
    const config = el("section", { class: "card" },
      el("div", { class: "card-head" }, el("h2", { text: "Current configuration" }), el("span", { class: "muted small", text: a.issued ? `Key ${a.issuedRevision ?? 1} issued ${fmt(a.issued)}` : "" })),
      el("div", { class: "facts" },
        usersFact, branchesFact,
        fact("Modules", off.size ? `${modsText(a)} included` : "All modules", `${optional().length} optional modules in TypX Pro`, null, "grid"),
        fact("Edition", a.edition === "premium" ? "Premium" : "Standard", null, null, "star"),
        a.lifetime ? fact("Licence", "Lifetime", "Never expires", null, "infinity") : fact("Grace days", String(a.graceDays ?? 7), "After the licence ends", null, "hourglass"),
        fact("Customer since", fmt(a.createdAt || a.issued), null, null, "calendar"),
        fact("PC moves", a.previousInstallIds && a.previousInstallIds.length ? String(a.previousInstallIds.length) : "None", a.movedAt ? `Last moved ${fmt(a.movedAt)}` : null, null, "monitor"),
        fact("TypX Pro version", "—", "Reported by the customer's TypX Pro", "fAppFact", "info")));
    // Modules: every module and submodule, switched on or off here.
    const modOff = new Set(off);
    const saveMods = el("button", { type: "button", class: "primary", hidden: true, onclick: () => saveModules(c, modOff, saveMods) }, "Save modules");
    const modBox = el("div", { class: "mods wide" });
    const mods = el("section", { class: "card" },
      el("div", { class: "card-head" }, el("h2", { text: "Modules" }), el("div", { class: "head-actions" }, saveMods)),
      el("p", { class: "muted small", text: "Switch off what this customer has not bought. Their TypX Pro hides it from the menu and closes its pages once the new key is published (about a minute)." }),
      modBox);
    modulePicker(modBox, modOff, () => { saveMods.hidden = [...modOff].sort().join() === [...off].sort().join(); });
    // Contact: one row each, like a phone's contact card (tap to call or write).
    const cRow = (icon, label, value, href) => el(href && value ? "a" : "div", { class: "c-row", ...(href && value ? { href } : {}) }, ic(icon, "c-ic"), el("span", { class: "c-text" }, el("small", { text: label }), el("span", { text: value || "—" })), href && value ? svg("chev") : null);
    const contact = el("section", { class: "card" },
      el("div", { class: "card-head" }, el("h2", { text: "Contact" }), el("button", { type: "button", class: "link-btn", onclick: () => openDrawer("change", c) }, svg("edit"), "Edit")),
      el("div", { class: "c-list" },
        cRow("user", "Contact person", a.contact),
        cRow("phone", "Mobile", a.phone, `tel:${(a.phone || "").replace(/[^+0-9]/g, "")}`),
        cRow("mail", "Email", a.email, `mailto:${a.email || ""}`),
        cRow("note", "Private note", a.note),
        backupRow(c)));
    const hist = (a.history || []).slice().reverse();
    const older = el("details", { class: "older" }, el("summary", { text: hist.length ? "Earlier changes recorded by GitHub" : "Changes recorded by GitHub" }), el("ol", { class: "feed" }));
    older.addEventListener("toggle", async () => {
      const list = older.querySelector("ol");
      if (!older.open || list.childElementCount) return;
      list.replaceChildren(el("li", { class: "muted", text: "Loading…" }));
      try {
        const commits = (await gh(`/repos/${REPO}/commits?path=${encodeURIComponent(c.path)}&per_page=50`)) || [];
        list.replaceChildren(...commits.map((x) => el("li", {}, el("div", { class: "m", text: x.commit.message.split("\n")[0].replace(/^Issue licence keys$/, "GitHub signed the licence") }), el("div", { class: "t", text: fmtTime(x.commit.author.date) }))));
      } catch (err) { list.replaceChildren(el("li", { class: "m", text: err.message })); }
    });
    const history = el("section", { class: "card span2" },
      el("div", { class: "card-head" }, el("h2", { text: "Change history" }), el("span", { class: "muted small", text: hist.length ? `${hist.length} change${hist.length > 1 ? "s" : ""}, newest first` : "" })),
      hist.length ? el("ol", { class: "timeline" }, ...hist.map((h) => historyEntry(h, null))) : el("p", { class: "muted", text: "No changes recorded in the portal yet. From now on every change is kept here with who made it and the values before and after." }),
      older);
    box.replaceChildren(el("div", { class: "cust" }, el("div", { class: "cust-main" }, card, actions, problem), el("div", { class: "cust-grid" }, config, contact, mods, history)));
    usageOf(c).then((u) => {
      if (current !== c.path) return;
      const set = (id, text) => { const n = document.querySelector(`#${id} small`); if (n) n.textContent = text; };
      if (!u) { set("fUsersFact", t ? "Not reported yet" : "Not reported (no demo registration)"); set("fBranchesFact", ""); set("fAppFact", "Not reported yet"); return; }
      const over = (n, max) => (max && n > max ? " (over the licence)" : "");
      set("fUsersFact", `${u.users} active${over(u.users, a.maxUsers)} · ${ago(u.at)}`);
      set("fBranchesFact", `${u.branches} active${over(u.branches, a.maxBranches)}`);
      const v = document.querySelector("#fAppFact b"); if (v) v.textContent = u.app || "—";
      set("fAppFact", `Reported ${ago(u.at)}`);
    });
  }
  async function saveModules(c, off, btnEl) {
    btnEl.disabled = true;
    try {
      const fresh = await readFile(c.path);
      const cur = JSON.parse(fresh.text);
      const list = [...off].filter((k) => optional().some((i) => i.key === k)).sort();
      const next = withHistory(cur, { ...cur, modules: legacyModules(off), modulesOff: list.length ? list : undefined, revision: (cur.revision ?? 1) + 1, changedAt: today() }, "Modules changed");
      if (!next.modulesOff) delete next.modulesOff;
      await writeFile(c.path, JSON.stringify(next, null, 2) + "\n", `Modules for ${cur.licensee} (${c.code}): ${list.length ? `${list.length} switched off` : "all on"}`, fresh.sha);
      toast("Modules saved. GitHub is issuing the new key.");
      await loadCustomers(true); renderView(); watchSigning();
    } catch (err) { toast(err.message); btnEl.disabled = false; }
  }
  async function copyKey(c) {
    const k = await readFile(`site/keys/${await keyIdOf(c.installId)}.txt`).catch(() => null);
    if (!k) return toast("No key yet. GitHub is still signing it.");
    await navigator.clipboard.writeText(k.text.trim());
    toast("Licence key copied (for a customer without internet)");
  }
  async function setSuspended(c, on) {
    const why = prompt(on ? `Suspend ${c.a.licensee}? Their TypX Pro turns read-only within a minute of the key being published.\n\nReason (kept in the history):` : `Resume ${c.a.licensee}?\n\nReason (kept in the history):`, "");
    if (why === null) return;
    try {
      const fresh = await readFile(c.path);
      const cur = JSON.parse(fresh.text);
      const base = { ...cur, revision: (cur.revision ?? 1) + 1, changedAt: today() };
      if (on) base.suspended = true; else delete base.suspended;
      const next = withHistory(cur, base, on ? "Suspended" : "Resumed", why.trim() ? { reason: why.trim().slice(0, 300) } : {});
      await writeFile(c.path, JSON.stringify(next, null, 2) + "\n", `${on ? "Suspend" : "Resume"} ${cur.licensee} (${c.code})`, fresh.sha);
      toast(on ? "Suspended. GitHub is issuing the key." : "Resumed. GitHub is issuing the key.");
      await loadCustomers(true); renderView(); watchSigning();
    } catch (err) { toast(err.message); }
  }

  /* ---------- activate / review / renew / change / move / AMC ---------- */
  let formOff = new Set();
  $("quick").addEventListener("click", (e) => {
    const m = Number(e.target.dataset && e.target.dataset.add);
    if (!m) return;
    const cur = editing && editing.c && !editing.c.a.lifetime && editing.c.a.expiresAt;
    $("fExp").value = addMonths(cur && cur > today() ? cur : today(), m);
  });
  const dayBefore = (iso) => new Date(Date.parse(iso + "T00:00:00Z") - 864e5).toISOString().slice(0, 10);
  const dayAfter = (iso) => new Date(Date.parse(iso + "T00:00:00Z") + 864e5).toISOString().slice(0, 10);
  $("quickAmc").addEventListener("click", (e) => {
    const k = e.target.dataset && e.target.dataset.amc;
    if (!k) return;
    if (k === "clear") { $("fAmcStart").value = ""; $("fAmcEnd").value = ""; return; }
    if (k === "12") { const st = $("fAmcStart").value || today(); $("fAmcStart").value = st; $("fAmcEnd").value = dayBefore(addMonths(st, 12)); return; }
    // Renew: the next year starts the day after the current end (or today when it ended more than a month ago).
    const end = $("fAmcEnd").value;
    const st = end && end >= addMonths(today(), -1) ? dayAfter(end) : today();
    $("fAmcStart").value = st; $("fAmcEnd").value = dayBefore(addMonths(st, 12));
  });
  const syncTerm = () => { $("expWrap").hidden = $("graceWrap").hidden = $("fLifetime").checked; };
  $("fLifetime").addEventListener("change", syncTerm);
  $("fDated").addEventListener("change", syncTerm);
  $("fReq").addEventListener("input", () => {
    const r = parseRequest($("fReq").value);
    $("reqInfo").textContent = $("fReq").value.trim() ? (r ? `Company code ${r.c}, requested ${fmt(r.t)}` : "This is not a valid request code.") : "";
  });

  /** The request (or demo) being reviewed: everything it asks for, before anything is approved. */
  function reviewBlock(req, match) {
    const b = req.body;
    const r = parseRequest(b.request || "");
    const kind = b.kind === "trial" ? "Demo company" : KINDS[b.kind] || KINDS.new;
    const plus = b.kind === "upgrade" ? "+" : "";
    const rows = [
      ["Request", `${kind}${req.number ? ` · #${req.number}` : ""}`],
      ["Sent", fmtTime(b.sentAt || req.created)],
      ["Company", b.company || "—"],
      ["Contact", b.contact || "—"], ["Mobile", b.mobile || "—"], ["Email", b.email || "—"],
      b.kind === "trial" ? ["Demo", `${demoIdOf(req)}, ${fmt(b.trialStart)} to ${fmt(b.trialEnd)}`] : null,
      b.kind === "move" ? ["Client ID", b.clientId || "—"] : null,
      b.users ? ["Users asked", `${plus}${b.users}`] : null,
      b.branches ? ["Branches asked", `${plus}${b.branches}`] : null,
      Array.isArray(b.modules) && b.modules.length ? ["Modules asked", b.modules.map((k) => itemName(legacyMap()[k] || k)).join(", ")] : null,
      r ? ["PC", `Company code ${r.c} · PC ${r.i.slice(0, 8)}`] : null,
      b.app ? ["TypX Pro", b.app] : null,
      match ? ["Customer", `${match.a.licensee} (${match.code})`] : null,
    ].filter(Boolean);
    return [
      el("div", { class: "review-head" }, el("span", { class: `kind k-${b.kind || "new"}`, text: kind }), el("span", { class: "muted small", text: b.kind === "trial" ? "Check the details and change anything below before activating." : "Check the details, change anything below, then approve or reject." })),
      el("dl", { class: "review-grid" }, ...rows.map(([k, v]) => el("div", {}, el("dt", { text: k }), el("dd", { text: v })))),
      b.note ? el("div", { class: "req-note", text: `Customer's note: ${b.note}` }) : null,
      req.problem ? el("div", { class: "issue fail" }, el("b", { text: "The customer's TypX Pro could not activate: " }), req.problem) : null,
    ];
  }

  /** mode: new | renew | change | move | amc. req: an opened request or demo from the inbox (fills the form). */
  function openDrawer(mode, c = null, req = null) {
    editing = { mode, c, req };
    $("formErr").textContent = "";
    $("issueBox").hidden = true;
    $("saveBtn").disabled = false;
    $("saveBtn").hidden = false;
    $("drawerCancel").textContent = "Cancel";
    $("drawerCancel").className = "ghost";
    const name = c ? c.a.licensee : "";
    const reviewing = !!(req && req.body && req.number);
    $("drawerTitle").textContent = reviewing ? (req.body.kind === "trial" ? "Activate demo company" : "Review request") : { new: "New activation", renew: `Renew ${name}`, change: `Change ${name}`, move: `Move ${name} to a new PC`, amc: `AMC for ${name}` }[mode];
    $("drawerSub").textContent = c ? `Client ID ${c.code}` : req && req.body ? req.body.company || "" : "";
    $("saveBtn").textContent = reviewing && req.body.kind !== "trial" ? { new: "Approve and activate", renew: "Approve renewal", change: "Approve", move: "Approve move", amc: "Approve AMC" }[mode] : { new: "Activate", renew: "Renew", change: "Save changes", move: "Move licence", amc: "Save AMC" }[mode];
    $("drawerReject").hidden = !(reviewing && req.body.kind !== "trial");
    $("review").hidden = !(req && req.body);
    if (req && req.body) $("review").replaceChildren(...reviewBlock(req, c).filter(Boolean));
    $("licFields").hidden = mode === "amc";
    $("detailsFields").hidden = mode === "amc";
    const needCode = mode === "new" || mode === "move";
    $("reqWrap").hidden = !needCode || !!(req && req.body && req.body.request);
    $("reqFixed").hidden = !c;
    if (c) $("reqFixed").replaceChildren("Client ID ", el("b", { text: c.code }), mode === "move"
      ? ". The old PC switches to read-only when the new key is published."
      : mode === "amc" ? ". Their TypX Pro shows the new AMC dates within about a minute."
      : ". A new key is issued for the same PC; the customer does not need to send anything.");
    $("fromRequest").hidden = !(req && req.body && mode === "new");
    if (req && req.body && mode === "new") $("fromRequest").replaceChildren(req.body.kind === "trial" ? "It becomes a customer as " : "It is saved as ", el("b", { text: nextClientId(req.body.kind === "trial" ? demoIdOf(req) : (trials.find((x) => x.installId === (parseRequest(req.body.request || "") || {}).i) ? demoIdOf(trials.find((x) => x.installId === (parseRequest(req.body.request || "") || {}).i)) : null)) }), req.body.kind === "trial" ? " (same number as its Demo ID). The demo is kept in the Demo list as Activated." : ". The request is marked approved.");
    // Most customers buy a lifetime licence with a yearly AMC: that is where a new one starts.
    const a = c ? c.a : { edition: "standard", graceDays: 7, maxUsers: 5, maxBranches: 1, modules: ["all"], lifetime: true, amcStart: today(), amcEnd: dayBefore(addMonths(today(), 12)) };
    const r = req ? req.body : null;
    $("fReq").value = needCode && r ? r.request || "" : "";
    $("fReq").readOnly = !!(needCode && r && r.request);
    $("fReq").dispatchEvent(new Event("input"));
    $("fName").value = (r && mode === "new" && r.company) || a.licensee || (r && r.company) || "";
    $("fContact").value = (r && r.contact) || a.contact || "";
    $("fPhone").value = (r && r.mobile) || a.phone || "";
    $("fEmail").value = (r && r.email) || a.email || "";
    $("fEdition").value = a.edition || "standard";
    $("fGrace").value = a.graceDays ?? 7;
    const dated = !a.lifetime && a.expiresAt && a.expiresAt !== LIFETIME;
    $("fLifetime").checked = !dated; $("fDated").checked = !!dated; syncTerm();
    $("fExp").value = mode === "renew" && dated ? addMonths(a.expiresAt > today() ? a.expiresAt : today(), 12) : dated && a.expiresAt > today() ? a.expiresAt : addMonths(today(), 12);
    $("fAmcStart").value = a.amcStart || ""; $("fAmcEnd").value = a.amcEnd || "";
    // An AMC renewal request: the next AMC year is filled in.
    if (mode === "amc" && r && r.kind === "renew") $("quickAmc").querySelector('[data-amc="renew"]').click();
    // What the customer asked for fills the package; existing limits are never lowered by a request.
    // TypX Pro 2.37 and later ask for EXTRA users and branches on top of the current licence.
    const wants = r && mode !== "move" && r.kind !== "trial";
    const extra = (n, cur) => (r.kind === "upgrade" ? (cur ? cur + n : 0) : Math.max(n, mode === "new" ? 0 : cur || 0));
    $("fUsers").value = wants && r.users ? extra(r.users, a.maxUsers || 0) : a.maxUsers ?? 0;
    $("fBranches").value = wants && r.branches ? extra(r.branches, a.maxBranches || 0) : a.maxBranches ?? 0;
    formOff = offOf(a);
    // Modules a request asks for are switched on.
    if (wants && Array.isArray(r.modules)) for (const k of r.modules) formOff.delete(legacyMap()[k] || k);
    modulePicker($("mList"), formOff, () => { $("modCount").textContent = formOff.size ? `${modsText({ modulesOff: [...formOff] })} included` : "all included"; });
    $("fNote").value = a.note || (r && r.note ? `Customer: ${r.note}`.slice(0, 200) : "");
    openSheet("drawer");
    $("drawer").querySelector(".drawer-body").scrollTop = 0;
    if (!matchMedia("(pointer: coarse)").matches) (needCode && !$("fReq").value ? $("fReq") : mode === "amc" ? $("fAmcEnd") : $("fName")).focus();
  }
  /** Sheets (side panels on a laptop): Back, Escape, the scrim, swipe down or Close/Done all close them. */
  const sheetOpen = () => !$("drawer").hidden || !$("inbox").hidden || !$("msgDrawer").hidden;
  function openSheet(id) {
    $("scrim").hidden = false;
    const s = $(id);
    s.hidden = false;
    s.style.transform = "";
    document.body.classList.add("sheet-open");
    if (!(history.state && history.state.sheet)) history.pushState({ sheet: id }, "", location.href);
  }
  function closeDrawers(fromBack = false) {
    const was = sheetOpen();
    for (const id of ["drawer", "inbox", "msgDrawer", "scrim"]) $(id).hidden = true;
    document.body.classList.remove("sheet-open");
    editing = null;
    if (was && !fromBack && history.state && history.state.sheet) history.back();
  }
  window.addEventListener("popstate", () => { if (sheetOpen()) closeDrawers(true); });
  /** After saving: the work is done, so the sheet offers Done (it can stay open to watch the key being signed). */
  function sheetDone() {
    $("saveBtn").hidden = true;
    $("drawerReject").hidden = true;
    $("drawerCancel").textContent = "Done";
    $("drawerCancel").className = "primary";
  }
  for (const id of ["drawer", "inbox"]) {
    const s = $(id);
    const grip = s.querySelector(".drawer-head");
    let y0 = null, dy = 0;
    grip.addEventListener("touchstart", (e) => { if (matchMedia("(max-width: 759px)").matches) { y0 = e.touches[0].clientY; dy = 0; s.style.transition = "none"; } }, { passive: true });
    grip.addEventListener("touchmove", (e) => { if (y0 == null) return; dy = Math.max(0, e.touches[0].clientY - y0); s.style.transform = `translateY(${dy}px)`; }, { passive: true });
    grip.addEventListener("touchend", () => { if (y0 == null) return; y0 = null; s.style.transition = ""; if (dy > 110) closeDrawers(); else s.style.transform = ""; });
  }
  $("btnNew").addEventListener("click", () => openDrawer("new"));
  $("launchNew").addEventListener("click", () => openDrawer("new"));
  for (const id of ["drawerClose", "drawerCancel", "inboxClose", "inboxCancel", "msgClose", "msgCancel", "scrim"]) $(id).addEventListener("click", () => closeDrawers());
  document.addEventListener("keydown", (e) => { if (e.key === "Escape") { closeDrawers(); $("menu").hidden = true; } });
  $("drawerReject").addEventListener("click", async () => {
    if (!editing || !editing.req) return;
    const r = editing.req;
    if (await rejectRequest(r)) closeDrawers();
  });

  const slug = (s) => s.toLowerCase().normalize("NFKD").replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "").slice(0, 40) || "customer";

  $("formLic").addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!editing) return;
    const { mode, c, req: fromReq } = editing;
    $("formErr").textContent = "";
    const name = mode === "amc" ? c.a.licensee : $("fName").value.trim();
    const lifetime = $("fLifetime").checked;
    const exp = lifetime ? LIFETIME : $("fExp").value;
    const amcStart = $("fAmcStart").value, amcEnd = $("fAmcEnd").value;
    const reqInfo = fromReq && fromReq.number && fromReq.body ? { request: fromReq.number, requestKind: fromReq.body.kind } : {};
    if (name.length < 2) return ($("formErr").textContent = "Type the customer's company name.");
    if (mode !== "amc" && !lifetime && (!/^\d{4}-\d{2}-\d{2}$/.test(exp) || exp <= today())) return ($("formErr").textContent = "Choose a date after today, or Lifetime.");
    if (amcStart && !amcEnd) return ($("formErr").textContent = "Choose the AMC end date.");
    if (amcStart && amcEnd && amcEnd < amcStart) return ($("formErr").textContent = "The AMC ends before it starts.");
    if (mode === "amc") {
      const fresh = await readFile(c.path).catch(() => null);
      const cur = fresh ? JSON.parse(fresh.text) : c.a;
      let next = { ...cur, amcStart: amcStart || undefined, amcEnd: amcEnd || undefined, revision: (cur.revision ?? 1) + 1, changedAt: today() };
      for (const k of Object.keys(next)) if (next[k] === undefined) delete next[k];
      next = withHistory(cur, next, "AMC updated", reqInfo);
      $("saveBtn").disabled = true;
      try {
        await writeFile(c.path, JSON.stringify(next, null, 2) + "\n", `AMC ${cur.licensee} (${c.code}): ${amcEnd ? `${amcStart || "?"} to ${amcEnd}` : "removed"}`, fresh ? fresh.sha : c.sha);
        if (fromReq) await closeRequest(fromReq, "completed", "Approved (AMC).").catch(() => {});
        sheetDone();
        toast("AMC saved. GitHub is issuing the key.");
        await loadCustomers(true); renderView(); watchSigning();
        await waitForKey(c.path, next.revision, c.installId);
      } catch (err) { $("formErr").textContent = err.message; $("saveBtn").disabled = false; }
      return;
    }
    const offList = [...formOff].filter((k) => optional().some((i) => i.key === k)).sort();
    const fields = {
      licensee: name, edition: $("fEdition").value, expiresAt: exp, lifetime: lifetime || undefined, amcStart: amcStart || undefined, amcEnd: amcEnd || undefined,
      modules: legacyModules(formOff), modulesOff: offList.length ? offList : undefined,
      maxUsers: Math.max(0, parseInt($("fUsers").value, 10) || 0), maxBranches: Math.max(0, parseInt($("fBranches").value, 10) || 0),
      graceDays: Math.max(0, Math.min(60, parseInt($("fGrace").value, 10) || 0)),
      contact: $("fContact").value.trim() || undefined, phone: $("fPhone").value.trim() || undefined, email: $("fEmail").value.trim() || undefined,
      note: $("fNote").value.trim() || undefined,
    };
    let path, sha, approval, message, installId, code, before = null, action;
    if (mode === "new") {
      const req = parseRequest($("fReq").value);
      if (!req) return ($("formErr").textContent = "Paste the customer's activation request code.");
      const same = customers.find((x) => x.installId === req.i);
      if (same) return ($("formErr").textContent = `This PC is already a customer (${same.a.licensee}, ${same.code}). Use Renew or Change.`);
      // The Client ID: a demo company goes live with the same number ("Demo:100042" → "TXP:100042"); a company that
      // already has its own ID keeps it.
      const trial = fromReq && fromReq.body && fromReq.body.kind === "trial" ? fromReq : trials.find((x) => x.installId === req.i);
      const demo = /^demo:\d+$/i.test(req.c) ? req.c : trial ? demoIdOf(trial) : null;
      code = isTrialId(req.c) || /^\d+$/.test(req.c) || customers.some((x) => x.code === req.c) ? nextClientId(demo) : req.c;
      installId = req.i;
      path = `approvals/${slug(name)}-${code.toLowerCase().replace(/[^a-z0-9]+/g, "-")}.json`;
      if (customers.some((x) => x.path === path)) path = path.replace(/\.json$/, `-${Date.now().toString(36)}.json`);
      // Where it came from: the demo it ran (kept so the Demo → Live link never depends on the demo list).
      const fromDemo = trial && trial.body ? { id: demoIdOf(trial), company: trial.body.company || undefined, installed: trial.body.trialStart || undefined, issue: trial.number } : demo ? { id: demo } : undefined;
      approval = { request: $("fReq").value.trim(), companyCode: code, ...(isTrialId(req.c) || demo ? { trialId: demo || req.c } : {}), ...(fromDemo ? { fromDemo } : {}), ...fields, revision: 1, createdAt: today() };
      action = "Activated";
      message = `Activate ${name} (${code}) ${lifetime ? "for life" : `until ${exp}`}${amcEnd ? `, AMC until ${amcEnd}` : ""}`;
    } else {
      const fresh = await readFile(c.path).catch(() => null);
      const cur = fresh ? JSON.parse(fresh.text) : c.a;
      before = cur;
      path = c.path; sha = fresh ? fresh.sha : c.sha; installId = c.installId; code = c.code;
      approval = { ...cur, ...fields, revision: (cur.revision ?? 1) + 1, changedAt: today() };
      if (mode === "move") {
        const req = parseRequest($("fReq").value);
        if (!req) return ($("formErr").textContent = "Paste the new PC's activation request code.");
        if (req.i === c.installId) return ($("formErr").textContent = "This request is from the same PC. Use Renew or Change instead.");
        const other = customers.find((x) => x.installId === req.i && x.path !== c.path);
        if (other) return ($("formErr").textContent = `That PC already belongs to ${other.a.licensee}.`);
        approval.request = $("fReq").value.trim();
        approval.previousInstallIds = [...new Set([...(cur.previousInstallIds || []), c.installId].filter(Boolean))];
        approval.movedAt = today();
        installId = req.i;
        action = "Moved to a new PC";
        message = `Move ${name} (${code}) to a new PC`;
      } else {
        const d = diff(cur, { ...approval, modulesOff: fields.modulesOff });
        action = mode === "renew" ? "Renewed" : "Updated";
        message = `${mode === "renew" ? "Renew" : "Update"} ${name} (${code}): ${d.map((x) => x.label.replace(/^Module: /, "")).slice(0, 6).join(", ") || "details"}`;
      }
    }
    for (const k of Object.keys(approval)) if (approval[k] === undefined) delete approval[k];
    approval = withHistory(before, approval, action, reqInfo);
    $("saveBtn").disabled = true;
    try {
      await writeFile(path, JSON.stringify(approval, null, 2) + "\n", message, sha);
      if (fromReq) await closeRequest(fromReq, "completed", `Approved (${code}).`).catch(() => {});
      // The demo this PC ran (if any) shows as Activated in the Demo list: it is a customer now.
      if (mode === "new") for (const t of trials.filter((x) => x.open && x.installId === installId)) await closeRequest(t, "completed", `Activated as ${code}.`).catch(() => {});
      // Any other open request from the same PC (it asked from the trial and from Activate now) is answered too.
      if (mode === "new") for (const o of requests.filter((x) => x !== fromReq && x.body && (parseRequest(x.body.request || "") || {}).i === installId)) await closeRequest(o, "completed", `Approved (${code}).`).catch(() => {});
      sheetDone();
      toast(mode === "new" ? `Saved as ${code}. GitHub is signing the licence.` : "Saved. GitHub is issuing the new key.");
      await loadCustomers(true); renderView(); watchSigning();
      await waitForKey(path, approval.revision, installId);
    } catch (err) {
      $("formErr").textContent = err.message;
      $("saveBtn").disabled = false;
    }
  });

  /** Watches the approval until GitHub Actions has signed this revision, then shows the key (and refreshes the lists). */
  async function waitForKey(path, revision, installId) {
    const box = $("issueBox");
    box.hidden = false;
    box.className = "issue";
    box.replaceChildren(el("span", { class: "spinner" }), "Signing on GitHub. This takes about a minute; you can close this now, it carries on.");
    for (let i = 0; i < 60; i++) {
      await sleep(i === 0 ? 6000 : 4000);
      if (!secrets) return;
      const f = await readFile(path).catch(() => null);
      const a = f ? JSON.parse(f.text) : null;
      // GitHub could not sign it: say why at once (the customer's TypX Pro shows the same message).
      if (a && a.signError && a.signError.revision === revision) {
        box.className = "issue fail";
        box.replaceChildren(el("b", { text: "GitHub could not issue this licence. " }), a.signError.message, el("br"), "Fix it with Change, then save again.");
        $("saveBtn").disabled = false;
        $("saveBtn").hidden = false;
        await loadCustomers(true); renderView();
        return;
      }
      if (a && a.issued && a.issuedRevision === revision) {
        const k = await readFile(`site/keys/${await keyIdOf(installId)}.txt`).catch(() => null);
        const key = k ? k.text.trim() : "";
        box.className = "issue done";
        box.replaceChildren(
          el("b", { text: "Done. " }),
          `${a.licensee} (Client ID ${a.companyCode}) is licensed ${a.lifetime ? "for life" : `until ${fmt(a.expiresAt)}`}${a.amcEnd ? `, AMC until ${fmt(a.amcEnd)}` : ""}. Their TypX Pro updates by itself within about a minute.`,
          key ? el("div", { class: "key", text: key }) : null,
          key ? el("button", { type: "button", class: "ghost copy", onclick: async () => { await navigator.clipboard.writeText(key); toast("Licence key copied"); } }, "Copy key (for a customer without internet)") : null);
        $("saveBtn").disabled = false;
        await loadCustomers(true); syncedAt = Date.now(); renderView();
        return;
      }
    }
    box.className = "issue fail";
    box.replaceChildren("GitHub has not signed it yet. Open ", el("a", { href: `https://github.com/${REPO}/actions`, target: "_blank", rel: "noopener noreferrer", text: "the Actions page" }), " to see why, then refresh this portal.");
    $("saveBtn").disabled = false;
  }

  /* ---------- requests ---------- */
  async function loadInboxCfg() {
    const f = await readFile("site/inbox.json").catch(() => null);
    try { inboxCfg = f ? { ...JSON.parse(f.text), sha: f.sha } : null; } catch { inboxCfg = null; }
  }
  const inboxOpen = () => !!(secrets && secrets.inboxPriv && inboxCfg);
  async function loadRequests() {
    $("reqErr").textContent = "";
    if (!inboxOpen()) { requests = []; return; }
    try {
      let list = [];
      for (let page = 1; page <= 10; page++) {
        const part = await gh(`/repos/${INBOX_REPO}/issues?state=all&per_page=100&page=${page}`);
        if (!part) throw new Error("The portal's access key cannot read typx-requests. On GitHub, edit the key: add typx-requests and Issues: Read and write.");
        list = list.concat(part);
        if (part.length < 100) break;
      }
      // Opened issues are kept by number and update time, so the 15-second check stays light.
      // Open issues, plus finished demo registrations (they stay in the Demo list as Expired or Activated). Removed ones are left out.
      const keep = (i) => !i.pull_request && (i.state === "open" || (/^Trial installed/.test(i.title || "") && i.state_reason !== "not_planned"));
      const all = await Promise.all(list.filter(keep).map(async (i) => {
        const hit = opened.get(i.number);
        if (hit && hit.updated === i.updated_at) return hit.r;
        const m = /```typx-request\n([\s\S]*?)\n```/.exec(i.body || "");
        // TypX Pro reopens a request and comments "Activation problem: …" when it cannot use the issued key.
        let problem = null;
        if (i.comments && i.state === "open") {
          const cs = await gh(`/repos/${INBOX_REPO}/issues/${i.number}/comments?per_page=100`).catch(() => null);
          const last = (cs || []).map((c) => c.body || "").reverse().find((x) => /^Activation problem: /.test(x));
          problem = last ? last.replace(/^Activation problem: /, "").slice(0, 300) : null;
        }
        let r;
        try { r = { number: i.number, open: i.state === "open", created: i.created_at, problem, body: await openSealed(JSON.parse(m[1])) }; }
        catch { r = { number: i.number, open: i.state === "open", created: i.created_at, problem, body: null }; }
        if (r.body && r.body.kind === "trial") { const q = parseRequest(r.body.request || ""); r.installId = q ? q.i : ""; }
        opened.set(i.number, { updated: i.updated_at, r });
        return r;
      }));
      requests = all.filter((r) => r.open && !(r.body && r.body.kind === "trial"));
      trials = all.filter((r) => r.body && r.body.kind === "trial");
      // A demo whose PC is already a customer was activated: its registration is closed (it stays listed as Activated).
      for (const t of trials.filter((x) => x.open && x.installId && customers.some((c) => c.installId === x.installId))) { t.open = false; closeRequest(t, "completed", "Activated.").catch(() => {}); }
    } catch (err) { $("reqErr").textContent = err.message; requests = []; }
  }
  const opened = new Map();
  function matchOf(b) {
    const req = parseRequest(b.request || "");
    if (b.kind === "move") return customers.find((c) => c.code.toUpperCase() === String(b.clientId || "").toUpperCase()) || null;
    return customers.find((c) => req && c.installId === req.i) || null;
  }
  function renderCounts() {
    const n = requests.filter((r) => r.body).length;
    for (const id of ["reqCount", "reqBadge"]) { $(id).hidden = !n; $(id).textContent = String(n); }
    const active = trials.filter((t) => trialState(t).key === "trial").length;
    $("trialCount").hidden = !active; $("trialCount").textContent = String(active);
    $("trialDot").hidden = !active;
    document.title = n ? `(${n}) TypX Pro Licence Portal` : "TypX Pro Licence Portal";
  }
  function renderRequests() {
    const open = inboxOpen();
    const soon = open && inboxCfg.exp && days(today(), inboxCfg.exp) <= 30;
    $("inboxNotice").hidden = open && !soon;
    $("inboxNotice").replaceChildren(
      !open ? "The request inbox is not open yet, so customers cannot send requests." : `The inbox access key expires on ${fmt(inboxCfg.exp)}. Make a new one so requests keep arriving.`,
      el("button", { type: "button", class: "ghost", onclick: openInbox }, !open ? "Open the inbox" : "Replace the key"));
    if (!loaded) { $("reqList").replaceChildren(...Array.from({ length: 3 }, () => el("article", { class: "req skel" }, el("span", { class: "sk big" }), el("span", { class: "sk" })))); $("reqEmpty").hidden = true; return; }
    $("reqList").replaceChildren(...requests.map(reqCard));
    $("reqEmpty").hidden = requests.length > 0 || !open;
    $("reqEmpty").textContent = "No requests waiting. When a customer clicks Activate now in TypX Pro, it appears here for you to review.";
  }
  /** What a request's Review button opens: the matching form, filled in, with the request's details on top. */
  function reviewRequest(r) {
    const b = r.body;
    if (!b) return;
    const match = matchOf(b);
    const kind = KINDS[b.kind] ? b.kind : "new";
    if (kind === "owner-reset") return approveOwnerReset(r);
    if (kind === "move") return match ? openDrawer("move", match, r) : toast(`No customer has Client ID ${b.clientId}. Check it with the customer, or Reject.`);
    if (!match) return openDrawer("new", null, r);
    const amc = kind === "renew" && (match.a.lifetime || match.a.amcEnd);
    openDrawer(amc ? "amc" : kind === "renew" ? "renew" : "change", match, r);
  }

  /* ---------- demo companies (TypX Pro registers each demo installation by itself) ---------- */
  /** On trial, Expired (the trial ended), or Activated (the PC went live; its Live Client ID is shown). */
  function trialState(t) {
    // Live already: the same PC is a customer now, or its Demo number went live as TXP:<same number>.
    const n = demoNum(demoIdOf(t));
    const live = customers.find((c) => (t.installId && c.installId === t.installId) || (n && c.code.toUpperCase() === `TXP:${n}`) || (c.a.fromDemo && c.a.fromDemo.issue === t.number)) || null;
    if (live) return { key: "converted", label: "Activated", left: null, live };
    const left = t.body.trialEnd ? days(today(), t.body.trialEnd) : null;
    return left != null && left < 0 ? { key: "expired", label: "Expired", left } : { key: "trial", label: "On trial", left };
  }
  const TRIAL_TABS = [["active", "On trial"], ["ending", "Ending in 7 days"], ["expired", "Expired"], ["converted", "Activated (went live)"], ["all", "All"]];
  function renderTrials() {
    const is = {
      all: () => true,
      active: (t) => trialState(t).key === "trial",
      ending: (t) => { const s = trialState(t); return s.key === "trial" && s.left != null && s.left <= 7; },
      expired: (t) => trialState(t).key === "expired",
    };
    const conv = conversions();
    const counts = Object.fromEntries(TRIAL_TABS.map(([k]) => [k, k === "converted" ? conv.length : trials.filter(is[k]).length]));
    if (!TRIAL_TABS.some(([k]) => k === trialFilter)) trialFilter = "active";
    $("trialTabs").replaceChildren(...TRIAL_TABS.map(([k, label]) => chip(label, counts[k], trialFilter === k, () => { trialFilter = k; trialPage = 1; history.replaceState(null, "", `#/demos?tab=${k}`); renderTrials(); })));
    const q = $("trialSearch").value.trim().toLowerCase();
    if (!loaded) { $("trialRows").replaceChildren(...skeletonRows(5, 6)); $("trialEmpty").hidden = true; return; }
    if (trialFilter === "converted") {
      // The Demo → Live list: original Demo ID, demo company name, Live Client ID, activation date, current status.
      $("trialHead").replaceChildren(el("tr", {}, el("th", { text: "Demo ID" }), el("th", { text: "Demo company" }), el("th", { text: "Live Client ID" }), el("th", { text: "Demo installed" }), el("th", { text: "Activated" }), el("th", { text: "Status" })));
      const shown = conv.filter((x) => !q || [x.demo, x.name, x.c.code, x.c.a.licensee].some((v) => (v || "").toLowerCase().includes(q)));
      trialPage = Math.min(trialPage, Math.max(1, Math.ceil(shown.length / PAGE)));
      $("trialRows").replaceChildren(...shown.slice((trialPage - 1) * PAGE, trialPage * PAGE).map((x) => el("tr", { onclick: () => openCustomer(x.c) },
        el("td", { class: "tid", "data-l": "Demo ID", text: x.demo }),
        el("td", { "data-l": "Demo company" }, el("b", { text: x.name || "—" }), x.name !== x.c.a.licensee ? el("span", { class: "code", text: `Now ${x.c.a.licensee}` }) : null),
        el("td", { class: "tid strong", "data-l": "Live Client ID", text: x.c.code }),
        el("td", { "data-l": "Demo installed", text: fmt(x.installed) }),
        el("td", { "data-l": "Activated", text: fmt(x.at) }),
        el("td", { "data-l": "Status" }, pill(statusOf(x.c.a))))));
      $("trialEmpty").hidden = shown.length > 0;
      $("trialEmpty").textContent = conv.length ? "No conversions match." : "No demo company has gone live yet.";
      pager($("trialPager"), shown.length, trialPage, (p) => { trialPage = p; renderTrials(); });
      return;
    }
    $("trialHead").replaceChildren(el("tr", {}, el("th", { text: "Company" }), el("th", { text: "Demo ID" }), el("th", { text: "Contact" }), el("th", { text: "Installed" }), el("th", { class: "life-col", text: "Trial" }), el("th")));
    const order = (t) => (trialState(t).key === "trial" ? "0" : "1") + (t.body.trialEnd || "");
    const shown = trials
      .filter(is[trialFilter])
      .filter((t) => !q || [t.body.company, demoIdOf(t), t.body.email, t.body.mobile, trialState(t).live && trialState(t).live.code].some((x) => (x || "").toLowerCase().includes(q)))
      .sort((x, y) => order(x).localeCompare(order(y)));
    trialPage = Math.min(trialPage, Math.max(1, Math.ceil(shown.length / PAGE)));
    $("trialRows").replaceChildren(...shown.slice((trialPage - 1) * PAGE, trialPage * PAGE).map(trialRow));
    $("trialEmpty").hidden = shown.length > 0;
    $("trialEmpty").textContent = trials.length ? "No demo companies match." : inboxOpen() ? "No demo companies yet. Each new TypX Pro installation appears here by itself." : "Open the request inbox (Account, then Request inbox) so demo installations can register here.";
    pager($("trialPager"), shown.length, trialPage, (p) => { trialPage = p; renderTrials(); });
  }
  function trialRow(t) {
    const b = t.body, s = trialState(t);
    const total = Math.max(1, days(b.trialStart || today(), b.trialEnd || today()));
    const pct = s.left == null ? 0 : Math.max(0, Math.min(100, Math.round((Math.max(0, s.left) / total) * 100)));
    const leftText = s.live ? `Live as ${s.live.code}` : s.left == null ? "" : s.left >= 0 ? `${s.left} days left` : `ended ${-s.left} days ago`;
    const stop = (fn) => (e) => { e.stopPropagation(); fn(); };
    const tone = s.key === "trial" ? "trial" : s.key === "converted" ? "active" : "ended";
    return el("tr", { class: s.key === "expired" ? "muted-row" : "", onclick: () => (s.live ? openCustomer(s.live) : openDrawer("new", null, t)) },
      el("td", { class: "who", "data-l": "Company" }, el("b", { text: b.company || "—" }), el("span", { class: `pill s-${tone}`, text: s.label })),
      el("td", { class: "tid", "data-l": "Demo ID", text: demoIdOf(t) }),
      el("td", { class: "contact", "data-l": "Contact" },
        b.email ? el("a", { href: `mailto:${b.email}`, text: b.email, onclick: (e) => e.stopPropagation() }) : null,
        b.mobile ? el("a", { href: `tel:${b.mobile.replace(/[^+0-9]/g, "")}`, text: b.mobile, onclick: (e) => e.stopPropagation() }) : null,
        !b.email && !b.mobile ? "—" : null),
      el("td", { class: "dated", "data-l": "Installed", text: fmt(b.trialStart) }),
      el("td", { "data-l": "Trial" }, el("div", { class: "life" },
        el("div", { class: "life-top" }, el("span", { class: "d", text: `Until ${fmt(b.trialEnd)}` }), el("span", { class: "left", text: leftText })),
        el("div", { class: "track" }, bar(`s-${tone}`, s.live ? 100 : pct)))),
      el("td", { class: "row-actions" },
        s.live
          ? el("button", { type: "button", onclick: stop(() => openCustomer(s.live)) }, "Open customer")
          : [el("button", { type: "button", onclick: stop(() => rejectRequest(t, true)) }, "Remove"),
             el("button", { type: "button", class: "go", onclick: stop(() => openDrawer("new", null, t)) }, "Activate")]));
  }
  $("trialSearch").addEventListener("input", () => { trialPage = 1; renderTrials(); });

  function reqCard(r) {
    if (!r.body) return el("article", { class: "req" }, el("div", {}, el("b", { text: `Request #${r.number}` }), el("div", { class: "req-meta", text: "This request cannot be opened (sent before the inbox was set up again, or not from TypX Pro)." })),
      el("div", { class: "req-side" }, el("span", { class: "when", text: fmtTime(r.created) }), el("div", { class: "btns" }, el("button", { type: "button", class: "ghost danger-text", onclick: () => rejectRequest(r, true) }, "Remove"))));
    const b = r.body;
    const match = matchOf(b);
    const kind = KINDS[b.kind] ? b.kind : "new";
    if (kind === "owner-reset") return resetCard(r, b, match);
    const plus = b.kind === "upgrade" ? "+" : "";
    const wants = [b.users ? `${plus}${b.users} users` : null, b.branches ? `${plus}${b.branches} branch${b.branches > 1 ? "es" : ""}` : null, Array.isArray(b.modules) && b.modules.length ? b.modules.map((k) => itemName(legacyMap()[k] || k)).join(", ") : null].filter(Boolean);
    if (!wants.length && (b.kind === "new" || !b.kind)) wants.push("Choose the package when activating");
    const matchLine = kind === "move"
      ? (match ? el("div", { class: "req-match" }, "Customer ", el("b", { text: `${match.a.licensee} (${match.code})` }), ". The old PC stops when you move the licence.") : el("div", { class: "req-match", text: `No customer with Client ID ${b.clientId || "—"}.` }))
      : match ? el("div", { class: "req-match" }, "Existing customer ", el("b", { text: `${match.a.licensee} (${match.code})` }), `, ${match.a.lifetime ? "lifetime licence" : `licensed until ${fmt(match.a.expiresAt)}`}${match.a.amcEnd ? `, AMC until ${fmt(match.a.amcEnd)}` : ""}.`) : null;
    return el("article", { class: "req" },
      el("div", { class: "req-main" },
        el("div", { class: "req-head" }, ic({ new: "sparkle", move: "swap", renew: "renew", upgrade: "plus" }[kind], `req-ic k-${kind}`), el("div", { class: "req-title" }, el("b", { text: b.company || "—" }), el("span", { class: `kind k-${kind}`, text: KINDS[kind] })), kind === "move" && b.clientId ? el("span", { class: "chip-code", text: b.clientId }) : null),
        el("div", { class: "req-meta" },
          b.contact ? el("span", { text: b.contact }) : null,
          b.mobile ? el("a", { href: `tel:${b.mobile.replace(/[^+0-9]/g, "")}`, text: b.mobile }) : null,
          b.email ? el("a", { href: `mailto:${b.email}`, text: b.email }) : null),
        el("div", { class: "req-wants" }, ...wants.map((w) => el("span", { class: "tag", text: w }))),
        b.note ? el("div", { class: "req-note", text: b.note }) : null,
        r.problem ? el("div", { class: "issue fail" }, el("b", { text: "The customer's TypX Pro could not activate: " }), r.problem) : null,
        matchLine),
      el("div", { class: "req-side" },
        el("span", { class: "when", title: fmtTime(b.sentAt || r.created), text: ago(b.sentAt || r.created) }),
        el("div", { class: "btns" },
          el("button", { type: "button", class: "ghost danger-text", onclick: () => rejectRequest(r) }, svg("x"), "Reject"),
          el("button", { type: "button", class: "primary", onclick: () => reviewRequest(r) }, svg("check"), "Review"))));
  }
  /**
   * Owner password reset (sent from the TypX Pro sign-in page when the Owner has no e-mail and no other administrator).
   * Call the customer's registered mobile first. Approving writes approvals/resets/reset-<number>.json; GitHub signs a
   * one-time permission for that PC only, and the Owner chooses the new password there (nobody else ever knows it).
   */
  const phoneOf = (match) => (match && match.a.phone) || "";
  function resetCard(r, b, match) {
    const phone = phoneOf(match);
    return el("article", { class: "req" },
      el("div", { class: "req-main" },
        el("div", { class: "req-head" }, ic("lock", "req-ic k-owner-reset"), el("div", { class: "req-title" }, el("b", { text: (match && match.a.licensee) || b.company || "—" }), el("span", { class: "kind k-owner-reset", text: KINDS["owner-reset"] })), match ? el("span", { class: "chip-code", text: match.code }) : null),
        el("div", { class: "req-meta" },
          el("span", {}, "Owner ", el("b", { text: b.username || "—" }), b.fullName ? ` (${b.fullName})` : ""),
          b.email ? el("a", { href: `mailto:${b.email}`, text: b.email }) : null),
        ((req) => el("div", { class: "req-meta" }, "From ", el("b", { text: b.pc ? `PC ${b.pc}` : "this PC" }), req ? ` · ID ${req.i.slice(0, 8)} · company code ${req.c}` : "", b.ip ? ` · ${b.ip}` : "", b.app ? ` · TypX Pro ${b.app}` : "", ` · ${fmtTime(b.sentAt || r.created)}`))(parseRequest(b.request || "")),
        el("div", { class: "req-note" }, ["Check the PC and customer above before you approve. Approving shows a temporary password on that PC only; the Owner must then choose a new one.", ...(phone ? [" Registered mobile: ", el("a", { href: `tel:${phone.replace(/[^+0-9]/g, "")}`, text: phone })] : [])]),
        match ? null : el("div", { class: "issue fail", text: "This PC is not one of your customers (a demo, or a PC that was moved). Check carefully." })),
      el("div", { class: "req-side" },
        el("span", { class: "when", title: fmtTime(b.sentAt || r.created), text: ago(b.sentAt || r.created) }),
        el("div", { class: "btns" },
          el("button", { type: "button", class: "ghost danger-text", onclick: () => rejectRequest(r) }, svg("x"), "Reject"),
          el("button", { type: "button", class: "primary", onclick: () => approveOwnerReset(r) }, svg("check"), "Approve reset"))));
  }
  async function approveOwnerReset(r) {
    const b = r.body;
    const match = matchOf(b);
    const who = `${b.username || "the Owner"} at ${(match && match.a.licensee) || b.company || "this customer"}`;
    if (!confirm(`Approve the password reset for ${who}?\n\nA temporary password then appears on that PC only (within a minute or two). The Owner signs in with it and must choose a new password. The permission works once, for 2 hours.`)) return;
    try {
      const approval = { kind: "owner-reset", request: b.request, issue: r.number, username: b.username || "", company: (match && match.a.licensee) || b.company || "", companyCode: (match && match.code) || b.companyCode || "", approvedAt: new Date().toISOString(), approvedBy: me() };
      await writeFile(`approvals/resets/reset-${r.number}.json`, JSON.stringify(approval, null, 2) + "\n", `Approve owner password reset #${r.number}`);
      await closeRequest(r, "completed", "Approved. A temporary password appears on the TypX Pro reset page of that PC.");
      toast("Approved. The temporary password appears on the customer's PC within a minute or two.");
    } catch (err) { toast(err.message); }
  }
  async function closeRequest(r, reason, comment) {
    if (comment) await gh(`/repos/${INBOX_REPO}/issues/${r.number}/comments`, { method: "POST", body: JSON.stringify({ body: comment }) });
    await gh(`/repos/${INBOX_REPO}/issues/${r.number}`, { method: "PATCH", body: JSON.stringify({ state: "closed", state_reason: reason }) });
    requests = requests.filter((x) => x.number !== r.number);
    if (reason === "not_planned") trials = trials.filter((x) => x.number !== r.number);
    else for (const t of trials.filter((x) => x.number === r.number)) t.open = false;
    renderView();
  }
  async function rejectRequest(r, silent = false) {
    let why = "";
    if (!silent) {
      why = prompt("Reject this request? Optional reason shown to the customer:", "");
      if (why === null) return false;
    } else if (!confirm("Remove this from the list?")) return false;
    try {
      await closeRequest(r, "not_planned", silent ? null : `Rejected: ${why.trim().slice(0, 300)}`);
      toast(silent ? "Removed" : "Rejected. The customer sees it in TypX Pro.");
      return true;
    } catch (err) { toast(err.message); return false; }
  }
  // Shortcuts: / searches the current list, N starts a new activation.
  document.addEventListener("keydown", (e) => {
    if (!secrets || e.ctrlKey || e.metaKey || e.altKey || /^(INPUT|TEXTAREA|SELECT)$/.test(document.activeElement.tagName) || !$("drawer").hidden) return;
    if (e.key === "/") { e.preventDefault(); ({ demos: $("trialSearch"), activity: $("actSearch") }[view] || (go("#/customers"), $("search"))).focus(); }
    else if (e.key === "n" || e.key === "N") { e.preventDefault(); openDrawer("new"); }
  });

  /* ---------- request inbox setup ---------- */
  function openInbox() {
    $("menu").hidden = true;
    $("inboxErr").textContent = "";
    $("inboxToken").value = "";
    $("inboxExp").value = addMonths(today(), 12);
    $("inboxState").replaceChildren(inboxOpen() ? `Open. The current inbox key expires on ${fmt(inboxCfg.exp)}. Paste a new key to replace it.` : "Not open yet. Customers cannot send requests until you set it up.");
    openSheet("inbox");
    if (!matchMedia("(pointer: coarse)").matches) $("inboxToken").focus();
  }
  $("btnInbox").addEventListener("click", openInbox);
  $("formInbox").addEventListener("submit", async (e) => {
    e.preventDefault();
    $("inboxErr").textContent = "";
    const tok = $("inboxToken").value.trim(), exp = $("inboxExp").value;
    if (tok === token()) return ($("inboxErr").textContent = "Use a separate key for the inbox, not the portal's own key.");
    if (!/^\d{4}-\d{2}-\d{2}$/.test(exp) || exp <= today()) return ($("inboxErr").textContent = "Choose the key's expiry date.");
    $("inboxBtn").disabled = true;
    try {
      if (!(await gh(`/repos/${INBOX_REPO}`, {}, tok))) throw new Error("This key cannot see typx-requests. Choose that repository for it.");
      if (!(await gh(`/repos/${INBOX_REPO}/issues?per_page=1`))) throw new Error("The portal's own key cannot read typx-requests. On GitHub, edit the portal key: add typx-requests with Issues: Read and write.");
      const next = secrets.inboxPriv ? { ...secrets } : { ...secrets, ...(await newInboxKeys()) };
      await saveSecrets(next, pw);
      secrets = next;
      const cfg = { v: 1, repo: INBOX_REPO, pub: next.inboxPub, tok: await mask(tok), exp };
      const cur = await readFile("site/inbox.json").catch(() => null);
      await writeFile("site/inbox.json", JSON.stringify(cfg, null, 2) + "\n", "Request inbox settings", cur && cur.sha);
      $("inboxToken").value = "";
      await loadInboxCfg();
      closeDrawers();
      renderView();
      toast("The inbox is open. Customers can send requests in about a minute.");
    } catch (err) {
      $("inboxErr").textContent = err.message;
    } finally {
      $("inboxBtn").disabled = false;
    }
  });

  /* ---------- account menu ---------- */
  function renderMe() {
    $("menuName").textContent = me();
    $("avatarText").textContent = $("menuAvatar").textContent = me().trim().charAt(0).toUpperCase() || "T";
  }
  $("btnMenu").addEventListener("click", () => { const m = $("menu"); m.hidden = !m.hidden; $("btnMenu").setAttribute("aria-expanded", String(!m.hidden)); });
  document.addEventListener("click", (e) => { if (!e.target.closest(".menu-wrap")) $("menu").hidden = true; });
  $("btnName").addEventListener("click", () => {
    $("menu").hidden = true;
    const n = prompt("Your name (on this device). Every change you make is recorded under it:", me());
    if (n === null) return;
    if (n.trim()) localStorage.setItem("typx-portal-name", n.trim().slice(0, 60)); else localStorage.removeItem("typx-portal-name");
    renderMe(); renderView();
  });
  $("btnLock").addEventListener("click", () => lock());
  $("btnForget").addEventListener("click", async () => {
    if (!confirm("Remove the stored access keys from the portal? Nobody can sign in until it is set up again. Also delete the key on GitHub (Settings → Developer settings → Personal access tokens).")) return;
    try {
      const cur = await gh(`/repos/${PORTAL_REPO}/contents/vault.json`);
      if (cur) await gh(`/repos/${PORTAL_REPO}/contents/vault.json`, { method: "DELETE", body: JSON.stringify({ message: "Remove portal access", sha: cur.sha }) });
      vault = null;
      toast("Portal access removed");
      lock();
    } catch (err) { toast(err.message); }
  });
  $("btnChangePw").addEventListener("click", async () => {
    $("menu").hidden = true;
    const p = prompt("New portal password (at least 12 characters):");
    if (!p) return;
    if (p.length < 12) return toast("The password needs at least 12 characters.");
    if (prompt("Repeat the new password:") !== p) return toast("The passwords are not the same.");
    try {
      await saveSecrets(secrets, p);
      pw = p;
      toast("Portal password changed. It works in every browser in about a minute.");
    } catch (err) { toast(err.message); }
  });

  /* ---------- install as an app (home screen) ---------- */
  let installPrompt = null;
  const standalone = () => matchMedia("(display-mode: standalone)").matches || navigator.standalone === true;
  const isIos = () => /iphone|ipad|ipod/i.test(navigator.userAgent) || (navigator.platform === "MacIntel" && navigator.maxTouchPoints > 1);
  window.addEventListener("beforeinstallprompt", (e) => { e.preventDefault(); installPrompt = e; renderInstall(); });
  window.addEventListener("appinstalled", () => { installPrompt = null; toast("Installed. Open TypX Licence from your home screen."); renderInstall(); });
  async function install() {
    $("menu").hidden = true;
    if (installPrompt) { installPrompt.prompt(); await installPrompt.userChoice.catch(() => null); installPrompt = null; renderInstall(); return; }
    if (isIos()) toast("In Safari, tap Share, then Add to Home Screen.");
  }
  function renderInstall() {
    const can = !standalone() && (!!installPrompt || isIos());
    $("btnInstall").hidden = $("btnInstallMenu").hidden = !can;
    const card = $("installCard");
    card.hidden = !can || localStorage.getItem("typx-portal-install-hidden") === "1";
    if (!card.hidden) card.replaceChildren(...[
      el("div", { class: "ic-text" }, el("b", { text: "Use the portal as an app" }), el("span", { text: installPrompt ? "Install it on this device: it opens full screen from your home screen or Start menu." : "In Safari, tap Share, then Add to Home Screen. It then opens full screen like an app." })),
      installPrompt ? el("button", { type: "button", class: "primary", onclick: install }, "Install") : null,
      el("button", { type: "button", class: "icon-btn", "aria-label": "Hide", onclick: () => { localStorage.setItem("typx-portal-install-hidden", "1"); renderInstall(); } }, svg("x"))].filter(Boolean));
  }
  $("btnInstall").addEventListener("click", install);
  $("btnInstallMenu").addEventListener("click", install);

  if ("serviceWorker" in navigator) navigator.serviceWorker.register("sw.js").catch(() => {});
  start();
})();
