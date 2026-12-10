/* TypX Pro Licence Portal. A static page that talks only to the GitHub API.
 * - The portal's GitHub access key (and the request inbox's private key) are kept encrypted in vault.json next
 *   to this page (AES-GCM, key from the portal password with PBKDF2), so any browser only needs the password.
 * - Customers: approvals/*.json in the private repository typx-activation. GitHub Actions there signs every
 *   change and publishes the key; the customer's TypX Pro picks it up by itself.
 * - Requests: customers' TypX Pro files sealed requests (ECDH P-256 + AES-GCM) as issues in the private
 *   repository typx-requests; only this portal can open them. */
"use strict";
(() => {
  const REPO = "typxprouae/typx-activation";
  const PORTAL_REPO = "typxprouae/typx-portal";
  const INBOX_REPO = "typxprouae/typx-requests";
  const API = "https://api.github.com";
  const ITER = 600000;
  const IDLE_MS = 20 * 60 * 1000;
  const MODULES = [["queue", "Queue and tokens"], ["wallets", "Customer wallets"], ["commission", "Commission"], ["attendance", "Attendance"], ["leave", "Leave"]];
  const KINDS = { new: "New activation", move: "Moved to a new PC", renew: "Renewal / AMC", upgrade: "More users or branches" };
  const LIFETIME = "9999-12-31";
  const AMC_DUE = 30;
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
  let trialFilter = "active";
  let inboxCfg = null;
  let filter = "all";
  let view = "customers";
  let editing = null; // { mode, c, req }
  let idleTimer = 0;
  let pollTimer = 0;
  const token = () => secrets && secrets.gh;

  /* ---------- helpers ---------- */
  const el = (tag, props = {}, ...kids) => {
    const n = document.createElement(tag);
    for (const [k, v] of Object.entries(props)) {
      if (v == null) continue;
      if (k === "class") n.className = v;
      else if (k === "text") n.textContent = v;
      else if (k.startsWith("on")) n.addEventListener(k.slice(2), v);
      else n.setAttribute(k, v);
    }
    for (const k of kids.flat()) if (k != null && k !== false) n.append(k);
    return n;
  };
  const b64 = (buf) => { let s = ""; for (const x of new Uint8Array(buf)) s += String.fromCharCode(x); return btoa(s); };
  const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
  const utf8ToB64 = (s) => b64(enc.encode(s));
  const b64ToUtf8 = (s) => dec.decode(unb64(s.replace(/\s/g, "")));
  const b64url = (s) => { s = s.replace(/-/g, "+").replace(/_/g, "/"); while (s.length % 4) s += "="; return s; };
  const today = () => new Date(Date.now() + 4 * 3600e3).toISOString().slice(0, 10); // UAE date
  const addMonths = (iso, m) => { const d = new Date(iso + "T00:00:00Z"); d.setUTCMonth(d.getUTCMonth() + m); return d.toISOString().slice(0, 10); };
  const days = (a, b) => Math.round((Date.parse(b + "T00:00:00Z") - Date.parse(a + "T00:00:00Z")) / 864e5);
  const fmt = (iso) => (iso ? new Date(iso.slice(0, 10) + "T00:00:00Z").toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" }) : "—");
  const fmtTime = (iso) => new Date(iso).toLocaleString("en-GB", { dateStyle: "medium", timeStyle: "short" });
  const toast = (msg) => { const t = $("toast"); t.textContent = msg; t.classList.add("on"); clearTimeout(toast.h); toast.h = setTimeout(() => t.classList.remove("on"), 3200); };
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
  const modsText = (m) => (!m || m.includes("all") ? "All modules" : m.map((x) => (MODULES.find(([k]) => k === x) || [x, x])[1]).join(", ") || "Core only");
  const allMods = (m) => !m || m.includes("all") || MODULES.every(([k]) => m.includes(k));
  /** Light encoding of the inbox key on the public key site (same as TypX Pro's request.ts). */
  async function mask(text) {
    const k = await sha256("typx-inbox-v1");
    const b = enc.encode(text).map((x, i) => x ^ k[i % k.length]);
    return b64(b).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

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

  /* ---------- views ---------- */
  function show(v) {
    for (const id of ["viewSetup", "viewLogin", "viewCustomers", "viewTrials", "viewRequests"]) $(id).hidden = id !== v;
    const inside = v === "viewCustomers" || v === "viewTrials" || v === "viewRequests";
    $("barActions").hidden = !inside;
    $("nav").hidden = !inside;
  }
  function go(v) {
    view = v;
    for (const b of $("nav").querySelectorAll("button")) {
      if (b.dataset.view === v) b.setAttribute("aria-current", "page");
      else b.removeAttribute("aria-current");
    }
    show(v === "requests" ? "viewRequests" : v === "trials" ? "viewTrials" : "viewCustomers");
  }
  $("nav").addEventListener("click", (e) => { const b = e.target.closest("button"); if (b) go(b.dataset.view); });

  async function start() {
    await loadVault();
    if (!vault) { show("viewSetup"); $("setupToken").focus(); return; }
    show("viewLogin");
    $("loginPw").value = "";
    $("loginPw").focus();
  }
  function lock(msg) {
    secrets = null; pw = null; customers = []; requests = []; trials = [];
    clearInterval(pollTimer);
    $("rows").replaceChildren(); $("reqList").replaceChildren(); $("trialRows").replaceChildren();
    closeDrawers();
    start().then(() => { if (msg) $("loginErr").textContent = msg; });
  }
  function bumpIdle() {
    clearTimeout(idleTimer);
    if (secrets) idleTimer = setTimeout(() => lock("Locked after 20 minutes without activity."), IDLE_MS);
  }
  ["click", "keydown"].forEach((e) => document.addEventListener(e, bumpIdle, { passive: true }));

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
    const p = $("loginPw").value;
    const s = await openVault(p);
    $("loginBtn").disabled = false;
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
    go(view);
    bumpIdle();
    await load();
    clearInterval(pollTimer);
    pollTimer = setInterval(() => secrets && !document.hidden && loadRequests().then(renderRequests), 15000);
  }
  async function load() {
    await Promise.all([loadCustomers(), loadInboxCfg()]);
    render();
    await loadRequests();
    renderRequests();
  }

  /* ---------- customers ---------- */
  async function loadCustomers() {
    $("mainErr").textContent = "";
    $("empty").hidden = false;
    $("empty").textContent = "Loading customers…";
    try {
      const list = (await gh(`/repos/${REPO}/contents/approvals`)) || [];
      const files = list.filter((f) => f.type === "file" && f.name.endsWith(".json"));
      customers = (await Promise.all(files.map(async (f) => {
        const r = await readFile(f.path);
        if (!r) return null;
        try {
          const a = JSON.parse(r.text);
          const req = parseRequest(a.request || "");
          return { path: f.path, sha: r.sha, a, code: a.companyCode || (req && req.c) || "—", installId: a.installId || (req && req.i) || "" };
        } catch { return null; }
      }))).filter(Boolean);
    } catch (err) {
      $("empty").hidden = true;
      $("mainErr").textContent = err.message;
    }
  }

  const TABS = [["all", "All"], ["problem", "Problem"], ["lifetime", "Lifetime"], ["amcDue", "AMC due"], ["amcExpired", "AMC expired"], ["noAmc", "No AMC"], ["expiring", "Expiring soon"], ["grace", "In grace"], ["expired", "Expired"], ["suspended", "Suspended"], ["pending", "Signing"]];
  /** Every filter a customer falls under (a customer can be Lifetime and AMC due at once). */
  function keysOf(c) {
    const st = statusOf(c.a).key, amc = amcOf(c.a).key;
    const k = new Set(["all", st]);
    if (c.a.lifetime) k.add("lifetime");
    if (amc === "due") k.add("amcDue");
    if (amc === "expired") k.add("amcExpired");
    if (amc === "none") k.add("noAmc");
    return k;
  }
  /** Summary tiles; each one is also a shortcut to its list. */
  function renderStats(counts) {
    const activeTrials = trials.filter((t) => trialState(t).key === "trial").length;
    const tile = (v, l, tone, onclick, pressed) => el("button", { type: "button", class: `stat t-${tone}`, "aria-pressed": String(!!pressed), onclick }, el("span", { class: "v", text: String(v) }), el("span", { class: "l", text: l }));
    const pick = (k) => () => { filter = filter === k ? "all" : k; render(); };
    $("stats").replaceChildren(
      tile(customers.length, "Customers", "blue", pick("all"), filter === "all"),
      tile(counts.lifetime || 0, "Lifetime", "gold", pick("lifetime"), filter === "lifetime"),
      tile(counts.amcDue || 0, `AMC due in ${AMC_DUE} days`, "warn", pick("amcDue"), filter === "amcDue"),
      tile(counts.amcExpired || 0, "AMC expired", "bad", pick("amcExpired"), filter === "amcExpired"),
      tile(activeTrials, "On trial", "blue", () => go("trials")));
  }
  function render() {
    const counts = {};
    for (const c of customers) for (const k of keysOf(c)) counts[k] = (counts[k] || 0) + 1;
    if (filter !== "all" && !counts[filter]) filter = "all";
    renderStats(counts);
    $("tabs").replaceChildren(...TABS.filter(([k]) => k === "all" || counts[k]).map(([k, label]) =>
      el("button", { type: "button", role: "tab", "aria-selected": String(filter === k), onclick: () => { filter = k; render(); } }, label, el("span", { class: "n", text: String(counts[k] || 0) }))));
    const q = $("search").value.trim().toLowerCase();
    // Soonest date that needs attention first: the AMC end, or a dated licence's expiry.
    const soon = (a) => [a.amcEnd, a.lifetime ? null : a.expiresAt].filter(Boolean).sort()[0] || LIFETIME;
    const shown = customers
      .filter((c) => keysOf(c).has(filter))
      .filter((c) => !q || [c.a.licensee, c.code, c.a.trialId, c.a.phone, c.a.email, c.a.contact].some((x) => (x || "").toLowerCase().includes(q)))
      .sort((x, y) => soon(x.a).localeCompare(soon(y.a)));
    $("rows").replaceChildren(...shown.map(row));
    $("empty").hidden = shown.length > 0;
    $("empty").textContent = customers.length ? "No customers match." : "No customers yet. Trials and requests from TypX Pro appear under Trials and Requests.";
  }
  function bar(key, pct) {
    const f = el("div", { class: `fill ${key}` });
    f.style.width = `${pct}%`; // through the style object: allowed by the page's security policy
    return f;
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
  function row(c) {
    const a = c.a, st = statusOf(a);
    const stop = (fn) => (e) => { e.stopPropagation(); fn(); };
    return el("tr", { onclick: () => openDetail(c) },
      el("td", { class: "who" }, el("b", { text: a.licensee || "—" }), el("span", { class: "code", text: `${c.code} · ${a.edition === "premium" ? "Premium" : "Standard"}` })),
      el("td", {}, el("span", { class: `pill s-${st.key}`, text: st.label })),
      el("td", {}, lifeCell(a, st)),
      el("td", {}, amcCell(a)),
      el("td", { class: "num", text: a.maxUsers ? String(a.maxUsers) : "Unlimited" }),
      el("td", { class: "num", text: a.maxBranches ? String(a.maxBranches) : "Unlimited" }),
      el("td", { class: "row-actions" },
        el("button", { type: "button", onclick: stop(() => openDrawer("amc", c)) }, "AMC"), " ",
        el("button", { type: "button", onclick: stop(() => openDrawer("change", c)) }, "Change")));
  }
  $("search").addEventListener("input", render);

  /* ---------- customer page ---------- */
  async function openDetail(c) {
    const a = c.a, st = statusOf(a);
    $("detTitle").textContent = a.licensee || "—";
    $("detSub").replaceChildren(`Client ID ${c.code} · `, el("span", { class: `pill s-${st.key}`, text: st.label }));
    const item = (k, v) => el("div", {}, el("dt", { text: k }), el("dd", {}, v || "—"));
    const link = (href, text) => (text ? el("a", { href, text }) : null);
    $("detBody").replaceChildren(
      el("dl", { class: "det-grid" },
        item("Licence", a.lifetime ? "Lifetime" : `Until ${fmt(a.expiresAt)}${st.left != null ? ` (${st.left >= 0 ? `${st.left} days left` : `${-st.left} days ago`})` : ""}`),
        item("AMC", a.amcEnd ? `${a.amcStart ? fmt(a.amcStart) + " to " : "Until "}${fmt(a.amcEnd)} (${amcOf(a).left >= 0 ? `${amcOf(a).left} days left` : `ended ${-amcOf(a).left} days ago`})` : "No AMC"),
        item("Edition", a.edition === "premium" ? "Premium" : "Standard"),
        item("Users", a.maxUsers ? String(a.maxUsers) : "Unlimited"),
        item("Branches", a.maxBranches ? String(a.maxBranches) : "Unlimited"),
        item("Modules", modsText(a.modules)),
        a.lifetime ? null : item("Grace days", String(a.graceDays ?? 7)),
        a.trialId ? item("Demo ID", a.trialId) : null,
        item("Contact", a.contact),
        item("Mobile", link(`tel:${(a.phone || "").replace(/[^+0-9]/g, "")}`, a.phone)),
        item("Email", link(`mailto:${a.email || ""}`, a.email)),
        item("Customer since", fmt(a.createdAt || a.issued)),
        item("PCs moved", a.previousInstallIds && a.previousInstallIds.length ? String(a.previousInstallIds.length) : "None"),
        item("Private note", a.note)),
      el("h3", { class: "det-h", text: "History" }),
      el("ol", { class: "history", id: "detHist" }, el("li", { class: "t", text: "Loading…" })));
    const btn = (label, fn, cls = "ghost") => el("button", { type: "button", class: cls, onclick: fn }, label);
    $("detActions").replaceChildren(
      btn("Update AMC", () => openDrawer("amc", c), "primary"),
      a.lifetime ? null : btn("Renew licence", () => openDrawer("renew", c)),
      btn("Change", () => openDrawer("change", c)),
      btn("Move to new PC", () => openDrawer("move", c)),
      btn("Copy key", () => copyKey(c)),
      el("span", { class: "spacer" }),
      a.suspended ? btn("Resume", () => setSuspended(c, false)) : btn("Suspend", () => setSuspended(c, true), "danger"));
    $("scrim").hidden = false;
    $("detail").hidden = false;
    try {
      const commits = (await gh(`/repos/${REPO}/commits?path=${encodeURIComponent(c.path)}&per_page=30`)) || [];
      $("detHist").replaceChildren(...commits.map((x) => el("li", {},
        el("div", { class: "m", text: x.commit.message.split("\n")[0].replace(/^Issue licence keys$/, "GitHub signed the licence") }),
        el("div", { class: "t", text: fmtTime(x.commit.author.date) }))));
    } catch (err) { $("detHist").replaceChildren(el("li", { class: "m", text: err.message })); }
  }
  async function copyKey(c) {
    const k = await readFile(`site/keys/${await keyIdOf(c.installId)}.txt`).catch(() => null);
    if (!k) return toast("No key yet. GitHub is still signing it.");
    await navigator.clipboard.writeText(k.text.trim());
    toast("Licence key copied (for a customer without internet)");
  }
  async function setSuspended(c, on) {
    if (!confirm(on ? `Suspend ${c.a.licensee}? Their TypX Pro turns read-only within about 5 minutes of the key being published.` : `Resume ${c.a.licensee}?`)) return;
    try {
      const fresh = await readFile(c.path);
      const cur = JSON.parse(fresh.text);
      const next = { ...cur, revision: (cur.revision ?? 1) + 1, changedAt: today() };
      if (on) next.suspended = true; else delete next.suspended;
      await writeFile(c.path, JSON.stringify(next, null, 2) + "\n", `${on ? "Suspend" : "Resume"} ${cur.licensee} (${c.code})`, fresh.sha);
      toast(on ? "Suspended. GitHub is issuing the key." : "Resumed. GitHub is issuing the key.");
      closeDrawers();
      await loadCustomers(); render();
    } catch (err) { toast(err.message); }
  }

  /* ---------- activate / renew / change / move ---------- */
  $("mList").replaceChildren(...MODULES.map(([k, label]) => el("label", { class: "check" }, el("input", { type: "checkbox", value: k }), label)));
  const modBoxes = () => [...$("mList").querySelectorAll("input")];
  $("mAll").addEventListener("change", () => { for (const b of modBoxes()) { b.disabled = $("mAll").checked; if ($("mAll").checked) b.checked = true; } });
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

  /** mode: new | renew | change | move | amc. req: an opened request or trial from the inbox (fills the form). */
  function openDrawer(mode, c = null, req = null) {
    $("detail").hidden = true;
    editing = { mode, c, req };
    $("formErr").textContent = "";
    $("issueBox").hidden = true;
    $("saveBtn").disabled = false;
    const name = c ? c.a.licensee : "";
    $("drawerTitle").textContent = { new: "New activation", renew: `Renew ${name}`, change: `Change ${name}`, move: `Move ${name} to a new PC`, amc: `AMC for ${name}` }[mode];
    $("saveBtn").textContent = { new: "Activate", renew: "Renew", change: "Save changes", move: "Move licence", amc: "Save AMC" }[mode];
    $("licFields").hidden = mode === "amc";
    $("detailsFields").hidden = mode === "amc";
    const needCode = mode === "new" || mode === "move";
    $("reqWrap").hidden = !needCode;
    $("reqFixed").hidden = !c;
    if (c) $("reqFixed").replaceChildren("Client ID ", el("b", { text: c.code }), mode === "move"
      ? ". Paste the new PC's request code (or use the customer's request). The old PC switches to read-only when the new key is published."
      : mode === "amc" ? ". Their TypX Pro shows the new AMC dates within about 5 minutes (at once when they open the Licence page)."
      : ". A new key is issued for the same PC; the customer does not need to send anything.");
    $("fromRequest").hidden = !req;
    if (req) $("fromRequest").replaceChildren(req.body.kind === "trial" ? `From the demo ${demoIdOf(req)}, installed ${fmt(req.body.trialStart)}. It moves to Customers as ${nextClientId(demoIdOf(req))} when you save.` : `From ${req.body.contact || req.body.company || "the customer"}'s request, ${fmtTime(req.created)}. It is marked approved when you save.`);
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
    const mods = wants && r.modules ? r.modules : a.modules;
    const all = allMods(mods);
    $("mAll").checked = all;
    for (const b of modBoxes()) { b.checked = all || mods.includes(b.value); b.disabled = all; }
    $("fNote").value = a.note || (r && r.note ? `Customer: ${r.note}`.slice(0, 200) : "");
    $("scrim").hidden = false;
    $("drawer").hidden = false;
    (needCode && !$("fReq").value ? $("fReq") : mode === "amc" ? $("fAmcEnd") : $("fName")).focus();
  }
  function closeDrawers() { for (const id of ["drawer", "history", "detail", "inbox", "scrim"]) $(id).hidden = true; editing = null; }
  $("btnNew").addEventListener("click", () => openDrawer("new"));
  for (const id of ["drawerClose", "drawerCancel", "histClose", "detClose", "inboxClose", "inboxCancel", "scrim"]) $(id).addEventListener("click", closeDrawers);
  document.addEventListener("keydown", (e) => { if (e.key === "Escape") { closeDrawers(); $("menu").hidden = true; } });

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
    if (name.length < 2) return ($("formErr").textContent = "Type the customer's company name.");
    if (mode !== "amc" && !lifetime && (!/^\d{4}-\d{2}-\d{2}$/.test(exp) || exp <= today())) return ($("formErr").textContent = "Choose a date after today, or Lifetime.");
    if (amcStart && !amcEnd) return ($("formErr").textContent = "Choose the AMC end date.");
    if (amcStart && amcEnd && amcEnd < amcStart) return ($("formErr").textContent = "The AMC ends before it starts.");
    if (mode === "amc") {
      const fresh = await readFile(c.path).catch(() => null);
      const cur = fresh ? JSON.parse(fresh.text) : c.a;
      const next = { ...cur, amcStart: amcStart || undefined, amcEnd: amcEnd || undefined, revision: (cur.revision ?? 1) + 1, changedAt: today() };
      for (const k of Object.keys(next)) if (next[k] === undefined) delete next[k];
      $("saveBtn").disabled = true;
      try {
        await writeFile(c.path, JSON.stringify(next, null, 2) + "\n", `AMC ${cur.licensee} (${c.code}): ${amcEnd ? `${amcStart || "?"} to ${amcEnd}` : "removed"}`, fresh ? fresh.sha : c.sha);
        if (fromReq) await closeRequest(fromReq, "completed", "Approved (AMC).").catch(() => {});
        toast("AMC saved. GitHub is issuing the key.");
        await waitForKey(c.path, next.revision, c.installId);
        await loadCustomers(); render();
      } catch (err) { $("formErr").textContent = err.message; $("saveBtn").disabled = false; }
      return;
    }
    const modules = $("mAll").checked ? ["all"] : modBoxes().filter((b) => b.checked).map((b) => b.value);
    const fields = {
      licensee: name, edition: $("fEdition").value, expiresAt: exp, lifetime: lifetime || undefined, amcStart: amcStart || undefined, amcEnd: amcEnd || undefined, modules,
      maxUsers: Math.max(0, parseInt($("fUsers").value, 10) || 0), maxBranches: Math.max(0, parseInt($("fBranches").value, 10) || 0),
      graceDays: Math.max(0, Math.min(60, parseInt($("fGrace").value, 10) || 0)),
      contact: $("fContact").value.trim() || undefined, phone: $("fPhone").value.trim() || undefined, email: $("fEmail").value.trim() || undefined,
      note: $("fNote").value.trim() || undefined,
    };
    let path, sha, approval, message, installId, code;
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
      approval = { request: $("fReq").value.trim(), companyCode: code, ...(isTrialId(req.c) || demo ? { trialId: demo || req.c } : {}), ...fields, revision: 1, createdAt: today() };
      message = `Activate ${name} (${code}) ${lifetime ? "for life" : `until ${exp}`}${amcEnd ? `, AMC until ${amcEnd}` : ""}`;
    } else {
      const fresh = await readFile(c.path).catch(() => null);
      const cur = fresh ? JSON.parse(fresh.text) : c.a;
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
        message = `Move ${name} (${code}) to a new PC`;
      } else {
        const diffs = [];
        if (!!cur.lifetime !== lifetime) diffs.push(lifetime ? "lifetime" : `until ${exp}`);
        else if (!lifetime && cur.expiresAt !== exp) diffs.push(`until ${exp}`);
        if ((cur.amcEnd || "") !== amcEnd || (cur.amcStart || "") !== amcStart) diffs.push(amcEnd ? `AMC ${amcStart || "?"} to ${amcEnd}` : "AMC removed");
        if ((cur.email || "") !== (fields.email || "") || (cur.phone || "") !== (fields.phone || "") || cur.licensee !== name) diffs.push("details");
        if ((cur.maxUsers ?? 0) !== fields.maxUsers) diffs.push(`users ${cur.maxUsers || "∞"} → ${fields.maxUsers || "∞"}`);
        if ((cur.maxBranches ?? 0) !== fields.maxBranches) diffs.push(`branches ${cur.maxBranches || "∞"} → ${fields.maxBranches || "∞"}`);
        if (JSON.stringify(cur.modules) !== JSON.stringify(modules)) diffs.push("modules changed");
        if (cur.edition !== fields.edition) diffs.push(`edition ${fields.edition}`);
        message = `${mode === "renew" ? "Renew" : "Update"} ${name} (${code}): ${diffs.join(", ") || "details"}`;
      }
    }
    for (const k of Object.keys(approval)) if (approval[k] === undefined) delete approval[k];
    $("saveBtn").disabled = true;
    try {
      await writeFile(path, JSON.stringify(approval, null, 2) + "\n", message, sha);
      if (fromReq) await closeRequest(fromReq, "completed", `Approved (${code}).`).catch(() => {});
      // The demo this PC ran (if any) shows as Expired in the Demo list: it is a customer now.
      if (mode === "new") for (const t of trials.filter((x) => x.installId === installId)) await closeRequest(t, "completed", `Activated as ${code}.`).catch(() => {});
      // Any other open request from the same PC (it asked from the trial and from Activate now) is answered too.
      if (mode === "new") for (const o of requests.filter((x) => x !== fromReq && x.body && (parseRequest(x.body.request || "") || {}).i === installId)) await closeRequest(o, "completed", `Approved (${code}).`).catch(() => {});
      toast(mode === "new" ? `Saved as ${code}. GitHub is signing the licence.` : "Saved. GitHub is issuing the new key.");
      await waitForKey(path, approval.revision, installId);
      await loadCustomers(); render();
    } catch (err) {
      $("formErr").textContent = err.message;
      $("saveBtn").disabled = false;
    }
  });

  /** Watches the approval until GitHub Actions has signed this revision, then shows the key. */
  async function waitForKey(path, revision, installId) {
    const box = $("issueBox");
    box.hidden = false;
    box.className = "issue";
    box.replaceChildren(el("span", { class: "spinner" }), "Signing on GitHub. This takes about a minute; you can close this panel.");
    for (let i = 0; i < 60; i++) {
      await sleep(i === 0 ? 8000 : 4000);
      if (!secrets) return;
      const f = await readFile(path).catch(() => null);
      const a = f ? JSON.parse(f.text) : null;
      // GitHub could not sign it: say why at once (the customer's TypX Pro shows the same message).
      if (a && a.signError && a.signError.revision === revision) {
        box.className = "issue fail";
        box.replaceChildren(el("b", { text: "GitHub could not issue this licence. " }), a.signError.message, el("br"), "Fix it with Change, then save again.");
        $("saveBtn").disabled = false;
        return;
      }
      if (a && a.issued && a.issuedRevision === revision) {
        const k = await readFile(`site/keys/${await keyIdOf(installId)}.txt`).catch(() => null);
        const key = k ? k.text.trim() : "";
        box.className = "issue done";
        box.replaceChildren(
          el("b", { text: "Done. " }),
          `${a.licensee} (Client ID ${a.companyCode}) is licensed ${a.lifetime ? "for life" : `until ${fmt(a.expiresAt)}`}${a.amcEnd ? `, AMC until ${fmt(a.amcEnd)}` : ""}. Their TypX Pro updates by itself within about 5 minutes (within seconds while its Licence or request page is open).`,
          key ? el("div", { class: "key", text: key }) : null,
          key ? el("button", { type: "button", class: "ghost copy", onclick: async () => { await navigator.clipboard.writeText(key); toast("Licence key copied"); } }, "Copy key (for a customer without internet)") : null);
        $("saveBtn").disabled = false;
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
      // Opened issues are kept by number and update time, so the 20-second check stays light.
      // Open issues, plus finished demo registrations (they stay in the Demo list as Expired). Removed ones are left out.
      const keep = (i) => !i.pull_request && (i.state === "open" || (/^Trial installed/.test(i.title || "") && i.state_reason !== "not_planned"));
      const all = await Promise.all(list.filter(keep).map(async (i) => {
        const hit = opened.get(i.number);
        if (hit && hit.updated === i.updated_at) return hit.r;
        const m = /```typx-request\n([\s\S]*?)\n```/.exec(i.body || "");
        // TypX Pro reopens a request and comments "Activation problem: …" when it cannot use the issued key.
        let problem = null;
        if (i.comments) {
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
      // A demo whose PC is already a customer was activated: its registration is closed (it stays listed as Expired).
      for (const t of trials.filter((x) => x.open && x.installId && customers.some((c) => c.installId === x.installId))) { t.open = false; closeRequest(t, "completed", "Activated.").catch(() => {}); }
    } catch (err) { $("reqErr").textContent = err.message; requests = []; }
  }
  const opened = new Map();
  function matchOf(b) {
    const req = parseRequest(b.request || "");
    if (b.kind === "move") return customers.find((c) => c.code.toUpperCase() === String(b.clientId || "").toUpperCase()) || null;
    return customers.find((c) => req && c.installId === req.i) || null;
  }
  function renderRequests() {
    const n = requests.filter((r) => r.body).length;
    $("reqCount").hidden = !n;
    $("reqCount").textContent = String(n);
    const open = inboxOpen();
    const soon = open && inboxCfg.exp && days(today(), inboxCfg.exp) <= 30;
    $("inboxNotice").hidden = open && !soon;
    $("inboxNotice").replaceChildren(
      !open ? "The request inbox is not open yet, so customers cannot send requests." : `The inbox access key expires on ${fmt(inboxCfg.exp)}. Make a new one so requests keep arriving.`,
      el("button", { type: "button", class: "ghost", onclick: openInbox }, !open ? "Open the inbox" : "Replace the key"));
    $("reqList").replaceChildren(...requests.map(reqCard));
    $("reqEmpty").hidden = requests.length > 0 || !open;
    $("reqEmpty").textContent = "No requests waiting. When a customer clicks Activate now in TypX Pro, it appears here.";
    renderTrials();
    if (view === "customers") render();
  }

  /* ---------- demo companies (TypX Pro registers each demo installation by itself) ---------- */
  /** On trial, or Expired: the trial ended, or the PC went live (then its Live Client ID is shown). */
  function trialState(t) {
    // Live already: the same PC is a customer now, or its Demo number went live as TXP:<same number>.
    const n = demoNum(demoIdOf(t));
    const live = customers.find((c) => (t.installId && c.installId === t.installId) || (n && c.code.toUpperCase() === `TXP:${n}`)) || null;
    if (live) return { key: "expired", label: "Expired", left: null, live };
    const left = t.body.trialEnd ? days(today(), t.body.trialEnd) : null;
    return left != null && left < 0 ? { key: "expired", label: "Expired", left } : { key: "trial", label: "On trial", left };
  }
  const TRIAL_TABS = [["active", "On trial"], ["ending", "Ending in 7 days"], ["expired", "Expired"], ["all", "All"]];
  function renderTrials() {
    const is = {
      all: () => true,
      active: (t) => trialState(t).key === "trial",
      ending: (t) => { const s = trialState(t); return s.key === "trial" && s.left != null && s.left <= 7; },
      expired: (t) => trialState(t).key === "expired",
    };
    const counts = Object.fromEntries(TRIAL_TABS.map(([k]) => [k, trials.filter(is[k]).length]));
    $("trialCount").hidden = !counts.active;
    $("trialCount").textContent = String(counts.active);
    $("trialTabs").replaceChildren(...TRIAL_TABS.map(([k, label]) =>
      el("button", { type: "button", role: "tab", "aria-selected": String(trialFilter === k), onclick: () => { trialFilter = k; renderTrials(); } }, label, el("span", { class: "n", text: String(counts[k]) }))));
    const q = $("trialSearch").value.trim().toLowerCase();
    const order = (t) => (trialState(t).key === "trial" ? "0" : "1") + (t.body.trialEnd || "");
    const shown = trials
      .filter(is[trialFilter])
      .filter((t) => !q || [t.body.company, demoIdOf(t), t.body.email, t.body.mobile].some((x) => (x || "").toLowerCase().includes(q)))
      .sort((x, y) => order(x).localeCompare(order(y)));
    $("trialRows").replaceChildren(...shown.map(trialRow));
    $("trialEmpty").hidden = shown.length > 0;
    $("trialEmpty").textContent = trials.length ? "No demo companies match." : inboxOpen() ? "No demo companies yet. Each new TypX Pro installation appears here by itself." : "Open the request inbox (Account, then Request inbox) so demo installations can register here.";
  }
  function trialRow(t) {
    const b = t.body, s = trialState(t);
    const total = Math.max(1, days(b.trialStart || today(), b.trialEnd || today()));
    const pct = s.left == null ? 0 : Math.max(0, Math.min(100, Math.round((Math.max(0, s.left) / total) * 100)));
    const leftText = s.live ? `Live as ${s.live.code}` : s.left == null ? "" : s.left >= 0 ? `${s.left} days left` : `ended ${-s.left} days ago`;
    const stop = (fn) => (e) => { e.stopPropagation(); fn(); };
    return el("tr", { class: s.key === "expired" ? "muted-row" : "", onclick: () => (s.live ? openDetail(s.live) : openDrawer("new", null, t)) },
      el("td", { class: "who" }, el("b", { text: b.company || "—" }), el("span", { class: `pill s-${s.key === "trial" ? "trial" : "ended"}`, text: s.label })),
      el("td", { class: "tid", text: demoIdOf(t) }),
      el("td", { class: "contact" },
        b.email ? el("a", { href: `mailto:${b.email}`, text: b.email, onclick: (e) => e.stopPropagation() }) : null,
        b.mobile ? el("a", { href: `tel:${b.mobile.replace(/[^+0-9]/g, "")}`, text: b.mobile, onclick: (e) => e.stopPropagation() }) : null,
        !b.email && !b.mobile ? "—" : null),
      el("td", { class: "dated", text: fmt(b.trialStart) }),
      el("td", {}, el("div", { class: "life" },
        el("div", { class: "life-top" }, el("span", { class: "d", text: `Until ${fmt(b.trialEnd)}` }), el("span", { class: "left", text: leftText })),
        el("div", { class: "track" }, bar(`s-${s.key === "trial" ? "trial" : "ended"}`, pct)))),
      el("td", { class: "row-actions" },
        s.live
          ? el("button", { type: "button", onclick: stop(() => openDetail(s.live)) }, "Open customer")
          : [el("button", { type: "button", onclick: stop(() => rejectRequest(t, true)) }, "Remove"), " ",
             el("button", { type: "button", class: "go", onclick: stop(() => openDrawer("new", null, t)) }, "Activate")]));
  }
  $("trialSearch").addEventListener("input", renderTrials);

  function reqCard(r) {
    if (!r.body) return el("article", { class: "req" }, el("div", {}, el("b", { text: `Request #${r.number}` }), el("div", { class: "req-meta", text: "This request cannot be opened (sent before the inbox was set up again, or not from TypX Pro)." })),
      el("div", { class: "req-side" }, el("span", { class: "when", text: fmtTime(r.created) }), el("div", { class: "btns" }, el("button", { type: "button", class: "danger", onclick: () => rejectRequest(r, true) }, "Remove"))));
    const b = r.body;
    const match = matchOf(b);
    const kind = KINDS[b.kind] ? b.kind : "new";
    const plus = b.kind === "upgrade" ? "+" : "";
    const wants = [b.users ? `${plus}${b.users} users` : null, b.branches ? `${plus}${b.branches} branch${b.branches > 1 ? "es" : ""}` : null, Array.isArray(b.modules) && b.modules.length ? modsText(allMods(b.modules) ? ["all"] : b.modules) : null].filter(Boolean);
    if (!wants.length && (b.kind === "new" || !b.kind)) wants.push("Choose the package when activating");
    let primary = "Activate", act = () => openDrawer("new", null, r);
    if (kind === "move") { primary = "Move licence"; act = match ? () => openDrawer("move", match, r) : () => toast(`No customer has Client ID ${b.clientId}. Check it with the customer, or Reject.`); }
    else if (match) {
      const amc = kind === "renew" && (match.a.lifetime || match.a.amcEnd);
      primary = amc ? "Renew AMC" : kind === "renew" ? "Renew" : kind === "upgrade" ? "Upgrade" : "Change";
      act = () => openDrawer(amc ? "amc" : kind === "renew" ? "renew" : "change", match, r);
    }
    const matchLine = kind === "move"
      ? (match ? el("div", { class: "req-match" }, "Customer ", el("b", { text: `${match.a.licensee} (${match.code})` }), ". The old PC stops when you move the licence.") : el("div", { class: "req-match", text: `No customer with Client ID ${b.clientId || "—"}.` }))
      : match ? el("div", { class: "req-match" }, "Existing customer ", el("b", { text: `${match.a.licensee} (${match.code})` }), `, ${match.a.lifetime ? "lifetime licence" : `licensed until ${fmt(match.a.expiresAt)}`}${match.a.amcEnd ? `, AMC until ${fmt(match.a.amcEnd)}` : ""}.`) : null;
    return el("article", { class: "req" },
      el("div", {},
        el("div", { class: "req-head" }, el("span", { class: `kind k-${kind}`, text: KINDS[kind] }), el("b", { text: b.company || "—" }), kind === "move" && b.clientId ? el("span", { class: "chip code", text: b.clientId }) : null),
        el("div", { class: "req-meta" },
          b.contact ? el("span", { text: b.contact }) : null,
          b.mobile ? el("a", { href: `tel:${b.mobile.replace(/[^+0-9]/g, "")}`, text: b.mobile }) : null,
          b.email ? el("a", { href: `mailto:${b.email}`, text: b.email }) : null),
        el("div", { class: "req-wants" }, ...wants.map((w) => el("span", { class: "chip", text: w }))),
        b.note ? el("div", { class: "req-note", text: b.note }) : null,
        r.problem ? el("div", { class: "issue fail" }, el("b", { text: "The customer's TypX Pro could not activate: " }), r.problem) : null,
        matchLine),
      el("div", { class: "req-side" },
        el("span", { class: "when", text: fmtTime(b.sentAt || r.created) }),
        el("div", { class: "btns" },
          el("button", { type: "button", class: "danger", onclick: () => rejectRequest(r) }, "Reject"),
          el("button", { type: "button", class: "primary", onclick: act }, primary))));
  }
  async function closeRequest(r, reason, comment) {
    if (comment) await gh(`/repos/${INBOX_REPO}/issues/${r.number}/comments`, { method: "POST", body: JSON.stringify({ body: comment }) });
    await gh(`/repos/${INBOX_REPO}/issues/${r.number}`, { method: "PATCH", body: JSON.stringify({ state: "closed", state_reason: reason }) });
    requests = requests.filter((x) => x.number !== r.number);
    trials = trials.filter((x) => x.number !== r.number);
    renderRequests();
  }
  async function rejectRequest(r, silent = false) {
    let why = "";
    if (!silent) {
      why = prompt("Reject this request? Optional reason shown to the customer:", "");
      if (why === null) return;
    }
    try {
      await closeRequest(r, "not_planned", silent ? null : `Rejected: ${why.trim().slice(0, 300)}`);
      toast(silent ? "Removed" : "Rejected. The customer sees it in TypX Pro.");
    } catch (err) { toast(err.message); }
  }
  $("btnReqRefresh").addEventListener("click", async () => { await loadCustomers(); render(); await loadRequests(); renderRequests(); toast("Requests refreshed"); });
  // Shortcuts: / searches the current list, N starts a new activation.
  document.addEventListener("keydown", (e) => {
    if (!secrets || e.ctrlKey || e.metaKey || e.altKey || /^(INPUT|TEXTAREA|SELECT)$/.test(document.activeElement.tagName) || !$("drawer").hidden || !$("detail").hidden) return;
    if (e.key === "/") { e.preventDefault(); (view === "trials" ? $("trialSearch") : $("search")).focus(); }
    else if (e.key === "n" || e.key === "N") { e.preventDefault(); openDrawer("new"); }
  });

  /* ---------- request inbox setup ---------- */
  function openInbox() {
    $("menu").hidden = true;
    $("inboxErr").textContent = "";
    $("inboxToken").value = "";
    $("inboxExp").value = addMonths(today(), 12);
    $("inboxState").replaceChildren(inboxOpen() ? `Open. The current inbox key expires on ${fmt(inboxCfg.exp)}. Paste a new key to replace it.` : "Not open yet. Customers cannot send requests until you set it up.");
    $("scrim").hidden = false;
    $("inbox").hidden = false;
    $("inboxToken").focus();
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
      renderRequests();
      toast("The inbox is open. Customers can send requests in about a minute.");
    } catch (err) {
      $("inboxErr").textContent = err.message;
    } finally {
      $("inboxBtn").disabled = false;
    }
  });

  /* ---------- history ---------- */
  $("btnHistory").addEventListener("click", async () => {
    $("scrim").hidden = false;
    $("history").hidden = false;
    $("histList").replaceChildren(el("li", { class: "t", text: "Loading…" }));
    try {
      const commits = (await gh(`/repos/${REPO}/commits?path=approvals&per_page=50`)) || [];
      $("histList").replaceChildren(...commits.map((c) => el("li", {},
        el("div", { class: "m", text: c.commit.message.split("\n")[0].replace(/^Issue licence keys$/, "GitHub signed the licence keys") }),
        el("div", { class: "t", text: fmtTime(c.commit.author.date) }))));
    } catch (err) {
      $("histList").replaceChildren(el("li", { class: "m", text: err.message }));
    }
  });

  /* ---------- account menu ---------- */
  $("btnMenu").addEventListener("click", () => { const m = $("menu"); m.hidden = !m.hidden; $("btnMenu").setAttribute("aria-expanded", String(!m.hidden)); });
  document.addEventListener("click", (e) => { if (!e.target.closest(".bar-actions")) $("menu").hidden = true; });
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

  if ("serviceWorker" in navigator) navigator.serviceWorker.register("sw.js").catch(() => {});
  start();
})();
