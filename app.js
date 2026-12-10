/* TypX Pro Licence Portal. A static page: it talks only to the GitHub API, with an access key that is kept
 * encrypted in vault.json next to this page (AES-GCM, key derived from the portal password with PBKDF2), so any
 * browser only needs the password. Customer approvals
 * live in the private repository; GitHub Actions there signs each change and publishes the key. */
"use strict";
(() => {
  const REPO = "typxprouae/typx-activation";
  const API = "https://api.github.com";
  const PORTAL_REPO = "typxprouae/typx-portal";
  const ITER = 600000;
  const IDLE_MS = 20 * 60 * 1000;
  const MODULES = [["queue", "Queue and tokens"], ["wallets", "Customer wallets"], ["commission", "Commission"], ["attendance", "Attendance"], ["leave", "Leave"]];
  const $ = (id) => document.getElementById(id);
  const enc = new TextEncoder();
  const dec = new TextDecoder();

  let token = null;
  let customers = [];
  let filter = "all";
  let editing = null;
  let idleTimer = 0;
  let vault = null; // { salt, iv, ct, iter } from vault.json

  /* ---------- small helpers ---------- */
  const el = (tag, props = {}, ...kids) => {
    const n = document.createElement(tag);
    for (const [k, v] of Object.entries(props)) {
      if (k === "class") n.className = v;
      else if (k === "text") n.textContent = v;
      else if (k.startsWith("on")) n.addEventListener(k.slice(2), v);
      else n.setAttribute(k, v);
    }
    for (const k of kids) if (k != null) n.append(k);
    return n;
  };
  const b64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)));
  const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
  const utf8ToB64 = (s) => b64(enc.encode(s));
  const b64ToUtf8 = (s) => dec.decode(unb64(s.replace(/\s/g, "")));
  const b64url = (s) => { s = s.replace(/-/g, "+").replace(/_/g, "/"); while (s.length % 4) s += "="; return s; };
  const today = () => new Date(Date.now() + 4 * 3600e3).toISOString().slice(0, 10); // UAE date
  const addMonths = (iso, m) => { const d = new Date(iso + "T00:00:00Z"); d.setUTCMonth(d.getUTCMonth() + m); return d.toISOString().slice(0, 10); };
  const days = (a, b) => Math.round((Date.parse(b + "T00:00:00Z") - Date.parse(a + "T00:00:00Z")) / 864e5);
  const fmt = (iso) => (iso ? new Date(iso + "T00:00:00Z").toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" }) : "—");
  const toast = (msg) => { const t = $("toast"); t.textContent = msg; t.classList.add("on"); clearTimeout(toast.h); toast.h = setTimeout(() => t.classList.remove("on"), 2600); };
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  async function sha256hex(s) { return [...new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(s)))].map((x) => x.toString(16).padStart(2, "0")).join(""); }
  const keyIdOf = async (installId) => (await sha256hex(`typx-activation:${installId}`)).slice(0, 40);
  function parseRequest(code) {
    try {
      const r = JSON.parse(dec.decode(unb64(b64url(code.trim()))));
      return r && r.c && r.i ? r : null;
    } catch { return null; }
  }

  /* ---------- the access key, locked with the portal password ---------- */
  async function deriveKey(pw, salt, iter = ITER) {
    const base = await crypto.subtle.importKey("raw", enc.encode(pw), "PBKDF2", false, ["deriveKey"]);
    return crypto.subtle.deriveKey({ name: "PBKDF2", salt, iterations: iter, hash: "SHA-256" }, base, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
  }
  /** Locks the access key with the password and saves it as vault.json in the portal repository. */
  async function lockToken(tok, pw) {
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, await deriveKey(pw, salt), enc.encode(tok));
    const blob = { v: 1, iter: ITER, salt: b64(salt), iv: b64(iv), ct: b64(ct) };
    const cur = await gh(`/repos/${PORTAL_REPO}/contents/vault.json`, {}, tok);
    const r = await gh(`/repos/${PORTAL_REPO}/contents/vault.json`, { method: "PUT", body: JSON.stringify({ message: "Portal access key (encrypted)", content: utf8ToB64(JSON.stringify(blob) + "\n"), ...(cur ? { sha: cur.sha } : {}) }) }, tok);
    if (!r) throw new Error("The access key cannot write to typx-portal. Add typx-portal to its repositories (Contents: Read and write).");
    vault = blob;
  }
  async function unlockToken(pw) {
    if (!vault) return null;
    try {
      const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: unb64(vault.iv) }, await deriveKey(pw, unb64(vault.salt), vault.iter || ITER), unb64(vault.ct));
      return dec.decode(pt);
    } catch { return null; }
  }
  async function loadVault() {
    try {
      const r = await fetch(`vault.json?t=${Date.now()}`, { cache: "no-store" });
      vault = r.ok ? await r.json() : null;
    } catch { vault = null; }
  }

  /* ---------- GitHub ---------- */
  async function gh(path, opts = {}, tok = token) {
    const res = await fetch(API + path, {
      ...opts,
      cache: "no-store",
      headers: { Accept: "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28", Authorization: `Bearer ${tok}`, ...(opts.body ? { "Content-Type": "application/json" } : {}) },
    });
    if (res.status === 404) return null;
    if (res.status === 401) throw new Error("GitHub refused the access key (it may have expired). Use Account → Forget this device and set it up again.");
    if (res.status === 403) throw new Error("The access key has no permission for this. It needs Contents: Read and write on typx-activation.");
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
    if (!a.issued || (a.revision ?? 1) !== (a.issuedRevision ?? 1)) return { key: "pending", label: "Signing…" };
    const left = days(today(), a.expiresAt);
    if (left < 0) return -left <= (a.graceDays ?? 7) ? { key: "grace", label: "In grace", left } : { key: "expired", label: "Expired", left };
    if (left <= 30) return { key: "expiring", label: "Expiring soon", left };
    return { key: "active", label: "Active", left };
  }

  /* ---------- views ---------- */
  function show(view) {
    for (const v of ["viewSetup", "viewLogin", "viewMain"]) $(v).hidden = v !== view;
    $("barActions").hidden = view !== "viewMain";
  }
  async function start() {
    await loadVault();
    if (!vault) { show("viewSetup"); $("setupToken").focus(); return; }
    show("viewLogin");
    $("loginPw").value = "";
    $("loginPw").focus();
  }
  function lock(msg) {
    token = null;
    customers = [];
    $("rows").replaceChildren();
    closeDrawers();
    start();
    if (msg) $("loginErr").textContent = msg;
  }
  function bumpIdle() {
    clearTimeout(idleTimer);
    if (token) idleTimer = setTimeout(() => lock("Locked after 20 minutes without activity."), IDLE_MS);
  }
  ["click", "keydown"].forEach((e) => document.addEventListener(e, bumpIdle, { passive: true }));

  $("formSetup").addEventListener("submit", async (e) => {
    e.preventDefault();
    const tok = $("setupToken").value.trim(), pw = $("setupPw").value, pw2 = $("setupPw2").value;
    $("setupErr").textContent = "";
    if (pw.length < 12) return ($("setupErr").textContent = "Choose a password of at least 12 characters.");
    if (pw !== pw2) return ($("setupErr").textContent = "The two passwords are not the same.");
    $("setupBtn").disabled = true;
    try {
      const repo = await gh(`/repos/${REPO}`, {}, tok);
      if (!repo) throw new Error("This access key cannot see typx-activation. Check that you chose that repository.");
      if (!(await gh(`/repos/${PORTAL_REPO}`, {}, tok))) throw new Error("This access key cannot see typx-portal. Add it under Repository access.");
      await lockToken(tok, pw);
      $("setupToken").value = $("setupPw").value = $("setupPw2").value = "";
      token = tok;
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
    const tok = await unlockToken($("loginPw").value);
    $("loginBtn").disabled = false;
    if (!tok) {
      failures++;
      $("loginErr").textContent = failures >= 5 ? "Wrong password. Wait a moment before trying again." : "Wrong password.";
      if (failures >= 5) { $("loginBtn").disabled = true; setTimeout(() => ($("loginBtn").disabled = false), 30000); failures = 0; }
      return;
    }
    failures = 0;
    token = tok;
    $("loginPw").value = "";
    enter();
  });

  async function enter() {
    show("viewMain");
    bumpIdle();
    await load();
  }

  async function load() {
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
          return { path: f.path, sha: r.sha, a, code: a.companyCode || req?.c || "—", installId: a.installId || req?.i || "" };
        } catch { return null; }
      }))).filter(Boolean);
      render();
    } catch (err) {
      $("empty").hidden = true;
      $("mainErr").textContent = err.message;
    }
  }

  const TABS = [["all", "All"], ["active", "Active"], ["expiring", "Expiring soon"], ["grace", "In grace"], ["expired", "Expired"], ["pending", "Signing"]];
  function render() {
    const counts = { all: customers.length };
    for (const c of customers) { const k = statusOf(c.a).key; counts[k] = (counts[k] || 0) + 1; }
    $("tabs").replaceChildren(...TABS.filter(([k]) => k === "all" || counts[k]).map(([k, label]) =>
      el("button", { type: "button", role: "tab", "aria-selected": String(filter === k), onclick: () => { filter = k; render(); } }, label, el("span", { class: "n", text: String(counts[k] || 0) }))));
    const q = $("search").value.trim().toLowerCase();
    const shown = customers
      .filter((c) => filter === "all" || statusOf(c.a).key === filter)
      .filter((c) => !q || (c.a.licensee || "").toLowerCase().includes(q) || c.code.toLowerCase().includes(q))
      .sort((x, y) => (x.a.expiresAt || "").localeCompare(y.a.expiresAt || ""));
    $("rows").replaceChildren(...shown.map(row));
    $("empty").hidden = shown.length > 0;
    $("empty").textContent = customers.length ? "No customers match." : "No customers yet. Click New activation when a customer sends their activation request code.";
  }

  function bar(key, pct) {
    const f = el("div", { class: `fill s-${key}` });
    f.style.width = `${pct}%`; // set through the style object: allowed by the page's security policy
    return f;
  }
  function row(c) {
    const a = c.a, st = statusOf(a);
    const start = a.validFrom || a.issued || today();
    const total = Math.max(1, days(start, a.expiresAt));
    const pct = st.key === "pending" ? 0 : Math.max(0, Math.min(100, Math.round(((st.left ?? 0) / total) * 100)));
    const leftText = st.key === "pending" ? "waiting for GitHub" : st.left >= 0 ? `${st.left} days left` : `${-st.left} days ago`;
    const mods = !a.modules || a.modules.includes("all") ? "All modules" : a.modules.map((m) => (MODULES.find(([k]) => k === m) || [m, m])[1]).join(", ") || "Core only";
    return el("tr", {},
      el("td", { class: "who" }, el("b", { text: a.licensee || "—" }), el("span", { text: `${c.code} · ${a.edition === "premium" ? "Premium" : "Standard"}` })),
      el("td", {}, el("span", { class: `pill s-${st.key}`, text: st.label })),
      el("td", {}, el("div", { class: "life" },
        el("div", { class: "life-top" }, el("span", { class: "d", text: `Until ${fmt(a.expiresAt)}` }), el("span", { class: "left", text: leftText })),
        el("div", { class: "track" }, bar(st.key, pct)))),
      el("td", { class: "num", text: a.maxUsers ? String(a.maxUsers) : "Unlimited" }),
      el("td", { class: "num", text: a.maxBranches ? String(a.maxBranches) : "Unlimited" }),
      el("td", { class: "mods-cell", text: mods }),
      el("td", { class: "row-actions" },
        el("button", { type: "button", onclick: () => openDrawer(c, "renew") }, "Renew"),
        " ",
        el("button", { type: "button", onclick: () => openDrawer(c, "change") }, "Change")));
  }
  $("search").addEventListener("input", render);

  /* ---------- activate / change drawer ---------- */
  $("mList").replaceChildren(...MODULES.map(([k, label]) => el("label", { class: "check" }, el("input", { type: "checkbox", value: k }), label)));
  const modBoxes = () => [...$("mList").querySelectorAll("input")];
  $("mAll").addEventListener("change", () => { for (const b of modBoxes()) { b.disabled = $("mAll").checked; if ($("mAll").checked) b.checked = true; } });
  $("quick").addEventListener("click", (e) => {
    const m = Number(e.target.dataset?.add);
    if (!m) return;
    const from = editing && editing.a.expiresAt > today() ? editing.a.expiresAt : today();
    $("fExp").value = addMonths(from, m);
  });
  $("fReq").addEventListener("input", () => {
    const r = parseRequest($("fReq").value);
    $("reqInfo").textContent = $("fReq").value.trim() ? (r ? `Company code ${r.c}, requested ${fmt(r.t)}` : "This is not a valid request code.") : "";
  });

  function openDrawer(c, mode) {
    editing = c;
    $("formErr").textContent = "";
    $("issueBox").hidden = true;
    $("saveBtn").disabled = false;
    $("drawerTitle").textContent = !c ? "New activation" : mode === "renew" ? `Renew ${c.a.licensee}` : `Change ${c.a.licensee}`;
    $("saveBtn").textContent = !c ? "Activate" : mode === "renew" ? "Renew" : "Save changes";
    $("reqWrap").hidden = !!c;
    $("reqFixed").hidden = !c;
    const a = c ? c.a : { edition: "standard", graceDays: 7, maxUsers: 5, maxBranches: 1, modules: ["all"], expiresAt: addMonths(today(), 12) };
    if (c) $("reqFixed").replaceChildren("Company code ", el("b", { text: c.code }), ". A new key is issued for the same installation, so the customer does not need to send a new code.");
    $("fReq").value = ""; $("reqInfo").textContent = "";
    $("fName").value = a.licensee || "";
    $("fEdition").value = a.edition || "standard";
    $("fGrace").value = a.graceDays ?? 7;
    $("fExp").value = mode === "renew" ? addMonths(a.expiresAt > today() ? a.expiresAt : today(), 12) : a.expiresAt;
    $("fUsers").value = a.maxUsers ?? 0;
    $("fBranches").value = a.maxBranches ?? 0;
    const all = !a.modules || a.modules.includes("all");
    $("mAll").checked = all;
    for (const b of modBoxes()) { b.checked = all || a.modules.includes(b.value); b.disabled = all; }
    $("fPhone").value = a.phone || "";
    $("fNote").value = a.note || "";
    $("scrim").hidden = false;
    $("drawer").hidden = false;
    (c ? $("fExp") : $("fReq")).focus();
  }
  function closeDrawers() { $("drawer").hidden = $("history").hidden = $("scrim").hidden = true; editing = null; }
  $("btnNew").addEventListener("click", () => openDrawer(null));
  for (const id of ["drawerClose", "drawerCancel", "histClose", "scrim"]) $(id).addEventListener("click", closeDrawers);
  document.addEventListener("keydown", (e) => { if (e.key === "Escape") { closeDrawers(); $("menu").hidden = true; } });

  const slug = (s) => s.toLowerCase().normalize("NFKD").replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "").slice(0, 40) || "customer";

  $("formLic").addEventListener("submit", async (e) => {
    e.preventDefault();
    $("formErr").textContent = "";
    const name = $("fName").value.trim();
    const exp = $("fExp").value;
    if (name.length < 2) return ($("formErr").textContent = "Type the customer's company name.");
    if (!/^\d{4}-\d{2}-\d{2}$/.test(exp) || exp <= today()) return ($("formErr").textContent = "Choose a date after today.");
    const modules = $("mAll").checked ? ["all"] : modBoxes().filter((b) => b.checked).map((b) => b.value);
    const fields = {
      licensee: name, edition: $("fEdition").value, expiresAt: exp, modules,
      maxUsers: Math.max(0, parseInt($("fUsers").value, 10) || 0), maxBranches: Math.max(0, parseInt($("fBranches").value, 10) || 0),
      graceDays: Math.max(0, Math.min(60, parseInt($("fGrace").value, 10) || 0)),
      phone: $("fPhone").value.trim() || undefined, note: $("fNote").value.trim() || undefined,
    };
    let path, sha, approval, message, installId;
    if (!editing) {
      const req = parseRequest($("fReq").value);
      if (!req) return ($("formErr").textContent = "Paste the customer's activation request code.");
      const same = customers.find((c) => c.installId === req.i);
      if (same) return ($("formErr").textContent = `This installation is already a customer (${same.a.licensee}). Use Renew or Change on its row.`);
      installId = req.i;
      path = `approvals/${slug(name)}-${req.c.toLowerCase()}.json`;
      if (customers.some((c) => c.path === path)) path = path.replace(/\.json$/, `-${Date.now().toString(36)}.json`);
      approval = { request: $("fReq").value.trim(), ...fields, revision: 1, createdAt: today() };
      message = `Activate ${name} (${req.c}) until ${exp}`;
    } else {
      const fresh = await readFile(editing.path).catch(() => null);
      const cur = fresh ? JSON.parse(fresh.text) : editing.a;
      path = editing.path; sha = fresh ? fresh.sha : editing.sha; installId = editing.installId;
      approval = { ...cur, ...fields, revision: (cur.revision ?? 1) + 1, changedAt: today() };
      const diffs = [];
      if (cur.expiresAt !== exp) diffs.push(`until ${exp}`);
      if ((cur.maxUsers ?? 0) !== fields.maxUsers) diffs.push(`users ${cur.maxUsers || "∞"} → ${fields.maxUsers || "∞"}`);
      if ((cur.maxBranches ?? 0) !== fields.maxBranches) diffs.push(`branches ${cur.maxBranches || "∞"} → ${fields.maxBranches || "∞"}`);
      if (JSON.stringify(cur.modules) !== JSON.stringify(modules)) diffs.push("modules changed");
      if (cur.edition !== fields.edition) diffs.push(`edition ${fields.edition}`);
      message = `Update ${name}: ${diffs.join(", ") || "details"}`;
    }
    for (const k of Object.keys(approval)) if (approval[k] === undefined) delete approval[k];
    $("saveBtn").disabled = true;
    try {
      await writeFile(path, JSON.stringify(approval, null, 2) + "\n", message, sha);
      toast(editing ? "Saved. GitHub is issuing the new key." : "Saved. GitHub is signing the licence.");
      await waitForKey(path, approval.revision, installId);
      await load();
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
    for (let i = 0; i < 40; i++) {
      await sleep(i < 2 ? 15000 : 6000);
      if (!token) return;
      const f = await readFile(path).catch(() => null);
      const a = f ? JSON.parse(f.text) : null;
      if (a && a.issued && a.issuedRevision === revision) {
        const k = await readFile(`site/keys/${await keyIdOf(installId)}.txt`).catch(() => null);
        const key = k ? k.text.trim() : "";
        box.className = "issue done";
        box.replaceChildren(
          el("b", { text: "Done. " }),
          `${a.licensee} is licensed until ${fmt(a.expiresAt)}. Their TypX Pro picks it up by itself within the day, or at once with Check online activation on its Licence page.`,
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

  /* ---------- history ---------- */
  $("btnHistory").addEventListener("click", async () => {
    $("scrim").hidden = false;
    $("history").hidden = false;
    $("histList").replaceChildren(el("li", { class: "t", text: "Loading…" }));
    try {
      const commits = (await gh(`/repos/${REPO}/commits?path=approvals&per_page=50`)) || [];
      $("histList").replaceChildren(...commits.map((c) => el("li", {},
        el("div", { class: "m", text: c.commit.message.split("\n")[0].replace(/^Issue licence keys$/, "GitHub signed the licence keys") }),
        el("div", { class: "t", text: new Date(c.commit.author.date).toLocaleString("en-GB", { dateStyle: "medium", timeStyle: "short" }) }))));
    } catch (err) {
      $("histList").replaceChildren(el("li", { class: "m", text: err.message }));
    }
  });

  /* ---------- account menu ---------- */
  $("btnMenu").addEventListener("click", () => { const m = $("menu"); m.hidden = !m.hidden; $("btnMenu").setAttribute("aria-expanded", String(!m.hidden)); });
  document.addEventListener("click", (e) => { if (!e.target.closest(".bar-actions")) $("menu").hidden = true; });
  $("btnLock").addEventListener("click", () => lock());
  $("btnForget").addEventListener("click", async () => {
    if (!confirm("Remove the stored access key from the portal? Nobody can sign in until it is set up again. Also delete the key on GitHub (Settings → Developer settings → Personal access tokens).")) return;
    try {
      const cur = await gh(`/repos/${PORTAL_REPO}/contents/vault.json`);
      if (cur) await gh(`/repos/${PORTAL_REPO}/contents/vault.json`, { method: "DELETE", body: JSON.stringify({ message: "Remove portal access key", sha: cur.sha }) });
      vault = null;
      toast("Portal access removed");
      lock();
    } catch (err) { toast(err.message); }
  });
  $("btnChangePw").addEventListener("click", async () => {
    $("menu").hidden = true;
    const pw = prompt("New portal password (at least 12 characters):");
    if (!pw) return;
    if (pw.length < 12) return toast("The password needs at least 12 characters.");
    if (prompt("Repeat the new password:") !== pw) return toast("The passwords are not the same.");
    try {
      await lockToken(token, pw);
      toast("Portal password changed. It works in every browser in about a minute.");
    } catch (err) { toast(err.message); }
  });

  if ("serviceWorker" in navigator) navigator.serviceWorker.register("sw.js").catch(() => {});
  start();
})();
