/* myBrickPass — My Account. Routes live in the URL hash:
 *   #  / #cards     dashboard (cards)       #reduced   reduced fares tab     #link   link a card
 *   #card/BP…       one card                #apply[/BP…] application          #add-value  first card's add value
 */
(function () {
  const { api, me, signIn, signOut, esc, money, fareText, when, day, cardFace, category, passText, CATEGORY, APP_STATUS } = window.BP;
  const $ = (id) => document.getElementById(id);
  const VIEWS = ["loading", "signin", "dashboard", "card", "apply", "applied"];

  let state = { user: null, cards: [], applications: [], fares: [], programs: {} };
  let activeCard = null;
  let addAmount = 2000;

  const show = (name) => { VIEWS.forEach(v => { $(`view-${v}`).hidden = v !== name; }); window.scrollTo(0, 0); };
  const setMsg = (id, text, ok = false) => { const el = $(id); el.className = `msg ${ok ? "ok" : "error"}`; el.textContent = text || ""; };

  function confirmDialog(title, body, okText = "Confirm") {
    const dlg = $("confirm-dlg");
    $("dlg-title").textContent = title; $("dlg-body").textContent = body; $("dlg-ok").textContent = okText;
    return new Promise(resolve => {
      dlg.addEventListener("close", () => resolve(dlg.returnValue === "ok"), { once: true });
      dlg.showModal();
    });
  }

  // ---------- data ----------
  async function load() {
    const r = await me(true);
    if (r.status === 401) return false;
    if (!r.ok) throw new Error(r.data.error || "Something went wrong");
    state.user = r.data.user;
    state.cards = r.data.cards || [];
    state.applications = r.data.applications || [];
    return true;
  }
  async function loadFares() {
    const r = await api("/fares");
    if (!r.ok) return;
    state.fares = r.data.fares || [];
    state.programs = Object.fromEntries((r.data.programs || []).map(p => [p.id, p]));
    const p = state.programs;
    document.querySelectorAll('[data-p="senior"]').forEach(el => { if (p.senior) el.textContent = money(p.senior.fare_cents); });
    document.querySelectorAll('[data-p="life"]').forEach(el => { if (p.life) el.textContent = `${p.life.free_rides_per_month} free rides`; });
    document.querySelectorAll('[data-p="life-fare"]').forEach(el => { if (p.life) el.textContent = money(p.life.fare_cents); });
  }

  // ---------- router ----------
  async function route() {
    const h = decodeURIComponent(location.hash.replace(/^#\/?/, ""));
    if (!state.user) {
      show("signin");
      $("signin-sub").textContent = h.startsWith("apply")
        ? "Sign in to apply for a reduced fare." : "Manage your BrickPass cards, passes and reduced fares.";
      return;
    }
    if (h.startsWith("card/")) return openCard(h.slice(5));
    if (h === "add-value") {
      if (state.cards.length === 1) { location.replace(`#card/${state.cards[0].card_number}`); return; }
      return showDashboard("cards");
    }
    if (h.startsWith("apply")) return openApply(h.split("/")[1]);
    if (h === "applied") return show("applied");
    showDashboard(["reduced", "link"].includes(h) ? h : "cards");
  }

  // ---------- dashboard ----------
  function showDashboard(tab) {
    const u = state.user;
    $("hello").textContent = `Hello, ${String(u.first_name || "").trim().split(/\s+/)[0] || "rider"}`;
    const total = state.cards.reduce((s, c) => s + (c.balance_cents || 0), 0);
    $("hello-sub").textContent = state.cards.length
      ? `${state.cards.length} card${state.cards.length > 1 ? "s" : ""} · ${money(total)} total stored value${u.email ? ` · ${u.email}` : ""}`
      : (u.email || "");
    document.querySelectorAll("[data-tab]").forEach(b => b.setAttribute("aria-selected", String(b.dataset.tab === tab)));
    document.querySelectorAll("[data-panel]").forEach(p => { p.hidden = p.dataset.panel !== tab; });
    renderCards();
    renderApplications();
    show("dashboard");
  }

  function renderCards() {
    const grid = $("card-grid");
    if (!state.cards.length) {
      grid.innerHTML = `<div class="empty" style="grid-column:1/-1"><p style="margin:0 0 14px">No cards linked yet.</p><a class="btn" href="#link">Link your BrickPass card</a></div>`;
      return;
    }
    grid.innerHTML = state.cards.map(c => {
      const cat = category(c);
      const chips = [
        `<span class="chip ${cat}">${CATEGORY[cat].label} fare</span>`,
        c.status !== "active" ? `<span class="chip bad">${esc(c.status)}</span>` : "",
        passText(c) ? `<span class="chip ok">${esc(passText(c))}</span>` : "",
        cat === "life" && c.life_free_rides_remaining != null ? `<span class="chip life">${c.life_free_rides_remaining} free rides left</span>` : "",
        pendingFor(c.card_number) ? `<span class="chip pending">Reduced fare in review</span>` : "",
      ].join("");
      return `<div class="card-tile">${cardFace(c, { href: `#card/${c.card_number}` })}
        <div class="meta">${chips}</div>
        <div class="btn-row"><a class="btn sm" href="#card/${esc(c.card_number)}">Add value</a><a class="btn ghost sm" href="#card/${esc(c.card_number)}">Details</a></div></div>`;
    }).join("");
  }

  const pendingFor = (num) => state.applications.find(a => a.card_number === num && (a.status === "pending" || a.status === "appointment"));

  function renderApplications() {
    const el = $("app-list");
    if (!state.applications.length) {
      el.innerHTML = `<div class="empty"><p style="margin:0">You haven't applied for a reduced fare yet.</p></div>`;
      return;
    }
    const stepOf = { pending: 1, appointment: 2, approved: 3 };
    el.innerHTML = state.applications.map(a => {
      const bad = ["denied", "revoked"].includes(a.status);
      const step = stepOf[a.status] || (bad ? 3 : 0);
      const prog = CATEGORY[a.program];
      const msg = {
        pending: "We've received your application and will contact you to schedule an in-person appointment.",
        appointment: "Your appointment is being scheduled. Bring your proof of eligibility.",
        approved: `Approved — this card now rides on the ${prog.label} fare.`,
        denied: "This application wasn't approved.",
        withdrawn: "You withdrew this application.",
        revoked: "This reduced fare has ended.",
        replaced: "Replaced by a newer approval on this card.",
      }[a.status] || "";
      return `<article class="app-item">
        <header><h3><span class="chip ${a.program}">${prog.ribbon}</span>&nbsp; ${esc(prog.label)} · ${esc(a.card_number)}</h3><span class="chip ${esc(a.status)}">${esc(APP_STATUS[a.status] || a.status)}</span></header>
        ${step ? `<div class="track${bad ? " bad" : ""}" aria-hidden="true"><i class="${step >= 1 ? "on" : ""}"></i><i class="${step >= 2 ? "on" : ""}"></i><i class="${step >= 3 ? "on" : ""}"></i></div>` : ""}
        <p>${esc(msg)}</p>
        ${a.admin_note ? `<p><b>Note from City Metro:</b> ${esc(a.admin_note)}</p>` : ""}
        <p style="font-size:.9rem">Submitted ${day(a.created_at)}${a.reviewed_at ? ` · Updated ${day(a.reviewed_at)}` : ""}</p>
        ${["pending", "appointment"].includes(a.status) ? `<div><button class="link-btn" data-action="withdraw" data-id="${esc(a.id)}">Withdraw application</button></div>` : ""}
      </article>`;
    }).join("");
  }

  // ---------- card detail ----------
  async function openCard(num) {
    const c = state.cards.find(x => x.card_number === num);
    if (!c) { location.replace("#"); return; }
    activeCard = c;
    const cat = category(c);
    $("cd-crumb").textContent = c.card_number;
    $("cd-face").innerHTML = cardFace(c);
    const rows = [
      ["Card number", c.card_number],
      ["Fare type", CATEGORY[cat].label + (c.fare_category_expires_at && cat !== "standard" ? ` (until ${day(c.fare_category_expires_at)})` : "")],
      ["Status", c.status],
      ["Balance", money(c.balance_cents)],
      ["Pass", passText(c) || "None"],
    ];
    if (cat === "life" && c.life_free_rides_remaining != null) rows.push(["Free rides this month", `${c.life_free_rides_remaining} of ${c.life_free_rides_per_month} left`]);
    $("cd-kv").innerHTML = rows.map(([k, v]) => `<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`).join("");
    $("cd-manage").innerHTML = (c.status === "active"
      ? `<button class="btn danger sm" data-action="deactivate">Deactivate card</button>`
      : `<button class="btn sm" data-action="reactivate">Reactivate card</button>`)
      + (cat === "standard" && !pendingFor(c.card_number) ? `<a class="btn ghost sm" href="#apply/${esc(c.card_number)}">Apply for reduced fare</a>` : "")
      + `<button class="btn ghost sm" data-action="unlink">Remove from account</button>`;
    $("av-hint").textContent = {
      senior: `Senior rides cost ${money(state.programs.senior ? state.programs.senior.fare_cents : 50)} each from stored value.`,
      student: "Student K-12 rides are free — stored value is only used if your card's student fare ends.",
      life: `LIFE rides are free for your first ${state.programs.life ? state.programs.life.free_rides_per_month : 25} each month, then ${money(state.programs.life ? state.programs.life.fare_cents : 25)} from stored value.`,
    }[cat] || "Stored value pays your fare each time you tap.";
    ["av-msg", "pass-msg", "wallet-msg"].forEach(id => setMsg(id, ""));
    renderPasses();
    show("card");
    const r = await api(`/cards/${encodeURIComponent(num)}/transactions`);
    $("cd-txns").innerHTML = r.ok && r.data.transactions.length
      ? r.data.transactions.map(t => `<tr><td>${esc(when(t.created_at))}</td><td>${esc(describeTxn(t))}</td><td class="num ${t.amount_cents > 0 ? "pos" : ""}">${t.amount_cents ? (t.amount_cents > 0 ? "+" : "") + money(t.amount_cents) : "—"}</td><td class="num">${money(t.balance_after_cents)}</td></tr>`).join("")
      : `<tr><td colspan="4">${r.ok ? "No activity yet." : "Activity isn't available right now."}</td></tr>`;
  }

  function describeTxn(t) {
    const n = t.note || "";
    if (t.type === "add_value") return n.startsWith("kiosk") ? "Added value at a kiosk" : "Added value online";
    if (t.type === "pass_purchase") return `${n === "week" ? "Weekly" : "Day"} pass purchased`;
    if (t.type === "penalty") return "Penalty fare";
    if (t.type === "admin_adjust") return "Balance adjusted by City Metro";
    if (t.type === "bulk_credit") return "Credit from City Metro";
    if (t.type === "tap") {
      const where = t.validator_id ? ` · ${t.validator_id}` : "";
      if (n.startsWith("pass")) return `Ride — pass${where}`;
      if (n.startsWith("transfer")) return `Ride — free transfer${where}`;
      if (n.startsWith("student_free")) return `Ride — Student K-12 (free)${where}`;
      if (n.startsWith("life_free")) return `Ride — LIFE free ride${where}`;
      if (n.startsWith("senior_fare")) return `Ride — Senior fare${where}`;
      if (n.startsWith("life_fare")) return `Ride — LIFE fare${where}`;
      if (n.startsWith("free_day") || n.startsWith("validator_free")) return `Ride — no charge${where}`;
      return `Ride${where}`;
    }
    return t.type;
  }

  function renderPasses() {
    const passes = state.fares.filter(f => f.fare_type === "day" || f.fare_type === "week");
    const list = passes.length ? passes : [{ fare_type: "day", label: "Day Pass", price_cents_today: 500 }, { fare_type: "week", label: "Weekly Pass", price_cents_today: 1800 }];
    $("pass-options").innerHTML = list.map(f => `<button type="button" class="choice" data-action="buy-pass" data-type="${esc(f.fare_type)}" style="border:0;background:none;padding:0;text-align:left;font:inherit;color:inherit">
      <span class="box"><b>${esc(f.label)}</b><span>${fareText(f.price_cents_today ?? f.price_cents)} · ${f.fare_type === "week" ? "7 days" : "1 day"} of unlimited rides</span></span></button>`).join("");
  }

  // ---------- application ----------
  function openApply(cardNum) {
    const eligible = state.cards.filter(c => c.status === "active");
    $("apply-nocard").hidden = eligible.length > 0;
    $("apply-form").hidden = eligible.length === 0;
    $("ap-card").innerHTML = eligible.map(c => {
      const cat = category(c), busy = pendingFor(c.card_number);
      return `<option value="${esc(c.card_number)}"${busy ? " disabled" : ""}${c.card_number === cardNum ? " selected" : ""}>${esc(c.card_number)} — ${CATEGORY[cat].label} fare${busy ? " (application in review)" : ""}</option>`;
    }).join("");
    const u = state.user;
    if (!$("ap-name").value) $("ap-name").value = [u.first_name, u.last_name].filter(Boolean).join(" ");
    if (!$("ap-email").value) $("ap-email").value = u.email || "";
    setMsg("ap-msg", "");
    updateProgram();
    show("apply");
  }

  const PROOF = {
    senior: "At your appointment, bring a government-issued photo ID showing you're 65 or older.",
    student: "At your appointment, bring a current student ID or report card for the student.",
    life: "At your appointment, bring proof of household income or enrollment in a public assistance program.",
  };
  function updateProgram() {
    const p = (document.querySelector('input[name="program"]:checked') || {}).value;
    $("school-wrap").hidden = p !== "student";
    $("ap-school").required = p === "student";
    $("proof-note").textContent = p ? PROOF[p] : "";
  }

  async function submitApplication(e) {
    e.preventDefault();
    const program = (document.querySelector('input[name="program"]:checked') || {}).value;
    const body = {
      program, card_number: $("ap-card").value,
      full_name: $("ap-name").value, school_name: $("ap-school").value,
      address_line1: $("ap-addr1").value, address_line2: $("ap-addr2").value,
      city: $("ap-city").value, state: $("ap-state").value, postal_code: $("ap-zip").value,
      email: $("ap-email").value, phone: $("ap-phone").value, attest: $("ap-attest").checked,
    };
    if (!program) return setMsg("ap-msg", "Choose a program.");
    if (!body.card_number) return setMsg("ap-msg", "Choose a card.");
    $("ap-submit").disabled = true;
    const r = await api("/applications", { method: "POST", body: JSON.stringify(body) });
    $("ap-submit").disabled = false;
    if (!r.ok) return setMsg("ap-msg", r.data.error || "We couldn't submit your application.");
    $("apply-form").reset();
    $("applied-sub").textContent = `Your ${CATEGORY[program].label} application for card ${body.card_number} is in. We'll contact you at ${body.email} or ${body.phone} to schedule your appointment.`;
    $("applied-proof").textContent = PROOF[program].replace("At your appointment, b", "B");
    await load();
    location.hash = "applied";
  }

  // ---------- actions ----------
  async function refreshCard() { await load(); if (activeCard) openCard(activeCard.card_number); }

  async function act(action, el) {
    const num = activeCard && activeCard.card_number;
    switch (action) {
      case "sso": return signIn("/account" + location.hash);
      case "signout": return signOut();
      case "apply": location.hash = "apply"; return;
      case "goto-link": location.hash = "link"; return;
      case "deactivate":
        if (!(await confirmDialog("Deactivate this card?", `${num} won't work at validators until you reactivate it. Your balance is kept safe.`, "Deactivate"))) return;
        await api(`/cards/${num}/deactivate`, { method: "POST" }); return refreshCard();
      case "reactivate":
        await api(`/cards/${num}/reactivate`, { method: "POST" }); return refreshCard();
      case "unlink": {
        if (!(await confirmDialog("Remove this card?", `${num} will be removed from your account. Its balance stays on the card, and you can link it again later.`, "Remove"))) return;
        await api(`/cards/${num}`, { method: "DELETE" }); await load(); location.hash = ""; return;
      }
      case "buy-pass": {
        const type = el.dataset.type, f = state.fares.find(x => x.fare_type === type);
        const label = type === "week" ? "Weekly Pass" : "Day Pass";
        if (!(await confirmDialog(`Buy a ${label}?`, `${label}${f ? ` for ${fareText(f.price_cents_today ?? f.price_cents)}` : ""} on card ${num}. It starts now.`, "Buy pass"))) return;
        const r = await api("/cards/buy-pass", { method: "POST", body: JSON.stringify({ card_number: num, fare_type: type }) });
        if (!r.ok) return setMsg("pass-msg", r.data.error || "Couldn't buy the pass.");
        await refreshCard(); return setMsg("pass-msg", `${label} active until ${when(r.data.pass_expires_at)}.`, true);
      }
      case "wallet-apple":
      case "wallet-google": {
        setMsg("wallet-msg", "");
        const r = await api(`/wallet/card/${num}`);
        if (!r.ok) return setMsg("wallet-msg", r.data.error || "Wallet passes aren't available right now.");
        if (action === "wallet-google") { window.open(r.data.google_save_url, "_blank", "noopener"); return; }
        const bytes = Uint8Array.from(atob(r.data.apple_pass_base64), c => c.charCodeAt(0));
        const a = document.createElement("a");
        a.href = URL.createObjectURL(new Blob([bytes], { type: "application/vnd.apple.pkpass" }));
        a.download = `${num}.pkpass`; a.click();
        return;
      }
      case "withdraw": {
        if (!(await confirmDialog("Withdraw this application?", "You can apply again later.", "Withdraw"))) return;
        const r = await api(`/applications/${encodeURIComponent(el.dataset.id)}/withdraw`, { method: "POST" });
        if (r.ok) { await load(); renderApplications(); renderCards(); }
        return;
      }
    }
  }

  function setAmount(cents) {
    addAmount = cents;
    $("av-btn").textContent = cents > 0 ? `Add ${money(cents)}` : "Add value";
  }

  // ---------- wiring ----------
  document.addEventListener("click", (e) => {
    const b = e.target.closest("[data-action]");
    if (b) { e.preventDefault(); act(b.dataset.action, b); return; }
    const tab = e.target.closest("[data-tab]");
    if (tab) location.hash = tab.dataset.tab === "cards" ? "" : tab.dataset.tab;
    const amt = e.target.closest("[data-amt]");
    if (amt) {
      document.querySelectorAll("[data-amt]").forEach(x => x.setAttribute("aria-pressed", String(x === amt)));
      $("av-amount").value = ""; setAmount(+amt.dataset.amt);
    }
  });
  $("av-amount").addEventListener("input", (e) => {
    document.querySelectorAll("[data-amt]").forEach(x => x.setAttribute("aria-pressed", "false"));
    setAmount(Math.round(parseFloat(e.target.value || "0") * 100));
  });
  $("add-value-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!(addAmount > 0) || addAmount > 20000) return setMsg("av-msg", "Enter an amount between $0.01 and $200.00.");
    if (!(await confirmDialog("Review your order", `Add ${money(addAmount)} to card ${activeCard.card_number}.`, `Add ${money(addAmount)}`))) return;
    $("av-btn").disabled = true;
    const r = await api("/cards/add-value", { method: "POST", body: JSON.stringify({ card_number: activeCard.card_number, amount_cents: addAmount }) });
    $("av-btn").disabled = false;
    if (!r.ok) return setMsg("av-msg", r.data.error || "Couldn't add value.");
    await refreshCard();
    setMsg("av-msg", `Done — your new balance is ${money(r.data.balance_cents)}.`, true);
  });
  $("link-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const card_number = $("link-number").value.trim().toUpperCase(), pin = $("link-pin").value.trim();
    if (!/^BP\d{10}$/.test(card_number)) return setMsg("link-msg", "Card numbers start with BP followed by 10 digits.");
    if (pin && !/^\d{4,6}$/.test(pin)) return setMsg("link-msg", "PINs are 4 to 6 digits.");
    const r = await api("/cards/link", { method: "POST", body: JSON.stringify({ card_number, pin: pin || undefined }) });
    if (!r.ok) return setMsg("link-msg", r.data.error || "Couldn't link that card.");
    $("link-form").reset(); setMsg("link-msg", "Card linked.", true);
    await load(); location.hash = `card/${card_number}`;
  });
  $("card-login-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const r = await api("/auth/card-login", { method: "POST", body: JSON.stringify({ card_number: $("cl-number").value.trim().toUpperCase(), pin: $("cl-pin").value.trim() }) });
    if (!r.ok) return setMsg("cl-msg", r.data.error || "Couldn't sign in.");
    localStorage.setItem("cm_token", r.data.token);
    if (await load()) route();
  });
  document.querySelectorAll('input[name="program"]').forEach(r => r.addEventListener("change", updateProgram));
  $("apply-form").addEventListener("submit", submitApplication);
  window.addEventListener("hashchange", route);

  // ---------- boot ----------
  (async function init() {
    loadFares();
    try {
      if (!(await load())) { state.user = null; }
    } catch (e) {
      $("view-loading").innerHTML = `<div class="msg error" style="display:inline-block">${esc(e.message)}</div>`;
      return;
    }
    await route();
  })();
})();
