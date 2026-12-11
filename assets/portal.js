/* myBrickPass shared script: config, header + footer (same pattern as citymetro.xyz/site.js), API + display helpers. */
(function () {
  const API_BASE = "https://api.mybrickpass.citymetro.xyz";

  const NAV = [
    { label: "Home", href: "/" },
    { label: "Fares", href: "/#fares" },
    { label: "Reduced Fares", href: "/reduced-fare" },
    { label: "Buy Tickets", href: "/tickets" },
    { label: "Help", href: "https://support.citymetro.xyz" },
  ];
  const SOCIAL = [
    { label: "Pixelfed", href: "https://pixelfed.social/citymetro", icon: '<rect x="3" y="6" width="18" height="14" rx="3"/><circle cx="12" cy="13" r="3.5"/><path d="M8 6l1.5-2h5L16 6"/>' },
    { label: "Mastodon", href: "https://mastodon.social/@citymetro", rel: " me", icon: '<path d="M5 4h14a2 2 0 0 1 2 2v7a5 5 0 0 1-5 5h-3l-5 3v-3a5 5 0 0 1-3-4.6V6a2 2 0 0 1 2-2z"/><path d="M8 14V9.5a1.5 1.5 0 0 1 3 0V14M11 11a1.5 1.5 0 0 1 3 0V14"/>' },
    { label: "X", href: "https://x.com/CityMetroAlert", icon: '<path d="M4 4l16 16M20 4L4 20" stroke-width="2.4"/>' },
    { label: "YouTube", href: "https://youtube.com/@CityMetroTransit", icon: '<rect x="2.5" y="5.5" width="19" height="13" rx="4"/><path d="M10 9.5v5l4.5-2.5z" fill="currentColor" stroke="none"/>' },
  ];

  const CATEGORY = {
    standard: { label: "Standard", ribbon: "ADULT" },
    senior: { label: "Senior", ribbon: "SENIOR" },
    student: { label: "Student K-12", ribbon: "STUDENT K-12" },
    life: { label: "LIFE", ribbon: "LIFE" },
  };
  const APP_STATUS = {
    pending: "Received", appointment: "Appointment", approved: "Approved", denied: "Not approved",
    withdrawn: "Withdrawn", revoked: "Ended", replaced: "Replaced",
  };

  const esc = (v) => String(v ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const money = (c) => (c < 0 ? "−" : "") + "$" + (Math.abs(c || 0) / 100).toFixed(2);
  const fareText = (c) => (c === 0 ? "Free" : money(c));
  const when = (ts) => new Date(ts * 1000).toLocaleString(undefined, { month: "short", day: "numeric", year: "numeric", hour: "numeric", minute: "2-digit" });
  const day = (ts) => new Date(ts * 1000).toLocaleDateString(undefined, { month: "short", day: "numeric", year: "numeric" });

  /** Card+PIN sessions are a "cs_" bearer token; old Google tokens from the previous portal are discarded. */
  function token() {
    const t = localStorage.getItem("cm_token");
    if (t && !t.startsWith("cs_")) { localStorage.removeItem("cm_token"); return null; }
    return t;
  }

  async function api(path, options = {}) {
    const t = token();
    let res;
    try {
      res = await fetch(API_BASE + path, {
        ...options,
        credentials: "include",
        headers: { "content-type": "application/json", ...(options.headers || {}), ...(t ? { authorization: `Bearer ${t}` } : {}) },
      });
    } catch (e) {
      return { ok: false, status: 0, data: { error: "We couldn't reach myBrickPass. Check your connection and try again." } };
    }
    const data = await res.json().catch(() => ({}));
    return { ok: res.ok, status: res.status, data };
  }

  let mePromise = null;
  const me = (fresh = false) => { if (!mePromise || fresh) mePromise = api("/me"); return mePromise; };

  function signIn(returnTo) {
    location.href = `${API_BASE}/auth/login?return_to=${encodeURIComponent(returnTo || "/account")}`;
  }
  function signOut() {
    localStorage.removeItem("cm_token");
    location.href = `${API_BASE}/auth/logout`;
  }

  function category(card) { return (card && (card.fare_category_effective || card.fare_category)) || "standard"; }

  function passText(c) {
    const active = c.pass_type && c.pass_expires_at * 1000 > Date.now();
    return active ? `${c.pass_type === "week" ? "Weekly" : "Day"} pass until ${day(c.pass_expires_at)}` : "";
  }

  /** The visual BrickPass card. Reduced-fare cards get their own color and a ribbon. */
  function cardFace(c, { href } = {}) {
    const cat = category(c);
    const tag = href ? "a" : "div";
    const off = c.status && c.status !== "active";
    return `<${tag} class="bp-card ${cat}${off ? " off" : ""}"${href ? ` href="${esc(href)}"` : ""} aria-label="BrickPass card ${esc(c.card_number)}, ${esc(CATEGORY[cat].label)} fare, balance ${money(c.balance_cents)}">
      <div class="bp-top"><span class="bp-brand"><img src="/logo.png" alt="">BrickPass</span><span class="bp-ribbon">${CATEGORY[cat].ribbon}</span></div>
      <div class="bp-bal"><small>Stored value</small><b>${money(c.balance_cents)}</b></div>
      <div class="bp-bottom"><span class="bp-num">${esc(c.card_number)}</span><span>${off ? esc(c.status) : esc(passText(c) || "City Metro")}</span></div>
    </${tag}>`;
  }

  function renderHeader() {
    const slot = document.getElementById("site-header");
    if (!slot) return;
    const path = location.pathname.replace(/\.html$/, "").replace(/\/$/, "") || "/";
    const links = NAV.map(n => `<li><a class="nav-link${path === n.href ? " active" : ""}" href="${n.href}">${n.label}</a></li>`).join("");
    slot.innerHTML = `<header class="site-header"><div class="container header-inner">
      <a class="brand" href="/" aria-label="myBrickPass home"><img src="/logo.png" alt="City Metro"><b>myBrickPass</b></a>
      <button class="menu-btn" aria-label="Menu" aria-expanded="false"><span></span><span></span><span></span></button>
      <nav class="nav" aria-label="Main"><ul class="nav-list">${links}</ul><a class="btn sm" id="nav-account" href="/account">${document.documentElement.classList.contains("signed-in") ? "My Account" : "Sign in"}</a></nav>
    </div></header>`;
    const btn = slot.querySelector(".menu-btn"), nav = slot.querySelector(".nav"), header = slot.querySelector(".site-header");
    btn.addEventListener("click", () => {
      const o = nav.classList.toggle("open");
      btn.setAttribute("aria-expanded", o);
      document.documentElement.style.overflow = o ? "hidden" : "";
      if (o) nav.style.top = Math.round(header.getBoundingClientRect().bottom) + "px";
    });
    nav.addEventListener("click", (e) => { if (e.target.closest("a")) { nav.classList.remove("open"); btn.setAttribute("aria-expanded", "false"); document.documentElement.style.overflow = ""; } });
    window.addEventListener("resize", () => { if (innerWidth > 900 && nav.classList.contains("open")) btn.click(); });
    const mark = (on) => {
      document.documentElement.classList.toggle("signed-in", on);
      const a = document.getElementById("nav-account"); if (a) a.textContent = on ? "My Account" : "Sign in";
      try { on ? localStorage.setItem("bp_signed_in", "1") : localStorage.removeItem("bp_signed_in"); } catch (e) {}
    };
    me().then(r => mark(r.ok));
  }

  function renderFooter() {
    const slot = document.getElementById("site-footer");
    if (!slot) return;
    const social = SOCIAL.map(s => `<a href="${s.href}" rel="noopener${s.rel || ""}" aria-label="${s.label}"><svg viewBox="0 0 24 24" aria-hidden="true">${s.icon}</svg></a>`).join("");
    slot.innerHTML = `<footer class="site-footer"><div class="container">
      <div class="footer-cols">
        <div><h4>myBrickPass</h4><ul><li><a href="/account">My Account</a></li><li><a href="/tickets">Buy Tickets</a></li><li><a href="/reduced-fare">Reduced Fares</a></li><li><a href="/#balance">Check a Balance</a></li></ul></div>
        <div><h4>Riding</h4><ul><li><a href="https://citymetro.xyz/fares">Fares</a></li><li><a href="https://trip-planner.citymetro.xyz">Trip Planner</a></li><li><a href="https://map.citymetro.xyz">System Map</a></li><li><a href="https://alerts.citymetro.xyz">Service Alerts</a></li></ul></div>
        <div><h4>Help</h4><ul><li><a href="https://support.citymetro.xyz">Support</a></li><li><a href="https://citymetro.xyz/contact">Contact Us</a></li><li><a href="https://auth.citymetro.xyz">City Metro Account</a></li><li><a href="https://police.citymetro.xyz/customercodeofconduct.pdf">Code of Conduct</a></li></ul></div>
        <div><h4>City Metro Transit</h4><p style="margin:0;color:var(--muted)">Customer service 213-CM-HELP, 8 AM–5 PM daily, or hello@citymetro.xyz.</p><div class="social">${social}</div></div>
      </div>
      <div class="legal"><span>© ${new Date().getFullYear()} City Metro Transit. myBrickPass is City Metro's fare payment system.</span><span><a href="https://citymetro.xyz/privacy">Privacy</a> &nbsp; <a href="https://citymetro.xyz/terms">Terms</a></span></div>
    </div></footer>`;
  }

  window.BP = { API_BASE, api, me, signIn, signOut, esc, money, fareText, when, day, cardFace, category, passText, CATEGORY, APP_STATUS };
  try { if (localStorage.getItem("bp_signed_in")) document.documentElement.classList.add("signed-in"); } catch (e) {}
  renderHeader();
  renderFooter();
})();
