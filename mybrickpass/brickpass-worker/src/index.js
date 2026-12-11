/**
 * MyBrickPass API — Cloudflare Worker
 *
 * Bindings / variables:
 *   DB                          — D1 database (see db/schema.sql + db/migrations/)
 *   CARD_SESSION_SECRET         — long random string; signs card sessions and encrypts the login cookies
 *   AUTHENTIK_ISSUER            — e.g. https://auth.citymetro.xyz/application/o/mybrickpass/
 *   AUTHENTIK_CLIENT_ID         — the MyBrickPass OIDC client ID from Authentik
 *   AUTHENTIK_CLIENT_SECRET     — the OIDC client secret (store as a Secret)
 *   AUTHENTIK_REDIRECT_URI      — optional; exact Worker callback URL (defaults to <this origin>/auth/callback)
 *   AUTHENTIK_TRUST_EMAIL       — optional, default "true": trust the email Authentik sends even when its
 *                                 email_verified claim is false (Authentik is our own IdP and already checked
 *                                 the person through Google/Yahoo/etc.). Set "false" to require email_verified.
 *   APP_ORIGIN                  — the app's origin (default https://mybrickpass.citymetro.xyz)
 *   ALLOWED_ORIGINS             — optional, comma-separated extra origins allowed to use cookie sessions
 *                                 (must include https://mobile.citymetro.xyz for the City Metro app)
 *   APP_ISSUERS / APP_CLIENT_IDS — optional; which City Metro app tokens to trust (defaults built in)
 *   COOKIE_SAMESITE             — "Lax" once the API is on the same site as the app (see cookieHeader); default "None"
 *   GOOGLE_CLIENT_ID            — LEGACY, optional. Google sign-in now happens inside Authentik and the portal no
 *                                 longer offers it. Leave set only if another service still sends Google ID tokens
 *                                 as bearer tokens; when unset, Google bearer tokens are refused.
 *   WALLETWALLET_API_KEY        — walletwallet.dev key; issues Apple + Google Wallet passes
 *   REQUIRE_DEVICE_AUTH         — "true" once your devices are registered
 *   SENIOR_FARE_CENTS           — optional, default 50   (Senior one-way fare)
 *   LIFE_FARE_CENTS             — optional, default 25   (LIFE one-way fare after the free rides)
 *   LIFE_FREE_RIDES_PER_MONTH   — optional, default 25
 *   FARE_TIMEZONE               — optional, default America/Los_Angeles (when a LIFE month starts)
 *
 * Auth — everything ends at the same `users` row via upsertUser():
 *   - Authentik OIDC: an encrypted HttpOnly session COOKIE. Google and Yahoo are sign-in options INSIDE
 *     Authentik now; old /auth/yahoo/* links still work and simply hand off to Authentik.
 *   - City Metro app: its Authentik ID token as a bearer token (see authentikAppToken).
 *   - Card + PIN: our own signed bearer token ("cs_"), with a lockout after repeated wrong PINs.
 *   - Devices (VAL100 validators, top-up kiosks): an X-Device-Key header.
 */

const json = (data, status = 200) =>
  new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json" },
  });

const err = (message, status = 400) => json({ error: message }, status);
const uuid = () => crypto.randomUUID();
const now = () => Math.floor(Date.now() / 1000);

// ---------- Authentik OIDC sign-in (Authorization Code + PKCE) ----------

const DEFAULT_APP_ORIGIN = "https://mybrickpass.citymetro.xyz";
const OIDC_SESSION_COOKIE = "__Host-mybrickpass_session";
const OIDC_STATE_COOKIE = "__Host-mybrickpass_oidc_state";
const STATE_TTL_SECONDS = 10 * 60;
const SESSION_TTL_SECONDS = 30 * 24 * 60 * 60;
const MAX_PIN_FAILURES = 5;
const PIN_LOCK_SECONDS = 15 * 60;

function getAppOrigin(env) { return (env.APP_ORIGIN || DEFAULT_APP_ORIGIN).replace(/\/+$/, ""); }

function getAllowedOrigins(env) {
  const extra = String(env.ALLOWED_ORIGINS || "").split(",").map(s => s.trim().replace(/\/+$/, "")).filter(Boolean);
  return [getAppOrigin(env), ...extra];
}

function getOidcIssuer(env) { return String(env.AUTHENTIK_ISSUER || "").trim().replace(/\/+$/, ""); }
function normalizeIssuer(v) { return String(v || "").trim().replace(/\/+$/, ""); }

function b64urlEncode(bytes) {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}
function b64urlDecode(value) {
  const n = value.replace(/-/g, "+").replace(/_/g, "/");
  return Uint8Array.from(atob(n + "=".repeat((4 - (n.length % 4)) % 4)), c => c.charCodeAt(0));
}
const randomB64Url = (n = 32) => b64urlEncode(crypto.getRandomValues(new Uint8Array(n)));
async function sha256Bytes(value) {
  const bytes = typeof value === "string" ? new TextEncoder().encode(value) : value;
  return new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
}

// --- encrypted cookies (AES-GCM, key derived from CARD_SESSION_SECRET) ---
async function deriveCookieKey(secret) {
  return crypto.subtle.importKey("raw", await sha256Bytes(secret), { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
}
async function encryptCookieJson(value, secret) {
  const key = await deriveCookieKey(secret);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, new TextEncoder().encode(JSON.stringify(value))));
  const packed = new Uint8Array(iv.length + ct.length);
  packed.set(iv, 0); packed.set(ct, iv.length);
  return b64urlEncode(packed);
}
async function decryptCookieJson(value, secret) {
  try {
    const packed = b64urlDecode(value);
    if (packed.length < 13) return null;
    const key = await deriveCookieKey(secret);
    const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: packed.slice(0, 12) }, key, packed.slice(12));
    return JSON.parse(new TextDecoder().decode(plain));
  } catch (e) { return null; }
}

function parseCookies(request) {
  const out = {};
  for (const part of (request.headers.get("cookie") || "").split(";")) {
    const i = part.indexOf("=");
    if (i > 0) out[part.slice(0, i).trim()] = part.slice(i + 1).trim();
  }
  return out;
}

function cookieHeader(env, name, value, { maxAge } = {}) {
  const sameSite = String(env.COOKIE_SAMESITE || "").toLowerCase() === "lax" ? "Lax" : "None";
  const parts = [`${name}=${value}`, "Path=/", "Secure", "HttpOnly", `SameSite=${sameSite}`];
  if (typeof maxAge === "number") parts.push(`Max-Age=${maxAge}`);
  return parts.join("; ");
}

function redirectTo(location, cookies = []) {
  const h = new Headers({ Location: location, "Cache-Control": "no-store" });
  for (const c of cookies) h.append("Set-Cookie", c);
  return new Response(null, { status: 302, headers: h });
}
function plainResponse(message, status, cookies = []) {
  const h = new Headers({ "content-type": "text/plain; charset=utf-8", "Cache-Control": "no-store" });
  for (const c of cookies) h.append("Set-Cookie", c);
  return new Response(message, { status, headers: h });
}

/** Only ever send people back to a path on OUR app origin — never an arbitrary URL. */
function safeReturnPath(raw, appOrigin) {
  if (!raw) return "/";
  try {
    const decoded = decodeURIComponent(raw);
    // Old Yahoo links passed a full URL on our own origin — accept that too.
    if (/^https?:\/\//i.test(decoded)) {
      const abs = new URL(decoded);
      return abs.origin === appOrigin ? abs.pathname + abs.search + abs.hash : "/";
    }
    if (!decoded.startsWith("/") || decoded.startsWith("//") || decoded.startsWith("/\\") || decoded.includes("\\")) return "/";
    const absolute = new URL(decoded, appOrigin);
    return absolute.origin === appOrigin ? absolute.pathname + absolute.search + absolute.hash : "/";
  } catch (e) { return "/"; }
}

async function getOidcDiscovery(env) {
  const issuer = getOidcIssuer(env);
  if (!issuer) throw new Error("AUTHENTIK_ISSUER is not configured");
  const res = await fetch(`${issuer}/.well-known/openid-configuration`, { headers: { accept: "application/json" } });
  if (!res.ok) throw new Error(`Authentik discovery failed (${res.status})`);
  const d = await res.json();
  if (!d.issuer) throw new Error("Authentik discovery document is missing issuer");
  if (!d.authorization_endpoint || !d.token_endpoint || !d.jwks_uri) throw new Error("Authentik discovery document is missing required OIDC endpoints");
  return d;
}

function parseJwt(token) {
  const parts = token.split(".");
  if (parts.length !== 3) throw new Error("Invalid ID token format");
  return {
    header: JSON.parse(new TextDecoder().decode(b64urlDecode(parts[0]))),
    payload: JSON.parse(new TextDecoder().decode(b64urlDecode(parts[1]))),
    signingInput: `${parts[0]}.${parts[1]}`,
    signature: b64urlDecode(parts[2]),
  };
}

async function verifyIdToken(idToken, env, discovery, expectedNonce) {
  const { header, payload, signingInput, signature } = parseJwt(idToken);
  const alg = header.alg;
  if (!header.kid) throw new Error("ID token is missing kid");
  if (!["RS256", "RS384", "RS512", "ES256", "ES384", "ES512"].includes(alg)) throw new Error(`Unsupported ID token signing algorithm: ${alg}`);

  const jwksRes = await fetch(discovery.jwks_uri);
  if (!jwksRes.ok) throw new Error(`Authentik JWKS request failed (${jwksRes.status})`);
  const jwks = await jwksRes.json();
  const jwk = Array.isArray(jwks.keys) ? jwks.keys.find(k => k.kid === header.kid) : null;
  if (!jwk) throw new Error("No matching Authentik signing key found");

  const isRsa = alg.startsWith("RS");
  const hash = `SHA-${alg.slice(2)}`;
  const importAlg = isRsa ? { name: "RSASSA-PKCS1-v1_5", hash } : { name: "ECDSA", namedCurve: jwk.crv };
  const key = await crypto.subtle.importKey("jwk", jwk, importAlg, false, ["verify"]);
  const valid = await crypto.subtle.verify(isRsa ? importAlg : { name: "ECDSA", hash }, key, signature, new TextEncoder().encode(signingInput));
  if (!valid) throw new Error("Invalid Authentik ID token signature");

  const t = now();
  if (normalizeIssuer(payload.iss) !== normalizeIssuer(discovery.issuer)) throw new Error("Invalid ID token issuer");
  const aud = payload.aud;
  if (!(Array.isArray(aud) ? aud.includes(env.AUTHENTIK_CLIENT_ID) : aud === env.AUTHENTIK_CLIENT_ID)) throw new Error("Invalid ID token audience");
  if (typeof payload.exp !== "number" || payload.exp <= t) throw new Error("ID token is expired");
  if (typeof payload.iat === "number" && payload.iat > t + 120) throw new Error("ID token issued-at time is invalid");
  if (payload.nonce !== expectedNonce) throw new Error("Invalid ID token nonce");
  if (!payload.sub || typeof payload.sub !== "string") throw new Error("ID token is missing sub");
  return payload;
}

async function sessionCookieFor(env, userId) {
  const value = await encryptCookieJson({ userId, exp: now() + SESSION_TTL_SECONDS }, env.CARD_SESSION_SECRET);
  return cookieHeader(env, OIDC_SESSION_COOKIE, value, { maxAge: SESSION_TTL_SECONDS });
}

async function readOidcSession(request, env) {
  if (!env.CARD_SESSION_SECRET) return null;
  const raw = parseCookies(request)[OIDC_SESSION_COOKIE];
  if (!raw) return null;
  const session = await decryptCookieJson(raw, env.CARD_SESSION_SECRET);
  if (!session || !session.userId || typeof session.exp !== "number" || session.exp <= now()) return null;

  // CSRF: anything that changes data must come from one of our own origins.
  if (!["GET", "HEAD", "OPTIONS"].includes(request.method)) {
    if (!getAllowedOrigins(env).includes(request.headers.get("origin") || "")) return null;
  }
  const user = await env.DB.prepare("SELECT * FROM users WHERE id = ?").bind(session.userId).first();
  return user ? { user, viaCard: null } : null;
}

function requireOidcConfig(env) {
  if (!env.AUTHENTIK_CLIENT_ID) throw new Error("AUTHENTIK_CLIENT_ID is not configured");
  if (!env.AUTHENTIK_CLIENT_SECRET) throw new Error("AUTHENTIK_CLIENT_SECRET is not configured");
  if (!env.CARD_SESSION_SECRET) throw new Error("CARD_SESSION_SECRET is not configured");
  if (!getOidcIssuer(env)) throw new Error("AUTHENTIK_ISSUER is not configured");
}

// ---------- City Metro app sign-in (mobile.citymetro.xyz) ----------
// The City Metro app signs people in with its own Authentik provider and calls this API with that
// ID token as a bearer token. Same person in Authentik = same `sub` = same MyBrickPass account.
//   APP_ISSUERS     optional, comma-separated token issuers to trust
//   APP_CLIENT_IDS  optional, comma-separated app client IDs to trust
//   ALLOWED_ORIGINS must include https://mobile.citymetro.xyz
async function authentikAppToken(token, env) {
  try {
    const issuers = String(env.APP_ISSUERS || "https://auth.citymetro.xyz/application/o/city-metro-app/")
      .split(",").map(normalizeIssuer).filter(Boolean);
    const clientIds = String(env.APP_CLIENT_IDS || "bOQMzKD2bqI0GOgLr0shGu14dOjqxNcIqSlk3DnY")
      .split(",").map(s => s.trim()).filter(Boolean);
    const { header, payload, signingInput, signature } = parseJwt(token);
    const iss = normalizeIssuer(payload.iss);
    if (!issuers.includes(iss) || !header.kid || !/^RS(256|384|512)$/.test(header.alg)) return null;

    const disc = await (await fetch(`${iss}/.well-known/openid-configuration`)).json();
    const jwks = await (await fetch(disc.jwks_uri)).json();
    const jwk = (jwks.keys || []).find(k => k.kid === header.kid);
    if (!jwk) return null;
    const alg = { name: "RSASSA-PKCS1-v1_5", hash: `SHA-${header.alg.slice(2)}` };
    const key = await crypto.subtle.importKey("jwk", jwk, alg, false, ["verify"]);
    if (!(await crypto.subtle.verify(alg, key, signature, new TextEncoder().encode(signingInput)))) return null;

    const aud = [].concat(payload.aud || []);
    if (!aud.some(a => clientIds.includes(a))) return null;
    if (typeof payload.exp !== "number" || payload.exp <= now()) return null;
    if (!payload.sub || !payload.email) return null;
    // Same rule as the web sign-in: Authentik's default email scope says email_verified=false,
    // so trust Authentik's address unless AUTHENTIK_TRUST_EMAIL=false.
    const trustAuthentikEmail = String(env.AUTHENTIK_TRUST_EMAIL ?? "true").toLowerCase() !== "false";
    if (payload.email_verified === false && !trustAuthentikEmail) return null;
    return { id: `authentik:${payload.sub}`, authentikSub: payload.sub, email: payload.email, firstName: payload.given_name, lastName: payload.family_name };
  } catch (e) { return null; }
}

function oidcRedirectUri(request, env) {
  const url = new URL(request.url);
  const redirectUri = env.AUTHENTIK_REDIRECT_URI || `${url.origin}/auth/callback`;
  if (new URL(redirectUri).origin !== url.origin) return null;
  return redirectUri;
}

async function startAuthentikLogin(request, env) {
  requireOidcConfig(env);
  const url = new URL(request.url);
  const redirectUri = oidcRedirectUri(request, env);
  if (!redirectUri) return plainResponse("AUTHENTIK_REDIRECT_URI must use the same origin that serves this Worker", 400);

  const discovery = await getOidcDiscovery(env);
  const state = randomB64Url(32), nonce = randomB64Url(32), codeVerifier = randomB64Url(48);
  const codeChallenge = b64urlEncode(await sha256Bytes(codeVerifier));
  const returnTo = safeReturnPath(url.searchParams.get("return_to"), getAppOrigin(env));
  const stateCookie = await encryptCookieJson({ state, nonce, codeVerifier, returnTo, exp: now() + STATE_TTL_SECONDS }, env.CARD_SESSION_SECRET);

  const authUrl = new URL(discovery.authorization_endpoint);
  authUrl.searchParams.set("response_type", "code");
  authUrl.searchParams.set("client_id", env.AUTHENTIK_CLIENT_ID);
  authUrl.searchParams.set("redirect_uri", redirectUri);
  authUrl.searchParams.set("scope", "openid profile email");
  authUrl.searchParams.set("state", state);
  authUrl.searchParams.set("nonce", nonce);
  authUrl.searchParams.set("code_challenge", codeChallenge);
  authUrl.searchParams.set("code_challenge_method", "S256");
  return redirectTo(authUrl.toString(), [cookieHeader(env, OIDC_STATE_COOKIE, stateCookie, { maxAge: STATE_TTL_SECONDS })]);
}

async function finishAuthentikLogin(request, env) {
  requireOidcConfig(env);
  const url = new URL(request.url);
  const appOrigin = getAppOrigin(env);
  const redirectUri = oidcRedirectUri(request, env);
  if (!redirectUri) return plainResponse("AUTHENTIK_REDIRECT_URI must use the same origin that serves this Worker", 400);

  const clearState = cookieHeader(env, OIDC_STATE_COOKIE, "", { maxAge: 0 });
  const fail = (msg, status = 400) => plainResponse(msg, status, [clearState]);

  const rawState = parseCookies(request)[OIDC_STATE_COOKIE];
  if (!rawState) return fail("Missing OIDC login state. Please start sign-in again.");
  const stateData = await decryptCookieJson(rawState, env.CARD_SESSION_SECRET);

  const oauthError = url.searchParams.get("error");
  if (oauthError) return fail(`Sign-in was cancelled or denied (${oauthError}).`);
  if (!stateData || !stateData.state || !stateData.nonce || !stateData.codeVerifier || typeof stateData.exp !== "number") return fail("Invalid OIDC login state.");
  if (stateData.exp <= now()) return fail("OIDC login state expired. Please start sign-in again.");
  const returnedState = url.searchParams.get("state");
  if (!returnedState || returnedState !== stateData.state) return fail("Invalid OIDC state.");
  const code = url.searchParams.get("code");
  if (!code) return fail("Missing OIDC authorization code.");

  try {
    const discovery = await getOidcDiscovery(env);
    const tokenRes = await fetch(discovery.token_endpoint, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        authorization: `Basic ${btoa(`${env.AUTHENTIK_CLIENT_ID}:${env.AUTHENTIK_CLIENT_SECRET}`)}`,
        accept: "application/json",
      },
      body: new URLSearchParams({ grant_type: "authorization_code", code, redirect_uri: redirectUri, code_verifier: stateData.codeVerifier }),
    });
    const tokenBody = await tokenRes.json().catch(() => ({}));
    if (!tokenRes.ok) return fail("Authentik token exchange failed.", 502);
    if (!tokenBody.id_token) return fail("Authentik did not return an ID token.", 502);
    const claims = await verifyIdToken(tokenBody.id_token, env, discovery, stateData.nonce);

    let email = typeof claims.email === "string" ? claims.email : null;
    let firstName = typeof claims.given_name === "string" ? claims.given_name : null;
    let lastName = typeof claims.family_name === "string" ? claims.family_name : null;
    let emailVerified = claims.email_verified;
    if ((!email || !firstName || !lastName) && tokenBody.access_token && discovery.userinfo_endpoint) {
      const infoRes = await fetch(discovery.userinfo_endpoint, { headers: { authorization: `Bearer ${tokenBody.access_token}` } });
      if (infoRes.ok) {
        const info = await infoRes.json();
        email = email || (typeof info.email === "string" ? info.email : null);
        firstName = firstName || (typeof info.given_name === "string" ? info.given_name : null);
        lastName = lastName || (typeof info.family_name === "string" ? info.family_name : null);
        if (emailVerified === undefined) emailVerified = info.email_verified;
      }
    }
    // Authentik often only sends "name" — split it if given/family names are missing.
    if (!firstName && typeof claims.name === "string" && claims.name.trim()) {
      const parts = claims.name.trim().split(/\s+/);
      firstName = parts.shift();
      lastName = lastName || (parts.join(" ") || null);
    }
    if (!email) return fail("Authentik did not return an email address.");

    // Authentik is City Metro's own identity provider: it already confirmed who this person is
    // (through Google, Yahoo or a City Metro account). Its default email scope reports
    // email_verified=false, so by default we trust the address it asserts. Set
    // AUTHENTIK_TRUST_EMAIL=false to go back to requiring email_verified=true.
    const trustAuthentikEmail = String(env.AUTHENTIK_TRUST_EMAIL ?? "true").toLowerCase() !== "false";
    if (emailVerified === false && !trustAuthentikEmail) return fail("Your Authentik email address isn't verified.");

    const user = await upsertUser(env, { id: `authentik:${claims.sub}`, authentikSub: claims.sub, email, firstName, lastName });
    const returnPath = safeReturnPath(stateData.returnTo, appOrigin);
    return redirectTo(new URL(returnPath, appOrigin).toString(), [clearState, await sessionCookieFor(env, user.id)]);
  } catch (e) {
    return fail(`Sign-in failed: ${e && e.message ? e.message : e}`, 400);
  }
}

function logoutResponse(env) {
  const appOrigin = getAppOrigin(env);
  const issuer = getOidcIssuer(env);
  let location = `${appOrigin}/`;
  if (issuer) {
    const u = new URL(`${issuer}/end-session/`);
    u.searchParams.set("post_logout_redirect_uri", `${appOrigin}/`);
    if (env.AUTHENTIK_CLIENT_ID) u.searchParams.set("client_id", env.AUTHENTIK_CLIENT_ID);
    location = u.toString();
  }
  return redirectTo(location, [cookieHeader(env, OIDC_SESSION_COOKIE, "", { maxAge: 0 })]);
}

// ---------- card ID generation: 'BP' + 10 digits ----------

const CARD_ID_RE = /^BP\d{10}$/;

function randomCardNumber() {
  let digits = "";
  const bytes = crypto.getRandomValues(new Uint8Array(10));
  for (const b of bytes) digits += (b % 10).toString();
  return "BP" + digits;
}

async function generateUniqueCardNumber(env) {
  for (let i = 0; i < 20; i++) {
    const candidate = randomCardNumber();
    const existing = await env.DB.prepare("SELECT 1 FROM cards WHERE card_number = ?").bind(candidate).first();
    if (!existing) return candidate;
  }
  throw new Error("Could not generate a unique card number — try again");
}

// ---------- PIN hashing (PBKDF2 via WebCrypto) ----------

async function hashPin(pin, salt) {
  const enc = new TextEncoder();
  const keyMaterial = await crypto.subtle.importKey("raw", enc.encode(pin), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt: enc.encode(salt), iterations: 100000, hash: "SHA-256" }, keyMaterial, 256
  );
  return [...new Uint8Array(bits)].map(b => b.toString(16).padStart(2, "0")).join("");
}

// ---------- card-session tokens (HMAC-signed, stateless) ----------

async function signCardSession(cardNumber, secret) {
  const payload = JSON.stringify({ cardNumber, iat: now() });
  return "cs_" + btoa(payload) + "." + await hmac(payload, secret);
}
async function verifyCardSession(token, secret) {
  if (!token.startsWith("cs_")) return null;
  const [b64, sig] = token.slice(3).split(".");
  if (!b64 || !sig) return null;
  let payload;
  try { payload = atob(b64); } catch (e) { return null; }
  if ((await hmac(payload, secret)) !== sig) return null;
  return JSON.parse(payload);
}
async function hmac(message, secret) {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const sig = await crypto.subtle.sign("HMAC", key, enc.encode(message));
  return [...new Uint8Array(sig)].map(b => b.toString(16).padStart(2, "0")).join("");
}

// ---------- auth resolution ----------

/**
 * Finds-or-creates the ONE users row for a person and returns it.
 *  1. Authentik sign-in: a row already tied to this Authentik account (users.authentik_sub) wins.
 *  2. Otherwise a row with the same email (case-insensitive) — this is how people whose row was
 *     created by the old Google ("google:…") or Yahoo ("yahoo:…") sign-in land back in that same
 *     account, with the same cards, even though the ID is different. That row is then tied to
 *     their Authentik account so it keeps matching even if their email changes later.
 *  3. Otherwise a new row with the given id.
 * Also auto-links any card an admin pre-assigned to this email.
 */
async function upsertUser(env, { id, email, firstName, lastName, authentikSub = null }) {
  email = email ? String(email).trim() : null;
  let existing = null;

  if (authentikSub) {
    try {
      existing = await env.DB.prepare("SELECT * FROM users WHERE authentik_sub = ?").bind(authentikSub).first();
    } catch (e) { /* migration 0006 not applied yet — fall back to email matching */ }
  }
  if (!existing) existing = await env.DB.prepare("SELECT * FROM users WHERE id = ?").bind(id).first();
  if (!existing && email) {
    // Prefer the OLDEST row with this email (the original Google/Yahoo/admin-created account).
    existing = await env.DB.prepare("SELECT * FROM users WHERE lower(email) = lower(?) ORDER BY created_at LIMIT 1")
      .bind(email).first();
  }
  if (existing) id = existing.id;

  await env.DB.prepare(
    `INSERT INTO users (id, email, first_name, last_name, created_at)
     VALUES (?, ?, ?, ?, ?)
     ON CONFLICT(id) DO UPDATE SET email = COALESCE(excluded.email, users.email),
       first_name = COALESCE(excluded.first_name, users.first_name),
       last_name = COALESCE(excluded.last_name, users.last_name)`
  ).bind(id, email, firstName || null, lastName || null, now()).run();

  if (authentikSub) {
    try {
      await env.DB.prepare("UPDATE users SET authentik_sub = ? WHERE id = ? AND authentik_sub IS NULL").bind(authentikSub, id).run();
    } catch (e) { /* column missing (migration not applied) or already linked elsewhere — sign-in still works */ }
  }

  if (email) {
    await env.DB.prepare(
      "UPDATE cards SET user_id = ?, assigned_email = NULL WHERE lower(assigned_email) = lower(?) AND user_id IS NULL"
    ).bind(id, email).run();
  }

  return env.DB.prepare("SELECT * FROM users WHERE id = ?").bind(id).first();
}

async function requireUser(request, env) {
  // 1. Cookie session (Authentik)
  const oidc = await readOidcSession(request, env);
  if (oidc) return oidc;

  const token = (request.headers.get("authorization") || "").replace(/^Bearer\s+/i, "");
  if (!token) return null;

  // 2. Card + PIN session
  if (token.startsWith("cs_")) {
    const session = await verifyCardSession(token, env.CARD_SESSION_SECRET);
    if (!session) return null;
    const card = await env.DB.prepare("SELECT * FROM cards WHERE card_number = ?").bind(session.cardNumber).first();
    if (!card || !card.user_id) return null;
    const user = await env.DB.prepare("SELECT * FROM users WHERE id = ?").bind(card.user_id).first();
    return user ? { user, viaCard: session.cardNumber } : null;
  }

  // 3. City Metro app (Authentik ID token from mobile.citymetro.xyz)
  if (token.split(".").length === 3) {
    const app = await authentikAppToken(token, env);
    if (app) return { user: await upsertUser(env, app), viaCard: null };
  }

  // 4. LEGACY Google ID token — only for older integrations, and only when GOOGLE_CLIENT_ID is set
  //    (without an audience to check, any Google token from any app would be accepted).
  if (env.GOOGLE_CLIENT_ID && token.split(".").length === 3) {
    const res = await fetch(`https://oauth2.googleapis.com/tokeninfo?id_token=${encodeURIComponent(token)}`);
    if (res.ok) {
      const info = await res.json();
      if (info.aud !== env.GOOGLE_CLIENT_ID) return null;
      const verified = info.email_verified === true || info.email_verified === "true";
      const user = await upsertUser(env, {
        id: `google:${info.sub}`, email: verified ? info.email : null, firstName: info.given_name, lastName: info.family_name,
      });
      return { user, viaCard: null };
    }
  }
  return null;
}

async function requireAdmin(request, env) {
  const ctx = await requireUser(request, env);
  return ctx && ctx.user.role === "admin" ? ctx : null;
}

async function denyAdmin(request, env) {
  return (await requireUser(request, env)) ? err("Forbidden", 403) : err("Unauthorized", 401);
}

// ---------- reduced-fare programs ----------

const PROGRAMS = {
  senior: { label: "Senior", short: "SENIOR" },
  student: { label: "Student (K-12)", short: "STUDENT K-12" },
  life: { label: "LIFE (Low Income)", short: "LIFE" },
};
const CATEGORIES = ["standard", ...Object.keys(PROGRAMS)];

function intEnv(v, fallback) { const n = parseInt(v, 10); return Number.isFinite(n) && n >= 0 ? n : fallback; }
function programSettings(env) {
  return {
    seniorCents: intEnv(env.SENIOR_FARE_CENTS, 50),
    lifeCents: intEnv(env.LIFE_FARE_CENTS, 25),
    lifeFreeRides: intEnv(env.LIFE_FREE_RIDES_PER_MONTH, 25),
    tz: env.FARE_TIMEZONE || "America/Los_Angeles",
  };
}

function publicPrograms(env) {
  const s = programSettings(env);
  return [
    { id: "senior", label: PROGRAMS.senior.label, fare_cents: s.seniorCents,
      summary: `$${(s.seniorCents / 100).toFixed(2)} one-way fare`, proof: "Government-issued photo ID showing age 65 or older" },
    { id: "student", label: PROGRAMS.student.label, fare_cents: 0,
      summary: "Free rides for K-12 students", proof: "Current student ID or report card" },
    { id: "life", label: PROGRAMS.life.label, fare_cents: s.lifeCents, free_rides_per_month: s.lifeFreeRides,
      summary: `${s.lifeFreeRides} free rides every month, then $${(s.lifeCents / 100).toFixed(2)} per ride`, proof: "Proof of household income or enrollment in a public assistance program" },
  ];
}

/** The category a card actually rides on right now ('standard' if none, unknown, or expired). */
function effectiveCategory(card) {
  const c = card && card.fare_category;
  if (!c || !PROGRAMS[c]) return "standard";
  if (card.fare_category_expires_at && card.fare_category_expires_at <= now()) return "standard";
  return c;
}

function tzOffsetMs(tz, date) {
  const p = Object.fromEntries(new Intl.DateTimeFormat("en-US", {
    timeZone: tz, hourCycle: "h23", year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit",
  }).formatToParts(date).map(x => [x.type, x.value]));
  return Date.UTC(+p.year, +p.month - 1, +p.day, +p.hour, +p.minute, +p.second) - Math.floor(date.getTime() / 1000) * 1000;
}
/** Unix seconds for midnight on the 1st of the current month in the fare time zone. */
function monthStartEpoch(tz) {
  const p = Object.fromEntries(new Intl.DateTimeFormat("en-US", { timeZone: tz, year: "numeric", month: "2-digit" })
    .formatToParts(new Date()).map(x => [x.type, x.value]));
  const guess = Date.UTC(+p.year, +p.month - 1, 1);
  return Math.floor((guess - tzOffsetMs(tz, new Date(guess))) / 1000);
}

async function lifeRidesUsedThisMonth(env, cardNumber) {
  const row = await env.DB.prepare(
    "SELECT COUNT(*) AS n FROM transactions WHERE card_number = ? AND type = 'tap' AND note LIKE 'life_free%' AND created_at >= ?"
  ).bind(cardNumber, monthStartEpoch(programSettings(env).tz)).first();
  return row ? row.n : 0;
}

/** Adds fare_category_effective (+ LIFE ride counts) to a card row for API responses. Purely additive. */
async function decorateCard(env, card) {
  if (!card) return card;
  const category = effectiveCategory(card);
  const out = { ...card, fare_category: card.fare_category || "standard", fare_category_effective: category };
  if (category === "life") {
    const free = programSettings(env).lifeFreeRides;
    const used = await lifeRidesUsedThisMonth(env, card.card_number);
    out.life_free_rides_per_month = free;
    out.life_free_rides_remaining = Math.max(0, free - used);
  }
  return out;
}

// ---------- fare + transaction helpers ----------

function todayDate() {
  return new Date().toISOString().slice(0, 10);
}

const TRANSFER_WINDOW_SECONDS = 2 * 60 * 60;

/**
 * Is this card within its free-transfer window? The window anchors to the last tap that
 * actually counted as a fare: a paid one (amount < 0) or a LIFE free monthly ride (which
 * stands in for a paid fare). Passes, free days and transfers are logged at 0 and never anchor.
 */
async function checkTransferWindow(env, cardNumber) {
  const lastPaidTap = await env.DB.prepare(
    "SELECT * FROM transactions WHERE card_number = ? AND type = 'tap' AND (amount_cents < 0 OR note LIKE 'life_free%') ORDER BY created_at DESC LIMIT 1"
  ).bind(cardNumber).first();
  if (!lastPaidTap) return false;
  return (now() - lastPaidTap.created_at) <= TRANSFER_WINDOW_SECONDS;
}

/**
 * Process a tap — used by a real Val100 (/validate) and by an inspector's manual charge.
 * Order: card status → validator out of service → active pass → transfer → free validator/day
 *        → reduced-fare program (student free, LIFE free monthly rides, senior/LIFE price) → stored value.
 * Standard cards behave exactly as before.
 */
async function processCardTap(env, { cardNumber, validatorId = null, manualBy = null, inputMethod = null }) {
  const card = await env.DB.prepare("SELECT * FROM cards WHERE card_number = ?").bind(cardNumber).first();
  if (!card) return { approved: false, reason: "unknown_card" };
  if (card.status !== "active") return { approved: false, reason: card.status };

  const validator = validatorId
    ? await env.DB.prepare("SELECT * FROM validators WHERE validator_id = ?").bind(validatorId).first() : null;
  if (!manualBy && validator && validator.status === "out_of_service") {
    return { approved: false, reason: "validator_out_of_service" };
  }
  if (validatorId) await touchValidator(env, validatorId);

  const noteSuffix = manualBy ? ` (manual charge by ${manualBy})` : "";
  const category = effectiveCategory(card);
  const t = now();

  if (card.pass_type && card.pass_expires_at && card.pass_expires_at > t) {
    await recordTransaction(env, {
      cardNumber, type: "tap", amountCents: 0, balanceAfter: card.balance_cents,
      validatorId, inputMethod, note: `pass:${card.pass_type}${noteSuffix}`,
    });
    return { approved: true, reason: "active_pass", fare_type: card.pass_type, fare_category: category, new_balance_cents: card.balance_cents };
  }

  if (await checkTransferWindow(env, cardNumber)) {
    await recordTransaction(env, {
      cardNumber, type: "tap", amountCents: 0, balanceAfter: card.balance_cents,
      validatorId, inputMethod, note: `transfer${noteSuffix}`,
    });
    return { approved: true, reason: "transfer", fare_category: category, new_balance_cents: card.balance_cents };
  }

  const resolved = await resolveOneWayFare(env, validator);
  if (resolved.price_cents === 0) {
    await recordTransaction(env, {
      cardNumber, type: "tap", amountCents: 0, balanceAfter: card.balance_cents,
      validatorId, inputMethod, note: `${resolved.source}${noteSuffix}`,
    });
    return { approved: true, reason: resolved.source === "validator_free" ? "validator_free" : "free_day", fare_category: category, new_balance_cents: card.balance_cents };
  }

  let price = resolved.price_cents;
  let source = resolved.source;
  const s = programSettings(env);

  if (category === "student") {
    await recordTransaction(env, {
      cardNumber, type: "tap", amountCents: 0, balanceAfter: card.balance_cents,
      validatorId, inputMethod, note: `student_free${noteSuffix}`,
    });
    return { approved: true, reason: "student_free", fare_category: "student", new_balance_cents: card.balance_cents };
  }

  if (category === "life") {
    const used = await lifeRidesUsedThisMonth(env, cardNumber);
    if (used < s.lifeFreeRides) {
      await recordTransaction(env, {
        cardNumber, type: "tap", amountCents: 0, balanceAfter: card.balance_cents,
        validatorId, inputMethod, note: `life_free${noteSuffix}`,
      });
      return {
        approved: true, reason: "life_free_ride", fare_category: "life",
        life_free_rides_remaining: Math.max(0, s.lifeFreeRides - used - 1), new_balance_cents: card.balance_cents,
      };
    }
    if (s.lifeCents < price) { price = s.lifeCents; source = "life_fare"; }
  }

  if (category === "senior" && s.seniorCents < price) { price = s.seniorCents; source = "senior_fare"; }

  if (price === 0) {
    await recordTransaction(env, {
      cardNumber, type: "tap", amountCents: 0, balanceAfter: card.balance_cents,
      validatorId, inputMethod, note: `${category}_free${noteSuffix}`,
    });
    return { approved: true, reason: "reduced_fare_free", fare_category: category, new_balance_cents: card.balance_cents };
  }

  if (card.balance_cents < price) {
    return { approved: false, reason: "insufficient_balance", balance_cents: card.balance_cents, fare_cents: price, fare_category: category };
  }
  const newBalance = card.balance_cents - price;
  await env.DB.prepare("UPDATE cards SET balance_cents = ? WHERE card_number = ?").bind(newBalance, cardNumber).run();
  await recordTransaction(env, {
    cardNumber, type: "tap", amountCents: -price, balanceAfter: newBalance,
    validatorId, inputMethod, note: `${source !== "normal" ? source : "fare"}${noteSuffix}`,
  });
  await syncWalletPassBalance(env, cardNumber, newBalance);
  return { approved: true, reason: "fare_deducted", fare_cents: price, fare_category: category, new_balance_cents: newBalance };
}

async function resolveOneWayFare(env, validator) {
  if (validator) {
    if (validator.fare_mode === "free") return { price_cents: 0, source: "validator_free" };
    if (validator.fare_mode === "override") return { price_cents: validator.override_price_cents, source: "validator_override" };
  }
  const fare = await env.DB.prepare("SELECT * FROM fares WHERE fare_type = 'one_way'").first();
  const special = await env.DB.prepare("SELECT * FROM special_days WHERE date = ?").bind(todayDate()).first();
  if (special) {
    if (special.mode === "free") return { price_cents: 0, source: "free_day" };
    if (special.mode === "override") {
      const o = await env.DB.prepare("SELECT * FROM special_day_fares WHERE date = ? AND fare_type = 'one_way'")
        .bind(special.date).first();
      return { price_cents: o ? o.price_cents : fare.price_cents, source: "special_day" };
    }
  }
  return { price_cents: fare.price_cents, source: "normal" };
}

async function getFareCentsForToday(env, fareType) {
  const fare = await env.DB.prepare("SELECT * FROM fares WHERE fare_type = ?").bind(fareType).first();
  if (!fare) return null;
  const special = await env.DB.prepare("SELECT * FROM special_days WHERE date = ?").bind(todayDate()).first();
  if (!special) return { price_cents: fare.price_cents, special: null };
  if (special.mode === "free") return { price_cents: 0, special: "free" };
  const override = await env.DB.prepare("SELECT * FROM special_day_fares WHERE date = ? AND fare_type = ?")
    .bind(special.date, fareType).first();
  return { price_cents: override ? override.price_cents : fare.price_cents, special: "override" };
}

async function recordTransaction(env, { cardNumber, type, amountCents, balanceAfter, validatorId, note, inputMethod }) {
  await env.DB.prepare(
    `INSERT INTO transactions (id, card_number, type, amount_cents, balance_after_cents, validator_id, note, input_method, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
  ).bind(uuid(), cardNumber, type, amountCents, balanceAfter, validatorId || null, note || null, inputMethod || null, now()).run();
}

// ---------- device registry ----------

const ALLOWED_MODULES = ["nfc", "barcode", "barcode_1d", "barcode_2d", "touchscreen", "keypad", "display", "speaker"];
const TOPUP_MAX_CENTS = 10000;

async function sha256Hex(text) {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, "0")).join("");
}

function generateDeviceKey() {
  const bytes = crypto.getRandomValues(new Uint8Array(24));
  return "dk_" + [...bytes].map(b => b.toString(16).padStart(2, "0")).join("");
}

async function authDevice(request, env) {
  const key = request.headers.get("x-device-key");
  if (!key) return null;
  const device = await env.DB.prepare("SELECT * FROM devices WHERE api_key_hash = ? AND status = 'active'")
    .bind(await sha256Hex(key)).first();
  if (!device) return null;
  await env.DB.prepare("UPDATE devices SET last_seen_at = ? WHERE device_id = ?").bind(now(), device.device_id).run();
  return device;
}

function deviceModules(device) {
  try { return JSON.parse(device.modules || "[]"); } catch (e) { return []; }
}

function deviceAllows(device, module) {
  const mods = deviceModules(device);
  if (module === "nfc") return mods.includes("nfc");
  if (module === "barcode") return mods.some(m => m === "barcode" || m.startsWith("barcode_"));
  return true;
}

function normalizeIdentifier(module, raw) {
  const trimmed = String(raw ?? "").trim();
  const up = trimmed.toUpperCase();
  if (/^BP\d{10}$/.test(up)) return { kind: "card_number", value: up };
  if (module === "nfc") {
    const hex = up.replace(/^(MF|UID:?)/, "").replace(/[\s:-]/g, "");
    if (/^[0-9A-F]{8,20}$/.test(hex) && hex.length % 2 === 0) return { kind: "nfc_uid", value: `UID:${hex}` };
  }
  return { kind: "card_number", value: trimmed };
}

function reverseHexBytes(hex) { return hex.match(/../g).reverse().join(""); }

async function resolveCard(env, module, raw) {
  const norm = normalizeIdentifier(module, raw);
  if (norm.kind === "card_number") {
    const card = await env.DB.prepare("SELECT card_number FROM cards WHERE card_number = ?").bind(norm.value).first();
    return { card_number: card ? card.card_number : null, identifier: safeIdentifier(norm.value) };
  }
  const hex = norm.value.slice(4);
  for (const id of [norm.value, `UID:${reverseHexBytes(hex)}`]) {
    const row = await env.DB.prepare("SELECT card_number FROM card_identifiers WHERE identifier = ?").bind(id).first();
    if (row) return { card_number: row.card_number, identifier: norm.value };
  }
  return { card_number: null, identifier: norm.value };
}

function safeIdentifier(value) {
  return String(value ?? "").slice(0, 64).replace(/[^A-Za-z0-9:_.-]/g, "?");
}

async function logUnknownScan(env, identifier, module, deviceId) {
  identifier = safeIdentifier(identifier);
  await env.DB.prepare(
    `INSERT INTO unknown_scans (identifier, module, device_id, scan_count, last_seen_at) VALUES (?, ?, ?, 1, ?)
     ON CONFLICT(identifier) DO UPDATE SET scan_count = scan_count + 1, last_seen_at = excluded.last_seen_at,
       module = excluded.module, device_id = excluded.device_id`
  ).bind(identifier, module || null, deviceId || null, now()).run();
}

async function touchValidator(env, validatorId) {
  if (!validatorId) return;
  await env.DB.prepare(
    `INSERT INTO validators (validator_id, last_seen_at) VALUES (?, ?)
     ON CONFLICT(validator_id) DO UPDATE SET last_seen_at = excluded.last_seen_at`
  ).bind(validatorId, now()).run();
}

// ---------- Wallet passes, via the WalletWallet API ----------

const WALLET_BRAND = {
  logoText: "BrickPass",
  backgroundColor: "rgb(255, 255, 255)",
  foregroundColor: "rgb(20, 22, 26)",
  labelColor: "rgb(91, 100, 114)",
};

async function issueWalletPass(env, { barcodeValue, barcodeFormat = "QR", headerFields, primaryFields, secondaryFields }, existingSerial = null) {
  const payload = {
    ...WALLET_BRAND,
    barcodeValue,
    barcodeFormat,
    headerFields,
    primaryFields,
    secondaryFields: secondaryFields || [],
  };
  const url = existingSerial
    ? `https://api.walletwallet.dev/api/passes/${existingSerial}`
    : "https://api.walletwallet.dev/api/passes";
  const res = await fetch(url, {
    method: existingSerial ? "PUT" : "POST",
    headers: { "content-type": "application/json", authorization: `Bearer ${env.WALLETWALLET_API_KEY}` },
    body: JSON.stringify(payload),
  });
  if (!res.ok) {
    const raw = await res.text().catch(() => "");
    let detail = raw;
    try { detail = JSON.parse(raw).error || raw; } catch (e) {}
    throw new Error(`WalletWallet API returned ${res.status}${detail ? `: ${String(detail).slice(0, 300)}` : ""}`);
  }
  return res.json();
}

/**
 * Issue or re-issue a CARD's wallet pass. Tries with the fare-type field first; if WalletWallet rejects
 * that (e.g. a plan limit), falls back to exactly the pass the previous version issued — card number,
 * Code128 barcode and balance — so adding to Apple/Google Wallet always works as before.
 */
async function issueCardWalletPass(env, card, balanceCents, existingSerial = null) {
  const fields = cardPassFields(card, balanceCents);
  if (!fields.secondaryFields.length) return issueWalletPass(env, fields, existingSerial);
  try {
    return await issueWalletPass(env, fields, existingSerial);
  } catch (e) {
    if (!/returned 4\d\d/.test(e.message)) throw e;
    return issueWalletPass(env, { ...fields, secondaryFields: [] }, existingSerial);
  }
}

/** Fields for a card's wallet pass. Reduced-fare cards show their category so they're identifiable at a glance. */
function cardPassFields(card, balanceCents) {
  const category = effectiveCategory(card);
  return {
    barcodeValue: card.card_number,
    barcodeFormat: "Code128",
    headerFields: [{ label: "CARD", value: card.card_number }],
    primaryFields: [{ label: "BALANCE", value: `$${(balanceCents / 100).toFixed(2)}` }],
    secondaryFields: category !== "standard" ? [{ label: "FARE", value: PROGRAMS[category].short }] : [],
  };
}

async function syncWalletPassBalance(env, cardNumber, balanceCents) {
  if (!env.WALLETWALLET_API_KEY) return;
  const card = await env.DB.prepare("SELECT * FROM cards WHERE card_number = ?").bind(cardNumber).first();
  if (!card || !card.wallet_serial) return;
  try {
    await issueCardWalletPass(env, card, balanceCents, card.wallet_serial);
  } catch (e) {
    // Best-effort — the D1 balance is the source of truth.
  }
}

// ---------- reduced-fare application validation ----------

const APP_OPEN_STATUSES = ["pending", "appointment"];
const APP_STATUSES = ["pending", "appointment", "approved", "denied", "withdrawn", "revoked", "replaced"];

function cleanText(v, max) { return String(v ?? "").replace(/[\u0000-\u001f\u007f]/g, " ").replace(/\s+/g, " ").trim().slice(0, max); }

function validateApplication(body) {
  const a = {
    program: cleanText(body.program, 20),
    card_number: cleanText(body.card_number, 20).toUpperCase(),
    full_name: cleanText(body.full_name, 120),
    address_line1: cleanText(body.address_line1, 200),
    address_line2: cleanText(body.address_line2, 200) || null,
    city: cleanText(body.city, 100),
    state: cleanText(body.state, 40),
    postal_code: cleanText(body.postal_code, 10),
    email: cleanText(body.email, 200),
    phone: cleanText(body.phone, 30),
    school_name: cleanText(body.school_name, 160) || null,
  };
  if (!PROGRAMS[a.program]) return { error: "Choose a program: senior, student or life" };
  if (!CARD_ID_RE.test(a.card_number)) return { error: "Choose one of your BrickPass cards" };
  if (a.full_name.length < 2) return { error: "Enter your full name" };
  if (a.address_line1.length < 3) return { error: "Enter your street address" };
  if (a.city.length < 2) return { error: "Enter your city" };
  if (a.state.length < 2) return { error: "Enter your state" };
  if (!/^\d{5}(-\d{4})?$/.test(a.postal_code)) return { error: "Enter a 5-digit ZIP code" };
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(a.email)) return { error: "Enter a valid email address" };
  const digits = a.phone.replace(/\D/g, "");
  if (digits.length < 10 || digits.length > 15) return { error: "Enter a valid phone number" };
  if (a.program === "student" && (!a.school_name || a.school_name.length < 2)) return { error: "Enter the student's school name" };
  if (a.program !== "student") a.school_name = null;
  if (body.attest !== true) return { error: "Please confirm the information is true and that you'll bring proof to your appointment" };
  return { app: a };
}

// ---------- router ----------

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const { pathname } = url;
    const method = request.method;

    const origin = request.headers.get("origin") || "";
    const credentialedOrigin = getAllowedOrigins(env).includes(origin);
    const openPath = /^\/(device|kiosk)\//.test(pathname)
      || ["/validate", "/validate-ticket", "/fares", "/ticket-types", "/programs"].includes(pathname)
      || /^\/validators\/[^/]+\/status$/.test(pathname);

    const withCors = (response) => {
      const extra = credentialedOrigin
        ? { "access-control-allow-origin": origin, "access-control-allow-credentials": "true", vary: "Origin" }
        : openPath ? { "access-control-allow-origin": "*" } : null;
      if (!extra) return response;
      const headers = new Headers(response.headers);
      for (const [k, v] of Object.entries(extra)) headers.set(k, v);
      return new Response(response.body, { status: response.status, statusText: response.statusText, headers });
    };

    try {
      if (method === "OPTIONS") {
        if (!credentialedOrigin && !openPath) return new Response(null, { status: 403 });
        return new Response(null, {
          headers: {
            "access-control-allow-origin": credentialedOrigin ? origin : "*",
            ...(credentialedOrigin ? { "access-control-allow-credentials": "true", vary: "Origin" } : {}),
            "access-control-allow-headers": "authorization, content-type, x-device-key",
            "access-control-allow-methods": "GET, POST, PATCH, DELETE, OPTIONS",
            "access-control-max-age": "86400",
          },
        });
      }

      // ---- Authentik sign-in / sign-out ----
      if (pathname === "/auth/login" && method === "GET") return await startAuthentikLogin(request, env);
      if (pathname === "/auth/callback" && method === "GET") return await finishAuthentikLogin(request, env);
      if (pathname === "/auth/logout" && (method === "GET" || method === "POST")) return logoutResponse(env);

      // ---- Yahoo routes kept for old links/bookmarks: Yahoo now lives inside Authentik, so hand off there ----
      if ((pathname === "/auth/yahoo/start" || pathname === "/auth/yahoo/callback") && method === "GET") {
        const target = new URL("/auth/login", url.origin);
        const rt = url.searchParams.get("return_to");
        if (rt) target.searchParams.set("return_to", rt);
        return redirectTo(target.toString());
      }

      // ---- card + PIN sign-in ----
      if (pathname === "/auth/card-login" && method === "POST") {
        const { card_number, pin } = await request.json();
        const card = await env.DB.prepare("SELECT * FROM cards WHERE card_number = ?").bind(card_number).first();
        if (!card || !card.user_id) return withCors(err("Card not found or not linked to an account", 404));
        const user = await env.DB.prepare("SELECT * FROM users WHERE id = ?").bind(card.user_id).first();
        if (!user || !user.card_pin_hash) return withCors(err("Card sign-in not set up for this account", 400));
        const lock = await env.DB.prepare("SELECT * FROM login_attempts WHERE card_number = ?").bind(card_number).first();
        if (lock && lock.locked_until > now()) return withCors(err("Too many wrong PINs — try again in a few minutes", 429));
        if ((await hashPin(pin, card_number)) !== user.card_pin_hash) {
          const failures = (lock ? lock.failures : 0) + 1;
          const lockedUntil = failures >= MAX_PIN_FAILURES ? now() + PIN_LOCK_SECONDS : 0;
          await env.DB.prepare(
            `INSERT INTO login_attempts (card_number, failures, locked_until) VALUES (?, ?, ?)
             ON CONFLICT(card_number) DO UPDATE SET failures = excluded.failures, locked_until = excluded.locked_until`
          ).bind(card_number, lockedUntil ? 0 : failures, lockedUntil).run();
          return withCors(err("Incorrect PIN", 401));
        }
        if (lock) await env.DB.prepare("DELETE FROM login_attempts WHERE card_number = ?").bind(card_number).run();
        return withCors(json({ token: await signCardSession(card_number, env.CARD_SESSION_SECRET) }));
      }

      // ---- guest: check a card's balance by number alone (no PIN) ----
      if (pathname === "/cards/lookup" && method === "GET") {
        const cardNumber = url.searchParams.get("card_number");
        const row = await env.DB.prepare("SELECT * FROM cards WHERE card_number = ?").bind(cardNumber).first();
        if (!row) return withCors(err("Card not found", 404));
        const card = {
          card_number: row.card_number, balance_cents: row.balance_cents, pass_type: row.pass_type,
          pass_expires_at: row.pass_expires_at, status: row.status, fare_category: effectiveCategory(row),
        };
        return withCors(json({ card }));
      }

      // ---- current user + linked cards (+ reduced-fare applications) ----
      if (pathname === "/me" && method === "GET") {
        const ctx = await requireUser(request, env);
        if (!ctx) return withCors(err("Unauthorized", 401));
        const cards = await env.DB.prepare("SELECT * FROM cards WHERE user_id = ?").bind(ctx.user.id).all();
        let applications = [];
        try {
          applications = (await env.DB.prepare(
            "SELECT id, card_number, program, status, admin_note, school_name, created_at, updated_at, reviewed_at FROM reduced_fare_applications WHERE user_id = ? ORDER BY created_at DESC"
          ).bind(ctx.user.id).all()).results;
        } catch (e) { /* migration not applied yet */ }
        const decorated = await Promise.all(cards.results.map(c => decorateCard(env, c)));
        return withCors(json({ user: ctx.user, cards: decorated, applications }));
      }

      // ---- link a physical card (by number) to the signed-in account ----
      if (pathname === "/cards/link" && method === "POST") {
        const ctx = await requireUser(request, env);
        if (!ctx) return withCors(err("Unauthorized", 401));
        const { card_number, pin } = await request.json();
        const card = await env.DB.prepare("SELECT * FROM cards WHERE card_number = ?").bind(card_number).first();
        if (!card) return withCors(err("Unknown card number", 404));
        if (card.user_id && card.user_id !== ctx.user.id) return withCors(err("Card already linked to another account", 409));

        await env.DB.prepare("UPDATE cards SET user_id = ?, assigned_email = NULL WHERE card_number = ?")
          .bind(ctx.user.id, card_number).run();
        if (pin) {
          await env.DB.prepare("UPDATE users SET card_pin_hash = ? WHERE id = ?")
            .bind(await hashPin(pin, card_number), ctx.user.id).run();
        }
        return withCors(json({ ok: true }));
      }

      // ---- recent activity for one of the signed-in user's cards ----
      const myTxnMatch = pathname.match(/^\/cards\/([^/]+)\/transactions$/);
      if (myTxnMatch && method === "GET") {
        const ctx = await requireUser(request, env);
        if (!ctx) return withCors(err("Unauthorized", 401));
        const cardNumber = decodeURIComponent(myTxnMatch[1]);
        const card = await env.DB.prepare("SELECT 1 FROM cards WHERE card_number = ? AND user_id = ?").bind(cardNumber, ctx.user.id).first();
        if (!card) return withCors(err("Card not found on this account", 404));
        const rows = await env.DB.prepare(
          "SELECT type, amount_cents, balance_after_cents, validator_id, note, input_method, created_at FROM transactions WHERE card_number = ? ORDER BY created_at DESC LIMIT 50"
        ).bind(cardNumber).all();
        // Never expose staff IDs embedded in notes to customers.
        const transactions = rows.results.map(t => ({ ...t, note: t.note ? t.note.replace(/\s*\(manual charge by [^)]*\)/, " (staff)").replace(/^(inspector|admin|kiosk):[^\s]*/, "$1") : null }));
        return withCors(json({ transactions }));
      }

      // ---- deactivate / reactivate a card (customer-facing) ----
      const deactivateMatch = pathname.match(/^\/cards\/([^/]+)\/deactivate$/);
      if (deactivateMatch && method === "POST") {
        const ctx = await requireUser(request, env);
        if (!ctx) return withCors(err("Unauthorized", 401));
        const card = await env.DB.prepare("SELECT * FROM cards WHERE card_number = ? AND user_id = ?")
          .bind(deactivateMatch[1], ctx.user.id).first();
        if (!card) return withCors(err("Card not found on this account", 404));
        await env.DB.prepare("UPDATE cards SET status = 'deactivated' WHERE card_number = ?").bind(deactivateMatch[1]).run();
        return withCors(json({ ok: true }));
      }
      const reactivateMatch = pathname.match(/^\/cards\/([^/]+)\/reactivate$/);
      if (reactivateMatch && method === "POST") {
        const ctx = await requireUser(request, env);
        if (!ctx) return withCors(err("Unauthorized", 401));
        const card = await env.DB.prepare("SELECT * FROM cards WHERE card_number = ? AND user_id = ?")
          .bind(reactivateMatch[1], ctx.user.id).first();
        if (!card) return withCors(err("Card not found on this account", 404));
        await env.DB.prepare("UPDATE cards SET status = 'active' WHERE card_number = ?").bind(reactivateMatch[1]).run();
        return withCors(json({ ok: true }));
      }

      // ---- remove a card from the signed-in account (unlink, not a hard delete) ----
      const cardDeleteMatch = pathname.match(/^\/cards\/([^/]+)$/);
      if (cardDeleteMatch && method === "DELETE") {
        const ctx = await requireUser(request, env);
        if (!ctx) return withCors(err("Unauthorized", 401));
        const card = await env.DB.prepare("SELECT * FROM cards WHERE card_number = ? AND user_id = ?")
          .bind(cardDeleteMatch[1], ctx.user.id).first();
        if (!card) return withCors(err("Card not found on this account", 404));
        await env.DB.prepare("UPDATE cards SET user_id = NULL WHERE card_number = ?").bind(cardDeleteMatch[1]).run();
        return withCors(json({ ok: true }));
      }

      // ---- add stored value ----
      if (pathname === "/cards/add-value" && method === "POST") {
        const ctx = await requireUser(request, env);
        if (!ctx) return withCors(err("Unauthorized", 401));
        const { card_number, amount_cents } = await request.json();
        if (!Number.isInteger(amount_cents) || amount_cents <= 0) return withCors(err("Invalid amount"));
        const card = await env.DB.prepare("SELECT * FROM cards WHERE card_number = ? AND user_id = ?")
          .bind(card_number, ctx.user.id).first();
        if (!card) return withCors(err("Card not found on this account", 404));

        // TODO: charge a real payment method here before crediting the card.
        const newBalance = card.balance_cents + amount_cents;
        await env.DB.prepare("UPDATE cards SET balance_cents = ? WHERE card_number = ?").bind(newBalance, card_number).run();
        await recordTransaction(env, { cardNumber: card_number, type: "add_value", amountCents: amount_cents, balanceAfter: newBalance });
        await syncWalletPassBalance(env, card_number, newBalance);
        return withCors(json({ balance_cents: newBalance }));
      }

      // ---- public: active ticket types ----
      if (pathname === "/ticket-types" && method === "GET") {
        const types = await env.DB.prepare("SELECT * FROM ticket_types WHERE active = 1 ORDER BY rides_included, price_cents").all();
        return withCors(json(types.results));
      }

      // ---- buy an individual ticket ----
      if (pathname === "/tickets/purchase" && method === "POST") {
        const { ticket_type } = await request.json();
        const type = await env.DB.prepare("SELECT * FROM ticket_types WHERE type_id = ? AND active = 1").bind(ticket_type).first();
        if (!type) return withCors(err("Unknown or unavailable ticket type", 400));

        const ctx = await requireUser(request, env).catch(() => null);
        // TODO: charge a real payment method here.
        const code = uuid().replace(/-/g, "").slice(0, 16).toUpperCase();
        await env.DB.prepare(
          `INSERT INTO tickets (code, ticket_type, rides_total, rides_remaining, purchased_by, purchased_at)
           VALUES (?, ?, ?, ?, ?, ?)`
        ).bind(code, ticket_type, type.rides_included, type.rides_included, ctx ? ctx.user.id : null, now()).run();

        return withCors(json({ code, ticket_type, price_cents: type.price_cents, rides_total: type.rides_included }));
      }

      // ---- buy a pass onto an existing card ----
      if (pathname === "/cards/buy-pass" && method === "POST") {
        const ctx = await requireUser(request, env);
        if (!ctx) return withCors(err("Unauthorized", 401));
        const { card_number, fare_type } = await request.json();
        if (!["day", "week"].includes(fare_type)) return withCors(err("fare_type must be 'day' or 'week'"));
        const card = await env.DB.prepare("SELECT * FROM cards WHERE card_number = ? AND user_id = ?")
          .bind(card_number, ctx.user.id).first();
        if (!card) return withCors(err("Card not found on this account", 404));
        const fare = await env.DB.prepare("SELECT * FROM fares WHERE fare_type = ?").bind(fare_type).first();

        // TODO: charge a real payment method here.
        const expiresAt = now() + fare.duration_days * 86400;
        await env.DB.prepare("UPDATE cards SET pass_type = ?, pass_expires_at = ? WHERE card_number = ?")
          .bind(fare_type, expiresAt, card_number).run();
        await recordTransaction(env, {
          cardNumber: card_number, type: "pass_purchase", amountCents: -fare.price_cents,
          balanceAfter: card.balance_cents, note: fare_type,
        });
        return withCors(json({ pass_type: fare_type, pass_expires_at: expiresAt }));
      }

      // ---- wallet pass for a card ----
      const walletCardMatch = pathname.match(/^\/wallet\/card\/([^/]+)$/);
      if (walletCardMatch && method === "GET") {
        if (!env.WALLETWALLET_API_KEY) return withCors(err("Wallet passes aren't configured yet — set WALLETWALLET_API_KEY", 501));
        const walletUser = await requireUser(request, env);
        if (!walletUser) return withCors(err("Unauthorized", 401));
        const card = await env.DB.prepare("SELECT * FROM cards WHERE card_number = ? AND user_id = ?").bind(walletCardMatch[1], walletUser.user.id).first();
        if (!card) return withCors(err("Card not found", 404));
        try {
          const pass = await issueCardWalletPass(env, card, card.balance_cents);
          await env.DB.prepare("UPDATE cards SET wallet_serial = ? WHERE card_number = ?").bind(pass.serialNumber, card.card_number).run();
          return withCors(json({ google_save_url: pass.googleSaveUrl, apple_pass_base64: pass.applePass, share_url: pass.shareUrl }));
        } catch (e) {
          return withCors(err(`Couldn't issue wallet pass: ${e.message}`, 502));
        }
      }

      // ---- wallet pass for a purchased ticket (public) ----
      const walletTicketMatch = pathname.match(/^\/wallet\/ticket\/([^/]+)$/);
      if (walletTicketMatch && method === "GET") {
        if (!env.WALLETWALLET_API_KEY) return withCors(err("Wallet passes aren't configured yet — set WALLETWALLET_API_KEY", 501));
        const ticket = await env.DB.prepare("SELECT * FROM tickets WHERE code = ?").bind(walletTicketMatch[1]).first();
        if (!ticket) return withCors(err("Ticket not found", 404));
        const type = await env.DB.prepare("SELECT * FROM ticket_types WHERE type_id = ?").bind(ticket.ticket_type).first();
        try {
          const pass = await issueWalletPass(env, {
            barcodeValue: ticket.code,
            headerFields: [{ label: "TICKET TYPE", value: type ? type.label : ticket.ticket_type }],
            primaryFields: [{ label: "RIDES REMAINING", value: String(ticket.rides_remaining) }],
          });
          return withCors(json({ google_save_url: pass.googleSaveUrl, apple_pass_base64: pass.applePass, share_url: pass.shareUrl }));
        } catch (e) {
          return withCors(err(`Couldn't issue wallet pass: ${e.message}`, 502));
        }
      }

      // ---- public: today's fares (+ reduced-fare programs, additive) ----
      if (pathname === "/fares" && method === "GET") {
        const fares = await env.DB.prepare("SELECT * FROM fares").all();
        const special = await env.DB.prepare("SELECT * FROM special_days WHERE date = ?").bind(todayDate()).first();
        const withToday = await Promise.all(fares.results.map(async (f) => {
          const resolved = await getFareCentsForToday(env, f.fare_type);
          return { ...f, price_cents_today: resolved.price_cents };
        }));
        return withCors(json({ fares: withToday, special_day: special ? { mode: special.mode, label: special.label } : null, programs: publicPrograms(env) }));
      }

      // ---- public: reduced-fare programs ----
      if (pathname === "/programs" && method === "GET") {
        return withCors(json({ programs: publicPrograms(env) }));
      }

      // ---- reduced-fare applications (signed-in customer) ----
      if (pathname === "/applications" && method === "GET") {
        const ctx = await requireUser(request, env);
        if (!ctx) return withCors(err("Unauthorized", 401));
        const rows = await env.DB.prepare(
          "SELECT * FROM reduced_fare_applications WHERE user_id = ? ORDER BY created_at DESC"
        ).bind(ctx.user.id).all();
        return withCors(json({ applications: rows.results.map(r => ({ ...r, reviewed_by: undefined })) }));
      }

      if (pathname === "/applications" && method === "POST") {
        const ctx = await requireUser(request, env);
        if (!ctx) return withCors(err("Unauthorized", 401));
        const body = await request.json().catch(() => ({}));
        const { app, error } = validateApplication(body);
        if (error) return withCors(err(error));

        const card = await env.DB.prepare("SELECT * FROM cards WHERE card_number = ? AND user_id = ?").bind(app.card_number, ctx.user.id).first();
        if (!card) return withCors(err("That card isn't linked to your account", 404));
        if (effectiveCategory(card) === app.program) return withCors(err(`This card already has ${PROGRAMS[app.program].label} fares`, 409));
        const open = await env.DB.prepare(
          `SELECT 1 FROM reduced_fare_applications WHERE card_number = ? AND status IN (${APP_OPEN_STATUSES.map(() => "?").join(",")})`
        ).bind(app.card_number, ...APP_OPEN_STATUSES).first();
        if (open) return withCors(err("This card already has an application in review", 409));
        const recent = await env.DB.prepare("SELECT COUNT(*) AS n FROM reduced_fare_applications WHERE user_id = ? AND created_at > ?")
          .bind(ctx.user.id, now() - 86400).first();
        if (recent && recent.n >= 5) return withCors(err("Too many applications today — please try again tomorrow", 429));

        const id = uuid();
        await env.DB.prepare(
          `INSERT INTO reduced_fare_applications
             (id, user_id, card_number, program, full_name, address_line1, address_line2, city, state, postal_code, email, phone, school_name, status, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?)`
        ).bind(id, ctx.user.id, app.card_number, app.program, app.full_name, app.address_line1, app.address_line2,
               app.city, app.state, app.postal_code, app.email, app.phone, app.school_name, now(), now()).run();
        return withCors(json({ ok: true, id, status: "pending" }));
      }

      const withdrawMatch = pathname.match(/^\/applications\/([^/]+)\/withdraw$/);
      if (withdrawMatch && method === "POST") {
        const ctx = await requireUser(request, env);
        if (!ctx) return withCors(err("Unauthorized", 401));
        const row = await env.DB.prepare("SELECT * FROM reduced_fare_applications WHERE id = ? AND user_id = ?").bind(withdrawMatch[1], ctx.user.id).first();
        if (!row) return withCors(err("Application not found", 404));
        if (!APP_OPEN_STATUSES.includes(row.status)) return withCors(err("Only applications still in review can be withdrawn", 409));
        await env.DB.prepare("UPDATE reduced_fare_applications SET status = 'withdrawn', updated_at = ? WHERE id = ?").bind(now(), row.id).run();
        return withCors(json({ ok: true }));
      }

      // ---- Device: register reader modules ----
      if (pathname === "/device/register" && method === "POST") {
        const device = await authDevice(request, env);
        if (!device) return withCors(err("Invalid or revoked device key", 401));
        const body = await request.json().catch(() => ({}));
        if (!Array.isArray(body.modules) || !body.modules.length) {
          return withCors(err(`modules must be a non-empty array, from: ${ALLOWED_MODULES.join(", ")}`));
        }
        const modules = [...new Set(body.modules.map(String))];
        const bad = modules.filter(m => !ALLOWED_MODULES.includes(m));
        if (bad.length) return withCors(err(`Unknown module(s): ${bad.join(", ")}. Allowed: ${ALLOWED_MODULES.join(", ")}`));
        await env.DB.prepare(
          "UPDATE devices SET model = ?, firmware = ?, modules = ?, registered_at = ?, last_seen_at = ? WHERE device_id = ?"
        ).bind(String(body.model || "").slice(0, 100) || null, String(body.firmware || "").slice(0, 100) || null,
               JSON.stringify(modules), now(), now(), device.device_id).run();
        return withCors(json({ ok: true, device_id: device.device_id, kind: device.kind, label: device.label, modules }));
      }

      // ---- Val100: validate a card tap ----
      if (pathname === "/validate" && method === "POST") {
        const body = await request.json();
        const device = await authDevice(request, env);
        if (!device && env.REQUIRE_DEVICE_AUTH === "true") return withCors(err("A valid X-Device-Key is required", 401));
        if (device && device.kind !== "validator") return withCors(err("This device isn't registered as a validator", 403));

        const module = body.module || null;
        if (device && module && !deviceAllows(device, module)) {
          return withCors(json({ approved: false, reason: "module_not_registered" }, 403));
        }
        const validatorId = device ? device.device_id : body.validator_id;

        const resolved = await resolveCard(env, module, body.value ?? body.card_number);
        if (!resolved.card_number) {
          if (device) await logUnknownScan(env, resolved.identifier, module, device.device_id);
          return withCors(json({ approved: false, reason: "unknown_card", identifier: resolved.identifier }));
        }
        const result = await processCardTap(env, { cardNumber: resolved.card_number, validatorId, inputMethod: module });
        return withCors(json(result));
      }

      // ---- Val100: validate a scanned ticket ----
      if (pathname === "/validate-ticket" && method === "POST") {
        const body = await request.json();
        const device = await authDevice(request, env);
        if (!device && env.REQUIRE_DEVICE_AUTH === "true") return withCors(err("A valid X-Device-Key is required", 401));
        if (device && device.kind !== "validator") return withCors(err("This device isn't registered as a validator", 403));
        const module = body.module || null;
        if (device && module && !deviceAllows(device, module)) {
          return withCors(json({ approved: false, reason: "module_not_registered" }, 403));
        }
        const validator_id = device ? device.device_id : body.validator_id;
        const code = body.code;

        const validator = validator_id
          ? await env.DB.prepare("SELECT * FROM validators WHERE validator_id = ?").bind(validator_id).first() : null;
        if (validator && validator.status === "out_of_service") {
          return withCors(json({ approved: false, reason: "validator_out_of_service" }));
        }
        const ticket = await env.DB.prepare("SELECT * FROM tickets WHERE code = ?").bind(code).first();
        if (!ticket) return withCors(json({ approved: false, reason: "unknown_ticket" }));
        if (ticket.status !== "active" || ticket.rides_remaining <= 0) {
          return withCors(json({ approved: false, reason: ticket.status === "expired" ? "expired" : "used" }));
        }

        await touchValidator(env, validator_id);
        const ridesLeft = ticket.rides_remaining - 1;
        await env.DB.prepare(
          "UPDATE tickets SET rides_remaining = ?, status = ?, last_used_at = ?, last_used_validator_id = ? WHERE code = ?"
        ).bind(ridesLeft, ridesLeft > 0 ? "active" : "used", now(), validator_id, code).run();

        return withCors(json({
          approved: true, reason: "ticket_accepted", ticket_type: ticket.ticket_type, rides_remaining: ridesLeft,
        }));
      }

      // ---- Top-up kiosk: look up a card ----
      if (pathname === "/kiosk/lookup" && method === "POST") {
        const device = await authDevice(request, env);
        if (!device) return withCors(err("Invalid or revoked device key", 401));
        if (device.kind !== "topup") return withCors(err("This device isn't registered as a top-up kiosk", 403));
        const { module, value } = await request.json();
        if (!["nfc", "barcode", "manual"].includes(module)) return withCors(err("module must be 'nfc', 'barcode' or 'manual'"));
        if (!deviceAllows(device, module)) return withCors(err("module_not_registered", 403));

        const resolved = await resolveCard(env, module, value);
        if (!resolved.card_number) {
          await logUnknownScan(env, resolved.identifier, module, device.device_id);
          return withCors(json({ found: false, identifier: resolved.identifier }));
        }
        const row = await env.DB.prepare("SELECT * FROM cards WHERE card_number = ?").bind(resolved.card_number).first();
        const card = {
          card_number: row.card_number, balance_cents: row.balance_cents, status: row.status,
          pass_type: row.pass_type, pass_expires_at: row.pass_expires_at, fare_category: effectiveCategory(row),
        };
        return withCors(json({ found: true, identifier: resolved.identifier, card }));
      }

      // ---- Top-up kiosk: add stored value ----
      if (pathname === "/kiosk/topup" && method === "POST") {
        const device = await authDevice(request, env);
        if (!device) return withCors(err("Invalid or revoked device key", 401));
        if (device.kind !== "topup") return withCors(err("This device isn't registered as a top-up kiosk", 403));
        const { card_number, amount_cents, module } = await request.json();
        if (!Number.isInteger(amount_cents) || amount_cents <= 0 || amount_cents > TOPUP_MAX_CENTS) {
          return withCors(err(`amount_cents must be a whole number between 1 and ${TOPUP_MAX_CENTS}`));
        }
        const card = await env.DB.prepare("SELECT * FROM cards WHERE card_number = ?").bind(card_number).first();
        if (!card) return withCors(err("Card not found", 404));
        if (card.status !== "active") return withCors(err(`Card is ${card.status}`, 409));

        const newBalance = card.balance_cents + amount_cents;
        await env.DB.prepare("UPDATE cards SET balance_cents = ? WHERE card_number = ?").bind(newBalance, card_number).run();
        await recordTransaction(env, {
          cardNumber: card_number, type: "add_value", amountCents: amount_cents, balanceAfter: newBalance,
          validatorId: device.device_id, note: `kiosk:${device.device_id}`, inputMethod: module || null,
        });
        await syncWalletPassBalance(env, card_number, newBalance);
        return withCors(json({ ok: true, added_cents: amount_cents, balance_cents: newBalance }));
      }

      // ---- public: a validator's current status ----
      const validatorStatusMatch = pathname.match(/^\/validators\/([^/]+)\/status$/);
      if (validatorStatusMatch && method === "GET") {
        const v = await env.DB.prepare("SELECT * FROM validators WHERE validator_id = ?").bind(validatorStatusMatch[1]).first();
        return withCors(json({ status: v ? v.status : "in_service" }));
      }

      // =========================== ADMIN ===========================

      // ---- reduced-fare applications: list ----
      if (pathname === "/admin/applications" && method === "GET") {
        const admin = await requireAdmin(request, env);
        if (!admin) return withCors(await denyAdmin(request, env));
        const status = url.searchParams.get("status");
        const base = `SELECT a.*, c.fare_category AS card_fare_category, u.email AS account_email
                      FROM reduced_fare_applications a
                      LEFT JOIN cards c ON c.card_number = a.card_number
                      LEFT JOIN users u ON u.id = a.user_id`;
        const rows = status === "open"
          ? await env.DB.prepare(`${base} WHERE a.status IN ('pending','appointment') ORDER BY a.created_at ASC LIMIT 200`).all()
          : status && APP_STATUSES.includes(status)
            ? await env.DB.prepare(`${base} WHERE a.status = ? ORDER BY a.created_at DESC LIMIT 200`).bind(status).all()
            : await env.DB.prepare(`${base} ORDER BY a.created_at DESC LIMIT 200`).all();
        return withCors(json(rows.results));
      }

      // ---- reduced-fare applications: review (appointment / approve / deny / revoke) ----
      const adminAppMatch = pathname.match(/^\/admin\/applications\/([^/]+)$/);
      if (adminAppMatch && method === "PATCH") {
        const admin = await requireAdmin(request, env);
        if (!admin) return withCors(await denyAdmin(request, env));
        const app = await env.DB.prepare("SELECT * FROM reduced_fare_applications WHERE id = ?").bind(adminAppMatch[1]).first();
        if (!app) return withCors(err("Application not found", 404));
        const body = await request.json().catch(() => ({}));
        const status = body.status;
        if (!["pending", "appointment", "approved", "denied", "revoked"].includes(status)) {
          return withCors(err("status must be pending, appointment, approved, denied or revoked"));
        }
        const note = body.admin_note === undefined ? app.admin_note : (cleanText(body.admin_note, 500) || null);
        const expiresAt = Number.isInteger(body.category_expires_at) && body.category_expires_at > now() ? body.category_expires_at : null;

        if (status === "approved") {
          await env.DB.prepare("UPDATE cards SET fare_category = ?, fare_category_expires_at = ? WHERE card_number = ?")
            .bind(app.program, expiresAt, app.card_number).run();
          await env.DB.prepare("UPDATE reduced_fare_applications SET status = 'replaced', updated_at = ? WHERE card_number = ? AND status = 'approved' AND id != ?")
            .bind(now(), app.card_number, app.id).run();
        } else if (app.status === "approved" && ["denied", "revoked"].includes(status)) {
          await env.DB.prepare("UPDATE cards SET fare_category = 'standard', fare_category_expires_at = NULL WHERE card_number = ? AND fare_category = ?")
            .bind(app.card_number, app.program).run();
        }
        await env.DB.prepare(
          "UPDATE reduced_fare_applications SET status = ?, admin_note = ?, reviewed_by = ?, reviewed_at = ?, updated_at = ? WHERE id = ?"
        ).bind(status, note, admin.user.id, now(), now(), app.id).run();

        if (status === "approved" || app.status === "approved") {
          const card = await env.DB.prepare("SELECT balance_cents FROM cards WHERE card_number = ?").bind(app.card_number).first();
          if (card) ctx.waitUntil(syncWalletPassBalance(env, app.card_number, card.balance_cents));
        }
        return withCors(json({ ok: true, status }));
      }

      // ---- create a card ----
      if (pathname === "/admin/cards" && method === "POST") {
        const admin = await requireAdmin(request, env);
        if (!admin) return withCors(await denyAdmin(request, env));
        const body = await request.json();
        let cardNumber = body.card_number;
        if (cardNumber) {
          if (!CARD_ID_RE.test(cardNumber)) return withCors(err("card_number must match BP + 10 digits, e.g. BP3542942903"));
          const exists = await env.DB.prepare("SELECT 1 FROM cards WHERE card_number = ?").bind(cardNumber).first();
          if (exists) return withCors(err("That card number is already in use", 409));
        } else {
          cardNumber = await generateUniqueCardNumber(env);
        }

        let userId = null;
        if (body.email) {
          const existingUser = await env.DB.prepare("SELECT * FROM users WHERE lower(email) = lower(?)").bind(body.email).first();
          if (existingUser) userId = existingUser.id;
        }

        await env.DB.prepare(
          "INSERT INTO cards (card_number, user_id, assigned_email, balance_cents, created_at) VALUES (?, ?, ?, ?, ?)"
        ).bind(cardNumber, userId, userId ? null : (body.email || null), body.initial_balance_cents || 0, now()).run();

        return withCors(json({ card_number: cardNumber }));
      }

      // ---- look up / edit a card ----
      const cardMatch = pathname.match(/^\/admin\/cards\/([^/]+)$/);
      if (cardMatch && (method === "GET" || method === "PATCH")) {
        const admin = await requireAdmin(request, env);
        if (!admin) return withCors(await denyAdmin(request, env));
        const cardNumber = cardMatch[1];

        if (method === "GET") {
          const row = await env.DB.prepare("SELECT * FROM cards WHERE card_number = ?").bind(cardNumber).first();
          if (!row) return withCors(err("Not found", 404));
          const card = await decorateCard(env, row);
          const owner = card.user_id ? await env.DB.prepare("SELECT email, first_name, last_name FROM users WHERE id = ?").bind(card.user_id).first() : null;
          const txns = await env.DB.prepare("SELECT * FROM transactions WHERE card_number = ? ORDER BY created_at DESC LIMIT 50").bind(cardNumber).all();
          const identifiers = await env.DB.prepare("SELECT identifier, kind, created_at FROM card_identifiers WHERE card_number = ? ORDER BY created_at").bind(cardNumber).all();
          let applications = [];
          try {
            applications = (await env.DB.prepare("SELECT id, program, status, full_name, created_at FROM reduced_fare_applications WHERE card_number = ? ORDER BY created_at DESC LIMIT 10").bind(cardNumber).all()).results;
          } catch (e) {}
          return withCors(json({ card, owner, transactions: txns.results, identifiers: identifiers.results, applications }));
        }

        const body = await request.json();
        if ("fare_category" in body && !CATEGORIES.includes(body.fare_category)) {
          return withCors(err(`fare_category must be one of: ${CATEGORIES.join(", ")}`));
        }
        const fields = [], values = [];
        for (const key of ["balance_cents", "pass_type", "pass_expires_at", "status", "assigned_email", "fare_category", "fare_category_expires_at"]) {
          if (key in body) { fields.push(`${key} = ?`); values.push(body[key]); }
        }
        if (!fields.length) return withCors(err("Nothing to update"));
        values.push(cardNumber);
        await env.DB.prepare(`UPDATE cards SET ${fields.join(", ")} WHERE card_number = ?`).bind(...values).run();
        if ("balance_cents" in body) {
          await recordTransaction(env, { cardNumber, type: "admin_adjust", amountCents: 0, balanceAfter: body.balance_cents, note: `admin:${admin.user.id}` });
          await syncWalletPassBalance(env, cardNumber, body.balance_cents);
        } else if ("fare_category" in body) {
          const c = await env.DB.prepare("SELECT balance_cents FROM cards WHERE card_number = ?").bind(cardNumber).first();
          if (c) ctx.waitUntil(syncWalletPassBalance(env, cardNumber, c.balance_cents));
        }
        return withCors(json({ ok: true }));
      }

      // ---- inspector: look up a ticket ----
      const inspectTicketMatch = pathname.match(/^\/admin\/tickets\/([^/]+)$/);
      if (inspectTicketMatch && method === "GET") {
        const admin = await requireAdmin(request, env);
        if (!admin) return withCors(await denyAdmin(request, env));
        const ticket = await env.DB.prepare("SELECT * FROM tickets WHERE code = ?").bind(inspectTicketMatch[1]).first();
        if (!ticket) return withCors(err("Ticket not found", 404));
        const type = await env.DB.prepare("SELECT * FROM ticket_types WHERE type_id = ?").bind(ticket.ticket_type).first();
        return withCors(json({ ticket, type_label: type ? type.label : ticket.ticket_type }));
      }

      // ---- inspector: manually charge a fare (same logic as a real tap) ----
      if (pathname === "/admin/inspect/charge-fare" && method === "POST") {
        const admin = await requireAdmin(request, env);
        if (!admin) return withCors(await denyAdmin(request, env));
        const { card_number } = await request.json();
        if (!card_number) return withCors(err("card_number is required"));
        const result = await processCardTap(env, { cardNumber: card_number, manualBy: admin.user.id, inputMethod: "manual" });
        return withCors(json(result));
      }

      // ---- inspector: penalty fare ----
      if (pathname === "/admin/inspect/penalty" && method === "POST") {
        const admin = await requireAdmin(request, env);
        if (!admin) return withCors(await denyAdmin(request, env));
        const { card_number, ticket_code, amount_cents, reason } = await request.json();
        if (!Number.isInteger(amount_cents) || amount_cents <= 0) return withCors(err("amount_cents must be a positive integer"));

        let newBalance = null;
        if (card_number) {
          const card = await env.DB.prepare("SELECT * FROM cards WHERE card_number = ?").bind(card_number).first();
          if (!card) return withCors(err("Card not found", 404));
          newBalance = card.balance_cents - amount_cents;
          await env.DB.prepare("UPDATE cards SET balance_cents = ? WHERE card_number = ?").bind(newBalance, card_number).run();
          await recordTransaction(env, {
            cardNumber: card_number, type: "penalty", amountCents: -amount_cents, balanceAfter: newBalance,
            note: `inspector:${admin.user.id}${reason ? ` — ${reason}` : ""}`,
          });
          await syncWalletPassBalance(env, card_number, newBalance);
        }

        await env.DB.prepare(
          `INSERT INTO citations (id, card_number, ticket_code, amount_cents, reason, issued_by, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?)`
        ).bind(uuid(), card_number || null, ticket_code || null, amount_cents, reason || null, admin.user.id, now()).run();

        return withCors(json({ ok: true, new_balance_cents: newBalance }));
      }

      // ---- admin: device registry ----
      if (pathname === "/admin/devices" && method === "GET") {
        const admin = await requireAdmin(request, env);
        if (!admin) return withCors(await denyAdmin(request, env));
        const rows = await env.DB.prepare(
          "SELECT device_id, kind, label, status, model, firmware, modules, registered_at, last_seen_at, created_at FROM devices ORDER BY created_at"
        ).all();
        return withCors(json(rows.results.map(d => ({ ...d, modules: deviceModules(d) }))));
      }

      if (pathname === "/admin/devices" && method === "POST") {
        const admin = await requireAdmin(request, env);
        if (!admin) return withCors(await denyAdmin(request, env));
        const { device_id, kind, label } = await request.json();
        if (!/^[A-Za-z0-9_-]{3,40}$/.test(device_id || "")) return withCors(err("device_id must be 3-40 letters, numbers, - or _"));
        if (!["validator", "topup"].includes(kind)) return withCors(err("kind must be 'validator' or 'topup'"));
        const exists = await env.DB.prepare("SELECT 1 FROM devices WHERE device_id = ?").bind(device_id).first();
        if (exists) return withCors(err("A device with that ID already exists", 409));
        const apiKey = generateDeviceKey();
        await env.DB.prepare(
          "INSERT INTO devices (device_id, kind, label, api_key_hash, created_at) VALUES (?, ?, ?, ?, ?)"
        ).bind(device_id, kind, label || null, await sha256Hex(apiKey), now()).run();
        return withCors(json({ device_id, kind, api_key: apiKey }));
      }

      const deviceMatch = pathname.match(/^\/admin\/devices\/([^/]+)$/);
      if (deviceMatch && method === "PATCH") {
        const admin = await requireAdmin(request, env);
        if (!admin) return withCors(await denyAdmin(request, env));
        const body = await request.json();
        if (body.status && !["active", "revoked"].includes(body.status)) return withCors(err("status must be 'active' or 'revoked'"));
        const fields = [], values = [];
        for (const key of ["label", "status"]) if (key in body) { fields.push(`${key} = ?`); values.push(body[key]); }
        if (!fields.length) return withCors(err("Nothing to update"));
        values.push(decodeURIComponent(deviceMatch[1]));
        await env.DB.prepare(`UPDATE devices SET ${fields.join(", ")} WHERE device_id = ?`).bind(...values).run();
        return withCors(json({ ok: true }));
      }

      const rotateMatch = pathname.match(/^\/admin\/devices\/([^/]+)\/rotate-key$/);
      if (rotateMatch && method === "POST") {
        const admin = await requireAdmin(request, env);
        if (!admin) return withCors(await denyAdmin(request, env));
        const deviceId = decodeURIComponent(rotateMatch[1]);
        const exists = await env.DB.prepare("SELECT 1 FROM devices WHERE device_id = ?").bind(deviceId).first();
        if (!exists) return withCors(err("Device not found", 404));
        const apiKey = generateDeviceKey();
        await env.DB.prepare("UPDATE devices SET api_key_hash = ? WHERE device_id = ?").bind(await sha256Hex(apiKey), deviceId).run();
        return withCors(json({ device_id: deviceId, api_key: apiKey }));
      }

      // ---- admin: link an NFC tag UID to a card ----
      const identifiersMatch = pathname.match(/^\/admin\/cards\/([^/]+)\/identifiers$/);
      if (identifiersMatch && method === "POST") {
        const admin = await requireAdmin(request, env);
        if (!admin) return withCors(await denyAdmin(request, env));
        const cardNumber = decodeURIComponent(identifiersMatch[1]);
        const { identifier } = await request.json();
        const card = await env.DB.prepare("SELECT 1 FROM cards WHERE card_number = ?").bind(cardNumber).first();
        if (!card) return withCors(err("Card not found", 404));
        const norm = normalizeIdentifier("nfc", identifier);
        if (norm.kind !== "nfc_uid") return withCors(err("That doesn't look like an NFC tag ID (expected hex like 04A3B2C1, MF04A3B2C1 or 04:A3:B2:C1)"));
        const taken = await env.DB.prepare("SELECT card_number FROM card_identifiers WHERE identifier = ?").bind(norm.value).first();
        if (taken && taken.card_number !== cardNumber) return withCors(err(`That tag is already linked to ${taken.card_number}`, 409));
        await env.DB.prepare("INSERT OR IGNORE INTO card_identifiers (identifier, card_number, kind, created_at) VALUES (?, ?, 'nfc_uid', ?)")
          .bind(norm.value, cardNumber, now()).run();
        await env.DB.prepare("DELETE FROM unknown_scans WHERE identifier = ?").bind(norm.value).run();
        return withCors(json({ ok: true, identifier: norm.value }));
      }

      const identifierDeleteMatch = pathname.match(/^\/admin\/identifiers\/(.+)$/);
      if (identifierDeleteMatch && method === "DELETE") {
        const admin = await requireAdmin(request, env);
        if (!admin) return withCors(await denyAdmin(request, env));
        await env.DB.prepare("DELETE FROM card_identifiers WHERE identifier = ?").bind(decodeURIComponent(identifierDeleteMatch[1])).run();
        return withCors(json({ ok: true }));
      }

      // ---- admin: unknown scans ----
      if (pathname === "/admin/unknown-scans" && method === "GET") {
        const admin = await requireAdmin(request, env);
        if (!admin) return withCors(await denyAdmin(request, env));
        const rows = await env.DB.prepare("SELECT * FROM unknown_scans ORDER BY last_seen_at DESC LIMIT 50").all();
        return withCors(json(rows.results));
      }
      const unknownDeleteMatch = pathname.match(/^\/admin\/unknown-scans\/(.+)$/);
      if (unknownDeleteMatch && method === "DELETE") {
        const admin = await requireAdmin(request, env);
        if (!admin) return withCors(await denyAdmin(request, env));
        await env.DB.prepare("DELETE FROM unknown_scans WHERE identifier = ?").bind(decodeURIComponent(unknownDeleteMatch[1])).run();
        return withCors(json({ ok: true }));
      }

      // ---- list/search all cards ----
      if (pathname === "/admin/cards" && method === "GET") {
        const admin = await requireAdmin(request, env);
        if (!admin) return withCors(await denyAdmin(request, env));
        const q = url.searchParams.get("q");
        const baseSql = `
          SELECT cards.*, users.email AS owner_email, users.first_name AS owner_first_name, users.last_name AS owner_last_name
          FROM cards LEFT JOIN users ON cards.user_id = users.id`;
        const cards = q
          ? await env.DB.prepare(`${baseSql} WHERE cards.card_number LIKE ? OR cards.assigned_email LIKE ? OR users.email LIKE ? ORDER BY cards.created_at DESC LIMIT 100`)
              .bind(`%${q}%`, `%${q}%`, `%${q}%`).all()
          : await env.DB.prepare(`${baseSql} ORDER BY cards.created_at DESC LIMIT 100`).all();
        return withCors(json(cards.results));
      }

      // ---- bulk credit / bulk pass ----
      if (pathname === "/admin/cards/bulk-credit" && method === "POST") {
        const admin = await requireAdmin(request, env);
        if (!admin) return withCors(await denyAdmin(request, env));
        const { amount_cents } = await request.json();
        if (!Number.isInteger(amount_cents) || amount_cents === 0) return withCors(err("amount_cents must be a non-zero integer"));
        await env.DB.prepare("UPDATE cards SET balance_cents = balance_cents + ?").bind(amount_cents).run();
        await env.DB.prepare(
          `INSERT INTO transactions (id, card_number, type, amount_cents, balance_after_cents, note, created_at)
           SELECT ?, card_number, 'bulk_credit', ?, balance_cents, ?, ? FROM cards`
        ).bind(uuid(), amount_cents, `admin:${admin.user.id}`, now()).run();

        const walleted = await env.DB.prepare("SELECT card_number, balance_cents FROM cards WHERE wallet_serial IS NOT NULL").all();
        ctx.waitUntil(Promise.all(walleted.results.map(c => syncWalletPassBalance(env, c.card_number, c.balance_cents))));

        return withCors(json({ ok: true }));
      }

      if (pathname === "/admin/cards/bulk-pass" && method === "POST") {
        const admin = await requireAdmin(request, env);
        if (!admin) return withCors(await denyAdmin(request, env));
        const { fare_type } = await request.json();
        if (!["day", "week"].includes(fare_type)) return withCors(err("fare_type must be 'day' or 'week'"));
        const fare = await env.DB.prepare("SELECT * FROM fares WHERE fare_type = ?").bind(fare_type).first();
        const expiresAt = now() + fare.duration_days * 86400;
        await env.DB.prepare("UPDATE cards SET pass_type = ?, pass_expires_at = ?").bind(fare_type, expiresAt).run();
        return withCors(json({ ok: true, pass_expires_at: expiresAt }));
      }

      // ---- fares ----
      if (pathname === "/admin/fares" && method === "GET") {
        const admin = await requireAdmin(request, env);
        if (!admin) return withCors(await denyAdmin(request, env));
        return withCors(json((await env.DB.prepare("SELECT * FROM fares").all()).results));
      }
      const fareMatch = pathname.match(/^\/admin\/fares\/([^/]+)$/);
      if (fareMatch && method === "PATCH") {
        const admin = await requireAdmin(request, env);
        if (!admin) return withCors(await denyAdmin(request, env));
        const { price_cents } = await request.json();
        await env.DB.prepare("UPDATE fares SET price_cents = ? WHERE fare_type = ?").bind(price_cents, fareMatch[1]).run();
        return withCors(json({ ok: true }));
      }

      // ---- ticket types ----
      if (pathname === "/admin/ticket-types" && method === "GET") {
        const admin = await requireAdmin(request, env);
        if (!admin) return withCors(await denyAdmin(request, env));
        return withCors(json((await env.DB.prepare("SELECT * FROM ticket_types ORDER BY created_at").all()).results));
      }
      if (pathname === "/admin/ticket-types" && method === "POST") {
        const admin = await requireAdmin(request, env);
        if (!admin) return withCors(await denyAdmin(request, env));
        const { type_id, label, price_cents, rides_included } = await request.json();
        if (!type_id || !label || !Number.isInteger(price_cents)) return withCors(err("type_id, label, and price_cents are required"));
        await env.DB.prepare(
          `INSERT INTO ticket_types (type_id, label, price_cents, rides_included, created_at) VALUES (?, ?, ?, ?, ?)
           ON CONFLICT(type_id) DO UPDATE SET label = excluded.label, price_cents = excluded.price_cents, rides_included = excluded.rides_included`
        ).bind(type_id, label, price_cents, rides_included || 1, now()).run();
        return withCors(json({ ok: true }));
      }
      const ticketTypeMatch = pathname.match(/^\/admin\/ticket-types\/([^/]+)$/);
      if (ticketTypeMatch && method === "PATCH") {
        const admin = await requireAdmin(request, env);
        if (!admin) return withCors(await denyAdmin(request, env));
        const body = await request.json();
        const fields = [], values = [];
        for (const key of ["label", "price_cents", "rides_included", "active"]) {
          if (key in body) { fields.push(`${key} = ?`); values.push(body[key]); }
        }
        if (!fields.length) return withCors(err("Nothing to update"));
        values.push(ticketTypeMatch[1]);
        await env.DB.prepare(`UPDATE ticket_types SET ${fields.join(", ")} WHERE type_id = ?`).bind(...values).run();
        return withCors(json({ ok: true }));
      }

      // ---- special days ----
      if (pathname === "/admin/special-days" && method === "GET") {
        const admin = await requireAdmin(request, env);
        if (!admin) return withCors(await denyAdmin(request, env));
        const days = await env.DB.prepare("SELECT * FROM special_days ORDER BY date").all();
        const overrides = await env.DB.prepare("SELECT * FROM special_day_fares").all();
        return withCors(json({ days: days.results, overrides: overrides.results }));
      }
      if (pathname === "/admin/special-days" && method === "POST") {
        const admin = await requireAdmin(request, env);
        if (!admin) return withCors(await denyAdmin(request, env));
        const { date, mode, label, overrides } = await request.json();
        if (!date || !["free", "override"].includes(mode)) return withCors(err("date and mode ('free'|'override') are required"));
        await env.DB.prepare(
          `INSERT INTO special_days (date, mode, label) VALUES (?, ?, ?)
           ON CONFLICT(date) DO UPDATE SET mode = excluded.mode, label = excluded.label`
        ).bind(date, mode, label || null).run();
        await env.DB.prepare("DELETE FROM special_day_fares WHERE date = ?").bind(date).run();
        if (mode === "override" && Array.isArray(overrides)) {
          for (const o of overrides) {
            await env.DB.prepare("INSERT INTO special_day_fares (date, fare_type, price_cents) VALUES (?, ?, ?)")
              .bind(date, o.fare_type, o.price_cents).run();
          }
        }
        return withCors(json({ ok: true }));
      }
      const specialDayMatch = pathname.match(/^\/admin\/special-days\/([\d-]+)$/);
      if (specialDayMatch && method === "DELETE") {
        const admin = await requireAdmin(request, env);
        if (!admin) return withCors(await denyAdmin(request, env));
        await env.DB.prepare("DELETE FROM special_day_fares WHERE date = ?").bind(specialDayMatch[1]).run();
        await env.DB.prepare("DELETE FROM special_days WHERE date = ?").bind(specialDayMatch[1]).run();
        return withCors(json({ ok: true }));
      }

      // ---- validators ----
      if (pathname === "/admin/validators" && method === "GET") {
        const admin = await requireAdmin(request, env);
        if (!admin) return withCors(await denyAdmin(request, env));
        return withCors(json((await env.DB.prepare("SELECT * FROM validators ORDER BY validator_id").all()).results));
      }
      const validatorMatch = pathname.match(/^\/admin\/validators\/([^/]+)$/);
      if (validatorMatch && method === "PATCH") {
        const admin = await requireAdmin(request, env);
        if (!admin) return withCors(await denyAdmin(request, env));
        const { status, fare_mode, override_price_cents, label } = await request.json();
        if (status && !["in_service", "out_of_service"].includes(status)) return withCors(err("invalid status"));
        if (fare_mode && !["normal", "free", "override"].includes(fare_mode)) return withCors(err("invalid fare_mode"));
        if (fare_mode === "override" && !Number.isInteger(override_price_cents)) return withCors(err("override_price_cents required for override mode"));

        await env.DB.prepare(
          `INSERT INTO validators (validator_id, status, fare_mode, override_price_cents, label, last_seen_at)
           VALUES (?, ?, ?, ?, ?, ?)
           ON CONFLICT(validator_id) DO UPDATE SET
             status = COALESCE(excluded.status, validators.status),
             fare_mode = COALESCE(excluded.fare_mode, validators.fare_mode),
             override_price_cents = CASE WHEN excluded.fare_mode = 'override' THEN excluded.override_price_cents ELSE validators.override_price_cents END,
             label = COALESCE(excluded.label, validators.label)`
        ).bind(validatorMatch[1], status || "in_service", fare_mode || "normal", override_price_cents ?? null, label || null, now()).run();
        return withCors(json({ ok: true }));
      }

      return withCors(err("Not found", 404));
    } catch (e) {
      return withCors(err(`Server error: ${e.message}`, 500));
    }
  },
};
