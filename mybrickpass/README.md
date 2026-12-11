# MyBrickPass — repo map

```
brickpass-worker/                         ← Worker repo (api.mybrickpass.citymetro.xyz)
├── src/index.js                          ← the whole Worker (replaces your current worker file)
└── db/migrations/
    └── 0006_reduced_fares_and_sso_link.sql   ← run ONCE before deploying the Worker (additive only)

brickpass-v3/                             ← Pages repo (mybrickpass.citymetro.xyz)
├── index.html          /               landing page (balance check, today's fares, programs)
├── account.html        /account        sign-in + My Account (cards, add value, passes, wallet, activity, applications)
├── reduced-fare.html   /reduced-fare   Senior / Student K-12 / LIFE info
├── tickets.html        /tickets        digital tickets (restyled, same API calls)
├── admin.html          /admin          + Applications tab, fare category on cards, Google removed
├── inspector.html      /inspector      fare type on lookups, Google removed
├── kiosk/index.html    /kiosk/         new validator messages for reduced fares only
├── assets/portal.css   shared styles (citymetro.xyz tokens/components)
├── assets/portal.js    API base, header/footer, helpers, card face
├── assets/account.js   My Account logic
├── assets/hero.svg     copied from citymetro.xyz
├── _redirects          /tickets/index.html → /tickets, /apply → /account#apply, /dashboard → /account
└── logo.png, favicon.ico, SECURITY.md (unchanged)
```

## Deploy order
1. Run the migration against the production D1 database.
2. Deploy the Worker. `ALLOWED_ORIGINS` must include `https://mobile.citymetro.xyz`.
3. Deploy Pages.

## Worker variables (new / changed)
| Variable | Default | What it does |
|---|---|---|
| `AUTHENTIK_TRUST_EMAIL` | `true` | Trust Authentik's email even when `email_verified` is false. `false` = require verified. |
| `SENIOR_FARE_CENTS` | `50` | Senior one-way fare |
| `LIFE_FARE_CENTS` | `25` | LIFE fare after the free rides |
| `LIFE_FREE_RIDES_PER_MONTH` | `25` | LIFE free rides, reset on the 1st |
| `FARE_TIMEZONE` | `America/Los_Angeles` | When a LIFE month starts |
| `APP_ISSUERS` / `APP_CLIENT_IDS` | City Metro app values | Which City Metro app tokens to accept |
| `GOOGLE_CLIENT_ID` | — | Legacy only. Unset = Google bearer tokens refused. |
| `YAHOO_CLIENT_ID` / `YAHOO_CLIENT_SECRET` | — | No longer used; safe to delete. |

## Compatibility
Every existing route, method and response field is unchanged; responses only gain fields
(`fare_category`, `fare_category_effective`, `life_free_rides_*`, `fare_cents`, `applications`, `programs`).
`/auth/yahoo/start` and `/auth/yahoo/callback` still exist and hand off to Authentik.
Standard cards are charged exactly as before. New tap reasons only happen on reduced-fare cards:
`student_free`, `life_free_ride`, `reduced_fare_free`.

New routes: `GET /programs`, `GET /cards/:n/transactions`, `GET|POST /applications`,
`POST /applications/:id/withdraw`, `GET /admin/applications?status=open|pending|appointment|approved|denied`,
`PATCH /admin/applications/:id` `{status, admin_note, category_expires_at}`.
