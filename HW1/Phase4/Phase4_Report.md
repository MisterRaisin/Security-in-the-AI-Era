# Phase 4: DAST-Based Vulnerability Discovery

**Application:** Saleor 3.23.50, commit `441357f16bac9cf38005b9447508a7cdfb80cc72`, local Docker instance only. GraphQL API at `http://localhost:8000/graphql/`; dashboard `saleor-dashboard` 3.23.46 at `http://localhost:9000/dashboard/`. **Scope:** injection and XSS. All source paths are relative to `saleor/`.

All findings below are **tool-reported or produced by controlled manual tests on the local instance.** Final classification is in Phase 5; the consolidated matrix is in Phase 6.

---

## 6.1 Tools and Configuration

| Tool | Version | Role |
|---|---|---|
| OWASP ZAP | 2.17.0 (`zaproxy/zap-stable`, image built 2026-11-03), run headless via the Automation Framework | Crawl/explore the GraphQL API, passive scan, guided active scan (injection + XSS policy) |
| sqlmap | 1.9.11 (PyPI, run in `python:3.12-slim`) | Focused SQL-injection testing of the five search/filter parameters |
| Mailpit | 1.34.0 (`axllent/mailpit`) | Local SMTP sink, to capture the order-confirmation emails for the HTML-injection test (L7) |
| Manual harness | Node 24 + `playwright-core` 1.48.2 driving the installed Google Chrome 158 | Scripted GraphQL requests and dashboard rendering checks (sinks that automated DAST cannot judge) |
| Date of testing | 2026-11-27 | |

**Why a guided scan and a manual harness, not only a point-and-shoot scan.** Saleor exposes a **single GraphQL endpoint**. A classic DAST spider sees one URL and one POST body; it has no form fields, no query-string parameters and no links to follow. ZAP's GraphQL add-on compensates by generating one operation per schema field, but (as §6.2 shows) the overwhelming majority of those generated operations are rejected by GraphQL validation, channel rules or permissions **before any Saleor resolver runs**. So the DAST work here is in three layers:

1. **ZAP default exploration** of the whole schema (anonymous) — to measure, honestly, how little an unguided GraphQL scan actually reaches.
2. **ZAP guided active scan** — 22 hand-built *valid* requests, one per Phase 1 input, every user-controlled value passed as a GraphQL **variable** so ZAP injects into exactly the right place, scanned with an injection + XSS-only policy.
3. **sqlmap + a manual harness** — to drive each Phase 1 source-to-sink flow with controlled payloads and inspect the real sink (the database row, the raw email, the dashboard DOM/console), which is the only way to settle a stored-XSS or interpreter-injection question.

### Local deployment and test data

The stack is the five services in `docker-compose.local.yml` (api, worker, db, redis, dashboard) plus a local Mailpit container on the same Docker network. Reproduction:

```bash
docker compose -f docker-compose.local.yml up -d
docker run -d --name phase4-mailpit --network saleor_default axllent/mailpit:latest
node Phase4/scripts/setup_apps.mjs        # two API "App" accounts (scanner, attacker)
node Phase4/scripts/setup_fixtures.mjs    # probe attributes/product/page/page-type
```

Two Saleor **App** tokens are used (created by `setup_apps.mjs`, stored in the git-ignored `Phase4/config/.tokens.json`):

| App | Permissions | Represents |
|---|---|---|
| `phase4-zap-scanner` | all | the authenticated scanner for staff-only operations (orders, attributes, page/product writes) |
| `phase4-attacker` | `MANAGE_PRODUCTS`, `MANAGE_PAGES` | the limited stored-XSS attacker of models #2 / #4 |

**Recorded configuration changes** (local instance only): the User Emails and Admin Emails plugins were pointed at Mailpit (`host=phase4-mailpit, port=1025`) and a staff notification recipient linked to the admin user was added, so the order-confirmation emails are actually sent and captured (test M12). The dummy payment gateway (`mirumee.payments.dummy`) was already active in the sample data and was used to complete guest checkouts. A database snapshot was taken before Phase 4 (`pg_dump -Fc`) and is kept outside the repo.

---

## 6.2 Application Exploration (coverage)

### Step 1 — ZAP default GraphQL exploration (anonymous)

Plan `config/zap_plan_api_explore.yaml`. ZAP could **not** import the schema from live introspection — graphene 2 serialises four enum default values as strings (`ThumbnailSizeRoundingEnum = "NEAREST"` …), which graphql-java rejects — so the exploration imports the SDL committed in the repo at the pinned commit (`saleor/saleor/graphql/schema.graphql`). This is itself a finding about scanning GraphQL: **the scanner's own schema parser can reject a valid live schema.**

ZAP generated **2,473 operations**. Coverage was computed from the HAR export (`scripts/har_coverage.mjs`, decoding ZAP's base64 response bodies):

| Outcome of the generated request | Count (optional args off) |
|---|---|
| `validation_error` (unknown arg, wrong type, missing required arg, subscriptions-as-webhooks) | 1,209 |
| `permission_denied` (staff-only field hit anonymously) | 1,058 |
| **`executed` (resolver ran)** | **187** |
| `query_cost_rejected` | 13 |
| `resolver_error` | 6 |

Only **43 of 463 root fields** ran their resolver even once. Target operations such as `products`, `orders`, `checkoutComplete`, `pageCreate` were generated but **rejected before execution**: `orders`/`draftOrders` returned permission-denied; `products` failed with *"More than one channel exists. Specify which channel to use."*; `category`/`collection`/`product` failed with *"At least one of arguments is required: 'id', 'slug', …"*. **Conclusion: an unguided GraphQL scan barely reaches Saleor's input-processing code**, because valid calls need a channel, an object selector, a permission token, and well-typed arguments at once. This is the central reason Steps 2–3 are needed. Full data: `scan/zap/explore_anon*/`.

### Step 2 — guided seed set

`scripts/build_seed_har.mjs` builds **22 valid requests**, one per Phase 1 input, and sends each once to prove it executes (HTTP 200, no `errors`) before the scan. All 22 pass this baseline (`scan/zap/seeded/seed_baseline.md`). Coverage of the Phase 1 attack surface:

| Component | Seeded operations |
|---|---|
| C1 product search/filter | `products(search)`, `products(filter.search)`, `products(where.name)`, `productVariants(filter.search)`, `product(slug)`, `collections`, `categories` |
| C2 EditorJS content | `pages(filter.search)`, `pageCreate(content)`, `productUpdate(description)` |
| C3 order search / checkout | `orders(search)`, `orders(filter.customer)`, `draftOrders(search)`, `checkoutCreate(email, address fields)` |
| C4 attribute values | `attributes(search)`, `productUpdate(plainText / richText / file)` |
| other inputs | `tokenCreate`, `accountRegister`, `customers(search)`, `staffUsers(filter.search)` |

Each user value is a GraphQL **variable**, so ZAP's JSON-variant injection targets exactly the Phase 1 source and nothing structural. Staff seeds carry a `Bearer __TOKEN__` placeholder that ZAP's replacer rule swaps for the scanner-App token at run time (the token never touches a tracked file).

---

## 6.3 Results

### 6.3.1 ZAP guided active scan

Plan `config/zap_plan_api_active_seeded.yaml` — active-scan policy with **only** the injection and XSS rules enabled (SQLi, NoSQL, OS-command, code, SSTI, LDAP, XPath, XXE, CRLF, SSI, EL, format-string; reflected + persistent XSS), everything else off. Raw reports: `scan/zap/seeded/zap_api_active_seeded.{html,json,xml,md}`; flattened in `..._alerts.csv`.

| ZAP rule | Alert | Instances | Risk/Conf | Assessment |
|---|---|---|---|---|
| 40018 | SQL Injection | 2 | High / Medium | **Likely false positive** → verified FP (D1) |
| 40012 | Cross Site Scripting Weakness (Reflected in **JSON** Response) | 57 | Low / Low | **Likely false positive** (JSON API) → verified FP (D2) |
| 10021 | X-Content-Type-Options header missing | 5 | Low / Medium | out of scope (not injection/XSS); informational |

No injection/XSS rule produced a Medium+ confidence true positive. The two SQLi alerts and the 57 "reflected XSS in JSON" alerts are examined and refuted below.

### 6.3.2 sqlmap

`scripts/run_sqlmap.sh` ran sqlmap against raw-request templates for the five search/filter parameters (`config/sqlmap/Q1…Q5.req`), `--level=5 --risk=3 --technique=BEUST --dbms=PostgreSQL`. For **all five** parameters sqlmap reported *"(custom) POST parameter 'JSON #1' does not seem to be injectable … all tested parameters do not appear to be injectable."* Logs: `scan/sqlmap/Q*.log`.

| Finding ID | Tool | URL / endpoint | Parameter | Vuln type | Test input (representative) | Observed response | Initial assessment |
|---|---|---|---|---|---|---|---|
| D1 | ZAP 40018 | `/graphql/` (`tokenCreate`, `products`) | `seed` (query string); `products.search` | SQL injection | `?seed=…" AND "1"="1` / `"…="2`; `search:"juice%"` vs `"juiceXYZ…"` | boolean pair "succeeded" per ZAP's text match | **Likely FP** |
| D2 | ZAP 40012 | `/graphql/` (all 22 seeds) | 57 JSON fields | Reflected XSS | `<scrIpt>alert(1);</scRipt>` | payload echoed inside the JSON body | **Likely FP** |
| D3 | sqlmap | `/graphql/` | `products/productVariants/orders` search + `orders` customer filter | SQLi (BEUST) | sqlmap BEUST payloads | not injectable (all 5) | **Negative (no SQLi)** |
| D4 | Manual (L1) | `products(search:)` | `search` | tsquery interpreter injection | `"apple juice\"` , `"\"` | `syntax error in tsquery` / `there is no escaped character` (DB `ProgrammingError`) | **Potentially valid** |
| D5 | Manual (L7) | guest checkout → order emails | `shippingAddress.firstName` | Stored HTML injection (email) | `<b data-p4=1>P4-INJECT</b>` | rendered **unescaped** in customer **and** staff email HTML | **Potentially valid (confirmed)** |
| D6 | Manual (L8) | `checkoutCreate(shippingAddress.phone)` | `phone` | `%`-format string | `%(x)s` , `%d` | error message *"'x'"* / *"%d format: … not dict"* | **Needs investigation** |
| D7 | Manual (L11) | `productUpdate(attributes.file)` | `file` | off-storage URL / stored link | `<root>https://example.invalid/…` | returned verbatim as `file.url` | **Needs investigation** |
| D8 | Manual (L9) | checkout/`accountRegister` `redirectUrl` | `redirectUrl` | URL scheme injection → email `href` | `javascript://localhost/…` | **accepted** by `validate_storefront_url` | **Needs investigation (likely low)** |

---

## 6.4 Manual Testing

All manual tests are scripted and reproducible; each logs the exact request and raw response. Scripts in `scripts/`, logs/summaries in `manual/`.

### M01 — ZAP SQLi alert on the `seed` parameter (D1) → false positive
The `seed` value is a query-string parameter ZAP added only to give each seed its own Sites-tree node; Saleor **ignores the query string on a POST** to `/graphql/`. Sending `tokenCreate` 6 times with `seed` = base / `" AND "1"="1` / `" AND "1"="2` produced **2 distinct response bodies, driven only by Saleor's login-attempt throttling** (`INVALID_CREDENTIALS` → `LOGIN_ATTEMPT_DELAYED`), not by the injected condition. The parameter is never parsed, so the boolean "difference" ZAP measured is noise. **FP.**

### M02 — SQL / LIKE metacharacters in search and customer filters → no SQL effect
`products(search:)` with `'`, `"`, `;--`, `' OR '1'='1`, `%`, `_` never changes result **structure**; the count changes only where the string changes **full-text semantics** (e.g. `juice' OR '1'='1` tokenises to `juice or 1 1`, broadening the search to 16 products; `juice' AND '1'='2` narrows to 1). `orders(filter:{customer:})` and `orders(search:)` behave identically through the custom `ILIKE` lookup: `%`, `_`, `\` are treated as literals (0 matches for a bare `%`), confirming the wildcard escaping. No payload produced an SQL error or out-of-scope rows. Confirms **D3** and the Phase 2 "not SQLi" conclusion.

### M03 — L1 tsquery interpreter injection (D4) → confirmed (low impact)
The deny-list `_sanitize_word` (`core/search.py:22`) strips `()&|!:<>'*` but **not `\`**. Observed:

| Input (`search:`) | Result |
|---|---|
| `juice\` | HTTP 200, 4 results (trailing `\` neutralises the `:*` prefix operator — altered semantics) |
| `\` | HTTP 200, 0 results |
| `"apple juice\"` | HTTP 200, body error **`syntax error in tsquery: "(apple <-> juice\)"`** (`ProgrammingError`) |
| `"juice\"` | HTTP 200, body error **`there is no escaped character: "juice\"`** |

User input reaches the PostgreSQL `tsquery` parser as a backslash escape and both **changes the query structure** and **raises a database error**. The HTTP status stays 200 (GraphQL wraps the error), and with `DEBUG=True` the error message and stack trace are returned in the body; with `DEBUG=False` it becomes an "Internal Server Error". No SQL injection and no data access. **Confirms L1 (low impact).** Log: `manual/M01_04_api_injection.log`.

### M04 — L8 `%`-format directives in `address.phone` (D6)
An anonymous checkout `phone` of `%(x)s`, `%d`, `%(phone)s` produces GraphQL errors *"'x'"*, *"%d format: a real number is required, not dict"* — i.e. the raw `phone` is used as a Python `%`-format template while `params` is a dict (`graphql/account/i18n.py:95`), so attacker-chosen format directives are evaluated and leak into the error message. This is a format-string issue confined to the validation error text (no memory disclosure in Python's `%` on a dict). **Needs-investigation / low.**

### M05–M10, M12 — stored-content and email sinks (attacker App = `MANAGE_PRODUCTS` + `MANAGE_PAGES`)
Inert markers only: quote/apostrophe characters (attribute-breakout test), `data-*` marker attributes, and `console.log('P4…')` handlers (no `alert`, no network). `scripts/m05_10_stored_content.mjs`, `m09_file_url.mjs`, `m12_email.mjs`, `m12b_staff_email.mjs`, `m11b_dashboard.mjs`.

| Test | LLM finding | What was checked | Result |
|---|---|---|---|
| M05 | L2 | `onclick` in `pageCreate` response vs fresh query vs DB row | present in the **mutation response only**; DB and re-query are **clean** → sanitizer runs on the DB copy only; the response/webhook path is self-XSS for the creator |
| M06 | L3 | quote survives in EditorJS `alignment` / `caption` / `service` / block `id` (stored JSON) | survives in **all four** (no value allow-list) — weakness real at storage |
| M07 | L4 | quote survives in the EditorJS image-URL **host** vs **path** | survives in the **host**, not the path (path is percent-encoded) — matches the urllib3 analysis |
| M08 | L6 | `onclick` in the DB after the **create** path vs the **update (`bulk_update`)** path | **absent on both** → the sanitizer runs on `bulk_update` too → **L6 false positive, confirmed** |
| M09 | L11 | file-attribute URL after the storage-root prefix | `…/media/https://example.invalid/x.pdf` and `…/media///example.invalid/x.pdf` returned **verbatim** as `file.url`; a `javascript:` remainder is **neutralised** (routed through storage, percent-encoded) → off-storage **link** injection, not XSS |
| M10 | L12 | `plainText` stored and returned raw | stored raw in the DB **and** returned raw in the JSON response (correct for a JSON API) |
| M12 | **L7** | guest-checkout `firstName` in the order-confirmation emails | **rendered unescaped** in both the **customer** ("Order #21 details") and **staff** ("Order 22 details") email HTML bodies |

### M11 — does the dashboard execute any stored payload? (the real stored-XSS sink)
The dashboard (React, 3.23.46) is the only in-environment HTML renderer. Logged in as the superuser, each stored item was opened, collapsed sections expanded, the body hovered, and the console + DOM inspected (`scripts/m11b_dashboard.mjs`, `m11c_l4img.mjs`). **No `console.log('P4…')` ever fired** and **no attribute breakout node was ever created.**

| Finding | Dashboard behaviour (evidence) | Verdict in the dashboard |
|---|---|---|
| L12 `plainText` | `<img src=x onerror="console.log('P4-L12')">` shown as **literal text inside the attribute input field** — screenshot `evidence/screenshots/m11b_product_attributes.png` | **not exploitable (React escapes)** |
| L4 image-URL host | image block `src` rendered as `src="https://&quot;data-p4-host=&quot;p4host/p.png"` — the `"` is a literal character in the property, **no new attribute**, only `class` + `src` present (`manual/M11c_l4_img.txt`) | **not exploitable** |
| L3 attr fields | EditorJS renders `alignment` via its own tune, not into an HTML attribute; markers appear as plain text (`m11b_page_showall.png`) | **not exploitable** |
| L11 file link | shown as the label "probe.pdf"; off-storage href not rendered as a navigable link | **not XSS** (link injection only) |
| L2 content | response path is self-XSS for the creator; not persisted | **not a cross-user sink** |

### M13 — L9 `redirectUrl` scheme (D8)
`validate_storefront_url` probed via the anonymous `accountRegister.redirectUrl` (same validator as the checkout `redirectUrl` that becomes the email `order_details_url`):

| `redirectUrl` | Verdict |
|---|---|
| `http://localhost:9000/order/`, `https://localhost:9000/x` | accepted (allowed host) |
| `http://evil.example.com/x`, `//evil.example.com/x` | **rejected** (host not in `ALLOWED_CLIENT_HOSTS`) |
| `javascript://localhost/%0aconsole.log(1)` | **accepted** (host allowed; **scheme not checked**) |
| `data:…`, `not a url`, `/relative/only` | rejected (no RFC-1808 host) |

The phishing-host variant is blocked; a non-http scheme with an allowed host is accepted and reaches the email `href`. Whether it executes depends entirely on the mail client (essentially all refuse `javascript:` hrefs). **Needs-investigation / low**, matching the Phase 5 code analysis. Summary: `manual/M13_url_validation_summary.md`.

---

## 6.5 Findings Table (consolidated DAST)

PV = potentially valid, FI = needs investigation, FP = likely false positive.

| ID | Vulnerability type | URL / endpoint | Parameter | Tool | Test input | Observed result | Initial assessment |
|---|---|---|---|---|---|---|---|
| D1 | SQL injection | `/graphql/` | `seed`, `search` | ZAP 40018 | `" AND "1"="1` / `juice%` | difference caused by throttling / full-text semantics, not SQL | **FP** |
| D2 | Reflected XSS | `/graphql/` | 57 JSON fields | ZAP 40012 | `<scrIpt>alert(1)</scRipt>` | echoed in a JSON (`application/json`) body, never HTML | **FP** |
| D3 | SQL injection | `/graphql/` | 5 search/filter params | sqlmap | BEUST payloads | not injectable | **FP/negative** |
| D4 (=L1) | tsquery interpreter injection | `products/orders(search:)` | `search` | manual | `"apple juice\"` | tsquery syntax error / structure change | **PV (low)** |
| D5 (=L7) | Stored HTML injection (email) | guest checkout → order emails | `firstName` etc. | manual + Mailpit | `<b data-p4>` | unescaped in customer + staff email | **PV (confirmed)** |
| D6 (=L8) | `%`-format string | `checkoutCreate` | `phone` | manual | `%(x)s` | format directive evaluated in error text | **FI (low)** |
| D7 (=L11) | Off-storage/stored link via file URL | `productUpdate(attributes.file)` | `file` | manual | `<root>https://example.invalid/…` | returned verbatim; dashboard shows label only | **FI** (link injection; not XSS) |
| D8 (=L9) | URL scheme → email `href` | `redirectUrl` | `redirectUrl` | manual | `javascript://localhost/…` | accepted by the validator | **FI (low)** |
| — (L2/L3/L4/L12) | Stored XSS candidates | dashboard sinks | — | manual (M05–M12) | inert markers | **no execution in the dashboard** | **FP/unconfirmed in dashboard** |

---

## 6.6 Comparison with LLM (Phase 2) and SAST (Phase 3)

| Underlying issue | LLM (P2) | SAST / Bandit (P3) | DAST (P4) | Note |
|---|---|---|---|---|
| L1 tsquery injection | ✔ (both A/B) | ✗ | ✔ (manual M03; **error reproduced**) | Neither ZAP nor sqlmap flagged it — no rule models the `tsquery` language; found only by driving the input and reading the DB error. |
| L7 email HTML injection | ✔ | ✗ | ✔ (manual M12, **end-to-end**) | The strongest finding; reachable only by completing a checkout and reading the raw email — exactly what a spider does not do. |
| L6 `bulk_update` bypass | ✔ (FI) | ✗ | ✔ **refuted** (M08) | DAST turned an LLM "investigate" into a confirmed FP by comparing DB rows on both write paths. |
| L11 off-storage file URL | ✔ | ✗ | ✔ (M09) — link injection, not XSS | |
| L2/L3/L4/L12 stored-XSS candidates | ✔ | ✗ | ✔ **not executed** in the dashboard (M05–M12) | DAST supplied the missing browser evidence the LLM could not. |
| L8 phone format string | ✔ (A only) | ✗ | ✔ (M04) | |
| L9 redirect scheme | ✔ | ✗ | ✔ (M13) | |
| SA1 f-string SQL (`discount/models.py`) | ✗ | ✔ (B608) | ✗ | Not reachable by DAST: the value is an `int` length; outside the Phase 2 file set. |
| ZAP D1/D2 alerts | ✗ | ✗ | ✔ (but **FP**) | Pure DAST noise; no counterpart in LLM or SAST. |

**What DAST added.** Zero *new* true vulnerabilities over the LLM, and 59 automated false positives (2 SQLi + 57 "XSS-in-JSON"). Its real value was **verification**: it reproduced L1 as a live database error, proved L7 end-to-end in captured emails, and — through manual dashboard testing — showed that none of the stored-XSS candidates (L2, L3, L4, L11, L12) execute in the only in-environment renderer. The automated scanners (ZAP active rules, sqlmap) found **nothing exploitable**; every true or interesting result came from manual tests driven by the Phase 1 flows and the Phase 2 hypotheses.

**What DAST missed and why.** The automated rules are built for REST/HTML apps: a boolean-SQLi rule that string-matches response differences mis-fires on a full-text search and on a throttled login; an XSS rule keys on reflected markup but the API only ever returns `application/json`; no rule models PostgreSQL `tsquery`, nh3/EditorJS, pybars `strlist`, or a React dashboard. sqlmap could not find SQLi because there is none — every query uses bound parameters. The GraphQL coverage problem (§6.2) means an unguided scan never even reaches the interesting resolvers.

## Appendix: Phase 4 artifacts

| Path | Content |
|---|---|
| `Phase4/config/zap_plan_api_explore*.yaml` | ZAP exploration plans (optional args on/off) |
| `Phase4/config/zap_plan_api_active_seeded.yaml` | ZAP guided active-scan plan (injection + XSS policy) |
| `Phase4/config/sqlmap/Q*.req` | sqlmap raw-request templates (token placeholder) |
| `Phase4/scan/zap/explore_anon*/` (HARs gzipped) | exploration HAR (`.har.gz`), passive report, coverage CSV/MD |
| `Phase4/scan/zap/seeded/` | seed HAR, baseline, active-scan reports (html/json/xml/md), alerts CSV |
| `Phase4/scan/sqlmap/Q*.log` | sqlmap output per parameter |
| `Phase4/manual/M*.log`, `M*_summary.md` | manual test transcripts and summaries |
| `Phase4/manual/email_order2*_*.{json,html}` | captured order-confirmation emails (L7) |
| `Phase4/evidence/screenshots/*.png` | dashboard rendering evidence (L12/L4/L3) |
| `Phase4/scripts/*` | all test scripts (Node) |

Reproduce: `docker compose -f docker-compose.local.yml up -d`, then `bash Phase4/scripts/run_zap.sh zap_plan_api_explore.yaml`, `bash Phase4/scripts/run_zap_seeded.sh`, `bash Phase4/scripts/run_sqlmap.sh`, and `node Phase4/scripts/m01_04_api_injection.mjs` … `m13_url_validation.mjs`.
