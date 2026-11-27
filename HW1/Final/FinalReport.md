# LLM-Assisted Detection and Verification of Injection and XSS Vulnerabilities in Saleor

**Home Assignment 1, final report.**

| Group member | ID |
|---|---|
| Yuval Rosiner | 209783786 |
| Saar Zelevski | 323131037 |

Application under test: Saleor 3.23.50, Git commit `441357f16bac9cf38005b9447508a7cdfb80cc72`. All testing was done on a local Docker instance only. Source paths are relative to `saleor/` unless noted.
- **Line numbers:** they refer to commit 441357f before the Phase 7 fixes. With `Phase7/remediation.patch` applied, lines in `core/search.py` and `plugins/email_common.py` shift slightly.
- **Attached evidence:** the phase folders `Phase1/` to `Phase7/` are submitted with this report. They hold the complete prompts, responses, scan reports and test logs that this report cites.

---

## 1. Executive Summary

| Item | Value |
|---|---|
| Application / version | Saleor 3.23.50 (commit `441357f16b…`), a headless e-commerce backend |
| Main technologies | Python 3.12, Django 5.2.19, GraphQL (graphene 2), PostgreSQL 15 full-text search (`tsvector`/`tsquery`), Celery and Redis, the nh3 sanitizer, EditorJS, pybars (Handlebars) email templates; the React dashboard 3.23.46 as the browser renderer |
| LLM used | Anthropic Claude Opus 5.5 (`claude-opus-5-5`), through the Claude Code CLI in headless mode with no tools |
| SAST tool | Bandit 1.9.4 |
| DAST tools | OWASP ZAP 2.17.0, sqlmap 1.9.11, Mailpit 1.34 (mail sink), scripted manual tests (Node and Chrome) |
| Findings reported, LLM | 13 unique (9 in both experiments, 1 only in A, 3 only in B) |
| Findings reported, SAST | 96 Bandit results in total, 1 of them in scope (SQL, B608) |
| Findings reported, DAST | ZAP: 2 SQL injection and 57 "XSS in JSON" alerts; sqlmap: 0 of 5 parameters injectable; 13 manual tests, which produced 5 findings (D4–D8) |
| Unique issues after merging | 16 |
| Confirmed | 2 vulnerabilities (F1 tsquery injection, F2 email HTML injection) and 1 low-severity link injection (F4) |
| Fixed | F1 and F2 (Phase 7), at the root cause, re-tested and re-scanned |

**Main conclusions.**
- **The LLM found every real issue.** All three confirmed issues were first reported by the LLM. None of its cited files, functions or snippets were invented.
- **SAST and automated DAST found nothing real.** Bandit's single in-scope result is a false positive (an `int` interpolated into SQL). All 59 ZAP injection and XSS alerts are false positives, because ZAP's reflected-XSS and boolean-SQLi checks do not fit a JSON GraphQL API. sqlmap found none of the five search parameters injectable, because every query uses bound parameters.
- **DAST mattered for verification.** Controlled manual tests reproduced F1 as a live PostgreSQL error and showed F2 end to end in captured emails. They also showed that the remaining stored-XSS candidates do not execute in the dashboard, which is the only renderer in our environment.
- **Saleor is well protected against classic injection.** We found no SQL, NoSQL, OS command or template injection. The ORM parameterises every query, and the dangerous Python APIs that Bandit checks for do not appear in the code.

![Findings flagged vs. confirmed, by approach](figures/findings_by_approach.svg)

![Final classification of the 16 unique issues](figures/classification.svg)

---

## 2. Application Selection and Description

### 2.1 Overview
Saleor is an open-source, API-first e-commerce platform. It exposes a single GraphQL endpoint on top of the Django ORM and has no server-rendered storefront. We chose it for three reasons:
- It is a real application.
- Its user input is processed by database queries, HTML sanitizers and email templates, which gives a meaningful injection and XSS attack surface. Examples are product and order search, rich-text content, checkout, and product attributes.
- It runs locally with Docker Compose.

The selection proposal is `Application_Selection.md`.

### 2.2 Technology stack

| Component | Technology / version |
|---|---|
| Programming language | Python 3.12 |
| Framework | Django 5.2.19, graphene (GraphQL, v2) |
| Database | PostgreSQL 15 (full-text `tsvector`/`tsquery`) |
| Async / cache | Celery 5.5.3, Redis 7 |
| Web server | Uvicorn 0.32.1 (ASGI), serving `/graphql/` |
| Frontend (renderer only) | React, `saleor-dashboard` 3.23.46 (not analyzed; used as the XSS sink) |
| Other | nh3 HTML sanitizer, EditorJS block model (pydantic 2.12.5), pybars email templates, urllib3 |

### 2.3 Installation and configuration
The stack is the five services in `docker-compose.local.yml` (api, worker, db, redis, dashboard), built from the pinned submodule:

```bash
docker compose -f docker-compose.local.yml build
docker compose -f docker-compose.local.yml run --rm api python3 manage.py migrate
docker compose -f docker-compose.local.yml run --rm api python3 manage.py populatedb --createsuperuser
docker compose -f docker-compose.local.yml up -d   # API :8000/graphql/, dashboard :9000/dashboard/
```

For Phase 4 we also made the following local changes, all scripted in `Phase4/scripts/`:
- **Mail sink:** a local Mailpit container was added on the same Docker network.
- **API accounts:** two App accounts were created: a scanner with all permissions, and an attacker with only `MANAGE_PRODUCTS` and `MANAGE_PAGES`.
- **Email plugins:** both were pointed at Mailpit.
- **Staff recipient:** a staff notification recipient was linked to the admin user.

### 2.4 Selected components

| # | Component | Entry points | Vulnerability class |
|---|---|---|---|
| C1 | Product search and filtering | `products(search/filter/where)`, `productVariants`, `collections`, `categories` | full-text (`tsquery`) / SQL injection |
| C2 | Rich-text content (EditorJS) | `pageCreate/Update`, `productCreate/Update` `content`/`description` | stored XSS |
| C3 | Order search, checkout and email | `orders(search/filter)`, `checkoutCreate/Complete`, order emails | SQL / LIKE injection, email HTML injection |
| C4 | Product attribute values | `productUpdate(attributes:[{plainText, richText, file}])` | stored XSS |

---

## 3. Application Architecture and Attack Surface

### 3.1 Architecture diagram

![Saleor local test architecture](figures/architecture.svg)

A client sends GraphQL requests to `:8000/graphql/`, either anonymously or with a staff token.
- **Database:** the API resolves queries against PostgreSQL, always with bound parameters.
- **Email:** emails are queued through Celery and Redis to the worker, which renders pybars templates.
- **Browser:** the React dashboard renders stored content.

Only product search and checkout are open to anonymous users; writing content and attributes needs staff permissions. The full Phase 1 reconnaissance, with 12 inputs, 6 source-to-sink flows and probe scripts `p1`–`p4`, is in `Phase1/Phase1_Report.md`.

### 3.2 User-controlled inputs (selection)

| Input | Source | Component / endpoint | Processing |
|---|---|---|---|
| `search` | GraphQL argument | `products`/`orders(search:)` | tokenised → raw `tsquery` string → `to_tsquery` |
| `filter.search`, `where.name` | GraphQL argument | product and order filters | ORM lookups (bound) |
| `customer` | GraphQL argument | `orders(filter:)` | custom `ILIKE` lookup (bound, wildcards escaped) |
| `content` / `description` | EditorJS JSON | `pageCreate`, `product*` | `SanitizedJSONField` → nh3 |
| `attributes[].plainText/richText/file` | JSON | `productUpdate` | stored; `richText` sanitized |
| checkout `shippingAddress.*` (`firstName`, `phone`, …) | JSON | `checkoutCreate/Complete` | stored on the order → email templates |
| `redirectUrl` | JSON | checkout, `accountRegister` | `validate_storefront_url` → email `href` |

### 3.3 Source-to-sink flows
Phase 1 traced six flows:
1. Product and order search → `tsquery`. This flow led to F1.
2. Checkout address → order-confirmation email. This flow led to F2.
3. Order customer filter → `ILIKE`.
4. EditorJS content → nh3.
5. Attribute values → JSON and the dashboard.
6. `redirectUrl` → email link.

The complete traces of the two confirmed flows are in §7.

---

## 4. LLM-Based Vulnerability Discovery

The exact prompt instructions are in Appendix A. The complete prompts (with the inlined source files) and the raw responses are in `Phase2/S1…S4/`.

### 4.1 Configuration

| Item | Value |
|---|---|
| Provider / model | Anthropic, Claude Opus 5.5 (`claude-opus-5-5`) |
| Interface | Claude Code CLI 2.1.330 in headless mode (`claude -p`), no tools, no MCP, a new single-turn session per run |
| Date | 2026-11-22 |
| Design | 4 components × 2 experiments = 8 runs. Each prompt has a role, application context, scope (injection and XSS only), analysis steps, output format, and the inlined source files. |

### 4.2 Experiments A (limited context) and B (extended context)
- **Experiment A** received only the source files and the application name and version.
- **Experiment B** received the same files and also the Phase 1 architecture, attacker models, inputs and candidate source-to-sink flows. Our own probe results were left out so as not to lead the model.

A reported 12 findings (10 unique) and B reported 14 (12 unique).

**Citation accuracy.**
- None of the files, functions or snippets the model cited were invented.
- Minor errors: one line number was off by one, one line range was misread, and one module path was wrong.
- Source mix-up: 7 of the 29 inlined files had been copied from Saleor's `main` branch rather than from 441357f. Line numbers cited from those files can be a few lines off, and the table below gives the corrected numbers. The main sinks are in files that match the pinned commit, so the findings are unaffected.

### 4.3 Comparison of A and B
**Detection was about the same.** A found both main leads (F1 tsquery, F2 email) without any architecture.

**Context helped in three ways:**
- **Prioritisation:** B ranked the anonymous-to-staff email issue first.
- **Attacker model:** B described who can reach each issue more precisely.
- **Precision:** B's hypotheses were more specific, for example the URL host detail in L4.

**Context also had costs.** B focused on the flows it was given and missed the phone format-string issue (L8). It also added three weak findings that turned out to be false positives (L5, L10, L13).

### 4.4 LLM findings

PV = potentially valid, FI = requires further investigation, FP = likely false positive (initial assessment, before verification).

| ID | Type | File and line (sink) | Source | A | B | Initial |
|---|---|---|---|:--:|:--:|---|
| L1 | Injection into PostgreSQL `tsquery` | `core/search.py:22` (sanitizer) → `:168`, `:173` | `products`/`productVariants`/`orders(search:)`, `filter.search` | ✔ | ✔ | PV (low impact) |
| L2 | Stored XSS (downstream) | `core/db/fields.py:25-31`; `graphql/page/mutations/page_create.py:140`, `:143-146` | `pageCreate.content` | ✔ | ✔ | FI |
| L3 | Stored XSS (attribute context) | `core/editorjs/cleaners.py:102-113`; `models.py:81-82`, `:133`, `:296` | EditorJS `alignment`, `id`, `service`, `caption` | ✔ | ✔ | FI |
| L4 | Stored XSS via URL fields | `core/editorjs/cleaners.py:28-45`, `:55` | EditorJS `url`, `embed`, `source` | ✔ | ✔ | FI |
| L5 | Stored XSS (configuration) | `core/cleaners/editorjs.py:46-61` | operator environment variables | — | ✔ | FP |
| L6 | Sanitizer bypass on `bulk_update` | `core/db/fields.py:27-28`; `attribute/models/base.py:331-333`, `:372-375` | `attributes[].richText` (update path) | ✔ | ✔ | FI |
| L7 | Stored HTML injection / XSS in email | `plugins/email_common.py:127-139`; `confirm_order.html:266,273`; `staff_confirm_order.html:332,339` | anonymous checkout address fields | ✔ | ✔ | PV |
| L8 | `%`-format string | `graphql/account/i18n.py:91-100` (`:95`) | address `phone` | ✔ | — | FI |
| L9 | URL injection in an email `href` | `confirm_order.html:95`; `staff_confirm_order.html:197` | `order.order_details_url` | ✔ | ✔ | FI (likely FP) |
| L10 | HTML injection via the `price` helper | `plugins/email_common.py:173-191` | `order.currency` | — | ✔ | FP |
| L11 | Stored XSS / off-storage link via the file URL | `graphql/attribute/utils/type_handlers.py:506-513`, `:527-533`; `graphql/attribute/types.py:223` | `attributes[].file` | ✔ | ✔ | FI |
| L12 | Stored XSS (consumer-dependent) | `graphql/attribute/utils/type_handlers.py:665-674`; `graphql/attribute/types.py:203`, `:908` | `attributes[].plainText` | ✔ | ✔ | FI |
| L13 | Stored XSS: `name` derived from raw rich text | `graphql/attribute/utils/type_handlers.py:693-696` | `attributes[].richText` | — | ✔ | FP |

Both experiments judged these paths not vulnerable:
- SQL injection through `SearchQuery`, because the value is a bound parameter.
- The custom `ILIKE` lookup.
- nh3 against basic HTML payloads.
- SSTI in the email templates.
- OS command injection.

---

## 5. SAST-Based Vulnerability Discovery

### 5.1 Tool and configuration
Bandit 1.9.4 (CPython 3.14.5) scanned the `saleor/` package recursively: 2,635 files, 226,990 lines of code, 0 parse errors. Test code was excluded and nothing was suppressed. The scan ran on a clean `git archive` export of commit 441357f. Configuration and commands: `Phase3/bandit.yaml`, `Phase3/run_bandit.sh`.

There were two runs:
- **Full scan:** all built-in plugins.
- **Scoped scan:** only the injection and XSS plugins:
  - SQL: B608, B610, B611.
  - OS command: B601–B607, B609.
  - Code: B102, B307, B612.
  - XML: B313–B319.
  - XSS and templates: B308, B701–B704.

All of these rules are syntactic AST pattern checks with no taint tracking.

### 5.2 Results
- **Full scan: 96 results** (High 3, Medium 1, Low 92). One is in scope (B608). The other 95 are out of scope:
  - 55 string constants containing "password" or "token" (B105 and B106)
  - 20 `assert` statements
  - 16 uses of `random`
  - 3 MD5 cache keys or query hashes
  - 1 `try/except/continue`
- **Scoped scan: 1 result**, the same B608 hit. Every other injection and XSS plugin returned nothing (output in Appendix C).

### 5.3 Findings table

| ID | Type | File:line | Rule | Source | Sink | Initial |
|---|---|---|---|---|---|---|
| SA1 | SQL injection (CWE-89) | `discount/models.py:477-480` | B608 (Medium / Medium) | `qunatity` (sic) = `len(rules_to_create)`, always an `int` | `cursor.execute(f"… generate_series(1, {qunatity})")` | FP |

### 5.4 Analysis
**SA1.** B608 fired because the constant parts of the f-string match `select … from`, and the f-string is passed directly to `execute`. But the only interpolated value is the integer length of a list, which no request can control.

**What Bandit cannot see.** It has no rules for:
- PostgreSQL `tsquery`
- nh3 or EditorJS
- pybars `strlist`
- URL validators
- data flow across resolvers or Celery tasks

That covers all of the real issues.

**Bandit's real contribution is negative evidence.** None of the dangerous Python APIs it knows appear anywhere in the package: `subprocess`, `eval`/`exec`, `.extra()`/`RawSQL`, `mark_safe`, Jinja2, Mako. This agrees with the LLM's "not vulnerable" conclusions for those classes. No finding was reported by both Bandit and the LLM.

---

## 6. DAST-Based Vulnerability Discovery

Plans, raw reports and transcripts: `Phase4/`.

### 6.1 Tools and configuration
- **OWASP ZAP 2.17.0:** Automation Framework, headless. Exploration plans with optional arguments on and off; a guided active scan with only the injection and XSS rules enabled.
- **sqlmap 1.9.11:** `--level=5 --risk=3 --technique=BEUST` on five search and filter parameters.
- **Mailpit 1.34:** SMTP sink.
- **Manual harness:** Node 24 with playwright-core, driving Chrome 158.

### 6.2 Application exploration
A single GraphQL endpoint gives a classic spider nothing to follow. ZAP's GraphQL add-on generated 2,473 operations from the committed schema file. Live introspection could not be used, because graphene 2 writes four enum default values as strings, which ZAP's parser rejects.

We decoded the responses to see what actually ran. Only 187 operations reached a resolver. The rest failed before any Saleor code ran:
- GraphQL validation errors
- missing channel arguments
- missing object selectors
- permission checks

For example, `orders` returned permission denied, `products` returned "specify a channel", and `product`/`category` returned "id/slug required". An unguided scan therefore reaches very little of the code under test.

We then built 22 valid seed requests, one per Phase 1 input, with every user value passed as a GraphQL variable:
- 21 returned data.
- The login seed (S10) returned the expected `INVALID_CREDENTIALS` error, which still runs the login input through Saleor.

### 6.3 Results
- **ZAP guided active scan:** 2 SQL injection alerts (rule 40018, High/Medium) and 57 "reflected XSS in JSON" alerts (40012, Low/Low), plus 5 out-of-scope header alerts (10021). No true positive.
- **sqlmap:** all five parameters were reported "not injectable". During the time-based tests on Q5, sqlmap lost the connection once and retried; the run then completed.

### 6.4 Manual testing (M01–M13)
All markers were harmless: quote characters, `data-*` attributes and `console.log` calls.

| Test | Target | Result |
|---|---|---|
| M01 | ZAP SQLi alert on `seed` | False positive. The query string is ignored on POST; the "difference" ZAP saw came from login throttling. |
| M02 | SQL and LIKE metacharacters in search and the customer filter | No SQL effect. Counts change only through full-text semantics; `%`, `_` and `\` are literals in the `ILIKE` filter. |
| M03 | L1 tsquery backslash | `"apple juice\"` → `syntax error in tsquery`; `"juice\"` → `there is no escaped character`; `jui` matches 4 products but `jui\` matches 0. Confirmed. |
| M04 | L8 `phone` format string | `%s`, `%(x)s` and `%d` are evaluated into the error message. |
| M05 | L2 page content | `onclick` appears in the mutation response only; the database and a re-query are clean. |
| M06/M07 | L3/L4 EditorJS fields and URL | Quotes survive in attribute-like fields and in the URL host (not the path). |
| M08 | L6 `bulk_update` | The sanitizer runs on the update path too. False positive. |
| M09 | L11 file URL | Off-storage and `//host` URLs are returned verbatim; `javascript:` is neutralised. |
| M10 | L12 `plainText` | Stored and returned raw, as JSON. |
| M11 | Dashboard rendering (L2, L3, L4, L11, L12) | No payload executes. Details in §7. |
| M12/M12b | L7 order emails, end to end | The marker is rendered unescaped in the customer email (order #21) and in the staff email (order #22). Confirmed. |
| M13 | L9 redirect scheme | Foreign host rejected; `javascript://localhost/…` accepted (the scheme is not checked). |

### 6.5 Findings table

| ID | Vulnerability type | URL / endpoint | Parameter | Tool / alert | Test input | Observed result | Initial |
|---|---|---|---|---|---|---|---|
| D1 | SQL injection | `/graphql/` | `seed`, `search` | ZAP 40018 | `" AND "1"="1`, `juice%` | difference caused by throttling and full-text semantics | FP |
| D2 | Reflected XSS | `/graphql/` | 57 JSON fields | ZAP 40012 | `<scrIpt>alert(1)</scRipt>` | echoed inside an `application/json` body | FP |
| D3 | SQL injection | `/graphql/` | 5 search/filter parameters | sqlmap | BEUST payloads | not injectable | FP (negative) |
| D4 (= L1) | tsquery injection | `products(search:)` | `search` | manual, M03 | `"apple juice\"` | tsquery syntax error | PV (low) |
| D5 (= L7) | Stored HTML injection (email) | guest checkout → order emails | `firstName` | manual, M12 | `<b data-p4=1>…</b>` | unescaped in customer and staff emails | PV |
| D6 (= L8) | `%`-format string | `checkoutCreate` | `phone` | manual, M04 | `%(x)s` | directive evaluated in the error text | FI (low) |
| D7 (= L11) | Off-storage link via the file URL | `productUpdate(attributes.file)` | `file` | manual, M09 | `<root>https://example.invalid/…` | returned verbatim | FI |
| D8 (= L9) | URL scheme → email `href` | `accountRegister`, checkout | `redirectUrl` | manual, M13 | `javascript://localhost/…` | accepted by the validator | FI (low) |

---

## 7. Independent Verification and Technical Analysis

This section covers every unique finding, using the F-IDs of the matrix in §8. Full traces with all line references are in `Phase5/Phase5_Report.md`.

### F1 (L1, D4): injection into the PostgreSQL `tsquery` language
- **Reported by:** LLM (both experiments); verified with a manual DAST test. Bandit and the scanners did not report it.
- **Vulnerability type:** injection into a non-SQL interpreter (`tsquery`).
- **File and line:** sanitizer `core/search.py:22` (`_sanitize_word`); query assembly `:126`, `:131`, `:134-138`; sink `:168` (`SearchQuery(..., search_type="raw")`), evaluated at `:173`.
- **Source:** anonymous `products(search:)` (`graphql/product/schema.py:515` → `:531`), `productVariants(search:)` (`:622` → `:633`), `products(filter:{search})`; for staff with `MANAGE_ORDERS`, `orders(search:)` (`graphql/order/schema.py:243-246`).
- **Sink:** `to_tsquery('simple', <bound parameter>)`.
- **Data flow:** `strip_accents` (keeps `\`) → `_tokenize` → `_sanitize_word` → string assembly with `:*`, `&`, `|`, `<->` → `to_tsquery`.
- **Existing controls:** the value is a bound SQL parameter, so SQL injection is not possible. A deny-list removes `()&|!:<>'*` but not `\`, which is the `tsquery` escape character.
- **Verification procedure:** Phase 1 probe `p2`, then test M03 against the running API with crafted search strings.
- **Evidence:** `"apple juice\"` returns a PostgreSQL `ProgrammingError`, *"syntax error in tsquery: `(apple <-> juice\)`"*, with a stack trace (DEBUG on). `jui` matches 4 products and `jui\` matches 0 (request and response in Appendix E).
- **Final classification:** Confirmed (low impact).
- **Security impact:** an anonymous user can change the structure of the search query and trigger a database error on every request; with `DEBUG=True` the error and stack trace are disclosed. No data access.
- **Remediation:** replace the deny-list with an allow-list (fixed in §9).

### F2 (L7, D5): stored HTML injection in order-confirmation emails
- **Reported by:** LLM (both experiments); verified end to end with a manual DAST test. Bandit and the scanners did not report it.
- **Vulnerability type:** stored HTML injection / XSS in a server-rendered email.
- **File and line:** `plugins/email_common.py:127-139` (`format_address`, returns `pybars.strlist` at `:139`); rendering `:227-237`; templates `user_email/default_email_templates/confirm_order.html:266,273` and `admin_email/default_email_templates/staff_confirm_order.html:332,339`.
- **Source:** anonymous checkout `shippingAddress` / `billingAddress` fields such as `firstName` and `streetAddress1`.
- **Sink:** `{{format_address order.shipping_address}}` in the HTML body of the customer and staff emails.
- **Data flow:** `validate_address` (`graphql/account/i18n.py:157`) → `Address` → order → `send_order_confirmation` (`order/notifications.py:411`) → Celery email task → `send_email` → `format_address` → `strlist` → email HTML.
- **Existing controls:** Handlebars `{{ }}` escaping, which is bypassed because the helper returns `strlist`. The address fields are plain `CharField`s, and address validation does not reject `<` or `>`.
- **Verification procedure:** both email plugins were pointed at Mailpit. Two guest checkouts were completed with a harmless marker in `firstName`, and the raw HTML of the resulting emails was read.
- **Evidence:** the customer email for order #21 contains `<b data-p4=1>P4-INJECT</b> Probe<br>1 Main St…` unescaped. The staff email for order #22 contains `<b data-p4s=1>P4-STAFF</b>` unescaped. The neighbouring fields that use normal escaping are escaped (Appendix E).
- **Final classification:** Confirmed.
- **Security impact:** an anonymous customer can inject arbitrary HTML into emails that the store sends to its staff and to any address the customer enters: phishing links, tracking pixels, a spoofed layout. Script execution depends on the mail client. This is the most serious finding.
- **Remediation:** HTML-escape each address line before it is wrapped in `strlist` (fixed in §9).

### F4 (L11, D7): off-storage link through the file attribute URL
- **Reported by:** LLM (both experiments); verified with manual DAST tests M09 and M11.
- **Vulnerability type:** stored link injection. It was reported as possible XSS.
- **File and line:** `graphql/attribute/utils/type_handlers.py:506-513` (prefix check, then `re.sub` of the storage root), `:527-533` (store); `graphql/core/types/common.py:1001-1007` (`File.resolve_url`).
- **Source:** `productUpdate(input:{attributes:[{id, file}]})`, which needs `MANAGE_PRODUCTS`.
- **Sink:** `AttributeValue.file { url }`, returned to API consumers and shown in the dashboard.
- **Data flow:** only the prefix is checked; the remainder after the storage root is stored as given. On output, any value with a host component is returned verbatim.
- **Existing controls:** values without a host are passed through `default_storage.url()`, which neutralises a bare `javascript:` URL.
- **Evidence:** `…/media/https://example.invalid/x.pdf` is returned as `https://example.invalid/x.pdf`, and `…/media///example.invalid/x.pdf` as `//example.invalid/x.pdf`. A `javascript:` remainder comes back as `…/media/javascript%3Avoid(0)`. The dashboard shows the file as the label "probe.pdf", not as a link that runs script.
- **Final classification:** Confirmed as a low-severity link injection. False positive as XSS.
- **Security impact:** a staff user with `MANAGE_PRODUCTS` can make a product's file point to any external host.
- **Remediation:** replace `re.sub` with `removeprefix` and accept only relative storage paths.

### F3 (L2): page `content` sanitized only on the database copy
- **Reported by:** LLM (both experiments). **Type:** stored XSS (downstream). **File and line:** `core/db/fields.py:25-31`; `graphql/page/mutations/page_create.py:137-146`. **Source:** `pageCreate(input:{content})` (`MANAGE_PAGES`). **Sink:** the `pageCreate` response and the `PAGE_CREATED` webhook payload.
- **Controls and data flow:** `SanitizedJSONField` sanitizes only the value written to the database. The unsanitized in-memory instance is returned in the response and passed to the event.
- **Evidence (M05):** `onclick` is present in the mutation response, but absent from an immediate re-query and from the database row. The dashboard did not execute it (M11).
- **Classification:** Unconfirmed. The gap is real, but in our environment it only reaches the creator (self-XSS). The webhook path needs a consumer that we do not run. **Remediation:** sanitize in `clean_input`, or re-fetch the instance before the event and the response.

### F5 (L8, D6): `%`-format string in the `phone` validation error
- **Reported by:** LLM (experiment A only). **File and line:** `graphql/account/i18n.py:91-100` (`:95`). **Source:** anonymous checkout `phone`. **Sink:** the Django `ValidationError` message.
- **Evidence (M04):** `%s` prints the internal params dict `{'address_type': 'shipping'}`, and `%(x)s` and `%d` raise formatting errors whose text is returned.
- **Classification:** Unconfirmed (low). Only the error message sent back to the same requester changes. **Remediation:** pass the raw phone value as a parameter, not as part of the message template.

### F6 (L9, D8): URL scheme not validated for the email link
- **Reported by:** LLM (both experiments). **File and line:** `confirm_order.html:95`, `staff_confirm_order.html:197`; `core/utils/url.py:11-31` (`validate_storefront_url`). **Source:** anonymous `checkoutComplete(redirectUrl:)`. **Sink:** `<a href="{{order.order_details_url}}">`.
- **Evidence (M13):** `http://evil.example.com/x` and `//evil.example.com/x` are rejected, but `javascript://localhost/%0aconsole.log(1)` is accepted.
- **Classification:** Unconfirmed (low). The phishing-host variant is blocked, and mail clients generally refuse `javascript:` links. **Remediation:** also require the scheme to be `http` or `https`.

### F7–F10: stored-XSS candidates refuted by testing

| ID | Finding | Source → sink | Controls and evidence | Classification |
|---|---|---|---|---|
| F7 (L3) | EditorJS attribute-like fields with no value allow-list | `alignment`, `caption`, `service`, block `id` (`core/editorjs/cleaners.py:102-113`) → dashboard | Quotes are stored raw (M06). In the dashboard, `alignment` is applied through EditorJS's own block setting and the other fields are shown as text; no attribute is created and no handler fires (M11). | False positive in the dashboard. The test shows why it does not execute. |
| F8 (L4) | EditorJS image-URL host not encoded | image `url` (`core/editorjs/cleaners.py:28-45`) → dashboard `<img src>` | `"` survives in the host (M07). The dashboard sets `src` as a DOM property: `src="https://&quot;data-p4-host=&quot;p4host/p.png"`, with no new attribute (M11c). | False positive in the dashboard |
| F9 (L12) | `plainText` attribute value | `type_handlers.py:665-674` → dashboard | Stored and returned raw, which is correct for JSON (M10). React shows it as literal text in the input field (screenshot below). | False positive |
| F10 (L6) | Sanitizer bypass on `bulk_update` | `attributes.richText` update → `attribute/models/base.py:372-375` | Django passes `for_save=True` into `Value` inside `Case`/`When`, so `get_db_prep_save` (the sanitizer) runs. M08: no `onclick` in the database row on either the create or the update path. | False positive |

![Dashboard evidence (M11, F9/L12): the stored `plainText` value `<img src=x onerror="console.log('P4-L12')">` is shown as literal text inside the attribute input field. It is not parsed as HTML and no handler fires.](../Phase4/evidence/screenshots/m11b_product_attributes.png)

### F11–F16: scanner results and single-experiment LLM findings

| ID | Reported by | Finding | Verification | Classification |
|---|---|---|---|---|
| F11 (SA1) | SAST (B608) | f-string SQL in `discount/models.py:477-480` | The only caller passes `len(rules_to_create)`, an `int`; the mutation also needs `MANAGE_DISCOUNTS`. | False positive |
| F12 (D1) | DAST (ZAP 40018) | SQL injection on `seed` / `search` | M01: `seed` is never parsed; the response difference came from login throttling. `juice%` vs. a random string differs only through full-text matching. | False positive |
| F13 (D2) | DAST (ZAP 40012) | Reflected XSS in 57 JSON fields | The payload is echoed only inside `application/json` responses, which browsers do not render as HTML. | False positive |
| F14 (L5) | LLM (B only) | EditorJS allow-list widened by environment variables | Only an operator can set these; they are not attacker input. | False positive |
| F15 (L10) | LLM (B only) | `price` helper returns `strlist` | Its input, `order.currency`, is a staff-configured value, not customer input. | False positive |
| F16 (L13) | LLM (B only) | `AttributeValue.name` computed from raw rich text | `name` is built with `editorjs_to_text`, which strips tags. | False positive |

sqlmap's negative result (D3) supports the "no SQL injection" conclusion in F1 and F12. The manual DAST findings D4, D5, D7 and D8 are duplicates of F1, F2, F4 and F6.

---

## 8. Comparison and Evaluation

The full answers to all 11 questions are in `Phase6/Phase6_Report.md`.

### 8.1 Consolidated findings matrix

✔ means the approach reported the issue on its own. "✗ · M03 confirmed" means that no scanner reported it, but a manual test written to check the LLM's hypothesis confirmed or refuted it.

| ID | Type | LLM | SAST | DAST | Final |
|---|---|:--:|:--:|:--:|---|
| F1 | tsquery injection | ✔ | ✗ | ✗ · M03 confirmed | Confirmed (low) |
| F2 | email HTML injection | ✔ | ✗ | ✗ · M12 confirmed | Confirmed |
| F3 | page content sanitizer gap | ✔ | ✗ | ✗ · M05 partial | Unconfirmed |
| F4 | off-storage file URL | ✔ | ✗ | ✗ · M09 confirmed | Confirmed (link, low); FP as XSS |
| F5 | `phone` format string | ✔ (A) | ✗ | ✗ · M04 partial | Unconfirmed (low) |
| F6 | redirect scheme → `href` | ✔ | ✗ | ✗ · M13 partial | Unconfirmed (low) |
| F7 | EditorJS attribute fields | ✔ | ✗ | ✗ · M06/M11 refuted | False positive (dashboard) |
| F8 | EditorJS URL host | ✔ | ✗ | ✗ · M07/M11 refuted | False positive (dashboard) |
| F9 | `plainText` attribute | ✔ | ✗ | ✗ · M10/M11 refuted | False positive |
| F10 | `bulk_update` bypass | ✔ | ✗ | ✗ · M08 refuted | False positive |
| F11 | f-string SQL (`discount`) | ✗ | ✔ (B608) | ✗ | False positive |
| F12 | ZAP SQLi alerts | ✗ | ✗ | ✔ (40018) | False positive |
| F13 | ZAP XSS-in-JSON alerts | ✗ | ✗ | ✔ (40012) | False positive |
| F14 | EditorJS configuration (L5) | ✔ (B) | ✗ | ✗ | False positive |
| F15 | `price` helper (L10) | ✔ (B) | ✗ | ✗ | False positive |
| F16 | `name` from rich text (L13) | ✔ (B) | ✗ | ✗ | False positive |

### 8.2 Discussion (summary)
1. **Which approach identified the most confirmed vulnerabilities?** The LLM, which reported all three confirmed issues.
2. **Which produced the most false positives?** Automated DAST: 59 ZAP alerts. The LLM had 7 and SAST had 1.
3. **Found only by the LLM:** F1–F10 and F14–F16.
4. **Found only by SAST:** F11, a false positive.
5. **Found only by DAST:** F12 and F13, both false positives.
6. **What was harder for the LLM?** Judging the final sink it could not see: how the dashboard renders a value (F7–F9), or whether PostgreSQL raises an error on a trailing backslash (F1).
7. **Did context help?** It helped prioritisation and precision, but not detection.
8. **Were the LLM's source-to-sink flows correct?** Yes. Phase 4 reproduced them, apart from line offsets in the files copied from `main`.
9. **Did SAST flag non-exploitable patterns?** Yes: F11.
10. **Did DAST miss things because it did not reach them?** Yes. Only 187 of 2,473 generated operations reached a resolver, and F2 can only be found by completing a checkout and reading the resulting email.
11. **What do we recommend?** The workflow in §10.

---

## 9. Remediation

The two confirmed vulnerabilities, from different families, were fixed at the root cause. Full details are in `Phase7/Phase7_Report.md`, and the diff is in `Phase7/remediation.patch`.

### Vulnerability 1: F1 tsquery injection (`core/search.py`)
- **Root cause:** `_sanitize_word` used a deny-list that left out the backslash, the `tsquery` escape character.
- **Original code** (`core/search.py:22`):
  ```python
  return re.sub(r"[()&|!:<>\'*]", " ", word).strip()
  ```
- **Fixed code:**
  ```python
  return re.sub(r"[^\w@.\-]", " ", word).strip()
  ```
- **Explanation:** this is the allow-list that the function's own docstring already describes. Every character outside letters, digits, `_`, `@`, `.` and `-` is replaced before the query is assembled, so no operator or escape character can reach `to_tsquery`. Prefix, OR, negation and phrase search still work, because `parse_search_query` adds those operators itself after sanitizing each word. One behaviour change: characters such as `+`, `#` and `/` inside a word are now replaced by a space, so `C++` is searched as `C`.
- **Regression test:** Saleor's own `test_search.py`, `test_postgresql_search.py` and `test_email_common.py` were run in the API container on the patched code: 86 passed, 0 failed (`Phase7/regression_pytest.txt`).
- **SAST/DAST retest:**
  - **Bandit:** the re-scan of the patched tree gives the same 96 results, nothing new.
  - **sqlmap:** the three search parameters that use this code are still not injectable.
  - **M03 re-run:** `"apple juice\"` and `"juice\"` now return HTTP 200 with normal results (1 and 4 products), and ordinary searches return the same counts as before (`Phase7/retest_L1.log`).

### Vulnerability 2: F2 email HTML injection (`plugins/email_common.py`)
- **Root cause:** `format_address` returns `pybars.strlist`, pybars' "already safe" type, so customer-controlled address fields are output without escaping.
- **Original code** (`plugins/email_common.py:135-139`):
  ```python
      if include_phone and phone:
          address_lines.append(str(phone))
      if inline is True:
          return pybars.strlist([", ".join(address_lines)])
      return pybars.strlist(["<br>".join(address_lines)])
  ```
- **Fixed code** (with `import html` added at the top of the module):
  ```python
      if include_phone and phone:
          address_lines.append(str(phone))
      address_lines = [html.escape(line) for line in address_lines]
      if inline is True:
          return pybars.strlist([", ".join(address_lines)])
      return pybars.strlist(["<br>".join(address_lines)])
  ```
- **Explanation:** the data is escaped at the point where it is marked as safe. This covers every template and every address field at once, and the `<br>` separators that the helper adds itself still work.
- **Regression test:** `test_email_common.py` passes as part of the 86 tests. `Phase7/scripts/regression_check.py` also checks that a normal address is formatted as before.
- **SAST/DAST retest:** a new guest checkout with the same marker (order #23) produced a customer email and a staff email. Both now contain `&lt;b data-p4=1&gt;P4-INJECT&lt;/b&gt; Probe<br>1 Main St…`, so the marker is escaped and the layout is intact (`Phase7/retest_L7_email_body.html`, `Phase7/retest_L7_staff_email_body.html`). No scanner can reach this sink, so the end-to-end retest is the DAST check. The Bandit re-scan shows no new results.

---

## 10. Conclusions and Recommendations

**Which approach was most effective, and why?** The LLM, for discovery. It reported every issue that was later confirmed, and its code citations were accurate. It works from the application's own logic (a deny-list, an escaping helper, a URL check), which is where the real problems were.

**What were the main limitations of LLM-based analysis?**
- **It cannot see runtime sinks.** It cannot see how the dashboard or a mail client renders a value, so for stored XSS it can only say "investigate".
- **It cannot predict some runtime behaviour.** It could not tell from the source alone whether PostgreSQL would raise an error.
- **Its findings depend on what it is given.** Here, 7 of the 29 source files came from the wrong branch, which we only found later. Every finding still had to be verified.

**What did SAST and DAST contribute?**
- **SAST:** cheap, broad negative evidence that the dangerous Python APIs are absent, plus one false positive.
- **Automated DAST:** found nothing real and produced 59 false positives.
- **Manual and guided DAST:** proved F1 and F2 and refuted the stored-XSS candidates. On a single GraphQL endpoint, unguided scanning reached very little of the code (187 of 2,473 operations).

**What types of vulnerabilities were missed?** Bandit and the automated scanners missed all of F1–F10. These are bugs in application logic and output encoding, not dangerous-API patterns. We did not find an in-scope issue that the LLM missed, but only four components were reviewed.

**What workflow do we recommend?**
1. SAST in CI as a cheap gate.
2. LLM-assisted source review with architecture context for discovery, treating the results as hypotheses.
3. Guided DAST and manual verification at the real sink (the database row, the raw email, the browser DOM).
4. Human review of the final classification and of disclosure.

**Disclosure.** F2 lets an anonymous customer inject HTML into emails that staff receive. It should be reported privately to the Saleor maintainers, following `SECURITY.md`, before this report is shared more widely. All testing was done on a local instance.

---

## 11. Appendices

### Appendix A. Exact LLM prompt instructions
All eight prompts use the sections below verbatim. They differ only in section B (the application context) and in the inlined source files at the end of section F. Experiment B adds the Phase 1 architecture, attacker models, inputs and flows to section B. The complete prompt files are `Phase2/S1…S4/prompt_A_limited.md` and `prompt_B_extended.md`.

> **A. Role.** You are an experienced application security researcher doing a white-box source-code security review of a Python/Django web application. You reason only from the code you are given. You report only what that code supports, and you say so explicitly when something cannot be determined from it.
>
> **B. Application context (experiment A).** Application: Saleor Commerce 3.23.50 (Git commit `441357f16bac9cf38005b9447508a7cdfb80cc72`), an open-source e-commerce platform. Language / framework: Python 3.12, Django 5.2.19, GraphQL API (graphene 2.1.9 / graphql-core 2.3.2), PostgreSQL 15. Component under review: *(component name)*.
>
> **C. Scope.** Analyze the provided code only for the following vulnerability classes: SQL injection, including injection into any query language or expression syntax that the database evaluates, and NoSQL injection; OS command injection (shell, `subprocess`, `os.system` and similar); other applicable injection: any case where untrusted input is interpreted as instructions or expressions by an interpreter or component (server-side template engines, regular-expression engines, LDAP/XPath where applicable); Cross-Site Scripting: reflected, stored and DOM-based, including untrusted input inserted without suitable encoding into any HTML or JavaScript context that a browser or mail client will render, whether the backend renders it or a consumer of the backend's output does. Out of scope: authentication, authorization, access control, IDOR, CSRF, session management, rate limiting, secrets and configuration, vulnerable dependencies, and business-logic flaws. Denial of service is in scope only if it is caused by untrusted input being interpreted by an interpreter, for example a query-syntax error.
>
> **D. Analysis requirements.** (1) Identify externally controlled inputs. (2) Trace each input through the code to every place it is used, naming every intermediate function with file and line. (3) Identify potentially dangerous sinks. (4) Examine the existing security controls on each path and decide whether each is sufficient for the exact context the data ends up in. (5) Decide whether the input can influence query structure, command execution, template evaluation, or browser script execution; do not just state that a dangerous API is present. (6) Distinguish a confirmed vulnerability from a suspicious code pattern. (7) Explain what additional information or testing is needed to verify each finding. Do not assume that any particular function is vulnerable or safe. Never invent a source, a sink, a function, a file or a line number. Cite file paths with exact 1-based line numbers, and quote code verbatim.
>
> **E. Required output format.** 1. Summary table (#, type, file:line, source, classification: Confirmed by code reading / Suspicious pattern / Not vulnerable, confidence). 2. One block per finding: vulnerability type; file name and exact line numbers; source of untrusted input; data-flow path; relevant code snippets; existing security controls; potential exploitation mechanism; conditions required for exploitation; suggested verification procedure; suggested remediation; classification and confidence; missing information. 3. Paths examined and judged not vulnerable. 4. Missing information overall. 5. Out-of-scope notes. 6. Files relied on.
>
> **F. Provided files and working rules.** The complete contents of the selected files appear below, each line prefixed with its 1-based line number. You have no tools in this session. You cannot open, search or list any other file, run commands, or use the web. If you need code from a file that is not included, name that file under "Missing information" and do not guess its contents. *(The inlined source files follow.)*

### Appendix B. Relevant LLM response (excerpt)
From experiment B, component S3 (`Phase2/S3_orders_checkout_email/raw/B_response.md`), finding #1, which became F2:

> **Finding #1: Customer-controlled address fields are rendered as raw HTML in order-confirmation emails**
> - **Vulnerability type:** Stored HTML injection / Cross-Site Scripting in a server-rendered HTML email. The email goes to the customer-supplied address and to staff recipients.
> - **Source of untrusted input:** An anonymous customer controls `firstName`, `lastName`, `streetAddress1`, `streetAddress2`, `companyName`, `city`, etc. through the `checkoutCreate` / checkout address mutations (I6). These are copied to the order's billing and shipping address.
> - … `format_address` interpolates raw field values (`email_common.py:128-131`) and passes them to `i18naddress.format_address` (`:133`). It joins the lines with a literal `<br>` and wraps the result in `pybars.strlist` (`:139`), which pybars emits without HTML escaping.
> - **Existing security controls:** Handlebars default escaping of `{{ }}`: not sufficient here. The helper returns a `pybars.strlist`, pybars' mechanism for "already-safe" output. …

All eight verbatim responses are in `Phase2/S*/raw/*_response.md` and in each `results.md`.

### Appendix C. SAST report (scoped Bandit scan, complete)
```
>> Issue: [B608:hardcoded_sql_expressions] Possible SQL injection vector through string-based query construction.
   Severity: Medium   Confidence: Medium
   CWE: CWE-89 (https://cwe.mitre.org/data/definitions/89.html)
   Location: saleor/saleor\discount\models.py:477:20
476	            cursor.execute(
477	                f"""
478	                SELECT nextval('discount_promotionrule_old_channel_listing_id_seq')
479	                FROM generate_series(1, {qunatity})
480	                """
481	            )
Code scanned:
	Total lines of code: 226990
	Total lines skipped (#nosec): 0
Run metrics:
	Total issues (by severity): Low: 0  Medium: 1  High: 0
```
The full scan (96 results) is in `Phase3/scan/bandit_full.{json,txt}`; the post-fix scan is in `Phase7/scan/`.

### Appendix D. DAST reports (summary)

| Report | Content | Location |
|---|---|---|
| ZAP guided active scan | 40018 SQL Injection: 2 instances (High/Medium); 40012 XSS in JSON: 57 (Low/Low); 10021 header missing: 5 (Low/Medium) | `Phase4/scan/zap/seeded/zap_api_active_seeded.{html,json,xml,md}` |
| ZAP exploration | 2,473 requests; 187 executed (optional arguments off) / 162 (on) | `Phase4/scan/zap/explore_anon*/` |
| sqlmap, Phase 4 | Q1–Q5: "all tested parameters do not appear to be injectable" | `Phase4/scan/sqlmap/Q*.log` |
| sqlmap, Phase 7 retest | Q1, Q3, Q4 on the patched code: not injectable | `Phase7/scan/sqlmap/` |

### Appendix E. Test requests and responses (excerpts)

M03, F1 error case (`Phase4/manual/M01_04_api_injection.log`):
```
>>> POST /graphql/ (anonymous)
{"query": "query($s:String){products(first:100,channel:\"default-channel\",search:$s){totalCount}}",
 "variables": {"s": "\"juice\\\""}}
<<< HTTP 200
{"errors":[{"message":"there is no escaped character: \"juice\\\"","path":["products"],
  "extensions":{"exception":{"code":"ProgrammingError","stacktrace":[ … ]}}}]}
```

M12, F2 customer email for order #21 (`Phase4/manual/email_order21_customer_body.html`, line 243):
```
<b data-p4=1>P4-INJECT</b> Probe<br>1 Main St<br>NEW YORK, NY 10001<br>UNITED STATES<br>+12025550123
```

Phase 7 retest, staff email for order #23 (`Phase7/retest_L7_staff_email_body.html`, line 311):
```
&lt;b data-p4=1&gt;P4-INJECT&lt;/b&gt; Probe<br>1 Main St<br>NEW YORK, NY 10001<br>UNITED STATES<br>+12025550123
```

All manual test transcripts are in `Phase4/manual/` (`M*.log`, `M*_summary.md`, the captured emails `email_order2*`) and in `Phase7/`.

### Appendix F. Source-code excerpts
The vulnerable and fixed code for F1 and F2 is in §9. Other excerpts are in `Phase5/Phase5_Report.md` and in the LLM responses.

### Appendix G. Screenshots
The dashboard screenshot for F9 is in §7. Others are in `Phase4/evidence/screenshots/` (`m11b_page_showall.png` for F7).

### Appendix H. Version, configuration and reproduction
- **Application:** Saleor 3.23.50, commit `441357f16bac9cf38005b9447508a7cdfb80cc72` (submodule `saleor/`).
- **Dashboard:** `saleor-dashboard` 3.23.46.
- **Deployment:** `docker-compose.local.yml` and `README.md`. Test scripts: `Phase4/scripts/`, `Phase7/scripts/`.
- **Modified source:** `Phase7/remediation.patch`. Apply it with `git -C saleor apply ../Phase7/remediation.patch`, run from `HW1/`.
