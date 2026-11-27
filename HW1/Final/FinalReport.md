# LLM-Assisted Detection and Verification of Injection and XSS Vulnerabilities in Saleor

**Home Assignment #1 — final report.** Application under test: **Saleor** 3.23.50, Git commit `441357f16bac9cf38005b9447508a7cdfb80cc72`. All work was performed on a **local Docker instance only**. Paths are relative to the `saleor/` submodule unless noted. This report consolidates the seven phase reports under `HW1/Phase1…Phase7/`, which hold the full evidence.

---

## 1. Executive Summary

| Item | Value |
|---|---|
| **Application / version** | Saleor 3.23.50 (commit `441357f16b…`), headless e-commerce backend |
| **Main technologies** | Python 3.12, Django 5.2.19, GraphQL (graphene 2), PostgreSQL 15 full-text (`tsvector`/`tsquery`), Celery + Redis, nh3 sanitizer, EditorJS, pybars (Handlebars) email templates; React dashboard 3.23.46 as the browser renderer |
| **LLM used** | Anthropic **Claude Opus 5.5** (`claude-opus-5-5`), via Claude Code CLI, headless, no tools |
| **SAST tool** | **Bandit** 1.9.4 |
| **DAST tools** | **OWASP ZAP** 2.17.0, **sqlmap** 1.9.11, Mailpit 1.34 (mail sink), scripted manual tests (Node + Chrome) |
| **Findings reported — LLM** | 13 unique (both experiments), + 3 weak single-experiment |
| **Findings reported — SAST** | 89 Bandit results total; **1 in scope** (SQL, B608) |
| **Findings reported — DAST** | ZAP: 2 SQLi + 57 "XSS-in-JSON" alerts; sqlmap: 0; + 13 manual tests |
| **Confirmed vulnerabilities** | **2** exploitable (F1 tsquery injection, F2 email HTML injection) + 1 confirmed as off-storage **link** injection (F4) |
| **Fixed** | both confirmed vulnerabilities (Phase 7), root-cause, re-tested |

**Main conclusions.**

- The **LLM was the only approach that discovered real issues.** Both confirmed vulnerabilities and the confirmed link-injection were first reported by the LLM, with accurate file/line citations (0 fabricated references across Phase 2).
- **SAST (Bandit) and automated DAST (ZAP/sqlmap) produced no true positives** on this application. Bandit's single in-scope hit is a false positive (an `int` interpolated into SQL); ZAP's 59 injection/XSS alerts are all false positives (a GraphQL/JSON API defeats its reflected-XSS and boolean-SQLi heuristics); sqlmap reported all five search parameters not injectable (every query uses bound parameters).
- The value of DAST here was **verification, not discovery**: controlled manual tests reproduced F1 as a live PostgreSQL error and proved F2 end-to-end in captured emails, and confirmed that the remaining stored-XSS candidates **do not execute** in the only in-environment renderer (the dashboard).
- **Saleor is solid against classic injection.** No SQL, NoSQL, OS-command, or template injection was found; the ORM parameterises everything and the dangerous Python APIs Bandit knows are simply absent.

![Findings flagged vs. confirmed, by approach](figures/findings_by_approach.svg)

![Final classification of the 13 unique issues](figures/classification.svg)

---

## 2. Application Selection and Description

### 2.1 Overview
Saleor is an open-source, API-first e-commerce platform: a single GraphQL endpoint over the Django ORM, with no server-rendered storefront. It was selected because it is a real-world application with rich user-controlled input (product/order search, rich-text content, checkout, product attributes) processed through database queries, HTML sanitizers, and email templates — a meaningful injection/XSS surface — and because it runs locally with Docker Compose. The selection proposal is `Application_Selection.md`.

### 2.2 Technology stack

| Component | Technology / version |
|---|---|
| Programming language | Python 3.12 |
| Framework | Django 5.2.19, graphene (GraphQL, v2) |
| Database | PostgreSQL 15 (full-text `tsvector`/`tsquery`) |
| Async / cache | Celery + Redis 7 |
| Web server | ASGI (uvicorn/gunicorn) serving `/graphql/` |
| Frontend (renderer only) | React — `saleor-dashboard` 3.23.46 (not analyzed; used as the XSS sink) |
| Other | nh3 HTML sanitizer, EditorJS block model, pybars email templates, urllib3 |

### 2.3 Installation and configuration
The stack is five services in `docker-compose.local.yml` (api, worker, db, redis, dashboard), built from the pinned submodule. Reproduction:

```bash
docker compose -f docker-compose.local.yml build
docker compose -f docker-compose.local.yml run --rm api python3 manage.py migrate
docker compose -f docker-compose.local.yml run --rm api python3 manage.py populatedb --createsuperuser
docker compose -f docker-compose.local.yml up -d   # API :8000/graphql/, dashboard :9000/dashboard/
```

For Phase 4 a local Mailpit container (SMTP sink) was added on the same network, and two API **App** accounts were created (an all-permission scanner and a `MANAGE_PRODUCTS`+`MANAGE_PAGES` attacker). Recorded config changes: the two email plugins were pointed at Mailpit and a staff notification recipient was added. All changes are local-only and scripted (`Phase4/scripts/`).

### 2.4 Selected components
Four components, chosen for their injection/XSS relevance:

| # | Component | Entry points | Vulnerability class |
|---|---|---|---|
| C1 | Product search & filtering | `products(search/filter/where)`, `productVariants`, `collections`, `categories` | full-text (`tsquery`) / SQL injection |
| C2 | Rich-text content (EditorJS) | `pageCreate/Update`, `productCreate/Update` `content`/`description` | stored XSS |
| C3 | Order search & checkout/email | `orders(search/filter)`, `checkoutCreate/Complete`, order emails | SQL / LIKE injection, email HTML injection |
| C4 | Product attribute values | `productUpdate(attributes:[{plainText, richText, file}])` | stored XSS |

---

## 3. Application Architecture and Attack Surface

### 3.1 Architecture diagram

![Saleor local test architecture](figures/architecture.svg)

An anonymous or staff client sends GraphQL over `:8000/graphql/`. The API resolves against PostgreSQL (always via bound parameters), enqueues email through Celery/Redis to the worker (which renders pybars templates), and the React dashboard renders stored content in the browser. Only **product search and checkout** are anonymous; the content/attribute writes need staff permissions. The full Phase 1 reconnaissance (10+ inputs, 5+ source-to-sink flows, probe evidence `p1`–`p4`) is in `Phase1/Phase1_Report.md`.

### 3.2 User-controlled inputs (selected)

| Input | Source | Component / endpoint | Processing |
|---|---|---|---|
| `search` | JSON arg | `products`/`orders(search:)` | tokenised → raw `tsquery` → `to_tsquery` |
| `filter.search`, `where.name` | JSON arg | product/order filters | ORM lookups (bound) |
| `customer` | JSON arg | `orders(filter:)` | custom `ILIKE` lookup (bound, wildcards escaped) |
| `content` / `description` | JSON (EditorJS) | `pageCreate`, `product*` | `SanitizedJSONField` → nh3 |
| `attributes[].plainText/richText/file` | JSON | `productUpdate` | stored; richText sanitized |
| checkout `shippingAddress.*` (`firstName`, `phone`, …) | JSON | `checkoutCreate/Complete` | stored on order → email templates |
| `redirectUrl` | JSON | checkout / `accountRegister` | `validate_storefront_url` → email `href` |

### 3.3 Source-to-sink flows
Five+ flows were traced (Phase 1 §3.3). The two that proved exploitable:
- **F1:** `products(search:)` → `strip_accents` → `_tokenize`/`_sanitize_word` (`core/search.py:22`) → raw tsquery → `to_tsquery` (`:168`). Control: a **deny-list** sanitizer (insufficient — misses `\`).
- **F2:** anonymous checkout `firstName` → `validate_address` → `Address` → order → `send_order_confirmation` → `format_address` (`plugins/email_common.py:135`, returns `pybars.strlist`) → email HTML. Control: Handlebars escaping, **bypassed** by `strlist`.

---

## 4. LLM-Based Vulnerability Discovery

Full detail, exact prompts and raw responses: `Phase2/`.

### 4.1 Configuration

| Item | Value |
|---|---|
| Provider / model | Anthropic / Claude Opus 5.5 (`claude-opus-5-5`) |
| Interface | Claude Code CLI 2.1.330, headless (`claude -p`), no tools, no MCP, fresh single-turn sessions |
| Date | 2026-11-22 |
| Design | 4 components × 2 experiments = 8 runs; prompts follow the §4.2 structure (Role, Context, Scope [injection+XSS only], Analysis, Output format) |

### 4.2 Experiments A (limited context) and B (extended context)
- **A** got only the source files + app name/version. **B** added the Phase 1 architecture, attacker models, inputs and candidate source-to-sink flows. Same model, same instructions otherwise.
- A reported 12 (10 unique); B reported 14 (12 unique). **Citation accuracy: 0 fabricated files/functions/snippets across both**, one off-by-one line number.

### 4.3 Comparison (A vs B)
Context improved **prioritisation** (B ranked the anonymous→staff email F2 first), the **attacker model**, and **hypothesis precision** (URL host detail in L4), but **not detection**: A found both top leads (F1 tsquery, F2 email) with no architecture at all. B over-focused on the given flows and **missed** the phone format-string issue (L8), and added three extra **weak false positives** (L5, L10, L13). Net: context helped the write-up more than the find rate.

### 4.4 LLM findings (13 unique)
IDs L1–L13; initial assessment PV=potentially valid, FI=further investigation, FP=false positive. The nine reported by **both** experiments (L1, L2, L3, L4, L6, L7, L9, L11, L12) were carried into verification. Key leads: **L1** (tsquery backslash gap), **L7** (unescaped `format_address` email helper). The LLM correctly rejected SQL injection through `SearchQuery` (bound param), the `ILIKE` lookup, basic nh3 payloads, SSTI in email templates, and OS-command injection. Full table: `Phase2/Phase2_Report.md` §4.5.

---

## 5. SAST-Based Vulnerability Discovery

Full detail: `Phase3/Phase3_Report.md`.

### 5.1 Tool and configuration
**Bandit 1.9.4** (CPython 3.14.5), scanning the `saleor/` package recursively (2,627 files, 223k LOC, 0 parse errors), test code excluded, no suppressions. Two runs: a full scan and a scoped scan limited to the injection/XSS plugins (B608/B610/B611 SQL, B601–B607/B609 OS-command, B102/B307/B612 code, B313–B319 XML, B308/B701–B704 XSS/template). All are **syntactic AST checks with no taint tracking**.

### 5.2 Results
- **Full scan: 89 results** (High 2, Medium 1, Low 86). In scope: **1** (B608). The other 88 are out of scope: 49 hardcoded-"password"/token string constants, 20 `assert`, 16 `random`, 2 MD5 cache keys, 1 `try/except/continue`.
- **Scoped scan: 1 result** — the same B608 hit. Every other injection/XSS plugin returned **zero**.

### 5.3 Findings table

| ID | Type | File:line | Rule | Source | Sink | Assessment |
|---|---|---|---|---|---|---|
| SA1 | SQL injection (CWE-89) | `discount/models.py:477-480` | B608 (Med/Med) | `qunatity` = `len(rules_to_create)` (always `int`) | `cursor.execute(f"… generate_series(1, {qunatity})")` | **FP** |

### 5.4 Analysis
B608 fired because the f-string's constant parts match `select…from` and the f-string is passed straight to `execute`; but the only interpolated value is an integer length, controllable by no request. Bandit has **no rule** for PostgreSQL `tsquery`, nh3/EditorJS, pybars `strlist`, URL validators, or data flow across resolvers/Celery — i.e. none of the real issues. Its contribution is mostly **negative evidence**: across the whole package, the dangerous Python APIs it knows (`subprocess`, `eval`/`exec`, `.extra()`/`RawSQL`, `mark_safe`, Jinja2/Mako) are absent, which agrees with the LLM's "not vulnerable" conclusions for those classes. **Overlap with the LLM: none.**

---

## 6. DAST-Based Vulnerability Discovery

Full detail, plans, raw reports and transcripts: `Phase4/`.

### 6.1 Tools
OWASP ZAP 2.17.0 (Automation Framework, headless), sqlmap 1.9.11, Mailpit 1.34 (SMTP sink), and a scripted manual harness (Node 24 + playwright-core driving Chrome 158).

### 6.2 Exploration and the GraphQL coverage problem
A single GraphQL endpoint defeats a classic spider. ZAP's GraphQL add-on generated **2,473 operations** from the committed SDL (live introspection was rejected — graphene 2 serialises four enum defaults as strings, which ZAP's parser refuses). Decoding the responses, **only ~187 reached a resolver**; the rest failed GraphQL validation, channel requirements, object selectors, or permissions **before any Saleor code ran** (`orders` → permission denied, `products` → "specify a channel", `product`/`category` → "id/slug required"). **An unguided GraphQL scan barely reaches the target functionality** — the central DAST lesson here. A guided set of **22 valid seed requests** (one per Phase 1 input, every user value a GraphQL variable) was therefore built and each verified to execute before scanning.

### 6.3 Results

- **ZAP guided active scan** (injection + XSS policy only): **2 SQLi alerts (40018)** and **57 "reflected XSS in JSON" alerts (40012)** — all likely false positives (plus out-of-scope header alerts). No Medium+ confidence true positive.
- **sqlmap** (level 5, risk 3, BEUST, 5 search/filter params): **all five "not injectable"** — consistent with bound parameters.

### 6.4 Manual testing (13 tests, M01–M13)
Inert markers only (quote characters, `data-*` attributes, `console.log`). Highlights:

| Test | Target | Result |
|---|---|---|
| M01 | ZAP SQLi on `seed` | **FP** — the query string is ignored on POST; the "difference" was login throttling |
| M02 | SQL/LIKE metachars in search/customer | no SQL effect; counts change only via **full-text semantics**; `%`,`_`,`\` literal |
| **M03** | **L1 tsquery backslash** | `"apple juice\"` → `syntax error in tsquery`; `"juice\"` → `there is no escaped character` (DB `ProgrammingError`) — **confirmed** |
| M04 | L8 `phone` format string | `%(x)s`/`%d` evaluated into the error message |
| M05 | L2 page content | `onclick` in the mutation **response only**; DB + re-query clean |
| M06/M07 | L3/L4 EditorJS fields/URL | quote survives in attribute-like fields and the URL **host** (not path) |
| M08 | L6 `bulk_update` | sanitizer runs on the update path too → **FP confirmed** |
| M09 | L11 file URL | off-storage/`//host` returned **verbatim**; `javascript:` neutralised |
| M10 | L12 plainText | stored and returned raw (JSON) |
| **M12** | **L7 order emails (end-to-end)** | `<b data-p4>` rendered **unescaped** in the customer **and** staff emails — **confirmed** |
| **M11** | **dashboard execution** (L2/L3/L4/L11/L12) | **no payload executes**: plainText shown as literal input text, EditorJS URL quote rendered as `&quot;` in `src` (no breakout), file shown as a label |
| M13 | L9 redirect scheme | foreign host blocked; `javascript://localhost` **accepted** (scheme unchecked) |

The DAST findings table (D1–D8) and the comparison with LLM/SAST are in `Phase4/Phase4_Report.md` §6.5–6.6.

---

## 7. Independent Verification and Technical Analysis

Full per-finding verification (source, data-flow, controls, evidence, classification) is in `Phase5/Phase5_Report.md`. Summary of the nine verified LLM findings, cross-checked with SAST/DAST:

| ID | Type | Attacker | Verification | Final classification |
|---|---|---|---|---|
| **L1 (F1)** | tsquery interpreter injection | anon (search) / staff `MANAGE_ORDERS` | code + `p2` + **M03** (DB error reproduced) | **Confirmed (low impact)** |
| L2 (F3) | stored XSS (page content, sanitized on DB copy only) | staff `MANAGE_PAGES` | code + **M05** | Unconfirmed (self-XSS / consumer-dependent) |
| L3 (F7) | stored XSS (EditorJS attr fields, no allow-list) | staff | code + **M06/M11** (not executed) | **False positive** (in the dashboard) |
| L4 (F8) | stored XSS (EditorJS URL host) | staff | code + **M07/M11c** (`"`→`&quot;`, no breakout) | **False positive** (in the dashboard) |
| L6 (F10) | sanitizer bypass on `bulk_update` | staff `MANAGE_PRODUCTS` | code + **M08** (sanitizer runs) | **False positive** |
| **L7 (F2)** | HTML injection in order emails | **anonymous (checkout)** | code + `p4` + **M12** (unescaped in both emails) | **Confirmed** |
| L9 (F6) | URL scheme → email `href` | anonymous | code + **M13** | Unconfirmed (low) |
| L11 (F4) | off-storage/scheme URL as file URL | staff `MANAGE_PRODUCTS` | code + **M09/M11** | **Confirmed** as link injection; **FP** as XSS |
| L12 (F9) | stored XSS via `plainText` | staff `MANAGE_PRODUCTS` | code + **M10/M11** (literal input text) | **False positive** |

**Confirmed vulnerabilities: L1/F1 (tsquery injection, low impact) and L7/F2 (email HTML injection).** A well-reasoned false positive (e.g. L6, L12) carries equal analytical weight per the rubric. The stored-XSS candidates were **not** dismissed for lack of a repro — each was driven to its real sink (the dashboard) and shown inert there with positive evidence.

![Dashboard evidence (test M11, L12): the stored `plainText` attribute value `<img src=x onerror="console.log('P4-L12')">` is displayed as **literal text inside the attribute input field** — it is not parsed as HTML and no handler fires.](../Phase4/evidence/screenshots/m11b_product_attributes.png)

*Figure: decisive stored-XSS evidence. React renders the attacker-controlled attribute value as an input value, confirming L12 (and, by the same mechanism, L3/L4/L11) as not exploitable in the dashboard.*

---

## 8. Comparison and Evaluation

Full discussion (all 11 questions): `Phase6/Phase6_Report.md`. Consolidated matrix (one row per unique issue):

| ID | Type | LLM | SAST | DAST | Final |
|---|---|:--:|:--:|:--:|---|
| F1 | tsquery injection | ✔ | ✗ | ✔ (M03) | **Confirmed (low)** |
| F2 | email HTML injection | ✔ | ✗ | ✔ (M12) | **Confirmed** |
| F3 | page content sanitizer gap | ✔ | ✗ | ✔ (M05) | Unconfirmed |
| F4 | off-storage file URL | ✔ | ✗ | ✔ (M09) | Confirmed (link) / FP (XSS) |
| F5 | `phone` format string | ✔ (A) | ✗ | ✔ (M04) | Unconfirmed (low) |
| F6 | redirect scheme → href | ✔ | ✗ | ✔ (M13) | Unconfirmed (low) |
| F7 | EditorJS attr fields | ✔ | ✗ | ✔ (M06/M11) | **FP** (dashboard) |
| F8 | EditorJS URL host | ✔ | ✗ | ✔ (M07/M11) | **FP** (dashboard) |
| F9 | plainText attr | ✔ | ✗ | ✔ (M10/M11) | **FP** |
| F10 | `bulk_update` bypass | ✔ | ✗ | ✔ (M08) | **FP** |
| F11 | f-string SQL (`discount`) | ✗ | ✔ (B608) | ✗ | **FP** |
| F12 | ZAP SQLi alerts | ✗ | ✗ | ✔ (40018) | **FP** |
| F13 | ZAP XSS-in-JSON alerts | ✗ | ✗ | ✔ (40012) | **FP** |

**Key answers.** Most confirmed vulnerabilities: **LLM** (the only source of true positives). Most false positives by count: **automated DAST** (59). LLM-only: F1–F10. SAST-only: F11 (FP). DAST-only: F12/F13 (FP). Hardest for the LLM: judging the final browser sink it could not see (it correctly refused to "confirm" those). Context (Exp B) helped prioritisation, not detection. The LLM's source-to-sink traces were accurate and reproduced under test. SAST flagged a non-exploitable pattern (F11). DAST's automated engines **failed to reach** most functionality on a single GraphQL endpoint (only 187/2,473 ops executed), so the real confirmations needed guided + manual testing.

**Recommended workflow:** SAST in CI as a cheap gate → **LLM-assisted source review with architecture context** for discovery (treated as hypotheses) → **guided DAST + targeted manual verification** against the true sink (DB row, raw email, browser DOM/console) → human adjudication. No single approach sufficed.

---

## 9. Remediation

Two confirmed issues from different families were fixed at the root cause, re-tested, and regression-checked (`Phase7/Phase7_Report.md`, patch `Phase7/remediation.patch`).

### Vulnerability 1 — F1 tsquery injection (`core/search.py`)
- **Root cause:** `_sanitize_word` used a **deny-list** that omitted the backslash (the tsquery escape char).
- **Fix (allow-list, the function's own documented intent):**
  ```diff
  -    return re.sub(r"[()&|!:<>\'*]", " ", word).strip()
  +    return re.sub(r"[^\w@.\-]", " ", word).strip()
  ```
- **Why it works:** any character outside `[A-Za-z0-9_@.\-]` is removed before assembly, so no operator or escape can reach `to_tsquery` — positive security, not payload blocking.
- **Retest:** the two inputs that raised `ProgrammingError` in M03 now return HTTP 200 with normal counts; prefix/exact/phrase/OR search unchanged (`Phase7/retest_L1.log`, `regression_check.py`: all assertions pass).

### Vulnerability 2 — F2 email HTML injection (`plugins/email_common.py`)
- **Root cause:** `format_address` returns `pybars.strlist` (pybars' "already-safe" type), so attacker-controlled address fields are emitted **unescaped**.
- **Fix:** HTML-escape each line before it becomes a `strlist`:
  ```diff
  +import html
  @@ format_address
  +    address_lines = [html.escape(line) for line in address_lines]
       if inline is True:
           return pybars.strlist([", ".join(address_lines)])
       return pybars.strlist(["<br>".join(address_lines)])
  ```
- **Why it works:** escaping is applied at the data→safe boundary, covering every caller/template and every address field; it escapes the data, not one payload.
- **Retest:** a fresh guest checkout with `<b data-p4=1>…</b>` now renders as `&lt;b data-p4=1&gt;…&lt;/b&gt;` in the captured email (`Phase7/retest_L7_email_body.html`); the normal address layout and `<br>` breaks are intact. **No longer exploitable.**

---

## 10. Conclusions and Recommendations

- **Most effective approach:** the **LLM**, by a wide margin, for *discovery* — it surfaced every real issue with accurate citations, where SAST and automated DAST surfaced none. Its main limitation is that it cannot see runtime sinks (the React dashboard, the rendered email), so it must stop at "investigate" for stored-XSS questions.
- **What SAST contributed:** cheap, broad **negative evidence** — confirming the dangerous Python APIs are absent — plus one clearly-explained false positive. It cannot model framework-specific sinks (`tsquery`, nh3, pybars) or taint.
- **What DAST contributed:** **verification**, not discovery. Automated ZAP/sqlmap found nothing true and 59 false positives; the real proof came from guided + manual tests that complete a checkout, read the email, and inspect the browser. On a single GraphQL endpoint, unguided scanning is almost blind (187/2,473 ops reached code).
- **Vulnerabilities missed by the tools:** every confirmed and interesting issue (F1–F10) was invisible to both Bandit and the automated DAST engines; they live in application logic and output encoding, not in dangerous-API patterns.
- **Recommended combined workflow:** SAST gate in CI → LLM-assisted, context-rich source review for discovery → guided DAST + manual verification at the true sink → human adjudication and private disclosure. The two confirmed issues were fixed at root cause and verified.

**Disclosure.** F2 (anonymous HTML injection into staff-facing emails) is the highest-impact finding and must be reported privately to the Saleor maintainers per `SECURITY.md` before any public sharing. All testing was on a local instance.

---

## 11. Appendices

| Appendix | Location |
|---|---|
| A. Exact LLM prompts and raw responses | `Phase2/S1…S4/` (`prompt_{A,B}.md`, `results.md`, `raw/`) |
| B. Phase 1 reconnaissance + probes `p1`–`p4` | `Phase1/` |
| C. Complete SAST (Bandit) reports | `Phase3/scan/bandit_*.{json,txt}` |
| D. Complete DAST reports (ZAP, sqlmap) | `Phase4/scan/zap/`, `Phase4/scan/sqlmap/` |
| E. Test requests/responses (manual M01–M13) | `Phase4/manual/*.log`, `*_summary.md` |
| F. Captured emails (L7) | `Phase4/manual/email_order2*_*.html`, `Phase7/retest_L7_email_body.html` |
| G. Dashboard rendering screenshots | `Phase4/evidence/screenshots/*.png` |
| H. Source excerpts / remediation patch | `Phase7/remediation.patch`, `Phase7/scripts/` |
| I. Per-phase reports | `Phase1…Phase7/*_Report.md` |
| J. Deployment & reproduction | `README.md`, `docker-compose.local.yml` |
| Application version / commit | Saleor 3.23.50, `441357f16bac9cf38005b9447508a7cdfb80cc72` |
