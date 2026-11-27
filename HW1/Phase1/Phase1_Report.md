# Phase 1: Application Reconnaissance and Attack-Surface Identification

**Application:** Saleor Commerce 3.23.50, commit `441357f16bac9cf38005b9447508a7cdfb80cc72` (the 3.23.50 release). All phases use this exact commit.
**Scope:** Injection and XSS only, across the 4 approved components: (C1) product search, (C2) EditorJS rich content, (C3) order search and customer filter, (C4) product attribute values.
**Environment:** local Docker instance only (`docker-compose.local.yml`), plus the official dashboard `saleor-dashboard` 3.23.46 (pinned image `ghcr.io/saleor/saleor-dashboard:3.23.46`) at `http://localhost:9000/dashboard/`. Database seeded with `populatedb` (29 products, 20 orders).
**Local modifications:** none to application code. (This was the state during Phases 1–6. Phase 7 later applies `Phase7/remediation.patch` to `core/search.py` and `plugins/email_common.py`; all line numbers in this report refer to the unpatched commit.) The only file we added is `docker-compose.local.yml` (`git status`: `?? docker-compose.local.yml`).

---

## 3.1 Application Architecture

### Main components

| Layer | Technology / version (verified in the running container) | Role |
|---|---|---|
| Language | Python 3.12.16 | |
| Web framework | Django 5.2.19 | ORM, settings, URL routing (`saleor/urls.py`) |
| API | GraphQL: graphene 2.1.9, graphql-core 2.3.2 | Single endpoint `POST /graphql/` (`saleor/graphql/views.py:162`). All reads and writes in scope go through it. |
| ASGI server | Uvicorn 0.32.1 | Serves `saleor.asgi:application` on port 8000 |
| Database | PostgreSQL 15.20 | Relational data, plus full-text `search_vector` (`tsvector`) columns on Product and Order |
| Async workers | Celery 5.5.3, with Redis 7 as broker and cache | Search-index updates, emails, webhooks |
| HTML sanitizer | nh3 0.3.2 (Rust *ammonia*) | Cleans EditorJS text (`saleor/core/editorjs/cleaners.py:107`) |
| Input schema | pydantic 2.12.5 | EditorJS document models (`saleor/core/editorjs/models.py`) |
| Email templating | pybars3 0.9.7 (Handlebars) | Order and account emails (`saleor/plugins/email_common.py:227`) |
| Frontend | **None in this repository.** Saleor is headless. Dashboard and storefront are separate React apps that consume the API. | |
| Dashboard (test environment) | saleor-dashboard 3.23.46, image `ghcr.io/saleor/saleor-dashboard:3.23.46` | Renders stored content in a browser; used to confirm stored XSS |

**Installation:** `docker compose -f docker-compose.local.yml build`, then `run --rm api python3 manage.py migrate`, then `run --rm api python3 manage.py populatedb --createsuperuser`, then `up -d`. The API is at `http://localhost:8000/graphql/` and the dashboard at `http://localhost:9000/dashboard/`.

### Architecture diagram

```mermaid
flowchart LR
  subgraph Clients["Untrusted clients"]
    A1["Anonymous customer<br/>(storefront / curl)"]
    A2["Staff user / App<br/>(dashboard, token)"]
  end
  subgraph API["Saleor API container (Uvicorn + Django)"]
    V["GraphQLView<br/>POST /graphql/"]
    S["Schema resolvers<br/>products / orders / pages"]
    M["Mutations<br/>productCreate/Update, pageCreate,<br/>checkoutCreate/Complete"]
    F["Filters<br/>ProductFilter, OrderFilter"]
    SR["core/search.py<br/>prefix_search → raw tsquery"]
    EJ["EditorJS cleaner<br/>pydantic + nh3"]
    AH["Attribute type handlers<br/>PlainText / RichText"]
  end
  DB[("PostgreSQL 15<br/>tables + tsvector")]
  W["Celery worker<br/>search index, emails (pybars)"]
  R[("Redis")]
  C["Consumers that render HTML<br/>Dashboard 3.23.46 (in our environment),<br/>storefront, email clients"]

  A1 --> V
  A2 --> V
  V --> S --> F --> SR --> DB
  V --> M --> EJ --> DB
  M --> AH --> DB
  DB --> S --> V -->|"JSON response"| C
  M -.-> R -.-> W --> DB
  W -->|"HTML email"| C
```

Our key observation is that **the backend never renders the stored content as HTML pages**, apart from emails and the GraphQL Playground page. As a result:
- **Injection** sinks are inside the backend (ORM and raw full-text queries).
- **XSS** depends on the stored value. We check whether the backend sanitizer (EditorJS) is sound, whether fields are stored raw (plainText, name), and whether a server-side renderer (pybars emails) outputs them without encoding.

---

## 3.2 Relevant Components and Endpoints

| ID | Component | GraphQL operation(s) | Required privilege | Key code |
|---|---|---|---|---|
| C1 | Product search and filtering | `products(search:)`, `products(filter:{search})`, `productVariants(search:)` | None (public; `channel` falls back to the default channel) | `graphql/product/schema.py:511,609`, `graphql/product/filters/product.py:143`, `core/search.py:144` |
| C2 | Rich content (EditorJS) | `pageCreate/pageUpdate(input:{content})`, `productCreate/productUpdate(input:{description})` | MANAGE_PAGES / MANAGE_PRODUCTS | `core/db/fields.py:25`, `core/editorjs/models.py`, `core/editorjs/cleaners.py:23,102` |
| C3 | Order search and customer filter | `orders(search:)`, `orders(filter:{search, customer})`, `draftOrders(filter:{customer})` | MANAGE_ORDERS (data originates from anonymous checkout) | `graphql/order/schema.py:239`, `graphql/order/filters.py:136-185`, `core/db/filters.py:4` |
| C4 | Product attribute values | `productCreate/productUpdate(input:{attributes:[{plainText, richText, file}]})` | MANAGE_PRODUCTS | `graphql/attribute/utils/type_handlers.py:495,655,677`, `attribute/models/base.py:391-402` |

---

## 3.3 User-Controlled Inputs

| # | Input | Source | Component / endpoint | How it is processed |
|---|---|---|---|---|
| I1 | `search` argument | GraphQL query argument (JSON body) | C1 `products(search:)`, `productVariants(search:)` | `prefix_search()` tokenizes the value and builds a **raw tsquery string**, which is passed to `to_tsquery()` |
| I2 | `filter.search` | GraphQL input object | C1 `products(filter:{search})` (deprecated `filter` input) | `filter_search()` calls `prefix_search()`, the same path as I1 |
| I3 | `filter.search` / `search` | GraphQL input / argument | C3 `orders`, `draftOrders` | `prefix_search()` over `Order.search_vector` |
| I4 | `filter.customer` | GraphQL input object | C3 `orders`, `draftOrders` | `filter_customer()`: either `iexact` email, or a full-name split, or the custom `ILIKE` lookup |
| I5 | `email` (checkout) | GraphQL mutation input, anonymous | C3 (data source) `checkoutCreate`, then `checkoutComplete` | Stored as `Order.user_email`, indexed in `search_vector` and shown to staff |
| I6 | `shippingAddress` / `billingAddress` (`firstName`, `lastName`, `streetAddress1`, …) | GraphQL mutation input, anonymous | C3 (data source) checkout | Stored in `Address` and copied to the order. Rendered in confirmation emails via the `format_address` helper |
| I7 | `content` (EditorJS JSON) | GraphQL mutation input (`JSONString`) | C2 `pageCreate/Update` | pydantic model validation, nh3 cleaning of text, URL-scheme allow-list, then saved as JSONB |
| I8 | `description` (EditorJS JSON) | GraphQL mutation input | C2 `productCreate/Update` (also categories and collections) | Same `SanitizedJSONField` chain as I7 |
| I9 | `name` (product) | GraphQL mutation input | C2/C4 `productCreate/Update` | Stored verbatim (`CharField`). Returned as a JSON string. Indexed for search |
| I10 | `attributes[].plainText` | GraphQL mutation input | C4 `productUpdate` | `PlainTextAttributeHandler` stores it **verbatim** in `plain_text` and the first 200 characters in `name` |
| I11 | `attributes[].richText` | GraphQL mutation input | C4 `productUpdate` | `RichTextAttributeHandler`, then `SanitizedJSONField` (same chain as I7) |
| I12 | `attributes[].file` (file URL) | GraphQL mutation input | C4 `productUpdate` | Must `startswith(storage_root_url)`. Every match of the root URL is then removed with `re.sub` (`type_handlers.py:506-513`), and the remainder is stored in `file_url` |

---

## 3.4 Potential Source-to-Sink Flows

### F1: Product search, then raw PostgreSQL tsquery (C1 · Injection)
| | |
|---|---|
| **Source** | `products(search:)`: `graphql/product/schema.py:515` (`search = kwargs.get("search")`). `productVariants(search:)`: `schema.py:622` → `:633`. `filter.search`: `graphql/product/filters/product.py:143` → `product_helpers.py:342` |
| **Processing** | `core/search.py:159` `strip_accents`, then `:161` `parse_search_query`, then `:106` `_tokenize`, then `:22` `_sanitize_word` (regex `[()&\|!:<>'*]` replaced by a space). Then `:126` `f"{neg}{token['word']}:*"` concatenates the tokens into a query string |
| **Sink** | `core/search.py:168` `SearchQuery(parsed_query, search_type="raw")`, then `:173` `qs.filter(search_vector=...)`, which becomes the SQL `to_tsquery(%s::regconfig, %s)` |
| **Existing controls** | (1) The tsquery string is a **bound SQL parameter**. Verified via `query.sql_with_params()`: `to_tsquery(%s::regconfig, %s)` with params `('simple', 'x:* \| 1=1--:*')`. (2) Metacharacter removal in `_sanitize_word`. |
| **Why investigate** | SQL injection looks unlikely because of (1). But user input is still concatenated into a **second query language** (tsquery). `_sanitize_word` does **not** remove the backslash `\`. Our preliminary probe showed that the input `a\` becomes `a\:*`, and PostgreSQL then treats `:` as escaped, which silently changes the operator semantics (`'a'` instead of `'a':*`). We need to determine whether other characters (`\`, `-`, Unicode, quotes inside phrases) can change query structure or cause DB errors (HTTP 500 / DoS). |

### F2: Order customer filter, then ILIKE (C3 · Injection)
| | |
|---|---|
| **Source** | `orders(filter:{customer})`: `graphql/order/filters.py:395` (`CharFilter(method=filter_customer)`) |
| **Processing** | `filter_customer` `:165`: a valid email uses `iexact` (`:171`). Otherwise `_filter_by_customer_full_name` `:145`: a value containing a space is matched with `iexact` against `FlatConcat(first,last)` (`:151-159`); a value without a space falls back to `_filter_customer_by_email_first_or_last_name` `:136`, which uses `__ilike` |
| **Sink** | Custom lookup `core/db/filters.py:7-11`, `PostgresILike.as_postgresql`, which returns the f-string `f"{lhs} ILIKE {rhs}"`. Registered for all `CharField`/`TextField` in `core/apps.py:17-18` |
| **Existing controls** | `rhs` is produced by Django's `IContains.process_rhs`, so it is a `%s` placeholder. Verified SQL: `"order_order"."user_email" ILIKE %s` with param `'%50\\%\\_off%'`, so `%` and `_` **are escaped** and the value is bound. |
| **Why investigate** | The lookup overrides Django's SQL generation with an f-string. Raw-SQL construction of this kind is the main thing SAST tools and LLMs flag. We must confirm that no path (e.g., `bilateral_transforms`, `F()` expressions, the other `__ilike` users in `graphql/checkout/`, `giftcard/`, `product/` and other filter modules) reaches the f-string with non-parameterized `rhs`. |

### F3: Anonymous checkout data, then order search and staff views (C3 · Injection / Stored XSS)
| | |
|---|---|
| **Source** | `checkoutCreate(input:{email, shippingAddress{firstName,…}})` (anonymous), then `checkoutComplete`, which creates an `Order` |
| **Processing** | `order/search.py:23` `prepare_order_search_vector_value` indexes `user_email`, names and addresses. Staff then query it via `orders(search:)` (`graphql/order/schema.py:246`, which calls `prefix_search`, i.e. the F1 sink) |
| **Sink** | (a) `to_tsquery` via F1. (b) The GraphQL `Order` JSON response, which is rendered by the dashboard. |
| **Existing controls** | Same as F1. The API returns JSON, so encoding is the consumer's job. |
| **Why investigate** | This is the only path where a **low-privilege (anonymous)** attacker plants data that **high-privilege staff** later process. The anonymous attacker controls only stored values (shown to staff in the dashboard and in emails, F6). The search input itself requires `MANAGE_ORDERS`, so injection into the order search needs a staff attacker. |

### F4: EditorJS rich content, then the sanitizer, then the DB, then the renderer (C2 · Stored XSS)
| | |
|---|---|
| **Source** | `pageCreate(input:{content})`: `graphql/page/mutations/page_create.py:30`. `productCreate(input:{description})`: `graphql/product/mutations/product/product_create.py:46` |
| **Processing** | `SanitizedJSONField.get_db_prep_save` `core/db/fields.py:25-31` calls `clean_editorjs` (`core/editorjs/converters.py:43`), then `parse_editorjs`, which runs `EditorJSDocumentModel.model_validate` (`converters.py:27`; model at `models.py:499`). Block models use `extra="ignore"` (`models.py:52`). `Text` fields go through `_clean_text` (nh3, `cleaners.py:102-113`) and `URL` fields go through `_clean_url_value` (`cleaners.py:23-62`) |
| **Sink** | Stored JSONB (`page/models.py:34`, `product/models.py:192`), returned as `JSONString`, and rendered as HTML by the dashboard or storefront EditorJS renderer |
| **Existing controls** | nh3 allow-list. URL scheme allow-list (http, https, mailto, tel). Unknown block types rejected. Extra fields dropped. Preliminary probe: `<img onerror>`, `<script>`, `javascript:` href and embed URL, extra field and unknown block were all neutralized or rejected (evidence `p3`). |
| **Why investigate** | Controls look strong, so the open questions are edge cases. Do any `Text`/`URL`-typed fields bypass the annotated validators (e.g., `Table` content, nested list `meta`, image `file.url`)? Do settings via env (`EDITOR_JS_ALLOWED_ATTRIBUTES`) widen the allow-list? And is the dashboard renderer itself safe for the output nh3 allows (e.g., `<a href>` values that the `mailto:`/`tel:` cleaners let through)? |

### F5: Attribute plainText / product name, stored raw (C4 · Stored XSS)
| | |
|---|---|
| **Source** | `productUpdate(input:{attributes:[{id, plainText}]})`. Input type `graphql/attribute/types.py:695` |
| **Processing** | `AttributeAssignmentMixin` (`attribute_assignment.py:63-76`, `HANDLER_MAPPING`), then `PlainTextAttributeHandler.pre_save_value` (`type_handlers.py:665-674`), which sets `plain_text = input` and `name = safe_truncate(input, 200)`. **No sanitization.** By contrast, the rich-text handler (`:688-697`) writes to a `SanitizedJSONField`, which is cleaned at save time. |
| **Sink** | `AttributeValue.plain_text` / `name` (`attribute/models/base.py:392,402`). Exposed as `AttributeValue.plainText` / `name` (`graphql/attribute/types.py:149-168`), then the consumer (in our environment, the dashboard) renders it |
| **Existing controls** | None server-side. Output encoding is delegated to consumers (React escapes by default). |
| **Why investigate** | The value is stored raw by design, so exploitability depends entirely on how it is rendered. We need to check: does any **server-side** renderer (e.g., pybars emails that include product or variant names, see F6) or any common consumer insert it as HTML? We also need to compare with the sanitized rich-text path to confirm the asymmetry is intentional. |

### F6: Order address, then the email `format_address` helper (C3 downstream · HTML injection / Stored XSS in email)
| | |
|---|---|
| **Source** | Checkout or account address fields (`firstName`, `lastName`, `streetAddress1`, …), set anonymously (I6). Model `account/models.py:64-67` (plain `CharField`) |
| **Processing** | Order confirmation, then the Celery tasks `plugins/user_email/tasks.py:170` and `plugins/admin_email/tasks.py:61`, then `send_email` `plugins/email_common.py:227-237` (pybars compile and render) |
| **Sink** | Templates `{{format_address order.billing_address}}` / `{{format_address order.shipping_address}}` (`user_email/default_email_templates/confirm_order.html:266,273`, `admin_email/.../staff_confirm_order.html:332,339`). The helper at `email_common.py:127-139` returns `pybars.strlist(["<br>".join(address_lines)])` |
| **Existing controls** | Handlebars `{{ }}` escapes plain **variables**. But a helper that returns a `strlist` is emitted **unescaped**. Preliminary probe: `{{a.first_name}}` gives `&lt;i&gt;PROBE&lt;/i&gt;`, while `{{format_address a}}` gives `<i>PROBE</i> L<br>…` (evidence `p4`). Address validation (`graphql/account/i18n.py:157`) applies country-specific format rules; it does not visibly filter HTML characters. |
| **Why investigate** | Customer-controlled text appears to reach an HTML email (including one sent to **staff**) without encoding. We need to verify end to end: does checkout accept `<`/`>` in names, does the plugin send the email locally (e.g., via a local SMTP catcher), and what is the impact, given that email clients typically block script (so HTML/phishing injection is more likely than JS execution)? |

---

## 3.5 Initial Explanation of the Attack Surface

**Injection.** Saleor accesses the database almost exclusively through the Django ORM. A search for `cursor.execute`, `.raw(`, `.extra(`, `RawSQL` and `subprocess` in non-test code found only constant or internally generated SQL (sequences, advisory locks, migrations, `populatedb`), none built from request input. The realistic injection surface is therefore where **user input is turned into a query language by Saleor's own code**:
1. the hand-written **tsquery builder** (`core/search.py`, F1/F3). Its output is SQL-parameterized but is itself an interpreted language;
2. the custom **`ILIKE` lookup** (`core/db/filters.py`, F2), which builds SQL with an f-string around ORM-generated placeholders.

We found no OS-command, LDAP, XPath or NoSQL sinks in the selected components. Server-side template injection is not expected, because email templates are admin-configured rather than user-supplied. We note this as out of scope.

**XSS.** The API returns JSON, so there is **no reflected XSS** in the API itself. The GraphQL Playground template (`templates/graphql/playground.html`) receives only server-built URLs (`views.py:182-189`) and Django autoescapes them. That leaves **stored XSS**, which has three sanitization profiles:
- **Sanitized**: EditorJS fields (C2, rich-text attributes) go through pydantic + nh3 + a URL allow-list (F4);
- **Raw by design**: product names and plain-text attributes (F5), where safety depends on the consumer;
- **Server-rendered without encoding**: the email `format_address` helper (F6). This is the strongest preliminary lead.

**Attacker models.**
- (a) Anonymous user: product search (F1, C1) and checkout data (F3, F6). Of the four components, only C1's query path is reachable without permissions; the checkout input that feeds F3 and F6 is anonymous, but it is read by staff-only operations.
- (b) Low-privileged staff user or app with `MANAGE_PAGES` / `MANAGE_PRODUCTS`: content and attribute fields (F4, F5; C2, C4). The XSS payload targets a higher-privileged staff user who opens the item in the dashboard. Storefront visitors are outside our environment (no storefront).
- (c) Staff user or app with `MANAGE_ORDERS`: order search and customer filter (F2, F3; C3). The goal is to read data beyond that permission.

**Confirmation rule.** A stored XSS finding counts as confirmed only when the payload executes in a browser in the dashboard. A sanitizer bypass that does not execute there stays unconfirmed.

All flows above are **candidates for Phases 2–5**, not confirmed vulnerabilities.

### Evidence files (`Phase1/evidence/`)
| File | Purpose |
|---|---|
| `p1_search_and_ilike_sql.py` / `.out.txt` | tsquery output for sample inputs. SQL and bound params for the search and `ILIKE` filters |
| `p2_tsquery_backslash.py` / `.out.txt` | Backslash and hyphen edge cases, evaluated by PostgreSQL `to_tsquery` |
| `p3_editorjs_sanitizer.py` / `.out.txt` | `clean_editorjs` against basic XSS payloads |
| `p4_email_format_address.py` / `.out.txt` | pybars escaping of a variable compared with the `format_address` helper |

Run with: `docker exec -i saleor-api-1 python manage.py shell < evidence/<file>.py`
