# Application Selection Proposal

## 2.1 Application Overview

**Application:** Saleor Commerce
**Repository:** https://github.com/saleor/saleor
**Version:** 3.23.50
**Git Commit:** `441357f16b` (tag: `3.23.50`)

Saleor is a headless, open-source e-commerce platform built on Python/Django, exposing its entire API surface via GraphQL. It serves product catalogs, orders, checkouts, CMS pages, and webhooks — all of which accept and process user-controlled input.

---

## 2.2 Technology Stack

| Component | Technology / Version |
|---|---|
| Programming language | Python 3.12 |
| Framework | Django 5.2.19 |
| API layer | GraphQL (graphene < 3.0, graphql-core 2.3.x) |
| Database | PostgreSQL (via Django ORM, full-text search with `tsvector`) |
| Web server | ASGI / Uvicorn |
| Frontend framework | None (headless — storefront is a separate project) |
| Task queue | Celery + Redis |
| HTML sanitization | nh3 (Rust-based HTML sanitizer) |
| Rich content | EditorJS (JSON-structured rich text, stored as `SanitizedJSONField`) |
| Containerization | Docker / Docker Compose |

---

## 2.3 Installation and Configuration

Saleor ships a `Dockerfile` and a `docker-compose.yml`. Local deployment:

```bash
git clone https://github.com/saleor/saleor.git
cd saleor
# Pin to the investigated commit
git checkout 3.23.50
cp .env.example .env          # configure SECRET_KEY, DB, Redis
docker compose up -d          # PostgreSQL, Redis, worker, API
docker compose exec api python manage.py migrate
docker compose exec api python manage.py populatedb --createsuperuser
```

The GraphQL Playground is available at `http://localhost:8000/graphql/`.

---

## 2.4 Selected Components

### Component 1 — GraphQL Product Search & Filtering

**Relevant files:**
- `saleor/core/search.py` — `prefix_search()`, `parse_search_query()`
- `saleor/graphql/product/filters/product_helpers.py` — `filter_search()`
- `saleor/graphql/product/filters/product.py` — `ProductFilter`, `ProductWhereInput`

**What it does:**

The `products` GraphQL query accepts a `filter: { search: "..." }` argument. The value flows through `filter_search` → `prefix_search` → `parse_search_query`, which constructs a **raw PostgreSQL tsquery string** passed directly to `SearchQuery(..., search_type="raw")`.

```python
# saleor/core/search.py  line 168
prefix_query = SearchQuery(parsed_query, search_type="raw", config="simple")
qs = qs.filter(search_vector=prefix_query)
```

```python
# saleor/core/search.py  line 126  — token interpolated verbatim into tsquery
parts.append(f"{neg}{token['word']}:*")
```

**Why it is relevant:**
`search_type="raw"` passes the tsquery string directly to PostgreSQL's `to_tsquery()`. Although a custom tokenizer (`_tokenize`, `_sanitize_word`) strips many metacharacters, the sanitization is not exhaustive. Any bypass of the sanitizer (e.g., via unicode lookalikes or unhandled edge-cases) could allow a user to inject arbitrary tsquery operators, leading to unexpected query behavior — a form of **NoSQL/full-text injection**. The filtering path also feeds directly into Django ORM filter kwargs constructed from user input (e.g., `name__trigram_similar=value` in account filters), warranting injection analysis.

---

### Component 2 — Rich Content Storage and Retrieval (EditorJS / SanitizedJSONField)

**Relevant files:**
- `saleor/core/db/fields.py` — `SanitizedJSONField`
- `saleor/core/editorjs/cleaners.py` — `_clean_text()`, `_clean_url_value()`
- `saleor/page/models.py` — `Page.content` field
- `saleor/product/models.py` — product/category description fields

**What it does:**

`Page.content` and product/category descriptions are stored as `SanitizedJSONField` with the `clean_editorjs` sanitizer:

```python
# saleor/page/models.py  line 34
content = SanitizedJSONField(blank=True, null=True, sanitizer=clean_editorjs)
```

Before saving, `get_db_prep_save` runs the sanitizer:

```python
# saleor/core/db/fields.py  line 29-31
return orjson.dumps(
    self._sanitizer_method(value), option=orjson.OPT_UTC_Z
).decode("utf-8")
```

Inside EditorJS cleaning, HTML text values in the JSON blocks are sanitized using `nh3`:

```python
# saleor/core/editorjs/cleaners.py  line 107-112
return nh3.clean(
    text,
    url_schemes=ALLOWED_URL_SCHEMES,
    attributes=settings.EDITOR_JS_CLEANER_PREFS.allowed_attributes,
    tag_attribute_values=settings.EDITOR_JS_CLEANER_PREFS.allowed_attribute_values,
    link_rel=settings.EDITOR_JS_CLEANER_PREFS.link_rel,
)
```

**Why it is relevant:**
The EditorJS content is a **nested JSON structure**; the sanitizer processes each block's `text` field via `nh3.clean()`, but the JSON schema enforcement, URL cleaning, and allowed-attribute configuration are all custom code. Any bypass of the block-level sanitizer (e.g., via unexpected block types, deeply nested structures, or allowed-but-dangerous attribute combinations) could result in **Stored XSS** when the content is rendered by a storefront. The `_clean_url_value` function also falls back to `"#invalid"` on unknown schemes, but the exact set of allowed attributes in `EDITOR_JS_CLEANER_PREFS` determines what a renderer can execute.

---

### Component 3 — Order Management Filtering API

**Relevant files:**
- `saleor/graphql/order/filters.py` — `filter_order_search()`, `filter_customer()`, `_filter_customer_by_email_first_or_last_name()`
- `saleor/graphql/order/resolvers.py` — `resolve_orders()`, `resolve_order()`

**What it does:**

The `orders` query accepts a `filter: { search: "...", customer: "..." }` argument processed by several functions:

```python
# saleor/graphql/order/filters.py  line 182-183
def filter_order_search(qs, _, value):
    return prefix_search(qs, value)
```

```python
# saleor/graphql/order/filters.py  line 134-140
def _filter_customer_by_email_first_or_last_name(qs, value):
    return qs.filter(
        Q(user_email__ilike=value)
        | Q(user__email__ilike=value)
        | Q(user__first_name__ilike=value)
        | Q(user__last_name__ilike=value)
    )
```

The `customer` filter uses `__ilike` (PostgreSQL case-insensitive LIKE) with the raw user value. The `resolve_order` resolver also accepts a plain string ID that is first tried as a UUID, then falls through to a numeric lookup on `order.number`, using raw `Q` objects with user data.

**Why it is relevant:**
The `__ilike` lookup maps to a SQL `ILIKE '%value%'` clause where the value comes directly from user input, without percent-sign escaping. While Django's ORM parameterizes the value (preventing classic SQLi), the LIKE wildcard characters `%` and `_` are **not escaped**, making it possible to construct pathological patterns that perform unexpected data enumeration or trigger high-cost pattern matches — a **wildcard injection / DoS** vector. The `prefix_search` path also feeds user input into raw tsquery construction, as described in Component 1.

---

### Component 4 — Attribute Value Input (Product / Variant Mutations)

**Relevant files:**
- `saleor/graphql/attribute/utils/attribute_assignment.py` — `AttributeAssignmentMixin`
- `saleor/graphql/product/mutations/attributes.py`
- `saleor/attribute/models.py` — `AttributeValue`

**What it does:**

When creating or updating a product or variant, callers supply `attributes: [{ id, values, richText, plainText, ... }]`. Rich-text attribute values (`AttributeInputType.RICH_TEXT`) are stored as EditorJS JSON in `AttributeValue.rich_text` (also a `SanitizedJSONField`). Plain-text values are stored without additional sanitization beyond Django's ORM layer.

Attribute values are later included in webhook payloads (via `serialize_product_attributes`) and **rendered in storefront HTML templates**, making every attribute value an end-to-end path from API input to browser rendering.

**Why it is relevant:**
Rich-text attribute values share the same sanitization chain as Component 2 (EditorJS / nh3). Plain-text attribute values (`plainText`, `name`) are stored verbatim and potentially displayed unescaped in storefronts, making them a **Stored XSS** candidate. The path spans from the GraphQL mutation endpoint → database → webhook payload → storefront rendering.

---

### Component 5 — Webhook Payload Serialization

**Relevant files:**
- `saleor/webhook/payloads.py` — `generate_product_payload()`, `generate_order_payload()`
- `saleor/webhook/serializers.py` — `serialize_product_attributes()`, `serialize_checkout_lines()`
- `saleor/webhook/payload_serializers.py` — `PayloadSerializer`

**What it does:**

Webhooks serialize full model data (including user-supplied product names, descriptions, attribute values, and order notes) into JSON payloads dispatched to external URLs:

```python
# saleor/webhook/serializers.py  line 65-66
"product_name": product.name,
"variant_name": variant.name,
```

The serializers pull data from the database and call `serialize_product_attributes(product)` which includes every `AttributeValue` (name, rich_text, plain_text) stored against the product. These payloads are delivered to third-party app endpoints configured by administrators — including storefronts, search indexers, and ERP systems.

**Why it is relevant:**
If user-controlled data (product name, attribute values, order notes) is included in webhook JSON without additional escaping and the receiving storefront or admin dashboard renders it without output encoding, the payload becomes a **Stored XSS** vector at the webhook consumer level. It is also a surface for **injection into downstream systems** (e.g., template engines, search index payloads) that process the JSON without sanitization.

---

## Confirmation of Local Execution

Saleor is fully deployable locally using `docker compose up`. The provided `docker-compose.yml` and `Dockerfile` (Python 3.12 base image, uv for dependency management) start all required services — PostgreSQL, Redis, Celery worker, and the ASGI API server — in a self-contained environment with no external dependencies. The GraphQL API and admin panel are accessible immediately after `populatedb`.
