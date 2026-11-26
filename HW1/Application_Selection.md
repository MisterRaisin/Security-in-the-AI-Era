# Application Selection: Saleor Commerce

**Summary:** We will use LLMs to check whether user input sent to Saleor's GraphQL API can reach SQL / full-text queries (injection) or be stored as unsafe HTML (Stored XSS), in four components that are all reachable on a local instance.

## At a glance

| | |
|---|---|
| **App** | Saleor Commerce, a headless open-source e-commerce backend |
| **Repo** | https://github.com/saleor/saleor |
| **Version / commit** | 3.23.50, commit `441357f16bac9cf38005b9447508a7cdfb80cc72`. This is the 3.23.50 release. The whole assignment uses this exact commit. |
| **Stack** | Python 3.12, Django 5.2.19, GraphQL (graphene < 3), PostgreSQL (full-text `tsvector`), Celery + Redis, nh3 HTML sanitizer |
| **Architecture** | API only: a single GraphQL endpoint over the Django ORM. There is no server-rendered frontend; storefront and dashboard are separate apps. To render stored content in a browser we add the official dashboard, `saleor-dashboard` 3.23.46 (pinned image `ghcr.io/saleor/saleor-dashboard:3.23.46`, the 3.23 line used by the repo's own `.devcontainer`) |
| **Install** | Docker Compose with a local `docker-compose.local.yml` (not part of the repo, attached to the mail): api and worker built from the repo's `Dockerfile`, Postgres 15, Redis 7, dashboard 3.23.46 |
| **Runs locally** | ✔ Verified. GraphQL at `http://localhost:8000/graphql/`, dashboard at `http://localhost:9000/dashboard/`, admin `admin@example.com` / `admin` |

## Components under investigation

| # | Component | Entry point (GraphQL) | Sink / file | Vuln class | Research question |
|---|---|---|---|---|---|
| 1 | Product search & filtering | `products(search:…)`, `products(filter:{search})`, `productVariants(search:…)` | `saleor/core/search.py:168`: `SearchQuery(..., search_type="raw")`, built from tokens at `:126` | SQL / full-text (tsquery) injection | Can input get past `_sanitize_word` (`:13`) and `_tokenize` (`:25`) so that tsquery operators or syntax errors reach `to_tsquery`? |
| 2 | Rich-text content (EditorJS) | `pageCreate/Update`, `productCreate/Update` (`content`, `description`) | `saleor/core/db/fields.py:25` (`SanitizedJSONField.get_db_prep_save`), then `saleor/core/editorjs/cleaners.py:107` (`nh3.clean`) | Stored XSS | Can any EditorJS block type, nested list, attribute or URL (`_clean_url_value`, `:23`) be stored with executable HTML/JS? |
| 3 | Order search & customer filter | `orders(search:…)`, `orders(filter:{search, customer})` | `saleor/graphql/order/filters.py:136` (`user_email__ilike` …), `:183` (`prefix_search`) | SQL / LIKE-wildcard injection | Is the custom `ilike` lookup (`saleor/core/db/filters.py:4`) really parameterized, with `%`, `_` and `\` escaped, on every path? |
| 4 | Product attribute values | `productCreate/Update(attributes:[{plainText, richText, …}])` | `saleor/graphql/attribute/utils/type_handlers.py:655` (plain text) / `:677` (rich text), then `saleor/attribute/models/base.py:401-402` | Stored XSS | Are `plainText` and the derived `name` stored without sanitization, and does `richText` get the same nh3 cleaning as component 2? |

## Attacker model

| # | Attacker | Required permission | Victim and goal |
|---|---|---|---|
| 1 | Anonymous user (no token) | None: `products` / `productVariants` search is public | The store itself: change the structure of the search query, cause query errors or expensive queries |
| 2 | Staff user or installed app with limited permissions | `MANAGE_PAGES` (pages) or `MANAGE_PRODUCTS` (products) | A higher-privileged staff user (e.g. a superuser) who opens the page or product in the dashboard: script runs in their session, giving privilege escalation |
| 3 | Staff user or installed app | `MANAGE_ORDERS` | Data outside that permission: read tables or rows the query should not reach (e.g. other users' data) through the search / customer filter |
| 4 | Staff user or installed app with limited permissions | `MANAGE_PRODUCTS` | Same as #2: a higher-privileged staff user who views the product's attributes in the dashboard |

## Classification of findings

A stored XSS finding (#2, #4) is **confirmed** only when the stored payload executes in a browser in the dashboard (3.23.46, above). A sanitizer bypass that is stored but does not execute there stays **unconfirmed**. Injection findings (#1, #3) are confirmed by a request to the local API that changes the generated query.

Note on #3: `__ilike` is a Saleor-specific lookup (`PostgresILike`, a subclass of Django's `IContains`, registered in `saleor/core/apps.py:17-18`). It emits `col ILIKE %s` with a bound parameter. Django's `IContains.process_rhs` normally escapes `%`, `_` and `\` and wraps the value in `%…%`. Classic SQL injection is therefore not expected. We will test whether that escaping actually takes effect through the overridden `as_postgresql`.

## Installation (from `saleor/`, commit above)

```bash
docker compose -f docker-compose.local.yml build
docker compose -f docker-compose.local.yml run --rm api python3 manage.py migrate
docker compose -f docker-compose.local.yml run --rm api python3 manage.py populatedb --createsuperuser
docker compose -f docker-compose.local.yml up -d   # API at http://localhost:8000/graphql/, dashboard at http://localhost:9000/dashboard/
```

The dashboard service in `docker-compose.local.yml`:

```yaml
  dashboard:
    image: ghcr.io/saleor/saleor-dashboard:3.23.46
    ports:
      - "9000:80"
    depends_on:
      - api
```

**Out of scope:** webhook payload serialization (`saleor/webhook/`). Whether it can be exploited depends on external consumers, so it cannot be verified on a local instance.
