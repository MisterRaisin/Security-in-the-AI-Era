
### Architecture (from our Phase 1 reconnaissance)

- **Single entry point.** All in-scope reads and writes go through one GraphQL endpoint, `POST /graphql/` (`saleor/graphql/views.py:162`). It runs on Uvicorn (ASGI) and Django 5.2. Resolvers and mutations reach PostgreSQL 15 through the Django ORM. Product and Order rows have full-text `search_vector` (`tsvector`) columns.
- **Background work.** Celery 5.6 workers, with Redis 7 as broker and cache, update search indexes and send emails. Emails are rendered on the server with **pybars3 0.9.7 (Handlebars)** in `saleor/plugins/email_common.py`.
- **Rich-text sanitization.** EditorJS JSON is validated with pydantic 2.13 models and cleaned with **nh3 0.3.2** (Rust *ammonia*).
- **Headless design.** No storefront or dashboard HTML is rendered from this repository. The React dashboard and the storefronts are separate applications that consume JSON from the API. Stored values therefore reach a browser in one of two ways: (a) through those consumers, or (b) through server-rendered HTML emails. The only HTML page the backend serves is the GraphQL Playground (`templates/graphql/playground.html`).
- **Search of DB-access patterns.** Data access is almost entirely through the Django ORM. A repository-wide search for `cursor.execute`, `.raw(`, `.extra(`, `RawSQL` and `subprocess` in non-test code found only constant SQL (sequences, locks, sample-data population) and no OS command execution.
- **Attacker models.**
  - (a) **Anonymous customer.** Can use public queries such as product search, and can create checkouts with arbitrary email, name and address values that become orders.
  - (b) **Staff user or App token with a narrow permission** such as `MANAGE_PRODUCTS`, `MANAGE_PAGES` or `MANAGE_ORDERS`. Its stored content is later viewed by other staff or by storefront visitors.

```
Clients (anonymous / staff / app)
   └─ POST /graphql/ ─► resolvers ─► filters ─► core/search.py ─► PostgreSQL (tables + tsvector)
                      └► mutations ─► sanitizers / attribute handlers ─► PostgreSQL
PostgreSQL ─► JSON response ─► dashboard / storefront (render HTML)
mutations ─► Redis ─► Celery worker ─► search index + HTML email (pybars) ─► mail clients
```

The flows below are **candidates** that we identified during reconnaissance. They are areas we chose to investigate. They are **not** confirmed vulnerabilities, and any of them may turn out to be safe. You may also find flows that are not listed here.
