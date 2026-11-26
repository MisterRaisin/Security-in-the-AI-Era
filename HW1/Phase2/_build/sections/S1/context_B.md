
### Component description

Product search is **public**. An anonymous client only has to supply a `channel` slug. The search text reaches the database in two ways: through the `search:` argument of the `products` query, and through the `search` field of the `filter` / `where` input. Product names and other product data are written by staff or apps (`MANAGE_PRODUCTS`). Those values are indexed into `Product.search_vector`, which is the column that search queries are matched against.

### User-controlled inputs relevant to this component

| # | Input | Source | Endpoint | How it is processed (reconnaissance) |
|---|---|---|---|---|
| I1 | `search` argument | GraphQL query argument (JSON body) | `products(search:, channel:)` | Passed to `prefix_search()`, which builds a full-text query from it |
| I2 | `filter.search` / `where` search | GraphQL input object | `products(filter:{search})` | `filter_search()` → `prefix_search()`, the same path as I1 |
| I9 | Product `name` (and other indexed product text) | GraphQL mutation input (`MANAGE_PRODUCTS`) | `productCreate` / `productUpdate` | Stored verbatim, then indexed into `search_vector` |

### Candidate flow F1: product search → PostgreSQL full-text query

| | |
|---|---|
| **Source** | `products(search:)`: `saleor/graphql/product/schema.py:509` (`search = kwargs.get("search")`). `filter.search`: `saleor/graphql/product/filters/product.py:132` → `saleor/graphql/product/filters/product_helpers.py:349` |
| **Processing** | `saleor/core/search.py:159` `strip_accents` → `:161` `parse_search_query` → `:106` `_tokenize` → `:22` `_sanitize_word` (removes characters that match a regex). At `:126`, tokens are concatenated into a query string (`f"{neg}{token['word']}:*"`) |
| **Sink** | `saleor/core/search.py:168` `SearchQuery(parsed_query, search_type="raw", config="simple")` → `:173` `qs.filter(search_vector=...)`, which PostgreSQL evaluates as `to_tsquery(...)` |
| **Existing controls observed** | (1) For a sample input, the SQL that Django generated was `to_tsquery(%s::regconfig, %s)`, with the query string passed as a **bound parameter**. (2) The `_sanitize_word` character removal. |
| **Why investigate** | User text is concatenated into a string in a **second query language** (PostgreSQL `tsquery`), and that string is evaluated with `search_type="raw"`. We need to know whether the processing is sufficient to stop input from changing the structure of the evaluated query, or from causing database errors. |
