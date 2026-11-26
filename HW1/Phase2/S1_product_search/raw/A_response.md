# Security Review: C1 – Product search and filtering (Saleor 3.23.50)

## 1. Summary table

| # | Vulnerability type | File:line (sink) | Source | Classification | Confidence |
|---|---|---|---|---|---|
| 1 | Injection into the PostgreSQL `tsquery` expression syntax (backslash escape not removed), which causes a query-syntax error (DoS of the request) and changes query meaning | `saleor/core/search.py:168` (built), `saleor/core/search.py:173` (executed) | GraphQL `products(search:)`, `products(filter:{search:})`, `productVariants(search:)` | Suspicious pattern | High |
| 2 | SQL injection through the `search` value in the raw `SearchQuery` | `saleor/core/search.py:168`, `:173` | Same as #1 | Not vulnerable | High |
| 3 | SQL / `tsquery` injection through the websearch ranking query | `saleor/core/search.py:171`, `:175` | Same as #1 | Not vulnerable | High |
| 4 | Regex injection / ReDoS in the sanitizer | `saleor/core/search.py:22` | Same as #1 | Not vulnerable | High |
| 5 | ORM lookup-key injection (dynamic `**lookup`) | `saleor/graphql/product/filters/product_helpers.py:302-307` | `filter.publishedFrom` / `availableFrom`, `where.publishedFrom` / `availableFrom` | Not vulnerable | High |
| 6 | SQL injection through stored product, variant or attribute data indexed into `search_vector` | `saleor/product/search.py:87-110` | Product name, description, SKU and variant name (staff/app-controlled) | Not vulnerable | Medium |
| 7 | XSS: reflection of the search term | No HTML/JS sink in provided files | `search` arguments | Not vulnerable (within provided code) | Medium |
| 8 | OS command injection | No command-execution sink in provided files | Any | Not vulnerable | High |

## 2. Findings

### Finding #1: Backslash is not stripped from `tsquery` operands, so user input can alter or break the raw `tsquery`

- **Vulnerability type:** Injection into a database-evaluated expression language (PostgreSQL `tsquery` syntax). The impact is a query-syntax error, which is in-scope DoS of the request, plus a change in the meaning of the search. This is not classic SQL injection, because the `tsquery` string is passed as a bound parameter.

- **File name and exact line numbers:**
  - Source: `saleor/graphql/product/schema.py:253` (`products.search`), `saleor/graphql/product/filters/product.py:132` (`ProductFilter.search`), `saleor/graphql/product/schema.py:320` (`productVariants.search`)
  - Intermediate steps: `saleor/graphql/product/schema.py:509`, `:523-526`, `:616`, `:626-632`; `saleor/graphql/product/filters/product_helpers.py:349-350`; `saleor/core/search.py:159`, `:161`, `:106`, `:50-63`, `:22`, `:128-138`, `:140`
  - Sink: `saleor/core/search.py:168` (`SearchQuery(..., search_type="raw")`), which is evaluated by `qs.filter(...)` at `saleor/core/search.py:173` and in `SearchRank` at `:174`

- **Source of untrusted input:** Any GraphQL client, including unauthenticated callers, controls the `String` arguments `products(search: ...)`, `products(filter: {search: ...})` and `productVariants(search: ...)`. Unauthenticated callers without a `channel` argument are given the default channel at `schema.py:516-519`. That changes which rows are visible, but it does not block the search path.

- **Data-flow path from source to sink:**
  1. `saleor/graphql/product/schema.py:253`: `search=graphene.String(...)` is declared on `products`.
  2. `saleor/graphql/product/schema.py:509`: `search = kwargs.get("search")`.
  3. `saleor/graphql/product/schema.py:523-526`: if `search` is truthy, `prefix_search(qs.qs, search)` is called.
     - Alternative path (a): `filter.search` is declared at `saleor/graphql/product/filters/product.py:132` and is bound through `ProductFilterInput.Meta.filterset_class = ProductFilter` at `:390`. It reaches `filter_search` at `saleor/graphql/product/filters/product_helpers.py:349-350`, which calls `prefix_search(qs, value)`. The way `filter_connection_queryset` (`schema.py:528`) passes the input into the FilterSet is in code that was not provided.
     - Alternative path (b): `productVariants.search` is declared at `schema.py:320`, read at `:616`, and passed to `prefix_search(...)` at `:627-632`.
  4. `saleor/core/search.py:159`: `value = strip_accents(value)`. This function is not provided (see Missing information).
  5. `saleor/core/search.py:161` → `parse_search_query` → `:106` `_tokenize(value)`.
  6. `saleor/core/search.py:50-63`: for a quoted phrase, each whitespace-separated word goes through `_sanitize_word` (`:60`) and is added to `words`.
  7. `saleor/core/search.py:22`: `_sanitize_word` replaces only the characters in the class `[()&|!:<>'*]`. Backslash is **not** in the class: in the raw string `r"[()&|!:<>\'*]"` the regex engine reads `\'` as an escaped `'`, so it does not match a literal `\`.
  8. `saleor/core/search.py:130-131`: a single-word phrase is emitted verbatim with **no** `:*` suffix. Multi-word phrases are joined and wrapped in `(...)` at `:134-138`.
  9. `saleor/core/search.py:140`: `result = "".join(parts)`.
  10. `saleor/core/search.py:168`: `SearchQuery(parsed_query, search_type="raw", config="simple")`.
  11. `saleor/core/search.py:173-174`: the query is evaluated by `qs.filter(search_vector=prefix_query)` and `SearchRank(...)`.

- **Relevant code snippets:**

  `saleor/core/search.py:13-22`
  ```python
  def _sanitize_word(word: str) -> str:
      """Remove PostgreSQL tsquery metacharacters from a word.

      Replaces special characters that have meaning in tsquery syntax with spaces,
      so that e.g. "22:20" becomes "22 20" (two separate tokens) rather than "2220".

      Preserved: alphanumeric, underscore, hyphen, @, period
      Replaced with space: parentheses, &, |, !, :, <, >, ', *
      """
      return re.sub(r"[()&|!:<>\'*]", " ", word).strip()
  ```
  The docstring at line 19 describes an allow-list ("Preserved: alphanumeric, underscore, hyphen, @, period"). The code at line 22 is a deny-list, so every other character is kept, including `\`.

  `saleor/core/search.py:50-63`
  ```python
          if i < len(value) and value[i] == '"':
              end = value.find('"', i + 1)
              if end == -1:
                  phrase = value[i + 1 :]
                  i = len(value)
              else:
                  phrase = value[i + 1 : end]
                  i = end + 1
              words = []
              for w in phrase.split():
                  sanitized = _sanitize_word(w)
                  words.extend(sanitized.split())
              if words:
                  tokens.append({"type": "phrase", "words": words, "negated": negated})
              continue
  ```

  `saleor/core/search.py:125-138`
  ```python
          if token["type"] == "word":
              parts.append(f"{neg}{token['word']}:*")

          elif token["type"] == "phrase":
              words = token["words"]
              if len(words) == 1:
                  parts.append(f"{neg}{words[0]}")
              else:
                  # Use <-> (followed-by) for phrase matching
                  phrase_tsquery = " <-> ".join(words)
                  if neg:
                      parts.append(f"!({phrase_tsquery})")
                  else:
                      parts.append(f"({phrase_tsquery})")
  ```

  `saleor/core/search.py:167-173`
  ```python
      # Prefix query – broadens matching via :*
      prefix_query = SearchQuery(parsed_query, search_type="raw", config="simple")

      # Exact (websearch) query – used only for ranking, not filtering
      exact_query = SearchQuery(value, search_type="websearch", config="simple")

      qs = qs.filter(search_vector=prefix_query).annotate(
  ```

- **Existing security controls:**
  - **Parameterization.** Django's `SearchQuery` binds the string as a parameter to `to_tsquery(...)`. This fully prevents **SQL** injection. It does not protect the `tsquery` grammar, because `to_tsquery` parses the bound string as `tsquery` syntax.
  - **Deny-list sanitizer (`_sanitize_word`, line 22).** It covers the `tsquery` operators `! & | ( ) < >`, the weight/prefix syntax (`:` and `*`) and the quote `'`. It does not cover `\`, which the PostgreSQL `tsquery` operand lexer treats as an escape for the next character. The control is therefore **insufficient** for this context.
  - **Structure is generated by the code.** Because all operator characters are stripped, a backslash cannot *add* operators. It can only escape (neutralize) the syntax the code appends after a word:
    - It can escape the `:` of `:*` (line 126), which silently disables prefix matching. This has no error.
    - It can escape a following space, which is harmless.
    - It can escape the closing `)` of a phrase group (lines 136/138). The result is an unbalanced parenthesis and a syntax error.
    - At the very end of the `tsquery` (a single-word phrase, line 131) it is a dangling escape, which causes the error "there is no escaped character".

- **Potential exploitation mechanism:**
  - Input `"abc\` (unclosed quote) or `"abc\"` produces the `tsquery` `abc\`. `to_tsquery('simple', 'abc\')` should raise a syntax error.
  - Input `"a b\"` produces `(a <-> b\)`. The escaped `)` leaves the group unclosed, which should raise "syntax error in tsquery".
  - Input `-"a b\"` produces `!(a <-> b\)`, which fails the same way.

  In each case the database raises an error while the queryset is evaluated (lazily, in `create_connection_slice`, `schema.py:531` / `:641`). The request fails, and the error is logged server-side. Whether the PostgreSQL error text, which contains the user input, is returned to the client depends on error handling that was not provided. Beyond this, the attacker can only neutralize prefix matching on their own query. I found no way to read data or bypass filters through this path.

- **Conditions required for exploitation:**
  - No privileges are needed. `products` and `productVariants` are public queries.
  - A default channel must exist, or the caller passes a valid `channel`, so that the resolver reaches `_resolve_products`.
  - `strip_accents` (not provided) must keep `\`. NFKD-style accent stripping would keep it.
  - The behavior of the PostgreSQL `tsquery` parser is external to the provided code.

- **Suggested verification procedure (local instance only):**
  1. Python-level check, in `python manage.py shell`:
     ```python
     import re
     from saleor.core.search import _sanitize_word, parse_search_query
     _sanitize_word("abc\\")            # expected: 'abc\\'  (backslash kept)
     parse_search_query('"abc\\')       # expected: 'abc\\'
     parse_search_query('"a b\\"')      # expected: '(a <-> b\\)'
     ```
  2. Database-level check in `psql`, with `standard_conforming_strings = on`:
     ```sql
     SELECT to_tsquery('simple', 'abc\');         -- expect ERROR
     SELECT to_tsquery('simple', '(a <-> b\)');   -- expect ERROR
     SELECT to_tsquery('simple', 'abc\:*');       -- expect no error, prefix flag lost
     ```
  3. API-level check: `POST /graphql/` with a JSON body. In the JSON below, the variable decodes to the 5-character string `"abc\`.
     ```json
     {"query":"query($s:String){products(first:1, channel:\"default-channel\", search:$s){edges{node{id}}}}",
      "variables":{"s":"\"abc\\"}}
     ```
     As a control, run the same request with `{"s":"\"abc\""}`, which should succeed. Repeat with `filter:{search:$s}` and with `productVariants(first:1, channel:..., search:$s)`. Compare the response `errors` and check the server log for a psycopg `DataError` / "syntax error in tsquery" or "there is no escaped character".

- **Suggested remediation:**
  - Replace the deny-list with the allow-list the docstring already describes, for example:
    ```python
    return re.sub(r"[^\w@.\-]", " ", word).strip()
    ```
    At minimum, add the backslash to the class: `r"[()&|!:<>'*\\]"`.
  - Add regression tests for inputs ending in `\`, for `\` before `)` and `:`, and for unclosed quotes.
  - As defense in depth, consider catching `django.db.DataError` from search evaluation and returning an empty result or a validation error instead of a 500.

- **Classification and confidence:** Suspicious pattern, High confidence. Every step from source to sink is in the provided code and there is no control on `\`. The finding stops short of "Confirmed" only because `strip_accents`, which sits on the path, was not provided, and because the error behavior is a PostgreSQL parser property rather than provided code.

- **Missing information:**
  - `saleor/core/utils/text.py` (`strip_accents`), to confirm that `\` survives.
  - `saleor/graphql/core/connection.py` (`filter_connection_queryset`, `create_connection_slice`), to confirm how `filter.search` reaches `ProductFilter` and where evaluation happens.
  - GraphQL error-handling code (for example `saleor/graphql/views.py`) and the `DEBUG` setting, to determine whether DB error text is returned to clients.

## 3. Paths examined and judged not vulnerable

| Input | Path (source → sink, file:line) | Control that prevents exploitation | Why it is sufficient |
|---|---|---|---|
| `products.search`, `filter.search`, `productVariants.search` (SQL level) | `schema.py:253/509/525`, `product.py:132` → `product_helpers.py:350`, `schema.py:320/616/627` → `core/search.py:161` → `:168` → `:173` | The `tsquery` string is passed to `SearchQuery`, which binds it as a parameter. There is no string concatenation into SQL in the provided code. | The value never becomes SQL text. Only the `tsquery` grammar is reachable, which is covered in Finding #1. |
| Same inputs, ranking query | `core/search.py:159` → `:171` `SearchQuery(value, search_type="websearch", ...)` → `:175` | Bound parameter, and the websearch parser is used | `websearch_to_tsquery` is designed to accept arbitrary text without raising syntax errors. It is used only for ranking. |
| Same inputs | `core/search.py:60/82` → `:22` `re.sub(...)` | The regex pattern is a constant and the user input is only the subject string | A single character class with no quantified groups runs in linear time. The input is never compiled as a pattern. |
| Same inputs | `core/search.py:37-86` (`_tokenize`), `:113-138` | Linear scanning, and only fixed strings (`" & "`, `" \| "`, `"!"`, `":*"`, `" <-> "`) are emitted as operators | Operator characters supplied by the user are stripped. The `OR`/`AND` keywords map to fixed connectors (`:74-80`). |
| `filter.publishedFrom` / `availableFrom`, `where.publishedFrom` / `availableFrom` | `product.py:167-178`, `:332-340` → `product_helpers.py:299-307` (`lookup = {f"{field}__lte": value}`) | `field` is a hard-coded literal at the call sites (`product.py:169,177,334,339`), and `value` is typed by `DateTime` (`product.py:89,98,237,242`) | The client controls only the bound value, never the lookup key. |
| Other product filters (`ids`, `categories`, `collections`, `productTypes`, `stocks`, `price`, `minimalPrice`, `giftCard`, `hasCategory`, `stockAvailability`) | `product.py:106-138`, `:196-284` → `product_helpers.py:34-605` | ORM `.filter()` with fixed field names, and global IDs resolved to primary keys (`product_helpers.py:218,228,240,375,457,600`) | All values are bound parameters. No raw SQL or `extra()` appears in the provided files. Helpers such as `filter_where_by_value_field` and `filter_range_field` were not provided (see section 4). |
| Channel slug for stock availability | `product.py:186/378` → `product_helpers.py:152` → `:199` / `:203` `Channel.objects...filter(slug=channel_slug)` | ORM bound parameter | No string construction. `for_channel_with_active_shipping_zone_or_cc` was not provided. |
| Stored product/variant/attribute text (staff/app-controlled) | `product/search.py:87-110` `Value(product.name)` etc. → `NoValidationSearchVector` / `FlatConcatSearchVector` | Wrapped in `Value(...)`, so Django binds it as a parameter | It reaches `to_tsvector`, which treats input as plain text, not query syntax. Confidence is Medium because the custom vector classes were not provided. |
| `search` reflected to HTML/JS (XSS) | None found | No HTML rendering, templates or response markup in the provided files | The search string is not echoed into any output field in the provided code. Echo through error messages depends on unprovided error handling. |
| OS command injection | None found | No `subprocess`, `os.system` or similar in the provided files | There is no sink. |
| `where` search input | `product.py:195-288` (`ProductWhere`) | `ProductWhere` declares no `search` filter (`Meta.fields = []`, `:288`) | Within the provided code, no `where`-based search path exists. |

## 4. Missing information overall

- `saleor/core/utils/text.py` (`strip_accents`). It is on the Finding #1 path and could add or remove characters.
- `saleor/graphql/core/connection.py` (`filter_connection_queryset`, `create_connection_slice`): how `filter` and `where` input is bound to the FilterSets, and where the queryset is evaluated.
- `saleor/graphql/core/filters/` and `saleor/graphql/core/filters/where_input.py` (`WhereInputObjectType`, `ChannelFilterInputObjectType`): whether either adds a search field implicitly.
- `saleor/graphql/utils/filters.py` (`filter_where_by_value_field`, `filter_range_field`, `filter_where_range_field_with_conditions`, `filter_by_id`, `filter_slug_list`).
- `saleor/graphql/core/utils` (`validate_and_apply_search_rank_sorting`) and `saleor/graphql/product/resolvers.py` (`resolve_products`, `resolve_product_variants`).
- `saleor/core/postgres.py` (`NoValidationSearchVector`, `FlatConcatSearchVector`) and `saleor/attribute/search.py` (`get_search_vectors_for_attribute_values`), to confirm that the indexing path is parameterized.
- `saleor/graphql/product/filters/product_attributes.py` (`filter_products_by_attributes`, `validate_attribute_input`), which is not reviewed here.
- GraphQL error handling (`saleor/graphql/views.py` or equivalent) and the `DEBUG` setting, to determine whether DB error text containing user input reaches clients. This also matters for XSS if a consumer renders error messages as HTML.
- The PostgreSQL version and `standard_conforming_strings`, to confirm the `tsquery` backslash-escape behavior.
- Front-end consumers (Dashboard, storefront), to see whether they reflect the search term unsafely. This cannot be assessed from backend code.

## 5. Out-of-scope notes

- There is no length or token limit on `search` (`schema.py:253`, `:320`; `product.py:132`). Very large `tsquery` strings could be expensive to process (resource exhaustion, not interpreter injection).
- A NUL character (`\u0000`) in `search` may raise a database-driver error, resulting in an unhandled exception. This is not verified.

## 6. Files relied on

- `saleor/core/search.py`
- `saleor/graphql/product/schema.py`
- `saleor/graphql/product/filters/product.py`
- `saleor/graphql/product/filters/product_helpers.py`
- `saleor/product/search.py`