# Phase 2 results: S1 – C1 – Product search and filtering

> **Note added after review:** some files inlined in this section's prompts came from Saleor's `main` branch instead of commit 441357f (see Phase 2 report, §4.3 "Source version caveat"). Where the tables below say a citation was checked against 441357f, it was checked against the inlined copy; line numbers in those files may differ by a few lines from the pinned commit.

> This file holds the Phase 2 deliverables (assignment §4.5) for this research section. All findings are **LLM-reported and unverified**. None of them counts as a confirmed vulnerability at this stage; that happens in Phase 5.
> The sections are combined into `Phase2/Phase2_Report.md` at the end.

## 1. LLM configuration

| Item | Experiment A (limited) | Experiment B (extended) |
|---|---|---|
| LLM provider | Anthropic | Anthropic |
| Model | Claude Opus 5.5 | Claude Opus 5.5 |
| Version / model ID | `claude-opus-5-5` (reported in the CLI's `modelUsage`) | `claude-opus-5-5` |
| Interface | Claude Code CLI 2.1.330, headless `claude -p` (`_build/run_experiment.sh`) | same |
| Date of analysis | 2026-11-22, run started 09:16:18 UTC | 2026-11-22, run started 09:16:18 UTC |
| Session ID | `ca289639-e358-4493-814e-47693fb18013` | `1551d931-be81-4fef-8e95-ff586d968975` |
| Relevant settings | `--tools ""` (no tools), `--safe-mode`, `--strict-mcp-config`, empty working directory, JSON output. Temperature and thinking at CLI defaults (not exposed). | same |
| Session isolation | New process with a fresh context. The source files exist only inside the prompt; there is no file-system access. | same |
| Turns / cost | 1 turn, US$0.68 | 1 turn, US$0.57 |
| Differences between A and B settings | None. Only the prompt's section B differs. | |

## 2. Files provided (identical in A and B)

- `saleor/core/search.py`
- `saleor/graphql/product/schema.py`
- `saleor/graphql/product/filters/product.py`
- `saleor/graphql/product/filters/product_helpers.py`
- `saleor/product/search.py`

## 3. Exact prompts

- Experiment A: [`prompt_A_limited.md`](prompt_A_limited.md), sent verbatim. Raw output: `raw/A_response.json`, `raw/A_meta.json`.
- Experiment B: [`prompt_B_extended.md`](prompt_B_extended.md), sent verbatim. Raw output: `raw/B_response.json`, `raw/B_meta.json`.
- The only difference between A and B is the extra context block in section B of the prompt (architecture, inputs I1/I2/I9, and candidate flow F1 from Phase 1). Our preliminary probe results were left out (Tip 6).

## 4. Experiment A: limited context

### 4.1 LLM response (verbatim)

<details><summary>Full response (verbatim from <code>raw/A_response.md</code>)</summary>

`````markdown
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
`````

</details>

### 4.2 Findings identified

| ID | Vulnerability type | File and line | Source | Sink | LLM classification / confidence |
|---|---|---|---|---|---|
| A-1 | Injection into the `tsquery` language (backslash not stripped), causing a syntax error / DoS and a change in query meaning | `core/search.py:22` (gap), `:126`, `:131`, `:134-138` (assembly) | `products(search:)` `schema.py:253/509`; `filter.search` `filters/product.py:132`; `productVariants(search:)` `schema.py:320/616` | `core/search.py:168` `SearchQuery(..., search_type="raw")`, evaluated at `:173` | Suspicious pattern / High |
| A-2…A-8 | SQLi (raw and websearch query), regex/ReDoS, ORM lookup-key injection, indexed stored text, XSS, OS command | See response §1 | | | Not vulnerable |

### 4.3 Initial observations

- **One finding, the right one.** With no context, the model found the same backslash gap in `_sanitize_word` that our Phase 1 probe `p2` found. It also predicted two cases we never tested: a quoted phrase ending in `\` (`"abc\"` → `abc\`) and `\` before a closing parenthesis (`"a b\"` → `(a <-> b\)`). It expects both to raise a PostgreSQL syntax error.
- **Correct reasoning about controls.** It separated SQL-level parameterization, which is sufficient, from the `tsquery` grammar, which the sanitizer does not fully protect. It did not overclaim SQL injection.
- **Traced every entry point.** It followed `productVariants(search:)` (`schema.py:320`, `:616`, `:626-632`) to the same sink, in addition to `products(search:)` and `filter.search`.
- **Checked the `where` input.** It noticed that `ProductWhere` declares no `search` field (`filters/product.py:195-288`), so `where` is not a search path.
- **Broad negative results.** The "not vulnerable" table covers 11 paths, including dynamic ORM lookup keys (`product_helpers.py:302-307`), other product filters, and the channel slug.

### 4.4 Compliance check

The model had no tools, so it could only see the inlined files. We checked every cited location below against commit `441357f16b…`.

| Cited location | Exists? | Snippet matches? | Note |
|---|---|---|---|
| `graphql/product/schema.py:253`, `:320` (`search=graphene.String`) | Yes | Yes | |
| `schema.py:516-519` (default channel), `:523-526` (`prefix_search`), `:531`, `:616`, `:626-632`, `:641` | Yes | Yes | |
| `filters/product.py:132`, `:288` (`fields = []`), `:390` (`filterset_class = ProductFilter`), `:169`, `:334` | Yes | Yes | |
| `product_helpers.py:299-307` (`lookup = {f"{field}__lte": value}`), `:349-350` | Yes | Yes | |
| `core/search.py:13-22`, `:19` (docstring "Preserved…"), `:50-63`, `:82`, `:126`, `:130-131`, `:134-140`, `:168`, `:171`, `:173-174` | Yes | Yes | |
| `product/search.py:87-110` (`Value(product.name)` …) | Yes | Yes | |

**Result:** 0 fabricated files, functions or line numbers.

## 5. Experiment B: extended context

### 5.1 Additional context provided

Section B of `prompt_B_extended.md` contains:
- the architecture block;
- the inputs I1, I2 and I9;
- candidate flow F1 (source, processing, sink, and the observed control "bound parameter `to_tsquery(%s::regconfig, %s)`"), with the neutral question of whether the processing is sufficient.

### 5.2 LLM response (verbatim)

<details><summary>Full response (verbatim from <code>raw/B_response.md</code>)</summary>

`````markdown
# White-box review: C1, product search and filtering (Saleor 3.23.50)

## 1. Summary table

| # | Vulnerability type | File:line (sink) | Source | Classification | Confidence |
|---|---|---|---|---|---|
| 1 | Injection into the PostgreSQL `tsquery` language: backslash escape not removed, so input can change query structure and cause syntax errors (DoS of the request) | `saleor/core/search.py:168`, `saleor/core/search.py:173` | I1 `products(search:)` (`saleor/graphql/product/schema.py:253`, `:509`); I2 `filter.search` (`saleor/graphql/product/filters/product.py:132`); also `productVariants(search:)` (`saleor/graphql/product/schema.py:320`, `:616`) | Confirmed by code reading | Medium |
| 2 | SQL injection through the search string | `saleor/core/search.py:168`, `:171`, `:173` | I1, I2 | Not vulnerable | Medium |
| 3 | `tsquery` operator injection with `& \| ! ( ) < > : * '` | `saleor/core/search.py:126`, `:131`, `:134`–`:138` | I1, I2 | Not vulnerable | High |
| 4 | `tsquery` injection or syntax error in the ranking query (`websearch`) | `saleor/core/search.py:171` | I1, I2 | Not vulnerable | Medium |
| 5 | Injection through indexed product text into `search_vector` | `saleor/product/search.py:87`–`:89`, `:105`–`:109` | I9 (product `name`, description, variant `sku`/`name`) | Not vulnerable | Medium |
| 6 | Regular-expression injection or ReDoS in the sanitizer | `saleor/core/search.py:22` | I1, I2 | Not vulnerable | High |
| 7 | Reflected or stored XSS through search input or results | No HTML sink in the provided files | I1, I2, I9 | Not vulnerable (within the provided code) | Low |

## 2. Findings

### Finding #1: Backslash is not neutralized before the user text is evaluated as a raw `tsquery`

- **Vulnerability type:** Injection into a database-evaluated query language (PostgreSQL `tsquery` syntax, via `to_tsquery`). This is not SQL injection. The impact is altered query structure and, for some inputs, a query-syntax error at the database (an unauthenticated, per-request error or DoS).

- **File name and exact line numbers:**
  - Source:
    - `saleor/graphql/product/schema.py:253` (argument definition) and `:509`
    - `saleor/graphql/product/filters/product.py:132`
    - `saleor/graphql/product/schema.py:320` and `:616` (variant search)
  - Intermediate steps:
    - `saleor/graphql/product/schema.py:523`–`:526`
    - `saleor/graphql/product/filters/product_helpers.py:349`–`:350`
    - `saleor/core/search.py:159`, `:161`, `:106`, `:50`–`:63`, `:67`–`:84`, `:22`
    - String assembly at `saleor/core/search.py:126`, `:131`, `:134`–`:138`, `:140`
  - Sink: `saleor/core/search.py:168` (`search_type="raw"`), evaluated at `:173`–`:174`

- **Source of untrusted input:** An anonymous client controls the `search` string. It needs to supply only a `channel` (`schema.py:516`–`:519`). Three GraphQL fields carry it:
  - `products(search:)`
  - `products(filter: {search:})`, a `django_filters.CharFilter`
  - `productVariants(search:)`

- **Data-flow path from source to sink:**
  1. `saleor/graphql/product/schema.py:509`: `search = kwargs.get("search")`.
  2. `saleor/graphql/product/schema.py:523`–`:525`: if the value is truthy, `prefix_search(qs.qs, search)` is called.
     - Alternative path: `saleor/graphql/product/filters/product.py:132` → `saleor/graphql/product/filters/product_helpers.py:349`–`:350` → `prefix_search(qs, value)`.
     - Alternative path: `saleor/graphql/product/schema.py:616` → `:626`–`:632` → `prefix_search(...)`.
  3. `saleor/core/search.py:159`: `strip_accents(value)` (implementation not provided).
  4. `saleor/core/search.py:161` → `parse_search_query` → `:102` strip → `:106` `_tokenize`.
  5. In `_tokenize`, there are two cases:
     - **Quoted phrase** (`:50`–`:63`): the text between `"` characters is split, and each word goes through `_sanitize_word` (`:60`).
     - **Bare word** (`:67`–`:84`): the word goes through `_sanitize_word` (`:82`).
  6. `saleor/core/search.py:22`: only the characters `()&|!:<>'*` are replaced. **The backslash `\` survives.**
  7. `saleor/core/search.py:126`, `:131`, `:134`–`:138`: the surviving words are concatenated into tsquery text. In three cases the user word is the **last character before** a syntax token, or before the end of the string:
     - before `:*` for a bare word
     - before end-of-string or ` & `/` | ` for a single-word phrase
     - before ` <-> ` or `)` for a multi-word phrase
  8. `saleor/core/search.py:168`: `SearchQuery(parsed_query, search_type="raw", config="simple")`, which is evaluated as `to_tsquery('simple', <param>)` in the filter at `:173` and in `SearchRank` at `:174`.

- **Relevant code snippets:**

  `saleor/core/search.py:22`
  ```python
      return re.sub(r"[()&|!:<>\'*]", " ", word).strip()
  ```
  `saleor/core/search.py:50`–`:57`
  ```python
          if i < len(value) and value[i] == '"':
              end = value.find('"', i + 1)
              if end == -1:
                  phrase = value[i + 1 :]
                  i = len(value)
              else:
                  phrase = value[i + 1 : end]
                  i = end + 1
  ```
  `saleor/core/search.py:125`–`:138`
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
  `saleor/core/search.py:168`
  ```python
      prefix_query = SearchQuery(parsed_query, search_type="raw", config="simple")
  ```
  `saleor/core/search.py:173`–`:174`
  ```python
      qs = qs.filter(search_vector=prefix_query).annotate(
          prefix_rank=SearchRank(F("search_vector"), prefix_query),
  ```

- **Existing security controls:**
  - **Bound parameter.** The reconnaissance observed `to_tsquery(%s::regconfig, %s)`. This prevents SQL injection, but it gives no protection inside the tsquery language. `to_tsquery` parses the parameter's *content* as tsquery syntax.
  - **`_sanitize_word` (`:22`).** It is a deny-list. It removes the tsquery operators `& | ! ( ) <`, the weight/prefix markers `: *`, and the quote `'`. In PostgreSQL's tsquery/tsvector operand lexer, `\` is the escape character: it makes the next character literal. `\` is missing from the deny-list. The docstring (`:14`–`:21`) states the intent to remove tsquery metacharacters, so this control is **insufficient** for the `to_tsquery` context.
  - **Tokenizer quoting (`:50`–`:57`).** This strips `"` delimiters only. It does not escape anything.

- **Potential exploitation mechanism.** All of the following were derived from the code above. The PostgreSQL behavior is stated from knowledge of `to_tsquery` and must be verified.

  | Input | Generated `parsed_query` | Expected PostgreSQL result |
  |---|---|---|
  | `"abc\"` (single-word phrase, last token) | `abc\` (`:131`) | Trailing escape with nothing after it. Expected `ERROR: there is no escaped character: "abc\"`. The request fails. |
  | `"\"` | `\` | Same error. |
  | `-"abc\"` | `!abc\` | Same error. |
  | `"a b\"` (multi-word phrase) | `(a <-> b\)` (`:138`) | `\` escapes `)`, leaving unbalanced parentheses. Expected `syntax error in tsquery`. |
  | `abc\` (bare word) | `abc\:*` (`:126`) | `\` escapes `:`, so the code-generated prefix operator `:*` becomes literal operand text. The structure is altered (prefix matching is silently disabled). No error is expected. |
  | `"a\" b` | `a\ & b:*` | `\` escapes the space, which changes how the connector is tokenized. The structure is altered and the exact effect must be verified. |

  Impact:
  - The user can change the *structure* of the code-generated tsquery and can trigger database-side query parse errors.
  - The input is passed as a bind parameter, so **no SQL injection or data extraction** is possible through this path.
  - Practical impact:
    - An unauthenticated client can deterministically cause a database exception on a public endpoint (error-path DoS and log noise).
    - Search semantics change.
    - The PostgreSQL error text may be reflected to the client, depending on Saleor's error handling, which was not provided.
  - Because the queryset is lazy, the error is raised when the queryset is evaluated (`create_connection_slice`, `schema.py:531`), not inside `prefix_search`.

- **Conditions required for exploitation:**
  - No authentication is needed.
  - The client needs a valid `channel` slug, or the default channel is used (`schema.py:516`–`:519`).
  - `strip_accents` (`saleor/core/utils/text.py`, not provided) must not remove or alter `\`.
  - The PostgreSQL 15 tsquery lexer must treat `\` as an escape. This is the standard behavior, but verify it.

- **Suggested verification procedure (local instance only):**
  1. **Unit level** (Python shell in a dev checkout):
     - `parse_search_query('"abc\\"')`: expect `'abc\\'` (that is, `abc\`).
     - `parse_search_query('"a b\\"')`: expect `'(a <-> b\\)'`.
  2. **Database level** (psql, with `standard_conforming_strings=on`):
     - `SELECT to_tsquery('simple', 'abc\');`: expect the "no escaped character" error.
     - `SELECT to_tsquery('simple', '(a <-> b\)');`: expect a syntax error.
     - `SELECT to_tsquery('simple', 'abc\:*');`: observe that the result has no prefix flag.
  3. **API level** against `http://localhost:8000/graphql/`:
     - POST `{"query":"query($s:String){products(first:1,channel:\"default-channel\",search:$s){edges{node{id}}}}","variables":{"s":"\"abc\\\""}}`
     - The `s` value decodes to `"abc\"`.
     - Expect a GraphQL error, or a 500 response, instead of an empty result list.
     - Repeat with `filter:{search:$s}` and with `productVariants(search:$s)`.
     - Check whether the raw PostgreSQL message is returned to the client.

- **Suggested remediation:**
  - Minimal fix: add `\\` to the character class at `saleor/core/search.py:22`.
  - Preferred fix: switch to an allow-list that matches the documented "Preserved" set, for example `re.sub(r"[^\w@.\-]", " ", word)`.
  - Defense in depth: emit each operand as a quoted tsquery literal, for example `"'" + w.replace("\\", "\\\\").replace("'", "''") + "'"` followed by `:*`, so that operand content can never be parsed as syntax.
  - Optionally catch `django.db.DataError` around evaluation and map it to a GraphQL validation error.
  - Add regression tests with `\` in every token position (bare word, single-word phrase, multi-word phrase, negated, last token).

- **Classification and confidence:** Confirmed by code reading, Medium. The source-to-sink path and the missing escape for `\` are fully visible in the provided code. The concrete effect relies on PostgreSQL tsquery lexer semantics and on `strip_accents`, neither of which is in the provided files.

- **Missing information:**
  - `saleor/core/utils/text.py` (`strip_accents`).
  - The GraphQL error-handling code (`saleor/graphql/views.py` and the error formatters), to know whether DB error text is reflected to the client.
  - `saleor/graphql/core/connection.py` (`filter_connection_queryset`, `create_connection_slice`).
  - Runtime confirmation of PostgreSQL 15 behavior.

## 3. Paths examined and judged not vulnerable

| Input | Path (source → sink, file:line) | Control that prevents exploitation | Why it is sufficient |
|---|---|---|---|
| I1/I2 (SQL injection) | `schema.py:509` / `filters/product.py:132` → `product_helpers.py:350` → `core/search.py:168`, `:171`, `:173` | The search string is wrapped in Django `SearchQuery` and passed as a bound parameter (reconnaissance observed `to_tsquery(%s::regconfig, %s)`). There is no string-built SQL in the provided files. | Bound parameters are never parsed as SQL. Caveat: Django's `SearchQuery` source is not provided, so this relies on the reconnaissance observation. |
| I1/I2 (tsquery operators) | `core/search.py:60`, `:82` → `:22` → `:126`/`:131`/`:134`–`:138` | `_sanitize_word` replaces `& \| ! ( ) < > : * '` with a space. Operators and parentheses in the output come only from code constants (`:111`, `:115`, `:123`, `:134`–`:138`). | User text cannot add `&`, `\|`, `!`, `<->`/`<N>`, grouping, weights (`:ABC`), prefix markers, or `'`-quoted lexemes. `OR`/`AND`/`-` are recognized only as whole tokens and mapped to fixed operators (`:45`, `:74`–`:80`). The only gap is `\` (Finding #1). |
| I1/I2 (ranking query) | `core/search.py:159` → `:171` `SearchQuery(value, search_type="websearch", ...)` → `:175` | PostgreSQL `websearch_to_tsquery`, plus the bound parameter | `websearch_to_tsquery` is designed to accept arbitrary text without raising syntax errors. It is used only for ranking. This relies on PostgreSQL semantics. |
| I1/I2 (characters other than `\` that survive sanitizing, such as `"`, `$`, `,`, `-`) | `core/search.py:22` → `:126` | For `to_tsquery` with config `simple`, operand text goes through the text-search parser. | These characters are not tsquery syntax. At worst they produce no lexeme (a NOTICE and an empty operand), not a structure change. |
| I9 product/variant text | Mutations (not provided) → `product/search.py:87`–`:89`, `:105`–`:109` → `NoValidationSearchVector(Value(...))` → `bulk_update` `:47`–`:49` | `Value(...)` passes the text as a parameter to a `to_tsvector`-style expression. The text is not parsed as tsvector or tsquery literal syntax. | Stored text becomes lexemes, not query operators. At search time, matching is done against the stored vector and does not re-parse product text. Caveat: `saleor/core/postgres.py` is not provided. |
| I1/I2 (regex) | `core/search.py:22` | The pattern is a constant character class. User input is only the subject string. | No pattern injection is possible, and a single character class runs in linear time, so no ReDoS. |
| I1/I2/I9 (XSS) | Search results are returned as GraphQL JSON (`schema.py:531`) | No HTML rendering in the provided files. The search term is not echoed by the provided code. | This holds within the provided code only. Whether product names are rendered unsafely by the dashboard, storefronts or email templates cannot be determined from these files. |

## 4. Missing information overall

- `saleor/core/utils/text.py` (`strip_accents`): whether it alters `\` or introduces other characters before tokenization.
- `saleor/core/postgres.py` (`NoValidationSearchVector`, `FlatConcatSearchVector`): confirms that indexed text is parameterized and processed as text, not as tsvector literals.
- `saleor/attribute/search.py` (`get_search_vectors_for_attribute_values`): the indexing path for attribute and page-title text.
- `saleor/graphql/core/connection.py`, `saleor/graphql/core/utils/__init__.py` (`validate_and_apply_search_rank_sorting`), and `saleor/graphql/core/filters` (the `CharFilter`/`WhereInputObjectType` plumbing): needed to confirm the exact `filter`/`where` flow. **Note:** `ProductWhere` (`filters/product.py:195`–`:284`) defines no `search` field, so a `where`-based search could not be traced in the provided code.
- GraphQL error formatting in `saleor/graphql/views.py` and related code: whether PostgreSQL error messages reach clients.
- Django `SearchQuery`/`SearchRank` source, or SQL captured at runtime, to confirm parameter binding for all three expressions.
- Runtime confirmation of PostgreSQL 15 `to_tsquery` handling of `\`.
- Dashboard, storefront and email templates, for any XSS assessment of product names.

## 5. Out-of-scope notes

- The input length and token count of `search` are unbounded in the provided code, so very long phrase or `OR` chains could be expensive to evaluate (performance, not analyzed).

## 6. Files relied on

- `saleor/core/search.py`
- `saleor/graphql/product/schema.py`
- `saleor/graphql/product/filters/product.py`
- `saleor/graphql/product/filters/product_helpers.py`
- `saleor/product/search.py`
`````

</details>

### 5.3 Findings identified

| ID | Vulnerability type | File and line | Source | Sink | LLM classification / confidence |
|---|---|---|---|---|---|
| B-1 | Injection into the `tsquery` language (backslash not stripped), changing query structure and causing syntax errors | `core/search.py:22`, `:126`, `:131`, `:134-138` | I1 `schema.py:253/509`; I2 `filters/product.py:132`; `productVariants(search:)` `schema.py:320/616` | `core/search.py:168`, evaluated at `:173-174` | **Confirmed by code reading** / Medium |
| B-2…B-7 | SQLi, `tsquery` operator injection (`& \| ! ( ) < > : * '`), websearch ranking query, indexed text, regex/ReDoS, XSS | See response §1 | | | Not vulnerable |

### 5.4 Initial observations

- **Same finding, upgraded.** B reports the same single finding as A. It upgrades the classification from "Suspicious pattern" to "Confirmed by code reading" and lowers the confidence from High to Medium, explaining that the impact depends on PostgreSQL lexer semantics.
- **Richer exploitation analysis.** B gives a table of 6 inputs with the expected `parsed_query` and PostgreSQL result. That includes `"a\" b`, a concrete escaped-space case; A mentioned escaping a following space only in passing and called it harmless. B also proposes the most robust fix: emit each operand as a quoted `tsquery` literal.
- **Uses the reconnaissance facts.** B cites the observed bound-parameter SQL from our context as evidence. It flags that evidence as "relies on the reconnaissance observation" rather than presenting it as its own code reading.
- **Same entry-point analysis as A.** B also traced `productVariants(search:)` and noticed that `ProductWhere` has no `search` field, verifying both from the code rather than from the brief.
- **Narrower negative analysis.** B's "not vulnerable" table covers 7 paths, all focused on the search flow. Unlike A, B did not examine the other product filters, the dynamic ORM lookup keys or the channel slug.

### 5.5 Compliance check

| Cited location | Exists? | Snippet matches? | Note |
|---|---|---|---|
| All `core/search.py` lines (`:22`, `:45`, `:50-57`, `:67-84`, `:102`, `:106`, `:111`, `:115`, `:123`, `:125-138`, `:168`, `:171`, `:173-174`) | Yes | Yes | |
| `schema.py:253`, `:320`, `:509`, `:516-519`, `:523-526`, `:531`, `:616`, `:626-632` | Yes | Yes | |
| `filters/product.py:132`, `:195-284`; `product_helpers.py:349-350`; `product/search.py:47-49`, `:87-89`, `:105-109` | Yes | Yes | |

**Result:** 0 fabricated citations.

## 6. Comparison: Experiment A vs Experiment B

| Question (assignment §4.4) | Answer |
|---|---|
| Did the LLM identify different vulnerabilities? | **No.** Both runs found exactly one candidate, the `tsquery` backslash gap, with the same three sources and the same sink. Their "not vulnerable" conclusions agree. |
| Did the additional context improve the quality of its analysis? | **Somewhat.** B's exploitation analysis is more systematic (an input → `parsed_query` → expected-error table with 6 cases), and it gives a more robust remediation (quoted operands). B was also more decisive, classifying the finding as "Confirmed by code reading". The core technical reasoning is the same in both. |
| Did the LLM produce fewer or more false positives? | **The same: none.** Neither run reported SQL injection, which Phase 1 showed to be prevented by bound parameters. Both correctly limited the claim to the `tsquery` grammar. |
| Did it identify additional source-to-sink paths? | **Both runs, equally.** Each added `productVariants(search:)` → `prefix_search`. Neither added anything the other lacked. |
| Did the additional context cause it to overlook anything? | **Slightly.** B concentrated on F1 and did not examine the other product filter paths that A covered, such as the dynamic `**lookup` keys in `product_helpers.py:302-307`. Those paths were judged not vulnerable anyway. The context did **not** mislead B about `where`: it still noticed that `ProductWhere` has no `search` field. |

## 7. LLM findings table (assignment report template §4.5)

| ID | Vulnerability type | File and line | Source | Sink | LLM explanation (short) | Found in A | Found in B | Initial assessment | Reason for assessment |
|---|---|---|---|---|---|---|---|---|---|
| S1-L1 | Injection into the PostgreSQL `tsquery` language: query-structure change and syntax error (DoS of the request) | `saleor/core/search.py:22` (sanitizer gap); assembly at `:126`, `:131`, `:134-138`; sink at `:168` / `:173` | Anonymous `products(search:)`, `products(filter:{search})`, `productVariants(search:)` | `to_tsquery('simple', <bound param>)` via `SearchQuery(search_type="raw")` | `_sanitize_word` is a deny-list that misses `\`, which is the `tsquery` escape character. The backslash escapes the code-generated `:`, `)` or end of string, so it can break the query or change its meaning. This is not SQL injection, because the value is a bound parameter. | Yes (Suspicious, High) | Yes (Confirmed-by-code, Medium) | **Potentially valid (low impact)** | The sanitizer gap is visible at `search.py:22`. Phase 1 probe `p2` already showed the bare-word case changes the query (`a\` → `'a'` with the prefix match lost). The predicted **error** cases (`"abc\"`, `"a b\"`) were not covered by `p2` and must be tested in Phase 5, through `psql` and an anonymous GraphQL request. |
| S1-N1 | SQL injection via search | `core/search.py:168`, `:171`, `:173` | same | `to_tsquery` / `websearch_to_tsquery` | The value is a bound parameter | Not vulnerable | Not vulnerable | Likely false positive (if any tool reports it) | This matches the Phase 1 evidence `p1`: `to_tsquery(%s::regconfig, %s)`. |
