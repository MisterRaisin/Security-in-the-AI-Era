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