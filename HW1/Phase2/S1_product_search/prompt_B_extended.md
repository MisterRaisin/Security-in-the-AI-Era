## A. Role

You are an experienced application security researcher doing a white-box source-code security review of a Python/Django web application. You reason only from the code you are given. You report only what that code supports, and you say so explicitly when something cannot be determined from it.

## B. Application context

- **Application:** Saleor Commerce 3.23.50 (Git commit `441357f16bac9cf38005b9447508a7cdfb80cc72`), an open-source e-commerce platform.
- **Language / framework:** Python 3.12, Django 5.2.19, GraphQL API (graphene 2.1.9 / graphql-core 2.3.2), PostgreSQL 15.
- **Component under review:** C1 – Product search and filtering (GraphQL `products` query: `search` argument and `filter.search` / `where` search input).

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

## C. Scope

Analyze the provided code **only** for the following vulnerability classes:

- **SQL injection**, including injection into any query language or expression syntax that the database evaluates, and **NoSQL injection**.
- **OS command injection** (shell, `subprocess`, `os.system` and similar).
- **Other applicable injection**: any case where untrusted input is interpreted as instructions or expressions by an interpreter or component. Examples are server-side template engines, regular-expression engines, and LDAP/XPath where applicable.
- **Cross-Site Scripting**: reflected, stored and DOM-based. This includes untrusted input inserted without suitable encoding into any HTML or JavaScript context that a browser or mail client will render, whether the backend renders it or a consumer of the backend's output does.

**Out of scope. Do not analyze these:** authentication, authorization, access control, IDOR, CSRF, session management, rate limiting, secrets and configuration, vulnerable dependencies, and business-logic flaws. Denial of service is in scope only if it is caused by untrusted input being interpreted by an interpreter, for example a query-syntax error. If you notice an out-of-scope issue, give it one line under "Out-of-scope notes" at the end and do not analyze it further.

## D. Analysis requirements

Work through the following steps for the provided files:

1. **Identify externally controlled inputs.** These are values an HTTP/GraphQL client, or another external party, can set and that reach the provided code.
2. **Trace each input through the code** to every place it is used. Name every intermediate function, with file and line.
3. **Identify potentially dangerous sinks.** These include query construction and execution, raw query strings, command execution, template compilation and rendering, regex compilation, and insertion into HTML.
4. **Examine the existing security controls** on each path: parameterization, escaping, sanitization, allow-lists, type validation and encoding. Decide whether each control is sufficient *for the exact context the data ends up in*.
5. **Decide whether the input can influence** query structure, command execution, template evaluation, or browser script execution. Do not just state that a dangerous API is present.
6. **Distinguish a confirmed vulnerability from a suspicious code pattern.** "Confirmed by code reading" requires a complete source-to-sink path in the provided code, with no sufficient control on it. A dangerous-looking API with a controlled input, or with an unproven path, is a "suspicious pattern". A path whose control is sufficient is "not vulnerable".
7. **Explain what additional information or testing is needed** to verify each finding.

Do not assume that any particular function is vulnerable or safe. Investigate and explain your reasoning. If you cannot establish the complete data flow, state exactly which information or file is missing. **Never invent a source, a sink, a function, a file or a line number.**

### Evidence rules

- Cite file paths relative to the repository root, with exact 1-based line numbers taken from the line-number prefixes in section F.
- Quote code snippets verbatim from the provided files, without the line-number prefix. Do not paraphrase them.
- Cite only code that appears in section F.

## E. Required output format

Answer in Markdown, using exactly these sections in this order.

### 1. Summary table

| # | Vulnerability type | File:line (sink) | Source | Classification | Confidence |
|---|---|---|---|---|---|

Classification is one of: `Confirmed by code reading` / `Suspicious pattern` / `Not vulnerable`. Confidence is `High` / `Medium` / `Low`.

### 2. Findings

Give one block per finding with a classification of `Confirmed by code reading` or `Suspicious pattern`, using these fields:

- **Finding #N: <short title>**
- **Vulnerability type:**
- **File name and exact line numbers:** (source, each intermediate step, sink)
- **Source of untrusted input:** (who controls it, through which API field)
- **Data-flow path from source to sink:** (numbered steps, each with file:line)
- **Relevant code snippets:** (verbatim, with line numbers)
- **Existing security controls:** (and whether each one is sufficient for this context)
- **Potential exploitation mechanism:**
- **Conditions required for exploitation:** (privileges, configuration, consumer behavior, etc.)
- **Suggested verification procedure:** (a concrete, harmless test against a local instance)
- **Suggested remediation:**
- **Classification and confidence:** (with a one-sentence justification)
- **Missing information:** (files or facts you would need to complete or refute the data flow; write "none" if nothing is missing)

### 3. Paths examined and judged not vulnerable

| Input | Path (source → sink, file:line) | Control that prevents exploitation | Why it is sufficient |
|---|---|---|---|

### 4. Missing information overall

List any files, configuration or runtime facts that would change your conclusions.

### 5. Out-of-scope notes

Give at most one line per issue, or write "none".

### 6. Files relied on

List the provided files that your findings and conclusions rely on.

## F. Provided files and working rules

The complete contents of the selected files appear below. They are copied unmodified from the repository at the commit above. Each line is prefixed with its 1-based line number and a `|` separator. The prefix is not part of the code. Cite these line numbers.

You have **no tools** in this session. You cannot open, search or list any other file, run commands, or use the web. Your analysis must be based only on the files below. If you need code from a file that is not included to complete a data flow, name that file under "Missing information" and do not guess its contents.

Your final message must be the complete analysis in the format of section E. It is saved verbatim as the response to this prompt.

Files provided:

- `saleor/core/search.py`
- `saleor/graphql/product/schema.py`
- `saleor/graphql/product/filters/product.py`
- `saleor/graphql/product/filters/product_helpers.py`
- `saleor/product/search.py`

### File: `saleor/core/search.py`

```python
    1 | import re
    2 | from typing import TYPE_CHECKING
    3 | 
    4 | from django.contrib.postgres.search import SearchQuery, SearchRank
    5 | from django.db.models import F, Value
    6 | 
    7 | from .utils.text import strip_accents
    8 | 
    9 | if TYPE_CHECKING:
   10 |     from django.db.models import QuerySet
   11 | 
   12 | 
   13 | def _sanitize_word(word: str) -> str:
   14 |     """Remove PostgreSQL tsquery metacharacters from a word.
   15 | 
   16 |     Replaces special characters that have meaning in tsquery syntax with spaces,
   17 |     so that e.g. "22:20" becomes "22 20" (two separate tokens) rather than "2220".
   18 | 
   19 |     Preserved: alphanumeric, underscore, hyphen, @, period
   20 |     Replaced with space: parentheses, &, |, !, :, <, >, ', *
   21 |     """
   22 |     return re.sub(r"[()&|!:<>\'*]", " ", word).strip()
   23 | 
   24 | 
   25 | def _tokenize(value: str) -> list[dict]:
   26 |     """Tokenize a search string into structured tokens.
   27 | 
   28 |     Recognizes:
   29 |     - Quoted phrases: "green tea"
   30 |     - OR operator: coffee OR tea
   31 |     - Negation: -decaf
   32 |     - Regular words: coffee
   33 |     """
   34 |     tokens: list[dict] = []
   35 |     i = 0
   36 | 
   37 |     while i < len(value):
   38 |         # Skip whitespace
   39 |         if value[i].isspace():
   40 |             i += 1
   41 |             continue
   42 | 
   43 |         # Check for negation prefix
   44 |         negated = False
   45 |         if value[i] == "-" and i + 1 < len(value) and not value[i + 1].isspace():
   46 |             negated = True
   47 |             i += 1
   48 | 
   49 |         # Quoted phrase
   50 |         if i < len(value) and value[i] == '"':
   51 |             end = value.find('"', i + 1)
   52 |             if end == -1:
   53 |                 phrase = value[i + 1 :]
   54 |                 i = len(value)
   55 |             else:
   56 |                 phrase = value[i + 1 : end]
   57 |                 i = end + 1
   58 |             words = []
   59 |             for w in phrase.split():
   60 |                 sanitized = _sanitize_word(w)
   61 |                 words.extend(sanitized.split())
   62 |             if words:
   63 |                 tokens.append({"type": "phrase", "words": words, "negated": negated})
   64 |             continue
   65 | 
   66 |         # Read the next word
   67 |         end = i
   68 |         while end < len(value) and not value[end].isspace():
   69 |             end += 1
   70 |         raw_word = value[i:end]
   71 |         i = end
   72 | 
   73 |         # OR operator (must not be negated)
   74 |         if raw_word == "OR" and not negated:
   75 |             tokens.append({"type": "or"})
   76 |             continue
   77 | 
   78 |         # AND operator – explicit AND is a no-op (AND is implicit between terms)
   79 |         if raw_word == "AND" and not negated:
   80 |             continue
   81 | 
   82 |         sanitized = _sanitize_word(raw_word)
   83 |         for word in sanitized.split():
   84 |             tokens.append({"type": "word", "word": word, "negated": negated})
   85 | 
   86 |     return tokens
   87 | 
   88 | 
   89 | def parse_search_query(value: str) -> str | None:
   90 |     """Parse a search string into a raw PostgreSQL tsquery with prefix matching.
   91 | 
   92 |     Supports websearch-compatible syntax:
   93 |     - Multiple words (implicit AND): "coffee shop" -> coffee:* & shop:*
   94 |     - OR operator: "coffee OR tea" -> coffee:* | tea:*
   95 |     - Negation: "-decaf" -> !decaf:*
   96 |     - Quoted phrases (exact match): '"green tea"' -> (green <-> tea)
   97 | 
   98 |     Returns:
   99 |         A raw tsquery string, or None if the input yields no searchable terms.
  100 | 
  101 |     """
  102 |     value = value.strip()
  103 |     if not value:
  104 |         return None
  105 | 
  106 |     tokens = _tokenize(value)
  107 |     if not tokens:
  108 |         return None
  109 | 
  110 |     parts: list[str] = []
  111 |     pending_connector = " & "
  112 | 
  113 |     for token in tokens:
  114 |         if token["type"] == "or":
  115 |             pending_connector = " | "
  116 |             continue
  117 | 
  118 |         # Insert connector between terms
  119 |         if parts:
  120 |             parts.append(pending_connector)
  121 |         pending_connector = " & "
  122 | 
  123 |         neg = "!" if token["negated"] else ""
  124 | 
  125 |         if token["type"] == "word":
  126 |             parts.append(f"{neg}{token['word']}:*")
  127 | 
  128 |         elif token["type"] == "phrase":
  129 |             words = token["words"]
  130 |             if len(words) == 1:
  131 |                 parts.append(f"{neg}{words[0]}")
  132 |             else:
  133 |                 # Use <-> (followed-by) for phrase matching
  134 |                 phrase_tsquery = " <-> ".join(words)
  135 |                 if neg:
  136 |                     parts.append(f"!({phrase_tsquery})")
  137 |                 else:
  138 |                     parts.append(f"({phrase_tsquery})")
  139 | 
  140 |     result = "".join(parts)
  141 |     return result if result else None
  142 | 
  143 | 
  144 | def prefix_search(qs: "QuerySet", value: str) -> "QuerySet":
  145 |     """Apply prefix-based search to a queryset with perfect match prioritization.
  146 | 
  147 |     Supports websearch-compatible syntax (AND, OR, negation, quoted phrases)
  148 |     while adding prefix matching so partial words produce results.
  149 | 
  150 |     Scoring: exact (websearch) matches get 2x weight, prefix matches get 1x.
  151 | 
  152 |     The queryset must have a ``search_vector`` SearchVectorField.
  153 |     """
  154 |     if not value:
  155 |         # return a original queryset annotated with search_rank=0
  156 |         # to allow default RANK sorting
  157 |         return qs.annotate(search_rank=Value(0))
  158 | 
  159 |     value = strip_accents(value)
  160 | 
  161 |     parsed_query = parse_search_query(value)
  162 |     if not parsed_query:
  163 |         # return empty queryset as the provided value is not searchable
  164 |         # annotated with search_rank=0 to allow default RANK sorting
  165 |         return qs.annotate(search_rank=Value(0)).none()
  166 | 
  167 |     # Prefix query – broadens matching via :*
  168 |     prefix_query = SearchQuery(parsed_query, search_type="raw", config="simple")
  169 | 
  170 |     # Exact (websearch) query – used only for ranking, not filtering
  171 |     exact_query = SearchQuery(value, search_type="websearch", config="simple")
  172 | 
  173 |     qs = qs.filter(search_vector=prefix_query).annotate(
  174 |         prefix_rank=SearchRank(F("search_vector"), prefix_query),
  175 |         exact_rank=SearchRank(F("search_vector"), exact_query),
  176 |         search_rank=F("exact_rank") * 2 + F("prefix_rank"),
  177 |     )
  178 | 
  179 |     return qs
```

### File: `saleor/graphql/product/schema.py`

```python
    1 | import graphene
    2 | from django.db.models import Exists, OuterRef
    3 | from promise import Promise
    4 | 
    5 | from ...core.search import prefix_search
    6 | from ...permission.enums import ProductPermissions
    7 | from ...permission.utils import has_one_of_permissions
    8 | from ...product import models
    9 | from ...product.models import ALL_PRODUCTS_PERMISSIONS
   10 | from ..channel.dataloaders.by_self import ChannelBySlugLoader
   11 | from ..channel.utils import get_default_channel_slug_or_graphql_error
   12 | from ..core import ResolveInfo
   13 | from ..core.connection import create_connection_slice, filter_connection_queryset
   14 | from ..core.context import ChannelContext, ChannelQsContext
   15 | from ..core.descriptions import (
   16 |     ADDED_IN_322,
   17 |     ADDED_IN_323,
   18 |     DEFAULT_DEPRECATION_REASON,
   19 |     DEPRECATED_IN_3X_INPUT,
   20 | )
   21 | from ..core.doc_category import DOC_CATEGORY_PRODUCTS
   22 | from ..core.enums import LanguageCodeEnum, ReportingPeriod
   23 | from ..core.fields import (
   24 |     BaseField,
   25 |     ConnectionField,
   26 |     FilterConnectionField,
   27 | )
   28 | from ..core.tracing import traced_resolver
   29 | from ..core.types import NonNullList
   30 | from ..core.utils import from_global_id_or_error, validate_and_apply_search_rank_sorting
   31 | from ..core.validators import validate_one_of_args_is_in_query
   32 | from ..shop.resolvers import get_database_connection_name
   33 | from ..translations.mutations import (
   34 |     CategoryTranslate,
   35 |     CollectionTranslate,
   36 |     ProductBulkTranslate,
   37 |     ProductMediaTranslate,
   38 |     ProductTranslate,
   39 |     ProductVariantBulkTranslate,
   40 |     ProductVariantTranslate,
   41 | )
   42 | from ..utils import get_user_or_app_from_context
   43 | from .bulk_mutations import (
   44 |     CategoryBulkDelete,
   45 |     CollectionBulkDelete,
   46 |     ProductBulkCreate,
   47 |     ProductBulkDelete,
   48 |     ProductMediaBulkDelete,
   49 |     ProductTypeBulkDelete,
   50 |     ProductVariantBulkCreate,
   51 |     ProductVariantBulkDelete,
   52 |     ProductVariantBulkUpdate,
   53 |     ProductVariantStocksCreate,
   54 |     ProductVariantStocksDelete,
   55 |     ProductVariantStocksUpdate,
   56 | )
   57 | from .dataloaders.products import CategoryByIdLoader, CategoryBySlugLoader
   58 | from .filters.category import CategoryFilterInput, CategoryWhereInput
   59 | from .filters.collection import CollectionFilterInput, CollectionWhereInput
   60 | from .filters.product import ProductFilterInput, ProductWhereInput
   61 | from .filters.product_type import ProductTypeFilterInput
   62 | from .filters.product_variant import ProductVariantFilterInput, ProductVariantWhereInput
   63 | from .mutations import (
   64 |     CategoryCreate,
   65 |     CategoryDelete,
   66 |     CategoryUpdate,
   67 |     CollectionAddProducts,
   68 |     CollectionCreate,
   69 |     CollectionDelete,
   70 |     CollectionRemoveProducts,
   71 |     CollectionReorderProducts,
   72 |     CollectionUpdate,
   73 |     ProductCreate,
   74 |     ProductDelete,
   75 |     ProductMediaCreate,
   76 |     ProductMediaDelete,
   77 |     ProductMediaReorder,
   78 |     ProductMediaUpdate,
   79 |     ProductTypeCreate,
   80 |     ProductTypeDelete,
   81 |     ProductTypeUpdate,
   82 |     ProductUpdate,
   83 |     ProductVariantCreate,
   84 |     ProductVariantDelete,
   85 |     ProductVariantReorder,
   86 |     ProductVariantSetDefault,
   87 |     ProductVariantUpdate,
   88 |     VariantMediaAssign,
   89 |     VariantMediaUnassign,
   90 | )
   91 | from .mutations.attributes import (
   92 |     ProductAttributeAssign,
   93 |     ProductAttributeAssignmentUpdate,
   94 |     ProductAttributeUnassign,
   95 |     ProductReorderAttributeValues,
   96 |     ProductTypeReorderAttributes,
   97 |     ProductVariantReorderAttributeValues,
   98 | )
   99 | from .mutations.channels import (
  100 |     CollectionChannelListingUpdate,
  101 |     ProductChannelListingUpdate,
  102 |     ProductVariantChannelListingAvailabilityUpdate,
  103 |     ProductVariantChannelListingUpdate,
  104 | )
  105 | from .resolvers import (
  106 |     resolve_categories,
  107 |     resolve_category_by_external_reference,
  108 |     resolve_category_by_translated_slug,
  109 |     resolve_collection_by_external_reference,
  110 |     resolve_collection_by_id,
  111 |     resolve_collection_by_slug,
  112 |     resolve_collection_by_translated_slug,
  113 |     resolve_collections,
  114 |     resolve_product,
  115 |     resolve_product_type_by_id,
  116 |     resolve_product_types,
  117 |     resolve_product_variants,
  118 |     resolve_products,
  119 |     resolve_report_product_sales,
  120 |     resolve_variant,
  121 | )
  122 | from .sorters import (
  123 |     CategorySortingInput,
  124 |     CollectionSortingInput,
  125 |     ProductOrder,
  126 |     ProductOrderField,
  127 |     ProductTypeSortingInput,
  128 |     ProductVariantSortingInput,
  129 | )
  130 | from .types import (
  131 |     Category,
  132 |     CategoryCountableConnection,
  133 |     Collection,
  134 |     CollectionCountableConnection,
  135 |     Product,
  136 |     ProductCountableConnection,
  137 |     ProductType,
  138 |     ProductTypeCountableConnection,
  139 |     ProductVariant,
  140 |     ProductVariantCountableConnection,
  141 | )
  142 | 
  143 | 
  144 | class ProductQueries(graphene.ObjectType):
  145 |     categories = FilterConnectionField(
  146 |         CategoryCountableConnection,
  147 |         filter=CategoryFilterInput(description="Filtering options for categories."),
  148 |         where=CategoryWhereInput(description="Where filtering options for categories."),
  149 |         sort_by=CategorySortingInput(description="Sort categories."),
  150 |         level=graphene.Argument(
  151 |             graphene.Int,
  152 |             description="Filter categories by the nesting level in the category tree.",
  153 |         ),
  154 |         description="List of the shop's categories.",
  155 |         doc_category=DOC_CATEGORY_PRODUCTS,
  156 |     )
  157 |     category = BaseField(
  158 |         Category,
  159 |         id=graphene.Argument(graphene.ID, description="ID of the category."),
  160 |         slug=graphene.Argument(graphene.String, description="Slug of the category"),
  161 |         slug_language_code=graphene.Argument(
  162 |             LanguageCodeEnum,
  163 |             description="Language code of the category slug, omit to use primary slug.",
  164 |         ),
  165 |         external_reference=graphene.Argument(
  166 |             graphene.String,
  167 |             description=f"External ID of the category.{ADDED_IN_323}",
  168 |         ),
  169 |         description=(
  170 |             "Look up a category by ID, slug or external reference. If "
  171 |             "slugLanguageCode is provided, category will be fetched by slug "
  172 |             "translation."
  173 |         ),
  174 |         doc_category=DOC_CATEGORY_PRODUCTS,
  175 |     )
  176 |     collection = BaseField(
  177 |         Collection,
  178 |         id=graphene.Argument(
  179 |             graphene.ID,
  180 |             description="ID of the collection.",
  181 |         ),
  182 |         slug=graphene.Argument(graphene.String, description="Slug of the collection"),
  183 |         slug_language_code=graphene.Argument(
  184 |             LanguageCodeEnum,
  185 |             description="Language code of the collection slug, omit to use primary slug.",
  186 |         ),
  187 |         external_reference=graphene.Argument(
  188 |             graphene.String,
  189 |             description=f"External ID of the collection.{ADDED_IN_323}",
  190 |         ),
  191 |         channel=graphene.String(
  192 |             description="Slug of a channel for which the data should be returned."
  193 |         ),
  194 |         description=(
  195 |             "Look up a collection by ID, slug or external reference. If "
  196 |             "slugLanguageCode is provided, category will be fetched by slug "
  197 |             "translation. Requires one of the following permissions to include "
  198 |             f"the unpublished items: {', '.join([p.name for p in ALL_PRODUCTS_PERMISSIONS])}."
  199 |         ),
  200 |         doc_category=DOC_CATEGORY_PRODUCTS,
  201 |     )
  202 |     collections = FilterConnectionField(
  203 |         CollectionCountableConnection,
  204 |         filter=CollectionFilterInput(description="Filtering options for collections."),
  205 |         where=CollectionWhereInput(
  206 |             description="Where filtering options for collections."
  207 |         ),
  208 |         sort_by=CollectionSortingInput(description="Sort collections."),
  209 |         description=(
  210 |             "List of the shop's collections. Requires one of the following permissions "
  211 |             "to include the unpublished items: "
  212 |             f"{', '.join([p.name for p in ALL_PRODUCTS_PERMISSIONS])}."
  213 |         ),
  214 |         channel=graphene.String(
  215 |             description="Slug of a channel for which the data should be returned."
  216 |         ),
  217 |         doc_category=DOC_CATEGORY_PRODUCTS,
  218 |     )
  219 |     product = BaseField(
  220 |         Product,
  221 |         id=graphene.Argument(
  222 |             graphene.ID,
  223 |             description="ID of the product.",
  224 |         ),
  225 |         slug=graphene.Argument(graphene.String, description="Slug of the product."),
  226 |         slug_language_code=graphene.Argument(
  227 |             LanguageCodeEnum,
  228 |             description="Language code of the product slug, omit to use primary slug.",
  229 |         ),
  230 |         external_reference=graphene.Argument(
  231 |             graphene.String, description="External ID of the product."
  232 |         ),
  233 |         channel=graphene.String(
  234 |             description="Slug of a channel for which the data should be returned."
  235 |         ),
  236 |         description=(
  237 |             "Look up a product by ID. Requires one of the following permissions to "
  238 |             "include the unpublished items: "
  239 |             f"{', '.join([p.name for p in ALL_PRODUCTS_PERMISSIONS])}."
  240 |         ),
  241 |         doc_category=DOC_CATEGORY_PRODUCTS,
  242 |     )
  243 |     products = FilterConnectionField(
  244 |         ProductCountableConnection,
  245 |         filter=ProductFilterInput(
  246 |             description=(
  247 |                 f"Filtering options for products. {DEPRECATED_IN_3X_INPUT}"
  248 |                 " Use `where` filter instead."
  249 |             )
  250 |         ),
  251 |         where=ProductWhereInput(description="Where filtering options for products."),
  252 |         sort_by=ProductOrder(description="Sort products."),
  253 |         search=graphene.String(description="Search products."),
  254 |         channel=graphene.String(
  255 |             description="Slug of a channel for which the data should be returned."
  256 |         ),
  257 |         description=(
  258 |             "List of the shop's products. Requires one of the following permissions to "
  259 |             "include the unpublished items: "
  260 |             f"{', '.join([p.name for p in ALL_PRODUCTS_PERMISSIONS])}."
  261 |         ),
  262 |         doc_category=DOC_CATEGORY_PRODUCTS,
  263 |     )
  264 |     product_type = BaseField(
  265 |         ProductType,
  266 |         id=graphene.Argument(
  267 |             graphene.ID, description="ID of the product type.", required=True
  268 |         ),
  269 |         description="Look up a product type by ID.",
  270 |         doc_category=DOC_CATEGORY_PRODUCTS,
  271 |     )
  272 |     product_types = FilterConnectionField(
  273 |         ProductTypeCountableConnection,
  274 |         filter=ProductTypeFilterInput(
  275 |             description="Filtering options for product types."
  276 |         ),
  277 |         sort_by=ProductTypeSortingInput(description="Sort product types."),
  278 |         description="List of the shop's product types.",
  279 |         doc_category=DOC_CATEGORY_PRODUCTS,
  280 |     )
  281 |     product_variant = BaseField(
  282 |         ProductVariant,
  283 |         id=graphene.Argument(
  284 |             graphene.ID,
  285 |             description="ID of the product variant.",
  286 |         ),
  287 |         sku=graphene.Argument(
  288 |             graphene.String, description="SKU of the product variant."
  289 |         ),
  290 |         external_reference=graphene.Argument(
  291 |             graphene.String, description="External ID of the product."
  292 |         ),
  293 |         channel=graphene.String(
  294 |             description="Slug of a channel for which the data should be returned."
  295 |         ),
  296 |         description=(
  297 |             "Look up a product variant by ID or SKU. Requires one of the following "
  298 |             "permissions to include the unpublished items: "
  299 |             f"{', '.join([p.name for p in ALL_PRODUCTS_PERMISSIONS])}."
  300 |         ),
  301 |         doc_category=DOC_CATEGORY_PRODUCTS,
  302 |     )
  303 |     product_variants = FilterConnectionField(
  304 |         ProductVariantCountableConnection,
  305 |         ids=NonNullList(
  306 |             graphene.ID, description="Filter product variants by given IDs."
  307 |         ),
  308 |         channel=graphene.String(
  309 |             description="Slug of a channel for which the data should be returned."
  310 |         ),
  311 |         filter=ProductVariantFilterInput(
  312 |             description=(
  313 |                 f"Filtering options for product variants. {DEPRECATED_IN_3X_INPUT}"
  314 |                 " Use `where` filter instead."
  315 |             )
  316 |         ),
  317 |         where=ProductVariantWhereInput(
  318 |             description="Where filtering options for product variants."
  319 |         ),
  320 |         search=graphene.String(description="Search product variants." + ADDED_IN_322),
  321 |         sort_by=ProductVariantSortingInput(description="Sort products variants."),
  322 |         description=(
  323 |             "List of product variants. Requires one of the following permissions to "
  324 |             "include the unpublished items: "
  325 |             f"{', '.join([p.name for p in ALL_PRODUCTS_PERMISSIONS])}."
  326 |         ),
  327 |         doc_category=DOC_CATEGORY_PRODUCTS,
  328 |     )
  329 |     report_product_sales = ConnectionField(
  330 |         ProductVariantCountableConnection,
  331 |         period=graphene.Argument(
  332 |             ReportingPeriod, required=True, description="Span of time."
  333 |         ),
  334 |         channel=graphene.String(
  335 |             description="Slug of a channel for which the data should be returned.",
  336 |             required=True,
  337 |         ),
  338 |         description="List of top selling products.",
  339 |         permissions=[
  340 |             ProductPermissions.MANAGE_PRODUCTS,
  341 |         ],
  342 |         doc_category=DOC_CATEGORY_PRODUCTS,
  343 |         deprecation_reason=DEFAULT_DEPRECATION_REASON,
  344 |     )
  345 | 
  346 |     @staticmethod
  347 |     def resolve_categories(_root, info: ResolveInfo, *, level=None, **kwargs):
  348 |         qs = resolve_categories(info, level=level)
  349 |         qs = filter_connection_queryset(
  350 |             qs, kwargs, allow_replica=info.context.allow_replica
  351 |         )
  352 |         return create_connection_slice(qs, info, kwargs, CategoryCountableConnection)
  353 | 
  354 |     @staticmethod
  355 |     def resolve_category(
  356 |         _root,
  357 |         info: ResolveInfo,
  358 |         *,
  359 |         id=None,
  360 |         slug=None,
  361 |         slug_language_code=None,
  362 |         external_reference=None,
  363 |         **kwargs,
  364 |     ) -> Promise[Category] | None | Category:
  365 |         validate_one_of_args_is_in_query(
  366 |             "id", id, "slug", slug, "external_reference", external_reference
  367 |         )
  368 |         if id:
  369 |             _, id = from_global_id_or_error(id, Category)
  370 |             # FIXME: we should raise an error above
  371 |             if id is not None:
  372 |                 return CategoryByIdLoader(info.context).load(int(id))
  373 |             return None
  374 |         if external_reference:
  375 |             return resolve_category_by_external_reference(info, external_reference)
  376 |         if slug:
  377 |             if slug_language_code:
  378 |                 return resolve_category_by_translated_slug(
  379 |                     info, slug, slug_language_code
  380 |                 )
  381 |             return CategoryBySlugLoader(info.context).load(slug)
  382 |         return None
  383 | 
  384 |     @staticmethod
  385 |     @traced_resolver
  386 |     def resolve_collection(
  387 |         _root,
  388 |         info: ResolveInfo,
  389 |         *,
  390 |         id=None,
  391 |         slug=None,
  392 |         channel=None,
  393 |         slug_language_code=None,
  394 |         external_reference=None,
  395 |     ):
  396 |         validate_one_of_args_is_in_query(
  397 |             "id", id, "slug", slug, "external_reference", external_reference
  398 |         )
  399 |         requestor = get_user_or_app_from_context(info.context)
  400 | 
  401 |         has_required_permissions = has_one_of_permissions(
  402 |             requestor, ALL_PRODUCTS_PERMISSIONS
  403 |         )
  404 | 
  405 |         if channel is None and not has_required_permissions:
  406 |             channel = get_default_channel_slug_or_graphql_error(
  407 |                 allow_replica=info.context.allow_replica
  408 |             )
  409 |         if id:
  410 |             _, id = from_global_id_or_error(id, Collection)
  411 |             collection = resolve_collection_by_id(info, id, channel, requestor)
  412 |         elif external_reference:
  413 |             collection = resolve_collection_by_external_reference(
  414 |                 info, external_reference, channel, requestor
  415 |             )
  416 |         else:
  417 |             if slug_language_code is None:
  418 |                 collection = resolve_collection_by_slug(
  419 |                     info, slug=slug, channel_slug=channel, requestor=requestor
  420 |                 )
  421 |             else:
  422 |                 collection = resolve_collection_by_translated_slug(
  423 |                     info,
  424 |                     slug=slug,
  425 |                     channel_slug=channel,
  426 |                     slug_language_code=slug_language_code,
  427 |                     requestor=requestor,
  428 |                 )
  429 |         return (
  430 |             ChannelContext(node=collection, channel_slug=channel)
  431 |             if collection
  432 |             else None
  433 |         )
  434 | 
  435 |     @staticmethod
  436 |     def resolve_collections(_root, info: ResolveInfo, *, channel=None, **kwargs):
  437 |         requestor = get_user_or_app_from_context(info.context)
  438 |         has_required_permissions = has_one_of_permissions(
  439 |             requestor, ALL_PRODUCTS_PERMISSIONS
  440 |         )
  441 |         if channel is None and not has_required_permissions:
  442 |             channel = get_default_channel_slug_or_graphql_error(
  443 |                 allow_replica=info.context.allow_replica
  444 |             )
  445 |         qs = resolve_collections(info, channel)
  446 |         kwargs["channel"] = channel
  447 |         qs = filter_connection_queryset(
  448 |             qs, kwargs, allow_replica=info.context.allow_replica
  449 |         )
  450 |         return create_connection_slice(qs, info, kwargs, CollectionCountableConnection)
  451 | 
  452 |     @staticmethod
  453 |     @traced_resolver
  454 |     def resolve_product(
  455 |         _root,
  456 |         info: ResolveInfo,
  457 |         *,
  458 |         id=None,
  459 |         slug=None,
  460 |         slug_language_code=None,
  461 |         external_reference=None,
  462 |         channel=None,
  463 |     ):
  464 |         validate_one_of_args_is_in_query(
  465 |             "id", id, "slug", slug, "external_reference", external_reference
  466 |         )
  467 |         requestor = get_user_or_app_from_context(info.context)
  468 | 
  469 |         has_required_permissions = has_one_of_permissions(
  470 |             requestor, ALL_PRODUCTS_PERMISSIONS
  471 |         )
  472 | 
  473 |         limited_channel_access = False if channel is None else True
  474 |         if channel is None and not has_required_permissions:
  475 |             channel = get_default_channel_slug_or_graphql_error(
  476 |                 allow_replica=info.context.allow_replica
  477 |             )
  478 | 
  479 |         def _resolve_product(channel_obj):
  480 |             product = resolve_product(
  481 |                 info,
  482 |                 id=id,
  483 |                 slug=slug,
  484 |                 slug_language_code=slug_language_code,
  485 |                 external_reference=external_reference,
  486 |                 channel=channel_obj,
  487 |                 limited_channel_access=limited_channel_access,
  488 |                 requestor=requestor,
  489 |             )
  490 | 
  491 |             return (
  492 |                 ChannelContext(node=product, channel_slug=channel) if product else None
  493 |             )
  494 | 
  495 |         if channel:
  496 |             return (
  497 |                 ChannelBySlugLoader(info.context)
  498 |                 .load(str(channel))
  499 |                 .then(_resolve_product)
  500 |             )
  501 |         return _resolve_product(None)
  502 | 
  503 |     @staticmethod
  504 |     @traced_resolver
  505 |     def resolve_products(_root, info: ResolveInfo, *, channel=None, **kwargs):
  506 |         validate_and_apply_search_rank_sorting(
  507 |             kwargs, ProductOrderField.RANK, "ProductOrder", info
  508 |         )
  509 |         search = kwargs.get("search")
  510 | 
  511 |         requestor = get_user_or_app_from_context(info.context)
  512 |         has_required_permissions = has_one_of_permissions(
  513 |             requestor, ALL_PRODUCTS_PERMISSIONS
  514 |         )
  515 |         limited_channel_access = False if channel is None else True
  516 |         if channel is None and not has_required_permissions:
  517 |             channel = get_default_channel_slug_or_graphql_error(
  518 |                 allow_replica=info.context.allow_replica
  519 |             )
  520 | 
  521 |         def _resolve_products(channel_obj):
  522 |             qs = resolve_products(info, requestor, channel_obj, limited_channel_access)
  523 |             if search:
  524 |                 qs = ChannelQsContext(
  525 |                     qs=prefix_search(qs.qs, search), channel_slug=channel
  526 |                 )
  527 |             kwargs["channel"] = channel
  528 |             qs = filter_connection_queryset(
  529 |                 qs, kwargs, allow_replica=info.context.allow_replica
  530 |             )
  531 |             return create_connection_slice(qs, info, kwargs, ProductCountableConnection)
  532 | 
  533 |         if channel:
  534 |             return (
  535 |                 ChannelBySlugLoader(info.context)
  536 |                 .load(str(channel))
  537 |                 .then(_resolve_products)
  538 |             )
  539 |         return _resolve_products(None)
  540 | 
  541 |     @staticmethod
  542 |     def resolve_product_type(_root, info: ResolveInfo, *, id):
  543 |         _, id = from_global_id_or_error(id, ProductType)
  544 |         return resolve_product_type_by_id(info, id)
  545 | 
  546 |     @staticmethod
  547 |     def resolve_product_types(_root, info: ResolveInfo, **kwargs):
  548 |         qs = resolve_product_types(info)
  549 |         qs = filter_connection_queryset(
  550 |             qs, kwargs, allow_replica=info.context.allow_replica
  551 |         )
  552 |         return create_connection_slice(qs, info, kwargs, ProductTypeCountableConnection)
  553 | 
  554 |     @staticmethod
  555 |     @traced_resolver
  556 |     def resolve_product_variant(
  557 |         _root,
  558 |         info: ResolveInfo,
  559 |         *,
  560 |         id=None,
  561 |         sku=None,
  562 |         external_reference=None,
  563 |         channel=None,
  564 |     ):
  565 |         validate_one_of_args_is_in_query(
  566 |             "id", id, "sku", sku, "external_reference", external_reference
  567 |         )
  568 |         requestor = get_user_or_app_from_context(info.context)
  569 |         has_required_permissions = has_one_of_permissions(
  570 |             requestor, ALL_PRODUCTS_PERMISSIONS
  571 |         )
  572 | 
  573 |         limited_channel_access = False if channel is None else True
  574 |         if channel is None and not has_required_permissions:
  575 |             channel = get_default_channel_slug_or_graphql_error(
  576 |                 allow_replica=info.context.allow_replica
  577 |             )
  578 | 
  579 |         def _resolve_product_variant(channel_obj):
  580 |             variant = resolve_variant(
  581 |                 info,
  582 |                 id,
  583 |                 sku,
  584 |                 external_reference,
  585 |                 channel=channel_obj,
  586 |                 limited_channel_access=limited_channel_access,
  587 |                 requestor=requestor,
  588 |                 requestor_has_access_to_all=has_required_permissions,
  589 |             )
  590 |             return (
  591 |                 ChannelContext(node=variant, channel_slug=channel) if variant else None
  592 |             )
  593 | 
  594 |         if channel:
  595 |             return (
  596 |                 ChannelBySlugLoader(info.context)
  597 |                 .load(str(channel))
  598 |                 .then(_resolve_product_variant)
  599 |             )
  600 |         return _resolve_product_variant(None)
  601 | 
  602 |     @staticmethod
  603 |     def resolve_product_variants(
  604 |         _root, info: ResolveInfo, *, ids=None, channel=None, **kwargs
  605 |     ):
  606 |         requestor = get_user_or_app_from_context(info.context)
  607 |         has_required_permissions = has_one_of_permissions(
  608 |             requestor, ALL_PRODUCTS_PERMISSIONS
  609 |         )
  610 |         limited_channel_access = False if channel is None else True
  611 |         if channel is None and not has_required_permissions:
  612 |             channel = get_default_channel_slug_or_graphql_error(
  613 |                 allow_replica=info.context.allow_replica
  614 |             )
  615 | 
  616 |         search = kwargs.get("search")
  617 | 
  618 |         def _resolve_product_variants(channel_obj):
  619 |             qs = resolve_product_variants(
  620 |                 info,
  621 |                 ids=ids,
  622 |                 channel=channel_obj,
  623 |                 limited_channel_access=limited_channel_access,
  624 |                 requestor=requestor,
  625 |             )
  626 |             if search:
  627 |                 products = prefix_search(
  628 |                     models.Product.objects.using(
  629 |                         get_database_connection_name(info.context)
  630 |                     ),
  631 |                     search,
  632 |                 )
  633 |                 variant_qs = qs.qs.filter(
  634 |                     Exists(products.filter(id=OuterRef("product_id")))
  635 |                 )
  636 |                 qs = ChannelQsContext(qs=variant_qs, channel_slug=qs.channel_slug)
  637 |             kwargs["channel"] = qs.channel_slug
  638 |             qs = filter_connection_queryset(
  639 |                 qs, kwargs, allow_replica=info.context.allow_replica
  640 |             )
  641 |             return create_connection_slice(
  642 |                 qs, info, kwargs, ProductVariantCountableConnection
  643 |             )
  644 | 
  645 |         if channel:
  646 |             return (
  647 |                 ChannelBySlugLoader(info.context)
  648 |                 .load(str(channel))
  649 |                 .then(_resolve_product_variants)
  650 |             )
  651 |         return _resolve_product_variants(None)
  652 | 
  653 |     @staticmethod
  654 |     @traced_resolver
  655 |     def resolve_report_product_sales(
  656 |         _root, info: ResolveInfo, *, period, channel, **kwargs
  657 |     ):
  658 |         qs = resolve_report_product_sales(info, period, channel_slug=channel)
  659 |         kwargs["channel"] = qs.channel_slug
  660 |         return create_connection_slice(
  661 |             qs, info, kwargs, ProductVariantCountableConnection
  662 |         )
  663 | 
  664 | 
  665 | class ProductMutations(graphene.ObjectType):
  666 |     product_attribute_assign = ProductAttributeAssign.Field()
  667 |     product_attribute_assignment_update = ProductAttributeAssignmentUpdate.Field()
  668 |     product_attribute_unassign = ProductAttributeUnassign.Field()
  669 | 
  670 |     category_create = CategoryCreate.Field()
  671 |     category_delete = CategoryDelete.Field()
  672 |     category_bulk_delete = CategoryBulkDelete.Field()
  673 |     category_update = CategoryUpdate.Field()
  674 |     category_translate = CategoryTranslate.Field()
  675 | 
  676 |     collection_add_products = CollectionAddProducts.Field()
  677 |     collection_create = CollectionCreate.Field()
  678 |     collection_delete = CollectionDelete.Field()
  679 |     collection_reorder_products = CollectionReorderProducts.Field()
  680 |     collection_bulk_delete = CollectionBulkDelete.Field()
  681 |     collection_remove_products = CollectionRemoveProducts.Field()
  682 |     collection_update = CollectionUpdate.Field()
  683 |     collection_translate = CollectionTranslate.Field()
  684 |     collection_channel_listing_update = CollectionChannelListingUpdate.Field()
  685 | 
  686 |     product_create = ProductCreate.Field()
  687 |     product_delete = ProductDelete.Field()
  688 |     product_bulk_create = ProductBulkCreate.Field()
  689 |     product_bulk_delete = ProductBulkDelete.Field()
  690 |     product_update = ProductUpdate.Field()
  691 |     product_bulk_translate = ProductBulkTranslate.Field()
  692 |     product_translate = ProductTranslate.Field()
  693 | 
  694 |     product_channel_listing_update = ProductChannelListingUpdate.Field()
  695 | 
  696 |     product_media_create = ProductMediaCreate.Field()
  697 |     product_variant_reorder = ProductVariantReorder.Field()
  698 |     product_media_delete = ProductMediaDelete.Field()
  699 |     product_media_bulk_delete = ProductMediaBulkDelete.Field()
  700 |     product_media_reorder = ProductMediaReorder.Field()
  701 |     product_media_translate = ProductMediaTranslate.Field()
  702 |     product_media_update = ProductMediaUpdate.Field()
  703 | 
  704 |     product_type_create = ProductTypeCreate.Field()
  705 |     product_type_delete = ProductTypeDelete.Field()
  706 |     product_type_bulk_delete = ProductTypeBulkDelete.Field()
  707 |     product_type_update = ProductTypeUpdate.Field()
  708 |     product_type_reorder_attributes = ProductTypeReorderAttributes.Field()
  709 |     product_reorder_attribute_values = ProductReorderAttributeValues.Field()
  710 | 
  711 |     product_variant_create = ProductVariantCreate.Field()
  712 |     product_variant_delete = ProductVariantDelete.Field()
  713 |     product_variant_bulk_create = ProductVariantBulkCreate.Field()
  714 |     product_variant_bulk_update = ProductVariantBulkUpdate.Field()
  715 |     product_variant_bulk_delete = ProductVariantBulkDelete.Field()
  716 |     product_variant_stocks_create = ProductVariantStocksCreate.Field()
  717 |     product_variant_stocks_delete = ProductVariantStocksDelete.Field()
  718 |     product_variant_stocks_update = ProductVariantStocksUpdate.Field()
  719 |     product_variant_update = ProductVariantUpdate.Field()
  720 |     product_variant_set_default = ProductVariantSetDefault.Field()
  721 |     product_variant_translate = ProductVariantTranslate.Field()
  722 |     product_variant_bulk_translate = ProductVariantBulkTranslate.Field()
  723 |     product_variant_channel_listing_update = ProductVariantChannelListingUpdate.Field()
  724 |     product_variant_channel_listing_availability_update = (
  725 |         ProductVariantChannelListingAvailabilityUpdate.Field()
  726 |     )
  727 |     product_variant_reorder_attribute_values = (
  728 |         ProductVariantReorderAttributeValues.Field()
  729 |     )
  730 |     variant_media_assign = VariantMediaAssign.Field()
  731 |     variant_media_unassign = VariantMediaUnassign.Field()
```

### File: `saleor/graphql/product/filters/product.py`

```python
    1 | import django_filters
    2 | import graphene
    3 | from django.db.models import Exists, OuterRef
    4 | 
    5 | from ....product.models import (
    6 |     CollectionProduct,
    7 |     Product,
    8 |     ProductChannelListing,
    9 |     ProductVariant,
   10 |     ProductVariantChannelListing,
   11 | )
   12 | from ...channel.filters import (
   13 |     ChannelIdFilterSetMixin,
   14 |     get_channel_slug_from_filter_data,
   15 | )
   16 | from ...core.descriptions import ADDED_IN_323
   17 | from ...core.doc_category import DOC_CATEGORY_PRODUCTS
   18 | from ...core.filters import (
   19 |     BooleanWhereFilter,
   20 |     ChannelFilterInputObjectType,
   21 |     EnumFilter,
   22 |     EnumWhereFilter,
   23 |     GlobalIDMultipleChoiceFilter,
   24 |     GlobalIDMultipleChoiceWhereFilter,
   25 |     ListObjectTypeFilter,
   26 |     ListObjectTypeWhereFilter,
   27 |     MetadataFilterBase,
   28 |     MetadataWhereFilterBase,
   29 |     ObjectTypeFilter,
   30 |     ObjectTypeWhereFilter,
   31 |     OperationObjectTypeWhereFilter,
   32 | )
   33 | from ...core.filters.where_input import (
   34 |     DateTimeFilterInput,
   35 |     DecimalFilterInput,
   36 |     GlobalIDFilterInput,
   37 |     StringFilterInput,
   38 |     WhereInputObjectType,
   39 | )
   40 | from ...core.scalars import DateTime
   41 | from ...core.types import (
   42 |     DateTimeRangeInput,
   43 |     PriceRangeInput,
   44 | )
   45 | from ...utils.filters import (
   46 |     filter_by_id,
   47 |     filter_by_ids,
   48 |     filter_slug_list,
   49 |     filter_where_by_id_field,
   50 |     filter_where_by_numeric_field,
   51 |     filter_where_by_value_field,
   52 | )
   53 | from ..enums import StockAvailability
   54 | from .product_attributes import filter_products_by_attributes, validate_attribute_input
   55 | from .product_helpers import (
   56 |     filter_categories,
   57 |     filter_collections,
   58 |     filter_gift_card,
   59 |     filter_has_category,
   60 |     filter_minimal_price,
   61 |     filter_product_types,
   62 |     filter_products_channel_field_from_date,
   63 |     filter_products_is_available,
   64 |     filter_products_is_published,
   65 |     filter_products_visible_in_listing,
   66 |     filter_search,
   67 |     filter_stock_availability,
   68 |     filter_stocks,
   69 |     filter_variant_price,
   70 |     where_filter_by_categories,
   71 |     where_filter_gift_card,
   72 |     where_filter_has_category,
   73 |     where_filter_products_channel_field_from_date,
   74 |     where_filter_products_is_available,
   75 |     where_filter_stock_availability,
   76 |     where_filter_stocks,
   77 |     where_filter_updated_at_range,
   78 | )
   79 | from .shared import ProductStockFilterInput, filter_updated_at_range
   80 | 
   81 | T_PRODUCT_FILTER_QUERIES = dict[int, list[int]]
   82 | 
   83 | __all__ = ["ProductStockFilterInput"]
   84 | 
   85 | 
   86 | class ProductFilter(ChannelIdFilterSetMixin, MetadataFilterBase):
   87 |     is_published = django_filters.BooleanFilter(method="filter_is_published")
   88 |     published_from = ObjectTypeFilter(
   89 |         input_class=DateTime,
   90 |         method="filter_published_from",
   91 |         help_text="Filter by the publication date.",
   92 |     )
   93 |     is_available = django_filters.BooleanFilter(
   94 |         method="filter_is_available",
   95 |         help_text="Filter by availability for purchase.",
   96 |     )
   97 |     available_from = ObjectTypeFilter(
   98 |         input_class=DateTime,
   99 |         method="filter_available_from",
  100 |         help_text="Filter by the date of availability for purchase.",
  101 |     )
  102 |     is_visible_in_listing = django_filters.BooleanFilter(
  103 |         method="filter_listed",
  104 |         help_text="Filter by visibility in product listings.",
  105 |     )
  106 |     collections = GlobalIDMultipleChoiceFilter(method=filter_collections)
  107 |     categories = GlobalIDMultipleChoiceFilter(method=filter_categories)
  108 |     has_category = django_filters.BooleanFilter(method=filter_has_category)
  109 |     price = ObjectTypeFilter(input_class=PriceRangeInput, method="filter_variant_price")
  110 |     minimal_price = ObjectTypeFilter(
  111 |         input_class=PriceRangeInput,
  112 |         method="filter_minimal_price",
  113 |         field_name="minimal_price_amount",
  114 |         help_text="Filter by the lowest variant price after discounts.",
  115 |     )
  116 |     attributes = ListObjectTypeFilter(
  117 |         input_class="saleor.graphql.attribute.types.AttributeInput",
  118 |         method="filter_attributes",
  119 |     )
  120 |     stock_availability = EnumFilter(
  121 |         input_class=StockAvailability,
  122 |         method="filter_stock_availability",
  123 |         help_text="Filter by variants having specific stock status.",
  124 |     )
  125 |     updated_at = ObjectTypeFilter(
  126 |         input_class=DateTimeRangeInput,
  127 |         method=filter_updated_at_range,
  128 |         help_text="Filter by when was the most recent update.",
  129 |     )
  130 |     product_types = GlobalIDMultipleChoiceFilter(method=filter_product_types)
  131 |     stocks = ObjectTypeFilter(input_class=ProductStockFilterInput, method=filter_stocks)
  132 |     search = django_filters.CharFilter(method=filter_search)
  133 |     gift_card = django_filters.BooleanFilter(
  134 |         method=filter_gift_card,
  135 |         help_text="Filter on whether product is a gift card or not.",
  136 |     )
  137 |     ids = GlobalIDMultipleChoiceFilter(method=filter_by_id("Product"))
  138 |     slugs = ListObjectTypeFilter(input_class=graphene.String, method=filter_slug_list)
  139 | 
  140 |     class Meta:
  141 |         model = Product
  142 |         fields = [
  143 |             "is_published",
  144 |             "collections",
  145 |             "categories",
  146 |             "has_category",
  147 |             "attributes",
  148 |             "stock_availability",
  149 |             "stocks",
  150 |             "search",
  151 |         ]
  152 | 
  153 |     def filter_attributes(self, queryset, name, value):
  154 |         if not value:
  155 |             return queryset
  156 |         return filter_products_by_attributes(queryset, value)
  157 | 
  158 |     def filter_variant_price(self, queryset, name, value):
  159 |         return filter_variant_price(queryset, name, value, self.channel_id)
  160 | 
  161 |     def filter_minimal_price(self, queryset, name, value):
  162 |         return filter_minimal_price(queryset, name, value, self.channel_id)
  163 | 
  164 |     def filter_is_published(self, queryset, name, value):
  165 |         return filter_products_is_published(queryset, name, value, self.channel_id)
  166 | 
  167 |     def filter_published_from(self, queryset, name, value):
  168 |         return filter_products_channel_field_from_date(
  169 |             queryset, name, value, self.channel_id, "published_at"
  170 |         )
  171 | 
  172 |     def filter_is_available(self, queryset, name, value):
  173 |         return filter_products_is_available(queryset, name, value, self.channel_id)
  174 | 
  175 |     def filter_available_from(self, queryset, name, value):
  176 |         return filter_products_channel_field_from_date(
  177 |             queryset, name, value, self.channel_id, "available_for_purchase_at"
  178 |         )
  179 | 
  180 |     def filter_listed(self, queryset, name, value):
  181 |         return filter_products_visible_in_listing(
  182 |             queryset, name, value, self.channel_id
  183 |         )
  184 | 
  185 |     def filter_stock_availability(self, queryset, name, value):
  186 |         channel_slug = get_channel_slug_from_filter_data(self.data)
  187 |         return filter_stock_availability(queryset, name, value, channel_slug)
  188 | 
  189 |     def is_valid(self):
  190 |         if attributes := self.data.get("attributes"):
  191 |             validate_attribute_input(attributes, self.queryset.db)
  192 |         return super().is_valid()
  193 | 
  194 | 
  195 | class ProductWhere(ChannelIdFilterSetMixin, MetadataWhereFilterBase):
  196 |     ids = GlobalIDMultipleChoiceWhereFilter(method=filter_by_ids("Product"))
  197 |     name = OperationObjectTypeWhereFilter(
  198 |         input_class=StringFilterInput,
  199 |         method="filter_product_name",
  200 |         help_text="Filter by product name.",
  201 |     )
  202 |     slug = OperationObjectTypeWhereFilter(
  203 |         input_class=StringFilterInput,
  204 |         method="filter_product_slug",
  205 |         help_text="Filter by product slug.",
  206 |     )
  207 |     external_reference = OperationObjectTypeWhereFilter(
  208 |         input_class=StringFilterInput,
  209 |         method="filter_product_external_reference",
  210 |         help_text="Filter by external reference." + ADDED_IN_323,
  211 |     )
  212 |     product_type = OperationObjectTypeWhereFilter(
  213 |         input_class=GlobalIDFilterInput,
  214 |         method="filter_product_type",
  215 |         help_text="Filter by product type.",
  216 |     )
  217 |     category = OperationObjectTypeWhereFilter(
  218 |         input_class=GlobalIDFilterInput,
  219 |         method="filter_category",
  220 |         help_text="Filter by product category.",
  221 |     )
  222 |     collection = OperationObjectTypeWhereFilter(
  223 |         input_class=GlobalIDFilterInput,
  224 |         method="filter_collection",
  225 |         help_text="Filter by collection.",
  226 |     )
  227 |     is_available = BooleanWhereFilter(
  228 |         method="filter_is_available", help_text="Filter by availability for purchase."
  229 |     )
  230 |     is_published = BooleanWhereFilter(
  231 |         method="filter_is_published", help_text="Filter by public visibility."
  232 |     )
  233 |     is_visible_in_listing = BooleanWhereFilter(
  234 |         method="filter_is_listed", help_text="Filter by visibility on the channel."
  235 |     )
  236 |     published_from = ObjectTypeWhereFilter(
  237 |         input_class=DateTime,
  238 |         method="filter_published_from",
  239 |         help_text="Filter by the publication date.",
  240 |     )
  241 |     available_from = ObjectTypeWhereFilter(
  242 |         input_class=DateTime,
  243 |         method="filter_available_from",
  244 |         help_text="Filter by the date of availability for purchase.",
  245 |     )
  246 |     has_category = BooleanWhereFilter(
  247 |         method=where_filter_has_category,
  248 |         help_text="Filter by product with category assigned.",
  249 |     )
  250 |     price = OperationObjectTypeWhereFilter(
  251 |         input_class=DecimalFilterInput,
  252 |         method="filter_variant_price",
  253 |         help_text="Filter by product variant price.",
  254 |     )
  255 |     minimal_price = OperationObjectTypeWhereFilter(
  256 |         input_class=DecimalFilterInput,
  257 |         method="filter_minimal_price",
  258 |         field_name="minimal_price_amount",
  259 |         help_text="Filter by the lowest variant price after discounts.",
  260 |     )
  261 |     attributes = ListObjectTypeWhereFilter(
  262 |         input_class="saleor.graphql.attribute.types.AttributeInput",
  263 |         method="filter_attributes",
  264 |         help_text="Filter by attributes associated with the product.",
  265 |     )
  266 |     stock_availability = EnumWhereFilter(
  267 |         input_class=StockAvailability,
  268 |         method="filter_stock_availability",
  269 |         help_text="Filter by variants having specific stock status.",
  270 |     )
  271 |     stocks = ObjectTypeWhereFilter(
  272 |         input_class=ProductStockFilterInput,
  273 |         method=where_filter_stocks,
  274 |         help_text="Filter by stock of the product variant.",
  275 |     )
  276 |     gift_card = BooleanWhereFilter(
  277 |         method=where_filter_gift_card,
  278 |         help_text="Filter on whether product is a gift card or not.",
  279 |     )
  280 |     updated_at = ObjectTypeWhereFilter(
  281 |         input_class=DateTimeFilterInput,
  282 |         method=where_filter_updated_at_range,
  283 |         help_text="Filter by when was the most recent update.",
  284 |     )
  285 | 
  286 |     class Meta:
  287 |         model = Product
  288 |         fields = []
  289 | 
  290 |     @staticmethod
  291 |     def filter_product_name(qs, _, value):
  292 |         return filter_where_by_value_field(qs, "name", value)
  293 | 
  294 |     @staticmethod
  295 |     def filter_product_slug(qs, _, value):
  296 |         return filter_where_by_value_field(qs, "slug", value)
  297 | 
  298 |     @staticmethod
  299 |     def filter_product_external_reference(qs, _, value):
  300 |         return filter_where_by_value_field(qs, "external_reference", value)
  301 | 
  302 |     @staticmethod
  303 |     def filter_product_type(qs, _, value):
  304 |         return filter_where_by_id_field(qs, "product_type", value, "ProductType")
  305 | 
  306 |     @staticmethod
  307 |     def filter_category(qs, _, value):
  308 |         return where_filter_by_categories(qs, value)
  309 | 
  310 |     @staticmethod
  311 |     def filter_collection(qs, _, value):
  312 |         collection_products_qs = CollectionProduct.objects.using(qs.db).filter()
  313 |         collection_products_qs = filter_where_by_id_field(
  314 |             collection_products_qs, "collection_id", value, "Collection"
  315 |         )
  316 |         collection_products = collection_products_qs.values("product_id")
  317 |         return qs.filter(Exists(collection_products.filter(product_id=OuterRef("pk"))))
  318 | 
  319 |     def filter_is_available(self, queryset, name, value):
  320 |         return where_filter_products_is_available(
  321 |             queryset, name, value, self.channel_id
  322 |         )
  323 | 
  324 |     def filter_is_published(self, queryset, name, value):
  325 |         return filter_products_is_published(queryset, name, value, self.channel_id)
  326 | 
  327 |     def filter_is_listed(self, queryset, name, value):
  328 |         return filter_products_visible_in_listing(
  329 |             queryset, name, value, self.channel_id
  330 |         )
  331 | 
  332 |     def filter_published_from(self, queryset, name, value):
  333 |         return where_filter_products_channel_field_from_date(
  334 |             queryset, name, value, self.channel_id, "published_at"
  335 |         )
  336 | 
  337 |     def filter_available_from(self, queryset, name, value):
  338 |         return where_filter_products_channel_field_from_date(
  339 |             queryset, name, value, self.channel_id, "available_for_purchase_at"
  340 |         )
  341 | 
  342 |     def filter_variant_price(self, qs, _, value):
  343 |         if self.channel_id is None:
  344 |             return qs.none()
  345 |         variant_listing = ProductVariantChannelListing.objects.using(qs.db).filter(
  346 |             channel_id=self.channel_id
  347 |         )
  348 |         variant_listing = filter_where_by_numeric_field(
  349 |             variant_listing, "price_amount", value
  350 |         )
  351 |         variant_listing = variant_listing.values("variant_id")
  352 |         variants = (
  353 |             ProductVariant.objects.using(qs.db)
  354 |             .filter(Exists(variant_listing.filter(variant_id=OuterRef("pk"))))
  355 |             .values("product_id")
  356 |         )
  357 |         return qs.filter(Exists(variants.filter(product_id=OuterRef("pk"))))
  358 | 
  359 |     def filter_minimal_price(self, qs, _, value):
  360 |         if self.channel_id is None:
  361 |             # Unlike the other channel filters, an unknown channel leaves the
  362 |             # queryset unfiltered. Kept as it was for backwards compatibility.
  363 |             return qs
  364 |         product_listing = ProductChannelListing.objects.using(qs.db).filter(
  365 |             channel_id=self.channel_id
  366 |         )
  367 |         product_listing = filter_where_by_numeric_field(
  368 |             product_listing, "discounted_price_amount", value
  369 |         )
  370 |         product_listing = product_listing.values("product_id")
  371 |         return qs.filter(Exists(product_listing.filter(product_id=OuterRef("pk"))))
  372 | 
  373 |     @staticmethod
  374 |     def filter_attributes(queryset, name, value):
  375 |         return filter_products_by_attributes(queryset, value)
  376 | 
  377 |     def filter_stock_availability(self, queryset, name, value):
  378 |         channel_slug = get_channel_slug_from_filter_data(self.data)
  379 |         return where_filter_stock_availability(queryset, name, value, channel_slug)
  380 | 
  381 |     def is_valid(self):
  382 |         if attributes := self.data.get("attributes"):
  383 |             validate_attribute_input(attributes, self.queryset.db)
  384 |         return super().is_valid()
  385 | 
  386 | 
  387 | class ProductFilterInput(ChannelFilterInputObjectType):
  388 |     class Meta:
  389 |         doc_category = DOC_CATEGORY_PRODUCTS
  390 |         filterset_class = ProductFilter
  391 | 
  392 | 
  393 | class ProductWhereInput(WhereInputObjectType):
  394 |     class Meta:
  395 |         doc_category = DOC_CATEGORY_PRODUCTS
  396 |         filterset_class = ProductWhere
```

### File: `saleor/graphql/product/filters/product_helpers.py`

```python
    1 | import datetime
    2 | 
    3 | from django.contrib.sites.models import Site
    4 | from django.db.models import Exists, OuterRef, Q, Subquery, Sum
    5 | from django.db.models.expressions import ExpressionWrapper
    6 | from django.db.models.fields import IntegerField
    7 | from django.db.models.functions import Coalesce
    8 | from django.utils import timezone
    9 | 
   10 | from ....channel.models import Channel
   11 | from ....core.search import prefix_search
   12 | from ....product import ProductTypeKind
   13 | from ....product.models import (
   14 |     Category,
   15 |     CollectionProduct,
   16 |     ProductChannelListing,
   17 |     ProductType,
   18 |     ProductVariant,
   19 |     ProductVariantChannelListing,
   20 | )
   21 | from ....warehouse.models import Allocation, Reservation, Stock, Warehouse
   22 | from ...utils import resolve_global_ids_to_primary_keys
   23 | from ...utils.filters import (
   24 |     filter_range_field,
   25 |     filter_where_range_field_with_conditions,
   26 | )
   27 | from ...warehouse import types as warehouse_types
   28 | from .. import types as product_types
   29 | from ..enums import (
   30 |     StockAvailability,
   31 | )
   32 | 
   33 | 
   34 | def filter_products_by_variant_price(qs, channel_id, price_lte=None, price_gte=None):
   35 |     if channel_id is None:
   36 |         return qs.none()
   37 |     product_variant_channel_listings = ProductVariantChannelListing.objects.using(
   38 |         qs.db
   39 |     ).filter(channel_id=channel_id)
   40 |     if price_lte:
   41 |         product_variant_channel_listings = product_variant_channel_listings.filter(
   42 |             Q(price_amount__lte=price_lte) | Q(price_amount__isnull=True)
   43 |         )
   44 |     if price_gte:
   45 |         product_variant_channel_listings = product_variant_channel_listings.filter(
   46 |             Q(price_amount__gte=price_gte) | Q(price_amount__isnull=True)
   47 |         )
   48 |     product_variant_channel_listings = product_variant_channel_listings.values(
   49 |         "variant_id"
   50 |     )
   51 |     variants = (
   52 |         ProductVariant.objects.using(qs.db)
   53 |         .filter(
   54 |             Exists(product_variant_channel_listings.filter(variant_id=OuterRef("pk")))
   55 |         )
   56 |         .values("product_id")
   57 |     )
   58 |     return qs.filter(Exists(variants.filter(product_id=OuterRef("pk"))))
   59 | 
   60 | 
   61 | def filter_products_by_minimal_price(
   62 |     qs, channel_id, minimal_price_lte=None, minimal_price_gte=None
   63 | ):
   64 |     if channel_id is None:
   65 |         # Unlike the other channel filters, an unknown channel leaves the queryset
   66 |         # unfiltered. Kept as it was for backwards compatibility.
   67 |         return qs
   68 |     product_channel_listings = ProductChannelListing.objects.using(qs.db).filter(
   69 |         channel_id=channel_id
   70 |     )
   71 |     if minimal_price_lte:
   72 |         product_channel_listings = product_channel_listings.filter(
   73 |             discounted_price_amount__lte=minimal_price_lte
   74 |         )
   75 |     if minimal_price_gte:
   76 |         product_channel_listings = product_channel_listings.filter(
   77 |             discounted_price_amount__gte=minimal_price_gte
   78 |         )
   79 |     product_channel_listings = product_channel_listings.values("product_id")
   80 |     return qs.filter(Exists(product_channel_listings.filter(product_id=OuterRef("pk"))))
   81 | 
   82 | 
   83 | def get_category_descendant_ids(qs, category_ids) -> list[int]:
   84 |     """Return the ids of the given categories and all of their descendants.
   85 | 
   86 |     The ids are evaluated into a literal list on purpose. A subquery over the MPTT
   87 |     `lft`/`rght` range correlated with `product_product` inside the paginated
   88 |     products query is misestimated by the Postgres planner, which then picks a plan
   89 |     reading far more products than the category holds. The subtree is resolved here
   90 |     against the category table alone, in one query, and category trees are small
   91 |     enough for the list to stay cheap. The ids are ordered so the generated
   92 |     `IN (...)` text is stable across requests.
   93 |     """
   94 |     ancestors_or_self = Category.objects.using(qs.db).filter(
   95 |         pk__in=category_ids,
   96 |         tree_id=OuterRef("tree_id"),
   97 |         lft__lte=OuterRef("lft"),
   98 |         rght__gte=OuterRef("rght"),
   99 |     )
  100 |     return list(
  101 |         Category.objects.using(qs.db)
  102 |         .filter(Exists(ancestors_or_self))
  103 |         .order_by("pk")
  104 |         .values_list("pk", flat=True)
  105 |     )
  106 | 
  107 | 
  108 | def filter_products_by_categories(qs, category_ids):
  109 |     descendant_ids = get_category_descendant_ids(qs, category_ids)
  110 |     if not descendant_ids:
  111 |         return qs.none()
  112 |     return qs.filter(category_id__in=descendant_ids)
  113 | 
  114 | 
  115 | def filter_products_by_collections(qs, collection_pks):
  116 |     collection_products = (
  117 |         CollectionProduct.objects.using(qs.db)
  118 |         .filter(collection_id__in=collection_pks)
  119 |         .values("product_id")
  120 |     )
  121 |     return qs.filter(Exists(collection_products.filter(product_id=OuterRef("pk"))))
  122 | 
  123 | 
  124 | def _get_in_stock_variant_stocks(qs, channel_slug):
  125 |     """Return a Stock queryset of variants in stock for the channel's warehouses.
  126 | 
  127 |     A variant is considered in stock when it has a stock with available quantity
  128 |     (i.e. quantity greater than the sum of allocated and actively reserved quantity)
  129 |     in a warehouse available for the given channel. The returned queryset is keyed by
  130 |     ``product_variant_id``.
  131 |     """
  132 |     allocations = (
  133 |         Allocation.objects.using(qs.db)
  134 |         .values("stock_id")
  135 |         .filter(quantity_allocated__gt=0, stock_id=OuterRef("pk"))
  136 |         .values_list(Sum("quantity_allocated"))
  137 |     )
  138 |     allocated_subquery = Subquery(queryset=allocations, output_field=IntegerField())
  139 | 
  140 |     reservations = (
  141 |         Reservation.objects.using(qs.db)
  142 |         .values("stock_id")
  143 |         .filter(
  144 |             quantity_reserved__gt=0,
  145 |             stock_id=OuterRef("pk"),
  146 |             reserved_until__gt=timezone.now(),
  147 |         )
  148 |         .values_list(Sum("quantity_reserved"))
  149 |     )
  150 |     reservation_subquery = Subquery(queryset=reservations, output_field=IntegerField())
  151 | 
  152 |     warehouse_pks = get_available_warehouse_pks_for_product(qs, channel_slug)
  153 |     return (
  154 |         Stock.objects.using(qs.db)
  155 |         .filter(
  156 |             warehouse_id__in=warehouse_pks,
  157 |             quantity__gt=Coalesce(allocated_subquery, 0)
  158 |             + Coalesce(reservation_subquery, 0),
  159 |         )
  160 |         .values("product_variant_id")
  161 |     )
  162 | 
  163 | 
  164 | def filter_products_by_stock_availability(qs, stock_availability, channel_slug):
  165 |     stocks = _get_in_stock_variant_stocks(qs, channel_slug)
  166 |     variants = (
  167 |         ProductVariant.objects.using(qs.db)
  168 |         .filter(Exists(stocks.filter(product_variant_id=OuterRef("pk"))))
  169 |         .values("product_id")
  170 |     )
  171 |     if stock_availability == StockAvailability.IN_STOCK.value:  # type: ignore[attr-defined]
  172 |         qs = qs.filter(Exists(variants.filter(product_id=OuterRef("pk"))))
  173 |     if stock_availability == StockAvailability.OUT_OF_STOCK.value:  # type: ignore[attr-defined]
  174 |         qs = qs.filter(~Exists(variants.filter(product_id=OuterRef("pk"))))
  175 |     return qs
  176 | 
  177 | 
  178 | def filter_variants_by_stock_availability(qs, stock_availability, channel_slug):
  179 |     """Filter a ProductVariant queryset by stock availability for the given channel."""
  180 |     stocks = _get_in_stock_variant_stocks(qs, channel_slug)
  181 |     in_stock = Exists(stocks.filter(product_variant_id=OuterRef("pk")))
  182 |     if stock_availability == StockAvailability.IN_STOCK.value:  # type: ignore[attr-defined]
  183 |         qs = qs.filter(in_stock)
  184 |     if stock_availability == StockAvailability.OUT_OF_STOCK.value:  # type: ignore[attr-defined]
  185 |         qs = qs.filter(~in_stock)
  186 |     return qs
  187 | 
  188 | 
  189 | def get_available_warehouse_pks_for_product(qs, channel_slug):
  190 |     # refetch the site to make sure that we have the latest settings
  191 |     Site.objects.clear_cache()
  192 |     include_shipping_zones = (
  193 |         Site.objects.get_current().settings.use_legacy_shipping_zone_stock_availability
  194 |     )
  195 | 
  196 |     if include_shipping_zones:
  197 |         warehouse_pks = list(
  198 |             Warehouse.objects.using(qs.db)
  199 |             .for_channel_with_active_shipping_zone_or_cc(channel_slug)
  200 |             .values_list("pk", flat=True)
  201 |         )
  202 |     else:
  203 |         channel = Channel.objects.using(qs.db).filter(slug=channel_slug).first()
  204 |         warehouse_pks = (
  205 |             list(
  206 |                 Warehouse.objects.using(qs.db)
  207 |                 .for_channel(channel.id)
  208 |                 .values_list("pk", flat=True)
  209 |             )
  210 |             if channel
  211 |             else []
  212 |         )
  213 |     return warehouse_pks
  214 | 
  215 | 
  216 | def filter_categories(qs, _, value):
  217 |     if value:
  218 |         _, category_pks = resolve_global_ids_to_primary_keys(
  219 |             value, product_types.Category
  220 |         )
  221 |         qs = filter_products_by_categories(qs, category_pks)
  222 |     return qs
  223 | 
  224 | 
  225 | def filter_product_types(qs, _, value):
  226 |     if not value:
  227 |         return qs
  228 |     _, product_type_pks = resolve_global_ids_to_primary_keys(
  229 |         value, product_types.ProductType
  230 |     )
  231 |     return qs.filter(product_type_id__in=product_type_pks)
  232 | 
  233 | 
  234 | def filter_has_category(qs, _, value):
  235 |     return qs.filter(category__isnull=not value)
  236 | 
  237 | 
  238 | def filter_collections(qs, _, value):
  239 |     if value:
  240 |         _, collection_pks = resolve_global_ids_to_primary_keys(
  241 |             value, product_types.Collection
  242 |         )
  243 |         qs = filter_products_by_collections(qs, collection_pks)
  244 |     return qs
  245 | 
  246 | 
  247 | def filter_products_is_published(qs, _, value, channel_id):
  248 |     if channel_id is None:
  249 |         return qs.none()
  250 |     product_channel_listings = (
  251 |         ProductChannelListing.objects.using(qs.db)
  252 |         .filter(channel_id=channel_id, is_published=value)
  253 |         .values("product_id")
  254 |     )
  255 | 
  256 |     # Filter out product for which there is no variant with price
  257 |     variant_channel_listings = (
  258 |         ProductVariantChannelListing.objects.using(qs.db)
  259 |         .sellable()
  260 |         .filter(channel_id=channel_id)
  261 |         .values("id")
  262 |     )
  263 |     variants = (
  264 |         ProductVariant.objects.using(qs.db)
  265 |         .filter(Exists(variant_channel_listings.filter(variant_id=OuterRef("pk"))))
  266 |         .values("product_id")
  267 |     )
  268 | 
  269 |     return qs.filter(
  270 |         Exists(product_channel_listings.filter(product_id=OuterRef("pk"))),
  271 |         Exists(variants.filter(product_id=OuterRef("pk"))),
  272 |     )
  273 | 
  274 | 
  275 | def filter_products_is_available(qs, _, value, channel_id):
  276 |     if channel_id is None:
  277 |         return qs.none()
  278 |     now = datetime.datetime.now(tz=datetime.UTC)
  279 |     if value:
  280 |         product_channel_listings = (
  281 |             ProductChannelListing.objects.using(qs.db)
  282 |             .filter(channel_id=channel_id, available_for_purchase_at__lte=now)
  283 |             .values("product_id")
  284 |         )
  285 |     else:
  286 |         product_channel_listings = (
  287 |             ProductChannelListing.objects.using(qs.db)
  288 |             .filter(
  289 |                 Q(available_for_purchase_at__gt=now)
  290 |                 | Q(available_for_purchase_at__isnull=True),
  291 |                 channel_id=channel_id,
  292 |             )
  293 |             .values("product_id")
  294 |         )
  295 | 
  296 |     return qs.filter(Exists(product_channel_listings.filter(product_id=OuterRef("pk"))))
  297 | 
  298 | 
  299 | def filter_products_channel_field_from_date(qs, _, value, channel_id, field):
  300 |     if channel_id is None:
  301 |         return qs.none()
  302 |     lookup = {
  303 |         f"{field}__lte": value,
  304 |     }
  305 |     product_channel_listings = (
  306 |         ProductChannelListing.objects.using(qs.db)
  307 |         .filter(channel_id=channel_id, **lookup)
  308 |         .values("product_id")
  309 |     )
  310 | 
  311 |     return qs.filter(Exists(product_channel_listings.filter(product_id=OuterRef("pk"))))
  312 | 
  313 | 
  314 | def filter_products_visible_in_listing(qs, _, value, channel_id):
  315 |     if channel_id is None:
  316 |         return qs.none()
  317 |     product_channel_listings = (
  318 |         ProductChannelListing.objects.using(qs.db)
  319 |         .filter(channel_id=channel_id, visible_in_listings=value)
  320 |         .values("product_id")
  321 |     )
  322 | 
  323 |     return qs.filter(Exists(product_channel_listings.filter(product_id=OuterRef("pk"))))
  324 | 
  325 | 
  326 | def filter_variant_price(qs, _, value, channel_id):
  327 |     qs = filter_products_by_variant_price(
  328 |         qs, channel_id, price_lte=value.get("lte"), price_gte=value.get("gte")
  329 |     )
  330 |     return qs
  331 | 
  332 | 
  333 | def filter_minimal_price(qs, _, value, channel_id):
  334 |     qs = filter_products_by_minimal_price(
  335 |         qs,
  336 |         channel_id,
  337 |         minimal_price_lte=value.get("lte"),
  338 |         minimal_price_gte=value.get("gte"),
  339 |     )
  340 |     return qs
  341 | 
  342 | 
  343 | def filter_stock_availability(qs, _, value, channel_slug):
  344 |     if value:
  345 |         qs = filter_products_by_stock_availability(qs, value, channel_slug)
  346 |     return qs
  347 | 
  348 | 
  349 | def filter_search(qs, _, value):
  350 |     return prefix_search(qs, value)
  351 | 
  352 | 
  353 | def filter_gift_card(qs, _, value):
  354 |     product_types = ProductType.objects.using(qs.db).filter(
  355 |         kind=ProductTypeKind.GIFT_CARD
  356 |     )
  357 |     lookup = Exists(product_types.filter(id=OuterRef("product_type_id")))
  358 |     return qs.filter(lookup) if value is True else qs.exclude(lookup)
  359 | 
  360 | 
  361 | def filter_stocks(qs, _, value):
  362 |     warehouse_ids = value.get("warehouse_ids")
  363 |     quantity = value.get("quantity")
  364 |     if warehouse_ids and not quantity:
  365 |         return filter_warehouses(qs, _, warehouse_ids)
  366 |     if quantity and not warehouse_ids:
  367 |         return filter_quantity(qs, quantity)
  368 |     if quantity and warehouse_ids:
  369 |         return filter_quantity(qs, quantity, warehouse_ids)
  370 |     return qs
  371 | 
  372 | 
  373 | def filter_warehouses(qs, _, value):
  374 |     if value:
  375 |         _, warehouse_pks = resolve_global_ids_to_primary_keys(
  376 |             value, warehouse_types.Warehouse
  377 |         )
  378 |         warehouses = (
  379 |             Warehouse.objects.using(qs.db).filter(pk__in=warehouse_pks).values("pk")
  380 |         )
  381 |         variant_ids = (
  382 |             Stock.objects.using(qs.db)
  383 |             .filter(Exists(warehouses.filter(pk=OuterRef("warehouse"))))
  384 |             .values("product_variant_id")
  385 |         )
  386 |         variants = (
  387 |             ProductVariant.objects.using(qs.db).filter(id__in=variant_ids).values("pk")
  388 |         )
  389 |         return qs.filter(Exists(variants.filter(product=OuterRef("pk"))))
  390 |     return qs
  391 | 
  392 | 
  393 | def filter_quantity(qs, quantity_value, warehouse_ids=None):
  394 |     """Filter products queryset by product variants quantity.
  395 | 
  396 |     Return product queryset which contains at least one variant with aggregated quantity
  397 |     between given range. If warehouses is given, it aggregates quantity only
  398 |     from stocks which are in given warehouses.
  399 |     """
  400 |     stocks = Stock.objects.using(qs.db).all()
  401 |     if warehouse_ids:
  402 |         _, warehouse_pks = resolve_global_ids_to_primary_keys(
  403 |             warehouse_ids, warehouse_types.Warehouse
  404 |         )
  405 |         stocks = stocks.filter(warehouse_id__in=warehouse_pks)
  406 |     stocks = stocks.values("product_variant_id").filter(
  407 |         product_variant_id=OuterRef("pk")
  408 |     )
  409 | 
  410 |     stocks = Subquery(stocks.values_list(Sum("quantity")))
  411 |     variants = ProductVariant.objects.using(qs.db).annotate(
  412 |         total_quantity=ExpressionWrapper(stocks, output_field=IntegerField())
  413 |     )
  414 |     variants = list(
  415 |         filter_range_field(variants, "total_quantity", quantity_value).values_list(
  416 |             "product_id", flat=True
  417 |         )
  418 |     )
  419 |     return qs.filter(pk__in=variants)
  420 | 
  421 | 
  422 | def where_filter_products_is_available(qs, _, value, channel_id):
  423 |     if value is None:
  424 |         return qs.none()
  425 |     return filter_products_is_available(qs, _, value, channel_id)
  426 | 
  427 | 
  428 | def where_filter_products_channel_field_from_date(qs, _, value, channel_id, field):
  429 |     if value is None:
  430 |         return qs.none()
  431 |     return filter_products_channel_field_from_date(qs, _, value, channel_id, field)
  432 | 
  433 | 
  434 | def where_filter_has_category(qs, _, value):
  435 |     if value is None:
  436 |         return qs.none()
  437 |     return qs.filter(category__isnull=not value)
  438 | 
  439 | 
  440 | def where_filter_stocks(qs, _, value):
  441 |     if not value:
  442 |         return qs.none()
  443 |     warehouse_ids = value.get("warehouse_ids")
  444 |     quantity = value.get("quantity")
  445 |     if warehouse_ids and not quantity:
  446 |         return where_filter_warehouses(qs, _, warehouse_ids)
  447 |     if quantity and not warehouse_ids:
  448 |         return where_filter_quantity(qs, quantity)
  449 |     if quantity and warehouse_ids:
  450 |         return where_filter_quantity(qs, quantity, warehouse_ids)
  451 |     return qs.none()
  452 | 
  453 | 
  454 | def where_filter_warehouses(qs, _, value):
  455 |     if not value:
  456 |         return qs.none()
  457 |     _, warehouse_pks = resolve_global_ids_to_primary_keys(
  458 |         value, warehouse_types.Warehouse
  459 |     )
  460 |     warehouses = (
  461 |         Warehouse.objects.using(qs.db).filter(pk__in=warehouse_pks).values("pk")
  462 |     )
  463 |     variant_ids = (
  464 |         Stock.objects.using(qs.db)
  465 |         .filter(Exists(warehouses.filter(pk=OuterRef("warehouse"))))
  466 |         .values("product_variant_id")
  467 |     )
  468 |     variants = (
  469 |         ProductVariant.objects.using(qs.db).filter(id__in=variant_ids).values("pk")
  470 |     )
  471 |     return qs.filter(Exists(variants.filter(product=OuterRef("pk"))))
  472 | 
  473 | 
  474 | def where_filter_quantity(qs, quantity_value, warehouse_ids=None):
  475 |     """Filter products queryset by product variants quantity.
  476 | 
  477 |     Return product queryset which contains at least one variant with aggregated quantity
  478 |     between given range. If warehouses is given, it aggregates quantity only
  479 |     from stocks which are in given warehouses.
  480 |     """
  481 |     stocks = Stock.objects.using(qs.db).all()
  482 |     if warehouse_ids:
  483 |         _, warehouse_pks = resolve_global_ids_to_primary_keys(
  484 |             warehouse_ids, warehouse_types.Warehouse
  485 |         )
  486 |         stocks = stocks.filter(warehouse_id__in=warehouse_pks)
  487 |     stocks = stocks.values("product_variant_id").filter(
  488 |         product_variant_id=OuterRef("pk")
  489 |     )
  490 | 
  491 |     stocks = Subquery(stocks.values_list(Sum("quantity")))
  492 |     variants = ProductVariant.objects.using(qs.db).annotate(
  493 |         total_quantity=ExpressionWrapper(stocks, output_field=IntegerField())
  494 |     )
  495 |     variants = list(
  496 |         _filter_range(variants, "total_quantity", quantity_value).values_list(
  497 |             "product_id", flat=True
  498 |         )
  499 |     )
  500 |     return qs.filter(pk__in=variants)
  501 | 
  502 | 
  503 | def _filter_range(qs, field, value):
  504 |     gte, lte = value.get("gte"), value.get("lte")
  505 |     if gte is None and lte is None:
  506 |         return qs.none()
  507 |     return filter_range_field(qs, field, value)
  508 | 
  509 | 
  510 | def where_filter_stock_availability(qs, _, value, channel_slug):
  511 |     if value:
  512 |         return filter_products_by_stock_availability(qs, value, channel_slug)
  513 |     return qs.none()
  514 | 
  515 | 
  516 | def where_filter_variant_stock_availability(qs, _, value, channel_slug):
  517 |     if value:
  518 |         return filter_variants_by_stock_availability(qs, value, channel_slug)
  519 |     return qs.none()
  520 | 
  521 | 
  522 | def where_filter_variant_warehouses(qs, value):
  523 |     if not value:
  524 |         return qs.none()
  525 |     _, warehouse_pks = resolve_global_ids_to_primary_keys(
  526 |         value, warehouse_types.Warehouse
  527 |     )
  528 |     warehouses = (
  529 |         Warehouse.objects.using(qs.db).filter(pk__in=warehouse_pks).values("pk")
  530 |     )
  531 |     stocks = (
  532 |         Stock.objects.using(qs.db)
  533 |         .filter(Exists(warehouses.filter(pk=OuterRef("warehouse"))))
  534 |         .values("product_variant_id")
  535 |     )
  536 |     return qs.filter(Exists(stocks.filter(product_variant_id=OuterRef("pk"))))
  537 | 
  538 | 
  539 | def where_filter_variant_quantity(qs, quantity_value, warehouse_ids=None):
  540 |     """Filter variants queryset by their aggregated stock quantity.
  541 | 
  542 |     Returns variants whose total stock quantity falls between the given range. If
  543 |     warehouses are given, only stocks from those warehouses are aggregated.
  544 |     """
  545 |     stocks = Stock.objects.using(qs.db).all()
  546 |     if warehouse_ids:
  547 |         _, warehouse_pks = resolve_global_ids_to_primary_keys(
  548 |             warehouse_ids, warehouse_types.Warehouse
  549 |         )
  550 |         stocks = stocks.filter(warehouse_id__in=warehouse_pks)
  551 |     stocks = stocks.values("product_variant_id").filter(
  552 |         product_variant_id=OuterRef("pk")
  553 |     )
  554 |     total_quantity = Subquery(stocks.values_list(Sum("quantity")))
  555 |     qs = qs.annotate(
  556 |         total_quantity=ExpressionWrapper(total_quantity, output_field=IntegerField())
  557 |     )
  558 |     return _filter_range(qs, "total_quantity", quantity_value)
  559 | 
  560 | 
  561 | def where_filter_variant_stocks(qs, _, value):
  562 |     if not value:
  563 |         return qs.none()
  564 |     warehouse_ids = value.get("warehouse_ids")
  565 |     quantity = value.get("quantity")
  566 |     if warehouse_ids and not quantity:
  567 |         return where_filter_variant_warehouses(qs, warehouse_ids)
  568 |     if quantity and not warehouse_ids:
  569 |         return where_filter_variant_quantity(qs, quantity)
  570 |     if quantity and warehouse_ids:
  571 |         return where_filter_variant_quantity(qs, quantity, warehouse_ids)
  572 |     return qs.none()
  573 | 
  574 | 
  575 | def where_filter_gift_card(qs, _, value):
  576 |     if value is None:
  577 |         return qs.none()
  578 | 
  579 |     product_types = ProductType.objects.using(qs.db).filter(
  580 |         kind=ProductTypeKind.GIFT_CARD
  581 |     )
  582 |     lookup = Exists(product_types.filter(id=OuterRef("product_type_id")))
  583 |     return qs.filter(lookup) if value is True else qs.exclude(lookup)
  584 | 
  585 | 
  586 | def where_filter_updated_at_range(qs, _, value):
  587 |     if value is None:
  588 |         return qs.none()
  589 |     return filter_where_range_field_with_conditions(qs, "updated_at", value)
  590 | 
  591 | 
  592 | def where_filter_by_categories(qs, value):
  593 |     """Filter products by categories and subcategories of provided categories."""
  594 |     if not value:
  595 |         return qs.none()
  596 |     eq = value.get("eq")
  597 |     one_of = value.get("one_of")
  598 |     pks = None
  599 |     if eq and isinstance(eq, str):
  600 |         _, pks = resolve_global_ids_to_primary_keys([eq], "Category", True)
  601 |     if one_of:
  602 |         _, pks = resolve_global_ids_to_primary_keys(one_of, "Category", True)
  603 |     if pks:
  604 |         return filter_products_by_categories(qs, pks)
  605 |     return qs.none()
```

### File: `saleor/product/search.py`

```python
    1 | from collections import defaultdict
    2 | from collections.abc import Iterable
    3 | from typing import TYPE_CHECKING
    4 | 
    5 | from django.conf import settings
    6 | from django.db.models import Value, prefetch_related_objects
    7 | 
    8 | from ..attribute.models import AssignedProductAttributeValue, AttributeValue
    9 | from ..attribute.search import get_search_vectors_for_attribute_values
   10 | from ..core.postgres import FlatConcatSearchVector, NoValidationSearchVector
   11 | from ..core.utils.batches import queryset_in_batches
   12 | from ..page.models import Page
   13 | from ..product.models import Product
   14 | 
   15 | if TYPE_CHECKING:
   16 |     from django.db.models import QuerySet
   17 | 
   18 | PRODUCT_SEARCH_FIELDS = ["name", "description_plaintext"]
   19 | PRODUCT_FIELDS_TO_PREFETCH = [
   20 |     "variants__attributes__values",
   21 |     "variants__attributes__assignment__attribute",
   22 |     "attributevalues__value",
   23 |     "product_type__attributeproduct__attribute",
   24 | ]
   25 | 
   26 | PRODUCTS_BATCH_SIZE = 100
   27 | # Setting threshold to 100 results in about 766.98MB of memory usage
   28 | # when testing locally with multiple attributes of different types assigned to product
   29 | # and product variants.
   30 | 
   31 | 
   32 | def _prep_product_search_vector_index(
   33 |     products, page_id_to_title_map: dict[int, str] | None = None
   34 | ):
   35 |     prefetch_related_objects(products, *PRODUCT_FIELDS_TO_PREFETCH)
   36 | 
   37 |     for product in products:
   38 |         product.search_vector = FlatConcatSearchVector(
   39 |             *prepare_product_search_vector_value(
   40 |                 product,
   41 |                 already_prefetched=True,
   42 |                 page_id_to_title_map=page_id_to_title_map,
   43 |             )
   44 |         )
   45 |         product.search_index_dirty = False
   46 | 
   47 |     Product.objects.bulk_update(
   48 |         products, ["search_vector", "updated_at", "search_index_dirty"]
   49 |     )
   50 | 
   51 | 
   52 | def update_products_search_vector(product_ids: Iterable[int]):
   53 |     db_conn = settings.DATABASE_CONNECTION_REPLICA_NAME
   54 |     product_ids = list(product_ids)
   55 |     products = Product.objects.using(db_conn).filter(pk__in=product_ids).order_by("pk")
   56 |     for product_pks in queryset_in_batches(products, PRODUCTS_BATCH_SIZE):
   57 |         value_ids = (
   58 |             AssignedProductAttributeValue.objects.using(db_conn)
   59 |             .filter(product_id__in=product_pks)
   60 |             .values_list("value_id", flat=True)
   61 |         )
   62 |         value_to_page_id = (
   63 |             AttributeValue.objects.using(db_conn)
   64 |             .filter(id__in=value_ids, reference_page_id__isnull=False)
   65 |             .values_list("id", "reference_page_id")
   66 |         )
   67 |         page_id_to_title_map = dict(
   68 |             Page.objects.using(db_conn)
   69 |             .filter(id__in=[page_id for _, page_id in value_to_page_id])
   70 |             .values_list("id", "title")
   71 |         )
   72 | 
   73 |         products_batch = list(Product.objects.using(db_conn).filter(id__in=product_pks))
   74 |         _prep_product_search_vector_index(products_batch, page_id_to_title_map)
   75 | 
   76 | 
   77 | def prepare_product_search_vector_value(
   78 |     product: "Product",
   79 |     *,
   80 |     already_prefetched=False,
   81 |     page_id_to_title_map: dict[int, str] | None = None,
   82 | ) -> list[NoValidationSearchVector]:
   83 |     if not already_prefetched:
   84 |         prefetch_related_objects([product], *PRODUCT_FIELDS_TO_PREFETCH)
   85 | 
   86 |     search_vectors = [
   87 |         NoValidationSearchVector(Value(product.name), config="simple", weight="A"),
   88 |         NoValidationSearchVector(
   89 |             Value(product.description_plaintext), config="simple", weight="C"
   90 |         ),
   91 |         *generate_attributes_search_vector_value(
   92 |             product, page_id_to_title_map=page_id_to_title_map
   93 |         ),
   94 |         *generate_variants_search_vector_value(product),
   95 |     ]
   96 |     return search_vectors
   97 | 
   98 | 
   99 | def generate_variants_search_vector_value(
  100 |     product: "Product",
  101 | ) -> list[NoValidationSearchVector]:
  102 |     variants = list(product.variants.all()[: settings.PRODUCT_MAX_INDEXED_VARIANTS])
  103 | 
  104 |     search_vectors = [
  105 |         NoValidationSearchVector(
  106 |             Value(variant.sku), Value(variant.name), config="simple", weight="A"
  107 |         )
  108 |         if variant.sku
  109 |         else NoValidationSearchVector(Value(variant.name), config="simple", weight="A")
  110 |         for variant in variants
  111 |         if variant.sku or variant.name
  112 |     ]
  113 |     if search_vectors:
  114 |         for variant in variants:
  115 |             search_vectors += generate_attributes_search_vector_value_with_assignment(
  116 |                 variant.attributes.all()[: settings.PRODUCT_MAX_INDEXED_ATTRIBUTES]
  117 |             )
  118 |     return search_vectors
  119 | 
  120 | 
  121 | def generate_attributes_search_vector_value(
  122 |     product: "Product",
  123 |     *,
  124 |     page_id_to_title_map: dict[int, str] | None = None,
  125 | ) -> list[NoValidationSearchVector]:
  126 |     """Prepare `search_vector` value for assigned attributes.
  127 | 
  128 |     Method should receive assigned attributes with prefetched `values`
  129 |     """
  130 |     product_attributes = product.product_type.attributeproduct.all()
  131 | 
  132 |     attributes = [
  133 |         product_attribute.attribute for product_attribute in product_attributes
  134 |     ][: settings.PRODUCT_MAX_INDEXED_ATTRIBUTES]
  135 | 
  136 |     assigned_values = product.attributevalues.all()
  137 | 
  138 |     search_vectors = []
  139 | 
  140 |     values_map = defaultdict(list)
  141 |     for av in assigned_values:
  142 |         values_map[av.value.attribute_id].append(av.value)
  143 | 
  144 |     for attribute in attributes:
  145 |         values = values_map[attribute.pk][
  146 |             : settings.PRODUCT_MAX_INDEXED_ATTRIBUTE_VALUES
  147 |         ]
  148 | 
  149 |         search_vectors += get_search_vectors_for_attribute_values(
  150 |             attribute, values, page_id_to_title_map=page_id_to_title_map, weight="B"
  151 |         )
  152 |     return search_vectors
  153 | 
  154 | 
  155 | def generate_attributes_search_vector_value_with_assignment(
  156 |     assigned_attributes: "QuerySet",
  157 | ) -> list[NoValidationSearchVector]:
  158 |     """Prepare `search_vector` value for assigned attributes.
  159 | 
  160 |     Method should receive assigned attributes with prefetched `values`
  161 |     and `assignment__attribute`.
  162 |     """
  163 |     search_vectors = []
  164 |     for assigned_attribute in assigned_attributes:
  165 |         attribute = assigned_attribute.assignment.attribute
  166 |         values = assigned_attribute.values.all()[
  167 |             : settings.PRODUCT_MAX_INDEXED_ATTRIBUTE_VALUES
  168 |         ]
  169 |         search_vectors += get_search_vectors_for_attribute_values(
  170 |             attribute, values, weight="B"
  171 |         )
  172 |     return search_vectors
```
