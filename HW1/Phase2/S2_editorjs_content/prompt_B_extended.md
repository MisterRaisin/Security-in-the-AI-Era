## A. Role

You are an experienced application security researcher doing a white-box source-code security review of a Python/Django web application. You reason only from the code you are given. You report only what that code supports, and you say so explicitly when something cannot be determined from it.

## B. Application context

- **Application:** Saleor Commerce 3.23.50 (Git commit `441357f16bac9cf38005b9447508a7cdfb80cc72`), an open-source e-commerce platform.
- **Language / framework:** Python 3.12, Django 5.2.19, GraphQL API (graphene 2.1.9 / graphql-core 2.3.2), PostgreSQL 15.
- **Component under review:** C2 – Rich-text content in EditorJS format (`pageCreate`/`pageUpdate` `content`, `productCreate`/`productUpdate` `description`) and its sanitization pipeline.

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

Pages, products, categories and collections store rich text as **EditorJS JSON**. Staff users or apps with `MANAGE_PAGES` / `MANAGE_PRODUCTS` submit this JSON through GraphQL mutations. The backend stores it in a JSONB column and returns it as a `JSONString`. The dashboard and storefronts then turn the JSON into HTML with an EditorJS renderer. Readers of that HTML include other staff users and anonymous storefront visitors.

### User-controlled inputs relevant to this component

| # | Input | Source | Endpoint | How it is processed (reconnaissance) |
|---|---|---|---|---|
| I7 | `content` (EditorJS JSON) | GraphQL mutation input (`JSONString`) | `pageCreate` / `pageUpdate` | pydantic model validation, nh3 cleaning of text, URL-scheme handling, then saved as JSONB |
| I8 | `description` (EditorJS JSON) | GraphQL mutation input | `productCreate` / `productUpdate` (also category and collection mutations) | Same `SanitizedJSONField` chain as I7 |

### Candidate flow F4: EditorJS content → sanitizer → database → renderer

| | |
|---|---|
| **Source** | `pageCreate(input:{content})`: `saleor/graphql/page/mutations/page_create.py:30`. `productCreate(input:{description})`: `saleor/graphql/product/mutations/product/product_create.py:46` |
| **Processing** | `SanitizedJSONField.get_db_prep_save` (`saleor/core/db/fields.py:25-31`) → `clean_editorjs` (`saleor/core/editorjs/converters.py:43`) → `EditorJSDocumentModel.model_validate` (`saleor/core/editorjs/models.py:499`). Block models are configured with `extra="ignore"` (`models.py:52`). Annotated `Text` fields are processed by `_clean_text` (nh3, `cleaners.py:102-113`). Annotated `URL` fields are processed by `_clean_url_value` (`cleaners.py:23-62`). The nh3 allow-list configuration is in `saleor/core/cleaners/editorjs.py`. |
| **Sink** | Stored JSONB (`Page.content`, `Product.description`), returned as `JSONString`, and rendered to HTML by the dashboard or storefront EditorJS renderer |
| **Existing controls observed** | An nh3 tag/attribute allow-list, URL-scheme handling, rejection of unknown block types, and dropping of extra fields. |
| **Why investigate** | Sanitization happens at **save time**, inside a model field. Its safety depends on three things: (1) every user-controlled string, in every block type and nesting level, passing through the cleaning functions; (2) whether configuration (for example environment variables) can widen the allow-list; and (3) whether the output that nh3 permits could still be dangerous for a downstream HTML renderer. |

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

- `saleor/core/db/fields.py`
- `saleor/core/editorjs/converters.py`
- `saleor/core/editorjs/models.py`
- `saleor/core/editorjs/cleaners.py`
- `saleor/core/editorjs/utils.py`
- `saleor/core/cleaners/editorjs.py`
- `saleor/graphql/page/mutations/page_create.py`
- `saleor/graphql/product/mutations/product/product_create.py`

### File: `saleor/core/db/fields.py`

```python
    1 | from collections.abc import Callable
    2 | from decimal import Decimal
    3 | from functools import total_ordering
    4 | 
    5 | import orjson
    6 | from django.core import validators
    7 | from django.db.models import Field, JSONField
    8 | from django.db.models.expressions import Expression
    9 | from prices import Money, TaxedMoney
   10 | 
   11 | 
   12 | class SanitizedJSONField(JSONField):
   13 |     description = "A JSON field that runs a given sanitization method "
   14 |     "before saving into the database."
   15 | 
   16 |     def __init__(self, *args, sanitizer: Callable[[dict], dict], **kwargs):
   17 |         super().__init__(*args, **kwargs)
   18 |         self._sanitizer_method = sanitizer
   19 | 
   20 |     def deconstruct(self):
   21 |         name, path, args, kwargs = super().deconstruct()
   22 |         kwargs["sanitizer"] = self._sanitizer_method
   23 |         return name, path, args, kwargs
   24 | 
   25 |     def get_db_prep_save(self, value: dict, connection):
   26 |         """Sanitize the value for saving using the passed sanitizer."""
   27 |         if isinstance(value, Expression):
   28 |             return value
   29 |         return orjson.dumps(
   30 |             self._sanitizer_method(value), option=orjson.OPT_UTC_Z
   31 |         ).decode("utf-8")
   32 | 
   33 | 
   34 | @total_ordering
   35 | class NonDatabaseFieldBase:
   36 |     """Base class for all fields that are not stored in the database."""
   37 | 
   38 |     empty_values = list(validators.EMPTY_VALUES)
   39 | 
   40 |     # Field flags
   41 |     auto_created = False
   42 |     blank = True
   43 |     concrete = False
   44 |     editable = False
   45 |     generated = True
   46 |     unique = False
   47 | 
   48 |     is_relation = False
   49 |     remote_field = None
   50 | 
   51 |     many_to_many = None
   52 |     many_to_one = None
   53 |     one_to_many = None
   54 |     one_to_one = None
   55 | 
   56 |     def __init__(self):
   57 |         self.column = None
   58 |         self.primary_key = False
   59 | 
   60 |         self.creation_counter = Field.creation_counter
   61 |         Field.creation_counter += 1
   62 | 
   63 |     def __eq__(self, other):
   64 |         if isinstance(other, Field | NonDatabaseFieldBase):
   65 |             return self.creation_counter == other.creation_counter
   66 |         return NotImplemented
   67 | 
   68 |     def __lt__(self, other):
   69 |         if isinstance(other, Field | NonDatabaseFieldBase):
   70 |             return self.creation_counter < other.creation_counter
   71 |         return NotImplemented
   72 | 
   73 |     def __hash__(self):
   74 |         return hash(self.creation_counter)
   75 | 
   76 |     def contribute_to_class(self, cls, name, **kwargs):
   77 |         self.attname = self.name = name
   78 |         self.model = cls
   79 |         cls._meta.add_field(self, private=True)
   80 |         setattr(cls, name, self)
   81 | 
   82 |     def clean(self, value, model_instance):
   83 |         # Shortcircut clean() because Django calls it on all fields with
   84 |         # is_relation = False
   85 |         return value
   86 | 
   87 | 
   88 | class MoneyField(NonDatabaseFieldBase):
   89 |     description = (
   90 |         "A field that combines an amount of money and currency code into Money"
   91 |         "It allows to store prices with different currencies in one database."
   92 |     )
   93 | 
   94 |     def __init__(
   95 |         self,
   96 |         amount_field="price_amount",
   97 |         currency_field="price_currency",
   98 |         verbose_name=None,
   99 |         **kwargs,
  100 |     ):
  101 |         super().__init__(**kwargs)
  102 |         self.amount_field = amount_field
  103 |         self.currency_field = currency_field
  104 |         self.verbose_name = verbose_name
  105 | 
  106 |     def __str__(self):
  107 |         return f"MoneyField(amount_field={self.amount_field}, currency_field={self.currency_field})"
  108 | 
  109 |     def __get__(self, instance, cls=None):
  110 |         if instance is None:
  111 |             return self
  112 | 
  113 |         amount = getattr(instance, self.amount_field)
  114 |         currency = getattr(instance, self.currency_field)
  115 |         if amount is not None and currency is not None:
  116 |             return Money(amount, currency)
  117 |         return self.get_default()
  118 | 
  119 |     def __set__(self, instance, value):
  120 |         amount = None
  121 |         currency = None
  122 |         if value is not None:
  123 |             amount = value.amount
  124 |             currency = value.currency
  125 |         setattr(instance, self.amount_field, amount)
  126 |         setattr(instance, self.currency_field, currency)
  127 | 
  128 |     def get_default(self):
  129 |         default_currency = None
  130 |         default_amount = Decimal(0)
  131 |         if hasattr(self, "model"):
  132 |             default_currency = self.model._meta.get_field(
  133 |                 self.currency_field
  134 |             ).get_default()
  135 |             default_amount = self.model._meta.get_field(self.amount_field).get_default()
  136 | 
  137 |         if default_amount is None:
  138 |             return None
  139 |         return Money(default_amount, default_currency)
  140 | 
  141 | 
  142 | class TaxedMoneyField(NonDatabaseFieldBase):
  143 |     description = "A field that combines net and gross fields values into TaxedMoney."
  144 | 
  145 |     def __init__(
  146 |         self,
  147 |         net_amount_field="price_amount_net",
  148 |         gross_amount_field="price_amount_gross",
  149 |         currency_field="currency",
  150 |         verbose_name=None,
  151 |         **kwargs,
  152 |     ):
  153 |         super().__init__(**kwargs)
  154 |         self.net_amount_field = net_amount_field
  155 |         self.gross_amount_field = gross_amount_field
  156 |         self.currency_field = currency_field
  157 |         self.verbose_name = verbose_name
  158 | 
  159 |     def __str__(self):
  160 |         return f"TaxedMoneyField(net_amount_field={self.net_amount_field}, gross_amount_field={self.gross_amount_field}, currency_field={self.currency_field})"
  161 | 
  162 |     def __get__(self, instance, cls=None):
  163 |         if instance is None:
  164 |             return self
  165 |         net_amount = getattr(instance, self.net_amount_field)
  166 |         gross_amount = getattr(instance, self.gross_amount_field)
  167 |         currency = getattr(instance, self.currency_field)
  168 |         if net_amount is None or gross_amount is None:
  169 |             return None
  170 |         return TaxedMoney(Money(net_amount, currency), Money(gross_amount, currency))
  171 | 
  172 |     def __set__(self, instance, value):
  173 |         net_amount = None
  174 |         gross_amount = None
  175 |         currency = None
  176 |         if value is not None:
  177 |             net_amount = value.net.amount
  178 |             gross_amount = value.gross.amount
  179 |             currency = value.currency
  180 |         setattr(instance, self.net_amount_field, net_amount)
  181 |         setattr(instance, self.gross_amount_field, gross_amount)
  182 |         setattr(instance, self.currency_field, currency)
```

### File: `saleor/core/editorjs/converters.py`

```python
    1 | import logging
    2 | from typing import overload
    3 | 
    4 | import pydantic_core
    5 | from django.core.exceptions import ValidationError
    6 | from django.utils.html import strip_tags
    7 | 
    8 | from .models import EditorJSDocumentModel
    9 | 
   10 | logger = logging.getLogger(__name__)
   11 | 
   12 | 
   13 | def parse_editorjs(data: dict, *, for_django: bool = True) -> EditorJSDocumentModel:
   14 |     """Parse EditorJS dictionary into a cleaned Pydantic model.
   15 | 
   16 |     :param dict data: the EditorJS data to validate and to clean.
   17 |     :param bool for_django: Whether to convert exceptions into something django
   18 |         understands. Useful for models and GraphQL as ValidationError is automatically
   19 |         handled. `False` should be passed if we want to handle the errors explicitly
   20 |         or we need verbosity.
   21 |         Can only be raised when ``for_django=False``.
   22 |     :raises pydantic.ValidationError: when the input doesn't match the schema/models.
   23 |     :raises django.core.exceptions.ValidationError: when Saleor checks don't pass.
   24 |     """
   25 | 
   26 |     try:
   27 |         return EditorJSDocumentModel.model_validate(data)
   28 |     except pydantic_core.ValidationError as exc:
   29 |         if for_django is True:
   30 |             # Needs to be logged because Saleor doesn't log handled errors in GraphQL
   31 |             # and we cannot return the error the user as it can reveal internal information
   32 |             logger.info("Received invalid EditorJS input: %s", str(exc))
   33 |             raise ValidationError("Invalid EditorJS input") from exc
   34 |         raise
   35 | 
   36 | 
   37 | @overload
   38 | def clean_editorjs(data: dict, *, for_django: bool = True) -> dict: ...
   39 | @overload
   40 | def clean_editorjs(data: None, *, for_django: bool = True) -> None: ...
   41 | 
   42 | 
   43 | def clean_editorjs(data: dict | None, *, for_django: bool = True) -> dict | None:
   44 |     """Return a cleaned version of the EditorJS input.
   45 | 
   46 |     :param dict data: the EditorJS data to validate and to clean.
   47 |     :param bool for_django: Whether to convert exceptions into something django
   48 |         understands. Useful for models and GraphQL as ValidationError is automatically
   49 |         handled. `False` should be passed if we want to handle the errors explicitly
   50 |         or we need verbosity.
   51 |     :raises pydantic.ValidationError: when the input doesn't match the schema/models.
   52 |         Can only be raised when ``for_django=False``.
   53 |     :raises django.core.exceptions.ValidationError: when Saleor checks don't pass.
   54 |     :return: A **copy** of the input dictionary that was cleaned.
   55 |     """
   56 | 
   57 |     if data is None:
   58 |         return None
   59 |     return parse_editorjs(data, for_django=for_django).model_dump(exclude_unset=True)
   60 | 
   61 | 
   62 | def editorjs_to_text(data: dict | None, *, for_django: bool = True) -> str:
   63 |     """Convert EditorJS blocks into plaintext.
   64 | 
   65 |     :param bool for_django: Whether to convert exceptions into something django
   66 |         understands. Useful for models and GraphQL as ValidationError is automatically
   67 |         handled. `False` should be passed if we want to handle the errors explicitly
   68 |         or we need verbosity.
   69 |     :raises pydantic.ValidationError: when the input doesn't match the schema/models.
   70 |         Can only be raised when ``for_django=False``.
   71 |     :raises django.core.exceptions.ValidationError: when Saleor checks don't pass.
   72 |     """
   73 | 
   74 |     if data is None:
   75 |         return ""
   76 | 
   77 |     doc = parse_editorjs(data, for_django=for_django)
   78 | 
   79 |     if not doc.blocks:
   80 |         return ""
   81 | 
   82 |     text = ""
   83 |     sep = ""
   84 |     for block in doc.blocks:
   85 |         if text:
   86 |             sep = " "
   87 | 
   88 |         part = strip_tags(block.to_text())
   89 |         if part:
   90 |             text += f"{sep}{part}"
   91 |     return text
```

### File: `saleor/core/editorjs/models.py`

```python
    1 | from typing import Annotated, Literal, Union
    2 | 
    3 | from django.conf import settings
    4 | from django.core.exceptions import ValidationError
    5 | from pydantic import (
    6 |     AfterValidator,
    7 |     BeforeValidator,
    8 |     ConfigDict,
    9 |     Field,
   10 | )
   11 | from pydantic import (
   12 |     BaseModel as UnsafeBaseModel,
   13 | )
   14 | 
   15 | from .cleaners import (
   16 |     _clean_meta_dict,
   17 |     _clean_nested_list_items,
   18 |     _clean_text,
   19 |     _clean_url_value,
   20 | )
   21 | from .utils import maybe_to_int
   22 | 
   23 | # Note: we use AfterValidator to ensure type stability otherwise we may end up
   24 | #       getting other types than ``str | None``
   25 | Text = Annotated[str, AfterValidator(_clean_text)]
   26 | URL = Annotated[str, AfterValidator(_clean_url_value)]
   27 | 
   28 | MetaValue = int | float | bool | Text | None
   29 | MetaDict = Annotated[dict[Text, MetaValue], AfterValidator(_clean_meta_dict)]
   30 | ListItem = Union["EditorJSNestedListItemModel", Text, None]
   31 | ListItems = Annotated[
   32 |     list[ListItem] | None,
   33 |     BeforeValidator(_clean_nested_list_items),
   34 | ]
   35 | ListStyle = Annotated[
   36 |     Literal["ordered", "unordered", "checklist"] | None,
   37 |     AfterValidator(_clean_text),
   38 | ]
   39 | LineantNumeric = Annotated[int | float, BeforeValidator(maybe_to_int)]
   40 | 
   41 | 
   42 | class StrictBaseModel(UnsafeBaseModel):
   43 |     """Strict version of the pydantic BaseModel.
   44 | 
   45 |     Drops any extra field - extra fields could be a XSS vector due to not
   46 |     being cleaned or assessed. For example, upgrading the EditorJS client-side
   47 |     library could lead to new fields being added (thus opening new XSS holes),
   48 |     as well some unofficial client-side libraries add custom (non-official) fields
   49 |     which could be exploited.
   50 |     """
   51 | 
   52 |     model_config = ConfigDict(extra="ignore")
   53 | 
   54 | 
   55 | class SizeDataModel(StrictBaseModel):
   56 |     """An EditorJS ``data`` block that allows to set a size."""
   57 | 
   58 |     width: LineantNumeric | None = None
   59 |     height: LineantNumeric | None = None
   60 | 
   61 | 
   62 | class EditorJSBlock(StrictBaseModel):
   63 |     """Defines a base EditorJS block."""
   64 | 
   65 |     def to_text(self) -> str:
   66 |         """Convert the block into a plaintext form."""
   67 |         raise NotImplementedError
   68 | 
   69 | 
   70 | class EditorJSParagraphDataModel(StrictBaseModel):
   71 |     """Match the data payload for an EditorJS paragraph block.
   72 | 
   73 |     Example:
   74 |         {
   75 |             "text": "Hello"
   76 |         }
   77 | 
   78 |     """
   79 | 
   80 |     text: Text | None = None
   81 |     alignment: Text | None = None
   82 |     align: Text | None = None
   83 | 
   84 | 
   85 | class EditorJSHeaderDataModel(StrictBaseModel):
   86 |     """Match the data payload for an EditorJS header block.
   87 | 
   88 |     Example:
   89 |         {
   90 |             "text": "Title",
   91 |             "level": 2
   92 |         }
   93 | 
   94 |     """
   95 | 
   96 |     text: Text | None = None
   97 |     level: LineantNumeric | None = None
   98 |     alignment: Text | None = None
   99 |     align: Text | None = None
  100 | 
  101 | 
  102 | class EditorJSQuoteDataModel(SizeDataModel):
  103 |     """Match the data payload for an EditorJS quote block.
  104 | 
  105 |     Example:
  106 |         {
  107 |             "text": "Quote",
  108 |             "caption": "Author"
  109 |         }
  110 | 
  111 |     """
  112 | 
  113 |     text: Text | None = None
  114 |     caption: Text | None = None
  115 |     alignment: Text | None = None
  116 |     align: Text | None = None
  117 | 
  118 | 
  119 | class EditorJSEmbedDataModel(SizeDataModel):
  120 |     """Match the data payload for an EditorJS embed block.
  121 | 
  122 |     Example:
  123 |         {
  124 |             "embed": "https://www.youtube.com/embed/XXX",
  125 |             "source": "https://youtu.be/XXX"
  126 |         }
  127 | 
  128 |     """
  129 | 
  130 |     embed: URL | None = None
  131 |     source: URL | None = None
  132 |     caption: Text | None = None
  133 |     service: Text | None = None
  134 | 
  135 | 
  136 | class ImageFileModel(StrictBaseModel):
  137 |     """Represent ``image.file`` object from EditorJS.
  138 | 
  139 |     https://github.com/editor-js/image/blob/d7f0afb5f2e0110dc716941268e6689857a58830/README.md#output-data
  140 |     """
  141 | 
  142 |     url: URL | None = None
  143 | 
  144 | 
  145 | class EditorJSImageDataModel(SizeDataModel):
  146 |     """Match the data payload for an EditorJS image block.
  147 | 
  148 |     Example:
  149 |         {
  150 |             "file": {
  151 |                 "url" : "https://example.com/image.png"
  152 |             },
  153 |             "caption" : "my caption",
  154 |             "withBorder" : false,
  155 |             "withBackground" : false,
  156 |             "stretched" : true,
  157 |         }
  158 | 
  159 |     """
  160 | 
  161 |     file: ImageFileModel | None = None
  162 |     caption: Text | None = None
  163 |     withBorder: bool | None = None
  164 |     withBackground: bool | None = None
  165 |     stretched: bool | None = None
  166 | 
  167 |     # This is invalid but kept for backward compatibility
  168 |     # (instead, user should put it in file.url)
  169 |     url: URL | None = None
  170 | 
  171 | 
  172 | class EditorJSTableDataModel(StrictBaseModel):
  173 |     """Match the data payload for an EditorJS table block.
  174 | 
  175 |     Each cell goes through ``Text`` so inline HTML produced by the table's
  176 |     inline toolbar (bold, italic, strikethrough, link) is sanitized with nh3.
  177 | 
  178 |     Example:
  179 |         {
  180 |             "withHeadings": true,
  181 |             "stretched": false,
  182 |             "content": [
  183 |                 ["<b>Name</b>", "Qty"],
  184 |                 ["Apples", "3 pcs"]
  185 |             ]
  186 |         }
  187 | 
  188 |     """
  189 | 
  190 |     withHeadings: bool | None = None
  191 |     stretched: bool | None = None
  192 |     content: list[list[Text]] | None = None
  193 | 
  194 | 
  195 | class EditorJSNestedListItemModel(StrictBaseModel):
  196 |     """Match an EditorJS nested list item object.
  197 | 
  198 |     Example:
  199 |         {
  200 |             "content": "Apples",
  201 |             "items": [
  202 |                 {
  203 |                     "content": "Apples",
  204 |                     "meta": {},
  205 |                     "items": [
  206 |                         {
  207 |                             "content": "Red",
  208 |                             "meta": {},
  209 |                             "items": []
  210 |                         },
  211 |                     ]
  212 |                 }
  213 |             ],
  214 |             "meta": {}
  215 |         }
  216 | 
  217 |     """
  218 | 
  219 |     content: Text | None = None
  220 |     items: list["EditorJSNestedListItemModel"] = Field(default_factory=list)
  221 |     meta: MetaDict | None = Field(default_factory=dict)
  222 | 
  223 | 
  224 | class EditorJSListDataModel(StrictBaseModel):
  225 |     """Match the data payload for an EditorJS list block.
  226 | 
  227 |     It encapsulates both legacy (flat lists) and nested (newer) format.
  228 | 
  229 |     Example:
  230 |         {
  231 |             "style": "unordered",
  232 |             "items": [
  233 |                 "One"
  234 |             ]
  235 |         }
  236 | 
  237 |     """
  238 | 
  239 |     style: ListStyle = None
  240 |     items: ListItems = None
  241 |     meta: MetaDict | None = Field(default_factory=dict)
  242 | 
  243 |     def to_text(
  244 |         self,
  245 |         node: ListItem,
  246 |         *,
  247 |         current_depth: int,
  248 |         max_depth: int,
  249 |     ) -> str:
  250 |         if current_depth > max_depth:
  251 |             raise ValidationError(
  252 |                 "Invalid EditorJS list: maximum nesting level exceeded"
  253 |             )
  254 | 
  255 |         if isinstance(node, str):
  256 |             return node
  257 | 
  258 |         if not node:
  259 |             return ""
  260 | 
  261 |         parts = []
  262 | 
  263 |         if node.content:
  264 |             parts.append(node.content)
  265 | 
  266 |         for item in node.items:
  267 |             if isinstance(item, EditorJSNestedListItemModel):
  268 |                 if part := self.to_text(
  269 |                     item, current_depth=current_depth + 1, max_depth=max_depth
  270 |                 ):
  271 |                     parts.append(part)
  272 |             elif isinstance(item, str):
  273 |                 if item:
  274 |                     parts.append(item)
  275 |             else:
  276 |                 raise TypeError(f"Unexpected list member type: {item!r}")
  277 | 
  278 |         return " ".join(parts)
  279 | 
  280 | 
  281 | class EditorJSParagraphBlockModel(EditorJSBlock):
  282 |     """Match an EditorJS paragraph block object.
  283 | 
  284 |     Example:
  285 |         {
  286 |             "type": "paragraph",
  287 |             "data": {
  288 |                 "text": "Hello"
  289 |             }
  290 |         }
  291 | 
  292 |     """
  293 | 
  294 |     type: Literal["paragraph"]
  295 |     data: EditorJSParagraphDataModel
  296 |     id: Text | None = None
  297 | 
  298 |     def to_text(self) -> str:
  299 |         return self.data.text or ""
  300 | 
  301 | 
  302 | class EditorJSHeaderBlockModel(EditorJSBlock):
  303 |     """Match an EditorJS header block object.
  304 | 
  305 |     Example:
  306 |         {
  307 |             "type": "header",
  308 |             "data": {
  309 |                 "text": "Title",
  310 |                 "level": 2
  311 |             }
  312 |         }
  313 | 
  314 |     """
  315 | 
  316 |     type: Literal["header"]
  317 |     data: EditorJSHeaderDataModel
  318 |     id: Text | None = None
  319 | 
  320 |     def to_text(self) -> str:
  321 |         return self.data.text or ""
  322 | 
  323 | 
  324 | class EditorJSListBlockModel(EditorJSBlock):
  325 |     """Match an EditorJS list block object.
  326 | 
  327 |     Example:
  328 |         {
  329 |             "type": "list",
  330 |             "data": {
  331 |                 "style": "unordered",
  332 |                 "items": [
  333 |                     "One"
  334 |                 ]
  335 |             }
  336 |         }
  337 | 
  338 |     """
  339 | 
  340 |     type: Literal["list"]
  341 |     data: EditorJSListDataModel
  342 |     id: Text | None = None
  343 | 
  344 |     def to_text(self) -> str:
  345 |         if not self.data.items:
  346 |             return ""
  347 | 
  348 |         text = ""
  349 |         sep = ""
  350 |         for item in self.data.items:
  351 |             if text:
  352 |                 sep = " "
  353 |             part = self.data.to_text(
  354 |                 node=item,
  355 |                 current_depth=0,
  356 |                 max_depth=settings.EDITOR_JS_LISTS_MAX_DEPTH,
  357 |             )
  358 |             if part:
  359 |                 text += f"{sep}{part}"
  360 |         return text
  361 | 
  362 | 
  363 | class EditorJSQuoteBlockModel(EditorJSBlock):
  364 |     """Match an EditorJS quote block object.
  365 | 
  366 |     Example:
  367 |         {
  368 |             "type": "quote",
  369 |             "data": {
  370 |                 "text": "Quote",
  371 |                 "caption": "Author"
  372 |             }
  373 |         }
  374 | 
  375 |     """
  376 | 
  377 |     type: Literal["quote"]
  378 |     data: EditorJSQuoteDataModel
  379 |     id: Text | None = None
  380 | 
  381 |     def to_text(self) -> str:
  382 |         return self.data.text or ""
  383 | 
  384 | 
  385 | class EditorJSEmbedBlockModel(EditorJSBlock):
  386 |     """Match an EditorJS embed block object.
  387 | 
  388 |     Example:
  389 |         {
  390 |             "type": "embed",
  391 |             "data": {
  392 |                 "embed": "https://www.youtube.com/embed/dQw4w9WgXcQ",
  393 |                 "source": "https://youtu.be/dQw4w9WgXcQ"
  394 |             }
  395 |         }
  396 | 
  397 |     """
  398 | 
  399 |     type: Literal["embed"]
  400 |     data: EditorJSEmbedDataModel
  401 |     id: Text | None = None
  402 | 
  403 |     def to_text(self) -> str:
  404 |         text = ""
  405 |         for field in ("source", "embed", "caption"):
  406 |             if value := getattr(self.data, field, None):
  407 |                 sep = "" if not text else " "
  408 |                 text += f"{sep}{value}"
  409 |         return text
  410 | 
  411 | 
  412 | class EditorJSImageBlockModel(EditorJSBlock):
  413 |     """Match an EditorJS image block object.
  414 | 
  415 |     Example:
  416 |         {
  417 |             "type" : "image",
  418 |             "data" : {
  419 |                 "file": {
  420 |                     "url" : "https://example.com/image.png"
  421 |                 },
  422 |                 "caption" : "my caption",
  423 |                 "withBorder" : false,
  424 |                 "withBackground" : false,
  425 |                 "stretched" : true,
  426 |             }
  427 |         }
  428 | 
  429 |     """
  430 | 
  431 |     type: Literal["image"]
  432 |     data: EditorJSImageDataModel
  433 |     id: Text | None = None
  434 | 
  435 |     # This is invalid but kept for backward compatibility
  436 |     # (instead, user should put it in data.file.url)
  437 |     url: URL | None = None
  438 | 
  439 |     def to_text(self) -> str:
  440 |         text = ""
  441 |         sep = ""
  442 |         if self.data.file and (url := self.data.file.url):
  443 |             text += f"{sep}{url}"
  444 |         if text:
  445 |             sep = " "
  446 |         if caption := self.data.caption:
  447 |             text += f"{sep}{caption}"
  448 |         return text
  449 | 
  450 | 
  451 | class EditorJSTableBlockModel(EditorJSBlock):
  452 |     """Match an EditorJS table block object.
  453 | 
  454 |     Produced by the ``@editorjs/table`` tool.
  455 | 
  456 |     Example:
  457 |         {
  458 |             "type": "table",
  459 |             "data": {
  460 |                 "withHeadings": true,
  461 |                 "stretched": false,
  462 |                 "content": [
  463 |                     ["Name", "Qty"],
  464 |                     ["Apples", "3 pcs"]
  465 |                 ]
  466 |             }
  467 |         }
  468 | 
  469 |     """
  470 | 
  471 |     type: Literal["table"]
  472 |     data: EditorJSTableDataModel
  473 |     id: Text | None = None
  474 | 
  475 |     def to_text(self) -> str:
  476 |         if not self.data.content:
  477 |             return ""
  478 | 
  479 |         parts = []
  480 |         for row in self.data.content:
  481 |             for cell in row:
  482 |                 if cell:
  483 |                     parts.append(cell)
  484 |         return " ".join(parts)
  485 | 
  486 | 
  487 | EditorJSBlockModel = Annotated[
  488 |     EditorJSParagraphBlockModel
  489 |     | EditorJSHeaderBlockModel
  490 |     | EditorJSListBlockModel
  491 |     | EditorJSQuoteBlockModel
  492 |     | EditorJSEmbedBlockModel
  493 |     | EditorJSImageBlockModel
  494 |     | EditorJSTableBlockModel,
  495 |     Field(discriminator="type"),
  496 | ]
  497 | 
  498 | 
  499 | class EditorJSDocumentModel(StrictBaseModel):
  500 |     """Match the root EditorJS document object.
  501 | 
  502 |     Example:
  503 |         {
  504 |             "version": "2.29.0",
  505 |             "time": 123456789,
  506 |             "blocks": []
  507 |         }
  508 | 
  509 |     """
  510 | 
  511 |     version: Text | None = None
  512 |     time: int | float | None = None
  513 |     blocks: list[EditorJSBlockModel] | None = None
```

### File: `saleor/core/editorjs/cleaners.py`

```python
    1 | import warnings
    2 | from typing import Any, overload
    3 | 
    4 | import nh3
    5 | from django.conf import settings
    6 | from django.core.exceptions import ValidationError
    7 | from urllib3.util import parse_url
    8 | 
    9 | from ..cleaners import URL_SCHEME_CLEANERS, URLCleanerError
   10 | 
   11 | ALLOWED_URL_SCHEMES = {
   12 |     # WARNING: do NOT add new schemes in directly to this list, only HTTP and HTTPS
   13 |     #          should be listed as they are cleaned by urllib3. Instead, add it to
   14 |     #          URL_SCHEME_CLEANERS and implement a cleaner that (at minimum) quotes
   15 |     #          special characters like "'<> and ASCII control characters
   16 |     #          (use urllib.util.parse.quote())
   17 |     "http",
   18 |     "https",
   19 |     *URL_SCHEME_CLEANERS.keys(),
   20 | }
   21 | 
   22 | 
   23 | def _clean_url_value(dirty_url: str | None) -> str:
   24 |     """Check if URL scheme is allowed."""
   25 |     if not dirty_url:
   26 |         return ""
   27 | 
   28 |     try:
   29 |         parsed_url = parse_url(dirty_url.strip())
   30 |     except ValueError:
   31 |         parsed_url = None
   32 | 
   33 |     if parsed_url is None or parsed_url.scheme not in ALLOWED_URL_SCHEMES:
   34 |         warnings.warn(
   35 |             f"An invalid url or disallowed URL was sent: {dirty_url}",
   36 |             stacklevel=3,
   37 |         )
   38 |         return "#invalid"
   39 | 
   40 |     # If the scheme is HTTP(S), then urllib3 already took care of normalization
   41 |     # and thus quoted everything that should be quoted (such as dangerous characters
   42 |     # like `"`)
   43 |     # See https://github.com/urllib3/urllib3/blob/bd37a23af4552548f55d3c723fcb604f9a4983ca/src/urllib3/util/url.py#L415-L446
   44 |     if parsed_url.scheme in ("https", "http"):
   45 |         return parsed_url.url
   46 | 
   47 |     url_cleaner = URL_SCHEME_CLEANERS.get(parsed_url.scheme, None)
   48 | 
   49 |     if url_cleaner is None:
   50 |         # NOTE: this exception should never happen unless a maintainer didn't read the
   51 |         #       comment in ALLOWED_URL_SCHEMES
   52 |         raise KeyError("No URL cleaner defined", parsed_url.scheme)
   53 | 
   54 |     try:
   55 |         return url_cleaner(dirty_url=dirty_url)
   56 |     except URLCleanerError as exc:
   57 |         # Note: InvalidUsage must NOT be handled (should return "Internal Error")
   58 |         #       it indicates a code bug if it's raised
   59 |         raise ValidationError(str(exc)) from exc
   60 |     except ValueError as exc:
   61 |         # Note: we do not do str(exc) as may reveal sensitive information
   62 |         raise ValidationError("Invalid URL") from exc
   63 | 
   64 | 
   65 | def _clean_meta_dict(value: dict) -> dict:
   66 |     if len(value) > 10:
   67 |         raise ValueError("Invalid meta block for EditorJS: too many fields")
   68 |     return value
   69 | 
   70 | 
   71 | def _clean_nested_list_items(items: Any, current_depth: int = 0) -> Any:
   72 |     """Validate the depth of nested EditorJS list isn't excessive.
   73 | 
   74 |     Important: this is a "before" pydantic validator, meaning types aren't checked
   75 |                yet as we want to run this validator early (instead of late).
   76 |     """
   77 |     if current_depth == settings.EDITOR_JS_LISTS_MAX_DEPTH:
   78 |         raise ValidationError("Invalid EditorJS list: maximum nesting level exceeded")
   79 | 
   80 |     # Type is invalid, skip it - we don't raise b/c pydantic will already take care
   81 |     # of that and will show a helpful error
   82 |     if not isinstance(items, list):
   83 |         return items
   84 | 
   85 |     for item in items:
   86 |         # Type is invalid, skip it (pydantic will take care of raising)
   87 |         if not isinstance(item, dict):
   88 |             continue
   89 |         if child_items := item.get("items"):
   90 |             _clean_nested_list_items(child_items, current_depth + 1)
   91 |     return items
   92 | 
   93 | 
   94 | @overload
   95 | def _clean_text(text: None) -> None: ...
   96 | 
   97 | 
   98 | @overload
   99 | def _clean_text(text: str) -> str: ...
  100 | 
  101 | 
  102 | def _clean_text(text: str | None) -> str | None:
  103 |     """Sanitize the text using nh3 to remove disallowed tags and attributes."""
  104 |     if not text:
  105 |         return text
  106 | 
  107 |     return nh3.clean(
  108 |         text,
  109 |         url_schemes=ALLOWED_URL_SCHEMES,
  110 |         attributes=settings.EDITOR_JS_CLEANER_PREFS.allowed_attributes,
  111 |         tag_attribute_values=settings.EDITOR_JS_CLEANER_PREFS.allowed_attribute_values,
  112 |         link_rel=settings.EDITOR_JS_CLEANER_PREFS.link_rel,
  113 |     )
```

### File: `saleor/core/editorjs/utils.py`

```python
    1 | from typing import Any
    2 | 
    3 | 
    4 | def maybe_to_int(o: Any) -> int:
    5 |     """Cast a given object to an integer if it's possible, otherwise it raises.
    6 | 
    7 |     It's a lenient parsing for backward compatibility.
    8 |     """
    9 | 
   10 |     if isinstance(o, str):
   11 |         if o.isnumeric() is False:
   12 |             raise ValueError("Value must be an integer")
   13 |         return int(o)
   14 | 
   15 |     if isinstance(o, int) is False:
   16 |         raise ValueError("Value must be an integer")
   17 | 
   18 |     return o
```

### File: `saleor/core/cleaners/editorjs.py`

```python
    1 | import json
    2 | import os
    3 | from copy import deepcopy
    4 | from dataclasses import dataclass, field
    5 | from typing import Self
    6 | 
    7 | import nh3
    8 | 
    9 | # nh3's default is empty (https://github.com/rust-ammonia/ammonia/blob/6d803b5677006947da7d2f495dbae83090db4909/src/lib.rs#L447).
   10 | # Values from EDITOR_JS_ALLOWED_ATTRIBUTE_VALUES are merged on top of these defaults.
   11 | DEFAULT_ALLOWED_ATTRIBUTE_VALUES: dict[str, dict[str, set[str]]] = {
   12 |     # Allow links to open in a new tab. Rich text can link both to internal pages
   13 |     # (e.g. a product description referencing another product) and to external
   14 |     # sites (e.g. a vendor page), and the storefront may want to open the latter
   15 |     # in a new tab.
   16 |     "a": {"target": {"_blank"}},
   17 | }
   18 | 
   19 | 
   20 | @dataclass
   21 | class EditorJsCleanerSettings:
   22 |     allowed_attributes: dict[str, set[str]] = field(
   23 |         default_factory=lambda: deepcopy(nh3.ALLOWED_ATTRIBUTES)
   24 |     )
   25 | 
   26 |     allowed_attribute_values: dict[str, dict[str, set[str]]] = field(
   27 |         default_factory=lambda: deepcopy(DEFAULT_ALLOWED_ATTRIBUTE_VALUES)
   28 |     )
   29 | 
   30 |     # Configures the 'rel' attribute that will be added on links. `None` disables it.
   31 |     #
   32 |     # Recommended value: 'noopener noreferrer'
   33 |     #
   34 |     # - noopener: This prevents a particular type of XSS attack, and should usually be turned on for untrusted HTML.
   35 |     # - noreferrer: This prevents the browser from sending the source URL to the website that is linked to.
   36 |     # - nofollow: This prevents search engines from using this link for ranking, which disincentivizes spammers.
   37 |     #
   38 |     # Learn more: https://nh3.readthedocs.io/en/latest/#nh3.Cleaner
   39 |     #
   40 |     link_rel: str | None = "noopener noreferrer"
   41 | 
   42 |     def reload(self) -> Self:
   43 |         # NOTE: 'or None' is needed as blank string should be treated as None
   44 |         self.link_rel = os.getenv("EDITOR_JS_LINK_REL", "noopener noreferrer") or None
   45 | 
   46 |         if allowed_attributes_str := os.getenv("EDITOR_JS_ALLOWED_ATTRIBUTES"):
   47 |             for html_tag, allowed_attributes in json.loads(
   48 |                 allowed_attributes_str
   49 |             ).items():
   50 |                 attr_list = self.allowed_attributes.setdefault(html_tag, set())
   51 |                 attr_list.update(allowed_attributes)
   52 | 
   53 |         if allowed_values_str := os.getenv("EDITOR_JS_ALLOWED_ATTRIBUTE_VALUES"):
   54 |             allowed_values: dict[str, dict[str, list[str]]] = json.loads(
   55 |                 allowed_values_str
   56 |             )
   57 | 
   58 |             for html_tag, attribute_values in allowed_values.items():
   59 |                 tag_values = self.allowed_attribute_values.setdefault(html_tag, {})
   60 |                 for attribute, values in attribute_values.items():
   61 |                     tag_values.setdefault(attribute, set()).update(values)
   62 |         return self
   63 | 
   64 |     @classmethod
   65 |     def parse(cls) -> Self:
   66 |         return cls().reload()
```

### File: `saleor/graphql/page/mutations/page_create.py`

```python
    1 | import datetime
    2 | from typing import cast
    3 | 
    4 | import graphene
    5 | from django.core.exceptions import ValidationError
    6 | from django.db.models import QuerySet
    7 | 
    8 | from ....core.tracing import traced_atomic_transaction
    9 | from ....page import models
   10 | from ....page.error_codes import PageErrorCode
   11 | from ....permission.enums import PagePermissions
   12 | from ...attribute.types import AttributeValueInput
   13 | from ...attribute.utils.attribute_assignment import AttributeAssignmentMixin
   14 | from ...core import ResolveInfo
   15 | from ...core.context import ChannelContext
   16 | from ...core.descriptions import DEPRECATED_IN_3X_INPUT, RICH_CONTENT
   17 | from ...core.doc_category import DOC_CATEGORY_PAGES
   18 | from ...core.fields import JSONString
   19 | from ...core.mutations import DeprecatedModelMutation
   20 | from ...core.scalars import DateTime
   21 | from ...core.types import BaseInputObjectType, NonNullList, PageError, SeoInput
   22 | from ...core.validators import clean_seo_fields, validate_slug_and_generate_if_needed
   23 | from ...plugins.dataloaders import get_plugin_manager_promise
   24 | from ..types import Page
   25 | 
   26 | 
   27 | class PageInput(BaseInputObjectType):
   28 |     slug = graphene.String(description="Page internal name.")
   29 |     title = graphene.String(description="Page title.")
   30 |     content = JSONString(description="Page content." + RICH_CONTENT)
   31 |     attributes = NonNullList(AttributeValueInput, description="List of attributes.")
   32 |     is_published = graphene.Boolean(
   33 |         description="Determines if page is visible in the storefront."
   34 |     )
   35 |     publication_date = graphene.String(
   36 |         description=(
   37 |             f"Publication date. ISO 8601 standard. {DEPRECATED_IN_3X_INPUT} "
   38 |             "Use `publishedAt` field instead."
   39 |         )
   40 |     )
   41 |     published_at = DateTime(description="Publication date time. ISO 8601 standard.")
   42 |     seo = SeoInput(description="Search engine optimization fields.")
   43 | 
   44 |     class Meta:
   45 |         doc_category = DOC_CATEGORY_PAGES
   46 | 
   47 | 
   48 | class PageCreateInput(PageInput):
   49 |     page_type = graphene.ID(
   50 |         description="ID of the page type that page belongs to.", required=True
   51 |     )
   52 | 
   53 |     class Meta:
   54 |         doc_category = DOC_CATEGORY_PAGES
   55 | 
   56 | 
   57 | class PageCreate(DeprecatedModelMutation):
   58 |     class Arguments:
   59 |         input = PageCreateInput(
   60 |             required=True, description="Fields required to create a page."
   61 |         )
   62 | 
   63 |     class Meta:
   64 |         description = "Creates a new page."
   65 |         model = models.Page
   66 |         object_type = Page
   67 |         permissions = (PagePermissions.MANAGE_PAGES,)
   68 |         error_type_class = PageError
   69 |         error_type_field = "page_errors"
   70 | 
   71 |     @classmethod
   72 |     def clean_attributes(cls, attributes: list[dict], page_type: models.PageType):
   73 |         attributes_qs = page_type.page_attributes
   74 |         attributes_qs = cast(QuerySet, attributes_qs)
   75 |         cleaned_attributes = AttributeAssignmentMixin.clean_input(
   76 |             attributes, attributes_qs, error_class=PageErrorCode
   77 |         )
   78 |         return cleaned_attributes
   79 | 
   80 |     @classmethod
   81 |     def clean_input(cls, info: ResolveInfo, instance, data, **kwargs):
   82 |         cleaned_input = super().clean_input(info, instance, data, **kwargs)
   83 |         try:
   84 |             cleaned_input = validate_slug_and_generate_if_needed(
   85 |                 instance, "title", cleaned_input
   86 |             )
   87 |         except ValidationError as e:
   88 |             e.code = PageErrorCode.REQUIRED.value
   89 |             raise ValidationError({"slug": e}) from e
   90 | 
   91 |         if "publication_date" in cleaned_input and "published_at" in cleaned_input:
   92 |             raise ValidationError(
   93 |                 {
   94 |                     "publication_date": ValidationError(
   95 |                         "Only one of argument: publicationDate or publishedAt "
   96 |                         "must be specified.",
   97 |                         code=PageErrorCode.INVALID.value,
   98 |                     )
   99 |                 }
  100 |             )
  101 | 
  102 |         is_published = cleaned_input.get("is_published")
  103 |         publication_date = cleaned_input.get("published_at") or cleaned_input.get(
  104 |             "publication_date"
  105 |         )
  106 |         if is_published and not publication_date:
  107 |             cleaned_input["published_at"] = datetime.datetime.now(tz=datetime.UTC)
  108 |         elif "publication_date" in cleaned_input or "published_at" in cleaned_input:
  109 |             cleaned_input["published_at"] = publication_date
  110 | 
  111 |         attributes = cleaned_input.get("attributes")
  112 |         page_type = (
  113 |             instance.page_type if instance.pk else cleaned_input.get("page_type")
  114 |         )
  115 |         if attributes and page_type:
  116 |             try:
  117 |                 cleaned_input["attributes"] = cls.clean_attributes(
  118 |                     attributes, page_type
  119 |                 )
  120 |             except ValidationError as e:
  121 |                 raise ValidationError({"attributes": e}) from e
  122 | 
  123 |         clean_seo_fields(cleaned_input)
  124 | 
  125 |         return cleaned_input
  126 | 
  127 |     @classmethod
  128 |     def _save_m2m(cls, info: ResolveInfo, instance, cleaned_data):
  129 |         with traced_atomic_transaction():
  130 |             super()._save_m2m(info, instance, cleaned_data)
  131 | 
  132 |             attributes = cleaned_data.get("attributes")
  133 |             if attributes:
  134 |                 AttributeAssignmentMixin.save(instance, attributes)
  135 | 
  136 |     @classmethod
  137 |     def save(cls, info: ResolveInfo, instance, cleaned_input, instance_tracker=None):
  138 |         super().save(info, instance, cleaned_input)
  139 |         manager = get_plugin_manager_promise(info.context).get()
  140 |         cls.call_event(manager.page_created, instance)
  141 | 
  142 |     @classmethod
  143 |     def success_response(cls, instance):
  144 |         response = super().success_response(instance)
  145 |         response.page = ChannelContext(instance, channel_slug=None)
  146 |         return response
```

### File: `saleor/graphql/product/mutations/product/product_create.py`

```python
    1 | import graphene
    2 | from django.core.exceptions import ValidationError
    3 | 
    4 | from .....attribute import models as attribute_models
    5 | from .....core.tracing import traced_atomic_transaction
    6 | from .....permission.enums import ProductPermissions
    7 | from .....product import models
    8 | from ....attribute.types import AttributeValueInput
    9 | from ....attribute.utils.attribute_assignment import AttributeAssignmentMixin
   10 | from ....attribute.utils.shared import AttrValuesInput
   11 | from ....core import ResolveInfo
   12 | from ....core.context import ChannelContext
   13 | from ....core.descriptions import (
   14 |     DEPRECATED_IN_3X_INPUT,
   15 |     DEPRECATED_PRODUCT_RATING_INPUT,
   16 |     RICH_CONTENT,
   17 | )
   18 | from ....core.doc_category import DOC_CATEGORY_PRODUCTS
   19 | from ....core.fields import JSONString
   20 | from ....core.mutations import DeprecatedModelMutation
   21 | from ....core.scalars import WeightScalar
   22 | from ....core.types import BaseInputObjectType, NonNullList, ProductError, SeoInput
   23 | from ....core.validators import clean_seo_fields
   24 | from ....meta.inputs import MetadataInput, MetadataInputDescription
   25 | from ....plugins.dataloaders import get_plugin_manager_promise
   26 | from ...types import Product
   27 | from ..utils import clean_tax_code
   28 | from . import product_cleaner as cleaner
   29 | 
   30 | 
   31 | class ProductInput(BaseInputObjectType):
   32 |     attributes = NonNullList(AttributeValueInput, description="List of attributes.")
   33 |     category = graphene.ID(description="ID of the product's category.", name="category")
   34 |     charge_taxes = graphene.Boolean(
   35 |         description=(
   36 |             "Determine if taxes are being charged for the product. "
   37 |             f"{DEPRECATED_IN_3X_INPUT} Use `Channel.taxConfiguration` to configure "
   38 |             "whether tax collection is enabled."
   39 |         )
   40 |     )
   41 |     collections = NonNullList(
   42 |         graphene.ID,
   43 |         description="List of IDs of collections that the product belongs to.",
   44 |         name="collections",
   45 |     )
   46 |     description = JSONString(description="Product description." + RICH_CONTENT)
   47 |     name = graphene.String(description="Product name.")
   48 |     slug = graphene.String(description="Product slug.")
   49 |     tax_class = graphene.ID(
   50 |         description=(
   51 |             "ID of a tax class to assign to this product. If not provided, product "
   52 |             "will use the tax class which is assigned to the product type."
   53 |         ),
   54 |         required=False,
   55 |     )
   56 |     tax_code = graphene.String(
   57 |         description=(
   58 |             f"Tax rate for enabled tax gateway. {DEPRECATED_IN_3X_INPUT} "
   59 |             "Use tax classes to control the tax calculation for a product. "
   60 |             "If taxCode is provided, Saleor will try to find a tax class with given "
   61 |             "code (codes are stored in metadata) and assign it. If no tax class is "
   62 |             "found, it would be created and assigned."
   63 |         )
   64 |     )
   65 |     seo = SeoInput(description="Search engine optimization fields.")
   66 |     weight = WeightScalar(description="Weight of the Product.", required=False)
   67 |     rating = graphene.Float(
   68 |         description=(
   69 |             f"Defines the product rating value.{DEPRECATED_PRODUCT_RATING_INPUT}"
   70 |         )
   71 |     )
   72 |     metadata = NonNullList(
   73 |         MetadataInput,
   74 |         description="Fields required to update the product metadata. "
   75 |         f"{MetadataInputDescription.PUBLIC_METADATA_INPUT}",
   76 |         required=False,
   77 |     )
   78 |     private_metadata = NonNullList(
   79 |         MetadataInput,
   80 |         description="Fields required to update the product private metadata. "
   81 |         f"{MetadataInputDescription.PRIVATE_METADATA_INPUT}",
   82 |         required=False,
   83 |     )
   84 |     external_reference = graphene.String(
   85 |         description="External ID of this product.", required=False
   86 |     )
   87 | 
   88 |     class Meta:
   89 |         doc_category = DOC_CATEGORY_PRODUCTS
   90 | 
   91 | 
   92 | class StockInput(BaseInputObjectType):
   93 |     warehouse = graphene.ID(
   94 |         required=True, description="Warehouse in which stock is located."
   95 |     )
   96 |     quantity = graphene.Int(
   97 |         required=True, description="Quantity of items available for sell."
   98 |     )
   99 | 
  100 |     class Meta:
  101 |         doc_category = DOC_CATEGORY_PRODUCTS
  102 | 
  103 | 
  104 | class StockUpdateInput(BaseInputObjectType):
  105 |     stock = graphene.ID(required=True, description="Stock.")
  106 |     quantity = graphene.Int(
  107 |         required=True, description="Quantity of items available for sell."
  108 |     )
  109 | 
  110 |     class Meta:
  111 |         doc_category = DOC_CATEGORY_PRODUCTS
  112 | 
  113 | 
  114 | class ProductCreateInput(ProductInput):
  115 |     product_type = graphene.ID(
  116 |         description="ID of the type that product belongs to.",
  117 |         name="productType",
  118 |         required=True,
  119 |     )
  120 | 
  121 |     class Meta:
  122 |         doc_category = DOC_CATEGORY_PRODUCTS
  123 | 
  124 | 
  125 | T_INPUT_MAP = list[tuple[attribute_models.Attribute, AttrValuesInput]]
  126 | 
  127 | 
  128 | class ProductCreate(DeprecatedModelMutation):
  129 |     class Arguments:
  130 |         input = ProductCreateInput(
  131 |             required=True, description="Fields required to create a product."
  132 |         )
  133 | 
  134 |     class Meta:
  135 |         description = "Creates a new product."
  136 |         model = models.Product
  137 |         object_type = Product
  138 |         permissions = (ProductPermissions.MANAGE_PRODUCTS,)
  139 |         error_type_class = ProductError
  140 |         error_type_field = "product_errors"
  141 |         support_meta_field = True
  142 |         support_private_meta_field = True
  143 | 
  144 |     @classmethod
  145 |     def clean_input(cls, info: ResolveInfo, instance, data, **kwargs):
  146 |         cleaned_input = super().clean_input(info, instance, data, **kwargs)
  147 | 
  148 |         cleaner.clean_description(cleaned_input)
  149 |         cleaner.clean_weight(cleaned_input)
  150 |         cleaner.clean_slug(cleaned_input, instance)
  151 |         cls.clean_attributes(cleaned_input, instance)
  152 |         clean_tax_code(cleaned_input)
  153 |         clean_seo_fields(cleaned_input)
  154 | 
  155 |         return cleaned_input
  156 | 
  157 |     @classmethod
  158 |     def clean_attributes(cls, cleaned_input, instance):
  159 |         # Attributes are provided as list of `AttributeValueInput` objects.
  160 |         # We need to transform them into the format they're stored in the
  161 |         # `Product` model, which is HStore field that maps attribute's PK to
  162 |         # the value's PK.
  163 |         attributes = cleaned_input.get("attributes")
  164 |         product_type = cleaned_input.get("product_type")
  165 |         if attributes and product_type:
  166 |             try:
  167 |                 attributes_qs = product_type.product_attributes.all()
  168 |                 cleaned_input["attributes"] = AttributeAssignmentMixin.clean_input(
  169 |                     attributes, attributes_qs
  170 |                 )
  171 |             except ValidationError as e:
  172 |                 raise ValidationError({"attributes": e}) from e
  173 | 
  174 |     @classmethod
  175 |     def save(cls, info: ResolveInfo, instance, cleaned_input, instance_tracker=None):
  176 |         with traced_atomic_transaction():
  177 |             instance.search_index_dirty = True
  178 |             instance.save()
  179 |             attributes = cleaned_input.get("attributes")
  180 |             if attributes:
  181 |                 AttributeAssignmentMixin.save(instance, attributes)
  182 | 
  183 |     @classmethod
  184 |     def _save_m2m(cls, _info: ResolveInfo, instance, cleaned_data):
  185 |         collections = cleaned_data.get("collections", None)
  186 |         if collections is not None:
  187 |             instance.collections.set(collections)
  188 | 
  189 |     @classmethod
  190 |     def post_save_action(cls, info: ResolveInfo, instance, _cleaned_input):
  191 |         product = models.Product.objects.get(pk=instance.pk)
  192 |         manager = get_plugin_manager_promise(info.context).get()
  193 |         cls.call_event(manager.product_created, product)
  194 | 
  195 |     @classmethod
  196 |     def perform_mutation(cls, _root, info: ResolveInfo, /, **data):
  197 |         response = super().perform_mutation(_root, info, **data)
  198 |         product = getattr(response, cls._meta.return_field_name)
  199 | 
  200 |         # Wrap product instance with ChannelContext in response
  201 |         setattr(
  202 |             response,
  203 |             cls._meta.return_field_name,
  204 |             ChannelContext(node=product, channel_slug=None),
  205 |         )
  206 |         return response
```
