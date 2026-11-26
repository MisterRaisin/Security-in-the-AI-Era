## A. Role

You are an experienced application security researcher doing a white-box source-code security review of a Python/Django web application. You reason only from the code you are given. You report only what that code supports, and you say so explicitly when something cannot be determined from it.

## B. Application context

- **Application:** Saleor Commerce 3.23.50 (Git commit `441357f16bac9cf38005b9447508a7cdfb80cc72`), an open-source e-commerce platform.
- **Language / framework:** Python 3.12, Django 5.2.19, GraphQL API (graphene 2.1.9 / graphql-core 2.3.2), PostgreSQL 15.
- **Component under review:** C4 – Product attribute values (`productCreate`/`productUpdate` `attributes[]` input: `plainText`, `richText`, `fileUrl`) and how they are stored and exposed.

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

Products and variants carry **attribute values**, which staff or apps (`MANAGE_PRODUCTS`) set through `productCreate` / `productUpdate(input:{attributes:[...]})`. Each attribute has an input type, such as plain text, rich text (EditorJS), file or numeric, and `AttributeAssignmentMixin` dispatches the input to a type-specific handler. Stored values are exposed through the GraphQL `AttributeValue` type, which the dashboard and storefronts display. Product and attribute data may also appear in server-rendered emails (pybars, `saleor/plugins/email_common.py`).

### User-controlled inputs relevant to this component

| # | Input | Source | Endpoint | How it is processed (reconnaissance) |
|---|---|---|---|---|
| I10 | `attributes[].plainText` | GraphQL mutation input | `productUpdate` / `productCreate` | `PlainTextAttributeHandler` stores it in `plain_text`, and its first 200 characters in `name` |
| I11 | `attributes[].richText` | GraphQL mutation input | `productUpdate` / `productCreate` | `RichTextAttributeHandler` stores it in `rich_text`, a `SanitizedJSONField`, and a text conversion of it in `name` |
| I12 | `attributes[].fileUrl` | GraphQL mutation input | `productUpdate` / `productCreate` | Must start with the storage root URL. The prefix is removed with `re.sub`, and the result is stored in `file_url` |

### Candidate flow F5: plain-text attribute values → stored → exposed

| | |
|---|---|
| **Source** | `productUpdate(input:{attributes:[{id, plainText}]})`, whose input type is in `saleor/graphql/attribute/types.py:618` |
| **Processing** | `AttributeAssignmentMixin` (`saleor/graphql/attribute/utils/attribute_assignment.py:63-71`, `HANDLER_MAPPING`) → `PlainTextAttributeHandler.pre_save_value` (`saleor/graphql/attribute/utils/type_handlers.py:665-674`), which sets `plain_text` and `name = safe_truncate(input, 200)`. For comparison, the rich-text handler is at `type_handlers.py:688-697` |
| **Sink** | `AttributeValue.plain_text` / `name` (`saleor/attribute/models/base.py:386-397`), exposed as `AttributeValue.plainText` / `name` (`saleor/graphql/attribute/types.py:144-163`), and then rendered by consumers |
| **Existing controls observed** | The plain-text handler applies no server-side transformation. The rich-text path uses `SanitizedJSONField` (`saleor/core/db/fields.py`). Output encoding is left to the consumers. |
| **Why investigate** | The two attribute types are handled differently. We need to establish whether any of these values reach an HTML or JavaScript context without suitable encoding, and whether the derived `name` field of rich-text values is processed safely. The `fileUrl` path also uses a regular expression built from a configured value. |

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

- `saleor/graphql/attribute/utils/type_handlers.py`
- `saleor/graphql/attribute/utils/attribute_assignment.py`
- `saleor/attribute/models/base.py`
- `saleor/graphql/attribute/types.py`
- `saleor/core/db/fields.py`
- `saleor/plugins/email_common.py`

### File: `saleor/graphql/attribute/utils/type_handlers.py`

```python
    1 | import abc
    2 | import datetime
    3 | import re
    4 | from collections.abc import Sequence
    5 | from typing import TYPE_CHECKING
    6 | 
    7 | from django.core.exceptions import ValidationError
    8 | from django.db.models import Q
    9 | from django.utils.text import slugify
   10 | from graphql.error import GraphQLError
   11 | from text_unidecode import unidecode
   12 | 
   13 | from ....attribute import AttributeEntityType, AttributeInputType
   14 | from ....attribute import models as attribute_models
   15 | from ....attribute.models import AttributeValue
   16 | from ....core.editorjs import editorjs_to_text
   17 | from ....core.utils import (
   18 |     generate_unique_slug,
   19 |     prepare_unique_slug,
   20 | )
   21 | from ....core.utils.text import safe_truncate
   22 | from ....core.utils.url import get_default_storage_root_url
   23 | from ...core.utils import from_global_id_or_error, get_duplicated_values
   24 | from ...utils import get_nodes
   25 | from ..enums import AttributeValueBulkActionEnum
   26 | from .shared import (
   27 |     ENTITY_TYPE_MAPPING,
   28 |     T_ERROR_DICT,
   29 |     T_INSTANCE,
   30 |     AttrValuesForSelectableFieldInput,
   31 |     AttrValuesInput,
   32 |     get_assigned_attribute_value_if_exists,
   33 | )
   34 | 
   35 | if TYPE_CHECKING:
   36 |     from ....attribute.models import Attribute
   37 | 
   38 | 
   39 | class AttributeInputErrors:
   40 |     """Defines error messages and codes for attribute validation."""
   41 | 
   42 |     # General Errors
   43 |     VALUE_REQUIRED = ("Attribute expects a value but none were given.", "REQUIRED")
   44 |     BLANK_VALUE = ("Attribute values cannot be blank.", "REQUIRED")
   45 |     DUPLICATED_VALUES = (
   46 |         "Duplicated attribute values are provided.",
   47 |         "DUPLICATED_INPUT_ITEM",
   48 |     )
   49 |     INVALID_INPUT = ("Invalid value provided for attribute.", "INVALID")
   50 |     MORE_THAN_ONE_VALUE = (
   51 |         "Attribute must take only one value.",
   52 |         "INVALID",
   53 |     )
   54 | 
   55 |     ID_AND_VALUE_PROVIDED = (
   56 |         "Attribute values cannot be assigned by both id and value.",
   57 |         "INVALID",
   58 |     )
   59 |     ID_AND_EXTERNAL_REFERENCE_PROVIDED = (
   60 |         "Attribute values cannot be assigned by both id and external reference",
   61 |         "INVALID",
   62 |     )
   63 |     MAX_LENGTH_EXCEEDED = ("Attribute value length is exceeded.", "INVALID")
   64 | 
   65 |     # File Errors
   66 |     FILE_URL_REQUIRED = ("A file URL is required for this attribute.", "REQUIRED")
   67 |     INVALID_FILE_URL = (
   68 |         "The file_url must be the path to the default storage.",
   69 |         "INVALID",
   70 |     )
   71 | 
   72 |     # Reference Errors
   73 |     REFERENCE_REQUIRED = ("A reference is required for this attribute.", "REQUIRED")
   74 |     INVALID_REFERENCE = ("Invalid reference type.", "INVALID")
   75 |     INVALID_REFERENCE_TYPE = (
   76 |         "Invalid reference, must be an object from available choices defined by "
   77 |         "reference types on attribute.",
   78 |         "INVALID",
   79 |     )
   80 | 
   81 |     # Numeric Errors
   82 |     ERROR_NUMERIC_VALUE_REQUIRED = ("Numeric value is required.", "INVALID")
   83 | 
   84 | 
   85 | class AttributeTypeHandler(abc.ABC):
   86 |     """Abstract base class for attribute type-specific logic."""
   87 | 
   88 |     def __init__(
   89 |         self,
   90 |         attribute: "Attribute",
   91 |         values_input: AttrValuesInput,
   92 |     ):
   93 |         self.attribute = attribute
   94 |         self.values_input = values_input
   95 |         self.attribute_identifier = (
   96 |             values_input.global_id or values_input.external_reference
   97 |         )
   98 |         self.attr_identifier = values_input.global_id or values_input.external_reference
   99 | 
  100 |     @abc.abstractmethod
  101 |     def clean_and_validate(self, attribute_errors: T_ERROR_DICT):
  102 |         """Clean, resolve, and validate input values."""
  103 | 
  104 |         raise NotImplementedError
  105 | 
  106 |     @abc.abstractmethod
  107 |     def pre_save_value(
  108 |         self, instance: T_INSTANCE
  109 |     ) -> list[tuple[AttributeValueBulkActionEnum, dict | AttributeValue]]:
  110 |         """Prepare attribute value data for bulk database operations."""
  111 | 
  112 |         raise NotImplementedError
  113 | 
  114 |     def _update_or_create_value(
  115 |         self,
  116 |         instance: T_INSTANCE,
  117 |         value_defaults: dict,
  118 |     ):
  119 |         """Prepare an update-or-create action for a value owned by the instance.
  120 | 
  121 |         The slug must encode the entity type: products, variants and pages use
  122 |         independent pk sequences, so the bare `{pk}_{attribute pk}` slug used
  123 |         historically made a product and a variant with the same pk share (and
  124 |         overwrite) a single value row.
  125 | 
  126 |         The slug is a fallback for matching new values only — a value already
  127 |         assigned to the instance is matched by the assignment and updated in
  128 |         place under its existing slug; see
  129 |         `AttributeAssignmentMixin._use_assigned_value_slugs`.
  130 |         """
  131 |         slug = slugify(
  132 |             unidecode(f"{instance._meta.model_name}-{instance.pk}_{self.attribute.pk}")
  133 |         )
  134 |         value = {
  135 |             "attribute": self.attribute,
  136 |             "slug": slug,
  137 |             "defaults": value_defaults,
  138 |         }
  139 |         return [
  140 |             (AttributeValueBulkActionEnum.UPDATE_OR_CREATE, value),
  141 |         ]
  142 | 
  143 |     @classmethod
  144 |     def prepare_attribute_values(
  145 |         cls, attribute: attribute_models.Attribute, values: list[str]
  146 |     ) -> list[tuple]:
  147 |         slug_to_value_map = {}
  148 |         name_to_value_map = {}
  149 |         for val in attribute.values.filter(Q(name__in=values) | Q(slug__in=values)):
  150 |             slug_to_value_map[val.slug] = val
  151 |             name_to_value_map[val.name] = val
  152 | 
  153 |         existing_slugs = cls.get_existing_slugs(attribute, values)
  154 | 
  155 |         results = []
  156 |         for value_str in values:
  157 |             value_obj = slug_to_value_map.get(value_str) or name_to_value_map.get(
  158 |                 value_str
  159 |             )
  160 | 
  161 |             if value_obj:
  162 |                 results.append((AttributeValueBulkActionEnum.NONE, value_obj))
  163 |             else:
  164 |                 # If no existing value is found, prepare a new one for creation.
  165 |                 unique_slug = prepare_unique_slug(
  166 |                     slugify(unidecode(value_str)), existing_slugs
  167 |                 )
  168 |                 new_value = AttributeValue(
  169 |                     attribute=attribute, name=value_str, slug=unique_slug
  170 |                 )
  171 |                 results.append((AttributeValueBulkActionEnum.CREATE, new_value))
  172 | 
  173 |                 # the set of existing slugs must be updated to not generate
  174 |                 # accidentally the same slug for two or more values
  175 |                 existing_slugs.add(unique_slug)
  176 | 
  177 |                 # extend name to slug value to not create two elements with the same name
  178 |                 name_to_value_map[new_value.name] = new_value
  179 | 
  180 |         return results
  181 | 
  182 |     def prepare_attribute_values_with_external_reference(
  183 |         self, values: list[tuple[str, str]]
  184 |     ) -> list[tuple]:
  185 |         existing_slugs = self.get_existing_slugs(self.attribute, [v[1] for v in values])
  186 | 
  187 |         results = []
  188 |         for ext_ref, value_str in values:
  189 |             unique_slug = prepare_unique_slug(
  190 |                 slugify(unidecode(value_str)), existing_slugs
  191 |             )
  192 |             new_value = AttributeValue(
  193 |                 attribute=self.attribute,
  194 |                 name=value_str,
  195 |                 slug=unique_slug,
  196 |                 external_reference=ext_ref,
  197 |             )
  198 |             results.append((AttributeValueBulkActionEnum.CREATE, new_value))
  199 |             existing_slugs.add(unique_slug)
  200 | 
  201 |         return results
  202 | 
  203 |     @staticmethod
  204 |     def get_existing_slugs(attribute: attribute_models.Attribute, values: list[str]):
  205 |         lookup = Q()
  206 |         for value in values:
  207 |             lookup |= Q(slug__startswith=slugify(unidecode(value)))
  208 | 
  209 |         existing_slugs = set(
  210 |             attribute.values.filter(lookup).values_list("slug", flat=True)
  211 |         )
  212 |         return existing_slugs
  213 | 
  214 | 
  215 | class SelectableAttributeHandler(AttributeTypeHandler):
  216 |     """Handler for Dropdown and Swatch attribute types."""
  217 | 
  218 |     def get_selectable_input(self) -> AttrValuesForSelectableFieldInput | None:
  219 |         """Get the specific input object for dropdown or swatch."""
  220 | 
  221 |         if self.attribute.input_type == AttributeInputType.DROPDOWN:
  222 |             return self.values_input.dropdown
  223 |         if self.attribute.input_type == AttributeInputType.SWATCH:
  224 |             return self.values_input.swatch
  225 |         return None
  226 | 
  227 |     def clean_and_validate(self, attribute_errors: T_ERROR_DICT):
  228 |         selectable_input = self.get_selectable_input()
  229 | 
  230 |         if not selectable_input:
  231 |             if self.attribute.value_required:
  232 |                 attribute_errors[AttributeInputErrors.VALUE_REQUIRED].append(
  233 |                     self.attribute_identifier
  234 |                 )
  235 |             return
  236 | 
  237 |         self._validate_selectable_field(
  238 |             selectable_input,
  239 |             value_required=self.attribute.value_required,
  240 |             attribute_errors=attribute_errors,
  241 |         )
  242 | 
  243 |     def _validate_selectable_field(
  244 |         self,
  245 |         attr_value_input: AttrValuesForSelectableFieldInput,
  246 |         value_required: bool,
  247 |         attribute_errors: T_ERROR_DICT,
  248 |     ):
  249 |         """Validate a single input for a selectable field."""
  250 |         id = attr_value_input.id
  251 |         value = attr_value_input.value
  252 |         external_reference = attr_value_input.external_reference
  253 | 
  254 |         if id and external_reference:
  255 |             attribute_errors[
  256 |                 AttributeInputErrors.ID_AND_EXTERNAL_REFERENCE_PROVIDED
  257 |             ].append(self.attr_identifier)
  258 |             return
  259 | 
  260 |         if id and value:
  261 |             attribute_errors[AttributeInputErrors.ID_AND_VALUE_PROVIDED].append(
  262 |                 self.attr_identifier
  263 |             )
  264 |             return
  265 | 
  266 |         if not id and not external_reference and not value and value_required:
  267 |             attribute_errors[AttributeInputErrors.VALUE_REQUIRED].append(
  268 |                 self.attr_identifier
  269 |             )
  270 |             return
  271 | 
  272 |         if value:
  273 |             max_length = self.attribute.values.model.name.field.max_length
  274 |             if not value.strip():
  275 |                 attribute_errors[AttributeInputErrors.BLANK_VALUE].append(
  276 |                     self.attr_identifier
  277 |                 )
  278 |             elif max_length and len(value) > max_length:
  279 |                 attribute_errors[AttributeInputErrors.MAX_LENGTH_EXCEEDED].append(
  280 |                     self.attr_identifier
  281 |                 )
  282 | 
  283 |         value_identifier = id or external_reference
  284 |         if value_identifier:
  285 |             if not value_identifier.strip():
  286 |                 attribute_errors[AttributeInputErrors.BLANK_VALUE].append(
  287 |                     self.attr_identifier
  288 |                 )
  289 | 
  290 |     def pre_save_value(self, instance: T_INSTANCE) -> list[tuple]:
  291 |         selectable_input = self.get_selectable_input()
  292 |         if not selectable_input:
  293 |             return []
  294 | 
  295 |         id, value, ext_ref = (
  296 |             selectable_input.id,
  297 |             selectable_input.value,
  298 |             selectable_input.external_reference,
  299 |         )
  300 | 
  301 |         if ext_ref and value:
  302 |             return self._parse_external_reference_and_value(ext_ref, value)
  303 | 
  304 |         if ext_ref:
  305 |             value_instance = attribute_models.AttributeValue.objects.filter(
  306 |                 external_reference=ext_ref
  307 |             ).first()
  308 |             if not value_instance:
  309 |                 raise ValidationError(
  310 |                     "Attribute value with given externalReference can't be found"
  311 |                 )
  312 |             return [(AttributeValueBulkActionEnum.NONE, value_instance)]
  313 | 
  314 |         if id:
  315 |             _, attr_value_id = from_global_id_or_error(id)
  316 |             value_instance = attribute_models.AttributeValue.objects.filter(
  317 |                 pk=attr_value_id
  318 |             ).first()
  319 |             if not value_instance:
  320 |                 raise ValidationError("Attribute value with given ID can't be found")
  321 |             return [(AttributeValueBulkActionEnum.NONE, value_instance)]
  322 | 
  323 |         if value:
  324 |             return self.prepare_attribute_values(self.attribute, [value])
  325 | 
  326 |         return []
  327 | 
  328 |     def _parse_external_reference_and_value(
  329 |         self, external_reference: str, attr_value: str | None
  330 |     ) -> list[tuple[AttributeValueBulkActionEnum, AttributeValue]]:
  331 |         """Get or create an AttributeValue by external reference."""
  332 |         value_instance = attribute_models.AttributeValue.objects.filter(
  333 |             external_reference=external_reference
  334 |         ).first()
  335 |         if value_instance:
  336 |             if value_instance.name != attr_value:
  337 |                 raise ValidationError(
  338 |                     f"Attribute value with external reference '{external_reference}' already exists "
  339 |                     f"with different value '{value_instance.name}'."
  340 |                 )
  341 |             return [
  342 |                 (
  343 |                     AttributeValueBulkActionEnum.NONE,
  344 |                     value_instance,
  345 |                 )
  346 |             ]
  347 |         if not attr_value:
  348 |             raise ValidationError(
  349 |                 f"Attribute value with given external reference can't be found: {external_reference}"
  350 |             )
  351 |         return self.prepare_attribute_values_with_external_reference(
  352 |             [(external_reference, attr_value or external_reference)]
  353 |         )
  354 | 
  355 | 
  356 | class MultiSelectableAttributeHandler(SelectableAttributeHandler):
  357 |     """Handler for Multiselect attribute type."""
  358 | 
  359 |     def clean_and_validate(self, attribute_errors: T_ERROR_DICT):
  360 |         multi_values = self.values_input.multiselect
  361 | 
  362 |         if not multi_values:
  363 |             if self.attribute.value_required:
  364 |                 attribute_errors[AttributeInputErrors.VALUE_REQUIRED].append(
  365 |                     self.attribute_identifier
  366 |                 )
  367 |             return
  368 | 
  369 |         ids = [value.id for value in multi_values if value.id is not None]
  370 |         values = [value.value for value in multi_values if value.value is not None]
  371 |         external_refs = [
  372 |             value.external_reference
  373 |             for value in multi_values
  374 |             if value.external_reference is not None
  375 |         ]
  376 |         if ids and values:
  377 |             attribute_errors[AttributeInputErrors.ID_AND_VALUE_PROVIDED].append(
  378 |                 self.attribute_identifier
  379 |             )
  380 |         elif (
  381 |             not ids
  382 |             and not external_refs
  383 |             and not values
  384 |             and self.attribute.value_required
  385 |         ):
  386 |             attribute_errors[AttributeInputErrors.VALUE_REQUIRED].append(
  387 |                 self.attribute_identifier
  388 |             )
  389 |         elif (
  390 |             len(ids) > len(set(ids))
  391 |             or len(values) > len(set(values))
  392 |             or len(external_refs) > len(set(external_refs))
  393 |         ):
  394 |             attribute_errors[AttributeInputErrors.DUPLICATED_VALUES].append(
  395 |                 self.attribute_identifier
  396 |             )
  397 | 
  398 |         for value_input in multi_values:
  399 |             self._validate_selectable_field(
  400 |                 value_input,
  401 |                 value_required=self.attribute.value_required,
  402 |                 attribute_errors=attribute_errors,
  403 |             )
  404 | 
  405 |     def pre_save_value(self, instance: T_INSTANCE) -> list[tuple]:
  406 |         multi_values = self.values_input.multiselect
  407 |         if not multi_values:
  408 |             return []
  409 | 
  410 |         ext_refs = [
  411 |             value.external_reference
  412 |             for value in multi_values
  413 |             if value.external_reference
  414 |         ]
  415 |         ids = [
  416 |             from_global_id_or_error(v_input.id, "AttributeValue")[1]
  417 |             for v_input in multi_values
  418 |             if v_input.id
  419 |         ]
  420 |         ext_ref_to_value_map = self.attribute.values.filter(
  421 |             external_reference__in=ext_refs
  422 |         ).in_bulk(field_name="external_reference")
  423 |         id_to_value_map = self.attribute.values.filter(id__in=ids).in_bulk()
  424 | 
  425 |         results = []
  426 |         values_to_create = []
  427 |         external_refs_with_value_to_create = []
  428 |         invalid_ids = []
  429 |         invalid_ext_refs = []
  430 |         invalid_ext_refs_with_current_value = []
  431 | 
  432 |         for v_input in multi_values:
  433 |             if v_input.id:
  434 |                 _, pk = from_global_id_or_error(v_input.id, "AttributeValue")
  435 |                 if value_instance := id_to_value_map.get(int(pk)):
  436 |                     results.append((AttributeValueBulkActionEnum.NONE, value_instance))
  437 |                 else:
  438 |                     invalid_ids.append(v_input.id)
  439 |             elif v_input.external_reference and not v_input.value:
  440 |                 if value_instance := ext_ref_to_value_map.get(
  441 |                     v_input.external_reference
  442 |                 ):
  443 |                     results.append((AttributeValueBulkActionEnum.NONE, value_instance))
  444 |                 else:
  445 |                     invalid_ext_refs.append(v_input.external_reference)
  446 |             elif v_input.external_reference and v_input.value:
  447 |                 if value_instance := ext_ref_to_value_map.get(
  448 |                     v_input.external_reference
  449 |                 ):
  450 |                     if value_instance.name != v_input.value:
  451 |                         invalid_ext_refs_with_current_value.append(
  452 |                             (v_input.external_reference, value_instance.name)
  453 |                         )
  454 |                         continue
  455 |                     results.append((AttributeValueBulkActionEnum.NONE, value_instance))
  456 |                     continue
  457 |                 external_refs_with_value_to_create.append(
  458 |                     (v_input.external_reference, v_input.value)
  459 |                 )
  460 |             elif v_input.value:
  461 |                 values_to_create.append(v_input.value)
  462 | 
  463 |         if invalid_ids:
  464 |             raise ValidationError(
  465 |                 f"Attribute value(s) with given ID(s) can't be found: {', '.join(invalid_ids)}"
  466 |             )
  467 |         if invalid_ext_refs:
  468 |             raise ValidationError(
  469 |                 f"Attribute value(s) with given external reference(s) can't be found: {', '.join(invalid_ext_refs)}"
  470 |             )
  471 |         if invalid_ext_refs_with_current_value:
  472 |             error_messages = [
  473 |                 f"Attribute value with external reference '{ext_ref}' already exists with different value '{existing_value}'."
  474 |                 for ext_ref, existing_value in invalid_ext_refs_with_current_value
  475 |             ]
  476 |             raise ValidationError("/n".join(error_messages))
  477 | 
  478 |         # Prepare new values
  479 |         if values_to_create:
  480 |             results.extend(
  481 |                 self.prepare_attribute_values(self.attribute, values_to_create)
  482 |             )
  483 | 
  484 |         # Prepare new values with external references
  485 |         if external_refs_with_value_to_create:
  486 |             results.extend(
  487 |                 self.prepare_attribute_values_with_external_reference(
  488 |                     external_refs_with_value_to_create
  489 |                 )
  490 |             )
  491 | 
  492 |         return results
  493 | 
  494 | 
  495 | class FileAttributeHandler(AttributeTypeHandler):
  496 |     """Handler for File attribute type."""
  497 | 
  498 |     def clean_and_validate(self, attribute_errors: T_ERROR_DICT):
  499 |         storage_root_url = get_default_storage_root_url()
  500 |         file_url = self.values_input.file_url
  501 |         if self.attribute.value_required and (not file_url or not file_url.strip()):
  502 |             attribute_errors[AttributeInputErrors.FILE_URL_REQUIRED].append(
  503 |                 self.attribute_identifier
  504 |             )
  505 | 
  506 |         if file_url and not file_url.startswith(storage_root_url):
  507 |             attribute_errors[AttributeInputErrors.INVALID_FILE_URL].append(
  508 |                 self.attribute_identifier
  509 |             )
  510 | 
  511 |         self.values_input.file_url = (
  512 |             re.sub(storage_root_url, "", file_url) if file_url is not None else file_url
  513 |         )
  514 | 
  515 |     def pre_save_value(self, instance: T_INSTANCE) -> list[tuple]:
  516 |         file_url = self.values_input.file_url
  517 |         if not file_url:
  518 |             return []
  519 |         # File attributes should be unique per assignment, so we create a new value
  520 |         # unless this exact URL is already assigned to this instance.
  521 |         value = get_assigned_attribute_value_if_exists(
  522 |             instance, self.attribute, "file_url", file_url
  523 |         )
  524 |         if value:
  525 |             return [(AttributeValueBulkActionEnum.NONE, value)]
  526 | 
  527 |         name = file_url.split("/")[-1]
  528 |         value_obj = AttributeValue(
  529 |             attribute=self.attribute,
  530 |             file_url=file_url,
  531 |             name=name,
  532 |             content_type=self.values_input.content_type,
  533 |         )
  534 |         value_obj.slug = generate_unique_slug(value_obj, name)
  535 |         return [(AttributeValueBulkActionEnum.CREATE, value_obj)]
  536 | 
  537 | 
  538 | class ReferenceAttributeHandler(AttributeTypeHandler):
  539 |     """Handler for Reference and Single Reference attribute type."""
  540 | 
  541 |     def get_references(self) -> Sequence[str]:
  542 |         if self.attribute.input_type == AttributeInputType.SINGLE_REFERENCE:
  543 |             return [self.values_input.reference] if self.values_input.reference else []
  544 |         return self.values_input.references or []
  545 | 
  546 |     def clean_and_validate(self, attribute_errors: T_ERROR_DICT):
  547 |         """Resolve Graphene IDs and then validate the result.
  548 | 
  549 |         Modifies `self.values_input.references` in place.
  550 |         """
  551 |         references = self.get_references()
  552 | 
  553 |         if not references:
  554 |             if self.attribute.value_required:
  555 |                 attribute_errors[AttributeInputErrors.REFERENCE_REQUIRED].append(
  556 |                     self.attribute_identifier
  557 |                 )
  558 |             return
  559 | 
  560 |         if not self.attribute.entity_type:
  561 |             attribute_errors[AttributeInputErrors.INVALID_INPUT].append(
  562 |                 self.attribute_identifier
  563 |             )
  564 |             return
  565 |         entity_data = ENTITY_TYPE_MAPPING[self.attribute.entity_type]
  566 | 
  567 |         prefetch_related = (
  568 |             ["product"]
  569 |             if self.attribute.entity_type == AttributeEntityType.PRODUCT_VARIANT
  570 |             else []
  571 |         )
  572 |         try:
  573 |             ref_instances = get_nodes(
  574 |                 references,
  575 |                 self.attribute.entity_type,
  576 |                 model=entity_data.model,
  577 |                 prefetch_related=prefetch_related,
  578 |             )
  579 |         except GraphQLError:
  580 |             attribute_errors[AttributeInputErrors.INVALID_REFERENCE].append(
  581 |                 self.attribute_identifier
  582 |             )
  583 |             return
  584 | 
  585 |         invalid_refs = self.get_references_with_invalid_reference_types(
  586 |             ref_instances, attribute_errors
  587 |         )
  588 |         if invalid_refs:
  589 |             attribute_errors[AttributeInputErrors.INVALID_REFERENCE_TYPE].append(
  590 |                 self.attribute_identifier
  591 |             )
  592 |             return
  593 | 
  594 |         self.values_input.reference_objects = ref_instances
  595 | 
  596 |     def get_references_with_invalid_reference_types(
  597 |         self, ref_instances: list, attribute_errors: T_ERROR_DICT
  598 |     ):
  599 |         """Validate that all references are of the correct type.
  600 | 
  601 |         For `PRODUCT` and `PRODUCT_VARIANT` entity types, check if the
  602 |         references belong to the reference product types defined in the attribute.
  603 | 
  604 |         For `PAGE` entity type, check if the references belong to the reference page
  605 |         types defined in the attribute.
  606 |         """
  607 |         # `reference_product_types` and `reference_page_types` are pre-fetched
  608 |         # in `AttributeAssignmentMixin._resolve_attribute_nodes`
  609 |         if reference_product_types := self.attribute.reference_product_types.all():
  610 |             ref_product_type_ids = set()
  611 |             if self.attribute.entity_type == AttributeEntityType.PRODUCT:
  612 |                 ref_product_type_ids = {ref.product_type_id for ref in ref_instances}
  613 |             elif self.attribute.entity_type == AttributeEntityType.PRODUCT_VARIANT:
  614 |                 # product is pre-fetched in `get_nodes`
  615 |                 ref_product_type_ids = {
  616 |                     ref.product.product_type_id for ref in ref_instances
  617 |                 }
  618 |             attribute_product_type_ids = {pt.id for pt in reference_product_types}
  619 |             invalid_refs = ref_product_type_ids - attribute_product_type_ids
  620 |             return invalid_refs
  621 |         if reference_page_types := self.attribute.reference_page_types.all():
  622 |             ref_page_type_ids = {ref.page_type_id for ref in ref_instances}
  623 |             # `reference_page_types` are pre-fetched in `AttributeAssignmentMixin._resolve_attribute_nodes`
  624 |             attribute_page_type_ids = {pt.id for pt in reference_page_types}
  625 |             invalid_refs = ref_page_type_ids - attribute_page_type_ids
  626 |             return invalid_refs
  627 |         return {}
  628 | 
  629 |     def pre_save_value(self, instance: T_INSTANCE) -> list[tuple]:
  630 |         references = self.values_input.reference_objects
  631 |         entity_type = self.attribute.entity_type
  632 |         if not references or not entity_type:
  633 |             return []
  634 | 
  635 |         entity_data = ENTITY_TYPE_MAPPING[entity_type]
  636 |         results = []
  637 |         for ref in references:
  638 |             name = getattr(ref, entity_data.name_field)
  639 |             if entity_type == AttributeEntityType.PRODUCT_VARIANT:
  640 |                 name = f"{ref.product.name}: {name}"  # type: ignore[union-attr]
  641 | 
  642 |             # Reference values are unique per referenced entity
  643 |             slug = slugify(unidecode(f"{instance.id}_{ref.id}"))
  644 |             defaults = {"name": name}
  645 |             value_data = {
  646 |                 "attribute": self.attribute,
  647 |                 "slug": slug,
  648 |                 "defaults": defaults,
  649 |                 entity_data.value_field: ref,
  650 |             }
  651 |             results.append((AttributeValueBulkActionEnum.GET_OR_CREATE, value_data))
  652 |         return results
  653 | 
  654 | 
  655 | class PlainTextAttributeHandler(AttributeTypeHandler):
  656 |     """Handler for Plain Text attribute type."""
  657 | 
  658 |     def clean_and_validate(self, attribute_errors: T_ERROR_DICT):
  659 |         plain_text = self.values_input.plain_text
  660 |         if self.attribute.value_required and (not plain_text or not plain_text.strip()):
  661 |             attribute_errors[AttributeInputErrors.VALUE_REQUIRED].append(
  662 |                 self.attribute_identifier
  663 |             )
  664 | 
  665 |     def pre_save_value(self, instance: T_INSTANCE) -> list[tuple]:
  666 |         plain_text = self.values_input.plain_text
  667 |         if plain_text is None:
  668 |             return []
  669 | 
  670 |         defaults = {
  671 |             "plain_text": plain_text,
  672 |             "name": safe_truncate(plain_text, 200),
  673 |         }
  674 |         return self._update_or_create_value(instance, defaults)
  675 | 
  676 | 
  677 | class RichTextAttributeHandler(AttributeTypeHandler):
  678 |     """Handler for Rich Text attribute type."""
  679 | 
  680 |     def clean_and_validate(self, attribute_errors: T_ERROR_DICT):
  681 |         text = editorjs_to_text(self.values_input.rich_text or {})
  682 | 
  683 |         if not text.strip() and self.attribute.value_required:
  684 |             attribute_errors[AttributeInputErrors.VALUE_REQUIRED].append(
  685 |                 self.attribute_identifier
  686 |             )
  687 | 
  688 |     def pre_save_value(self, instance: T_INSTANCE) -> list[tuple]:
  689 |         rich_text = self.values_input.rich_text
  690 |         if rich_text is None:
  691 |             return []
  692 | 
  693 |         defaults = {
  694 |             "rich_text": rich_text,
  695 |             "name": safe_truncate(editorjs_to_text(rich_text), 200),
  696 |         }
  697 |         return self._update_or_create_value(instance, defaults)
  698 | 
  699 | 
  700 | class NumericAttributeHandler(AttributeTypeHandler):
  701 |     """Handler for Numeric attribute type."""
  702 | 
  703 |     def clean_and_validate(self, attribute_errors: T_ERROR_DICT):
  704 |         numeric_val = self.values_input.numeric
  705 |         if self.attribute.value_required and numeric_val is None:
  706 |             attribute_errors[AttributeInputErrors.VALUE_REQUIRED].append(
  707 |                 self.attribute_identifier
  708 |             )
  709 | 
  710 |         if numeric_val is not None:
  711 |             try:
  712 |                 float(numeric_val)
  713 |             except (ValueError, TypeError):
  714 |                 attribute_errors[
  715 |                     AttributeInputErrors.ERROR_NUMERIC_VALUE_REQUIRED
  716 |                 ].append(self.attribute_identifier)
  717 | 
  718 |         if isinstance(numeric_val, bool):
  719 |             attribute_errors[AttributeInputErrors.ERROR_NUMERIC_VALUE_REQUIRED].append(
  720 |                 self.attribute_identifier
  721 |             )
  722 | 
  723 |     def pre_save_value(self, instance: T_INSTANCE) -> list[tuple]:
  724 |         numeric_val = self.values_input.numeric
  725 |         if numeric_val is None:
  726 |             return []
  727 |         defaults = {
  728 |             "name": numeric_val,
  729 |             "numeric": float(numeric_val),
  730 |         }
  731 |         return self._update_or_create_value(instance, defaults)
  732 | 
  733 | 
  734 | class DateTimeAttributeHandler(AttributeTypeHandler):
  735 |     """Handler for Date and DateTime attribute types."""
  736 | 
  737 |     def clean_and_validate(self, attribute_errors: T_ERROR_DICT):
  738 |         is_date = self.attribute.input_type == AttributeInputType.DATE
  739 |         has_value = self.values_input.date if is_date else self.values_input.date_time
  740 |         if self.attribute.value_required and not has_value:
  741 |             attribute_errors[AttributeInputErrors.VALUE_REQUIRED].append(
  742 |                 self.attribute_identifier
  743 |             )
  744 | 
  745 |     def pre_save_value(self, instance: T_INSTANCE) -> list[tuple]:
  746 |         is_date = self.attribute.input_type == AttributeInputType.DATE
  747 |         value = self.values_input.date if is_date else self.values_input.date_time
  748 |         if not value:
  749 |             return []
  750 | 
  751 |         date_time_val = (
  752 |             datetime.datetime.combine(value, datetime.time.min, tzinfo=datetime.UTC)
  753 |             if is_date
  754 |             else value
  755 |         )
  756 |         defaults = {"name": str(value), "date_time": date_time_val}
  757 |         return self._update_or_create_value(instance, defaults)
  758 | 
  759 | 
  760 | class BooleanAttributeHandler(AttributeTypeHandler):
  761 |     """Handler for Boolean attribute type."""
  762 | 
  763 |     def clean_and_validate(self, attribute_errors: T_ERROR_DICT):
  764 |         if self.attribute.value_required and self.values_input.boolean is None:
  765 |             attribute_errors[AttributeInputErrors.VALUE_REQUIRED].append(
  766 |                 self.attribute_identifier
  767 |             )
  768 | 
  769 |     def pre_save_value(self, instance: T_INSTANCE) -> list[tuple]:
  770 |         boolean_val = self.values_input.boolean
  771 |         if boolean_val is None:
  772 |             return []
  773 | 
  774 |         boolean = bool(boolean_val)
  775 |         value = {
  776 |             "attribute": self.attribute,
  777 |             "slug": slugify(unidecode(f"{self.attribute.id}_{boolean}")),
  778 |             "defaults": {
  779 |                 "name": f"{self.attribute.name}: {'Yes' if boolean else 'No'}",
  780 |                 "boolean": boolean,
  781 |             },
  782 |         }
  783 |         return [(AttributeValueBulkActionEnum.GET_OR_CREATE, value)]
  784 | 
  785 | 
  786 | class LegacyValuesHandler(AttributeTypeHandler):
  787 |     """Handler for the deprecated `values: [String!]` field.
  788 | 
  789 |     Applicable for Dropdown, Swatch, Multiselect, and Numeric attribute types.
  790 |     """
  791 | 
  792 |     def clean_and_validate(self, attribute_errors: T_ERROR_DICT):
  793 |         """Validate a list of raw string values."""
  794 | 
  795 |         values = self.values_input.values or []
  796 | 
  797 |         # Validation for single-select types
  798 |         if (
  799 |             self.attribute.input_type not in [AttributeInputType.MULTISELECT]
  800 |             and len(values) > 1
  801 |         ):
  802 |             attribute_errors[AttributeInputErrors.MORE_THAN_ONE_VALUE].append(
  803 |                 self.attr_identifier
  804 |             )
  805 | 
  806 |         # Shared validation
  807 |         if get_duplicated_values(values):
  808 |             attribute_errors[AttributeInputErrors.DUPLICATED_VALUES].append(
  809 |                 self.attr_identifier
  810 |             )
  811 | 
  812 |         is_numeric = self.attribute.input_type == AttributeInputType.NUMERIC
  813 |         name_field = self.attribute.values.model.name.field
  814 | 
  815 |         for value in values:
  816 |             if value is None or (not is_numeric and not str(value).strip()):
  817 |                 attribute_errors[AttributeInputErrors.BLANK_VALUE].append(
  818 |                     self.attr_identifier
  819 |                 )
  820 |                 continue
  821 | 
  822 |             if is_numeric:
  823 |                 try:
  824 |                     float(value)
  825 |                 except (ValueError, TypeError):
  826 |                     attribute_errors[AttributeInputErrors.INVALID_INPUT].append(
  827 |                         self.attr_identifier
  828 |                     )
  829 |             elif name_field.max_length and len(value) > name_field.max_length:
  830 |                 attribute_errors[AttributeInputErrors.MAX_LENGTH_EXCEEDED].append(
  831 |                     self.attr_identifier
  832 |                 )
  833 | 
  834 |     def pre_save_value(self, instance: T_INSTANCE) -> list[tuple]:
  835 |         if not self.values_input.values:
  836 |             return []
  837 | 
  838 |         if self.attribute.input_type == AttributeInputType.NUMERIC:
  839 |             value = self.values_input.values[0]
  840 |             defaults = {
  841 |                 "name": value,
  842 |                 "numeric": float(value),
  843 |             }
  844 |             return self._update_or_create_value(instance, defaults)
  845 | 
  846 |         return self.prepare_attribute_values(self.attribute, self.values_input.values)
```

### File: `saleor/graphql/attribute/utils/attribute_assignment.py`

```python
    1 | from collections import defaultdict
    2 | from typing import TYPE_CHECKING, cast
    3 | 
    4 | import graphene
    5 | from django.core.exceptions import ValidationError
    6 | from django.db import transaction
    7 | from django.db.models import Prefetch, Q
    8 | from django.db.models.expressions import Exists, OuterRef
    9 | from graphql.error import GraphQLError
   10 | 
   11 | from ....attribute import AttributeInputType
   12 | from ....attribute import models as attribute_models
   13 | from ....attribute.lock_objects import attribute_value_qs_select_for_update
   14 | from ....attribute.models import AttributeValue
   15 | from ....attribute.utils import associate_attribute_values_to_instance
   16 | from ....page import models as page_models
   17 | from ....product import models as product_models
   18 | from ....product.error_codes import ProductErrorCode
   19 | from ...core.utils import from_global_id_or_error
   20 | from ...core.validators import validate_one_of_args_is_in_mutation
   21 | from ..enums import AttributeValueBulkActionEnum
   22 | from .shared import (
   23 |     T_ERROR_DICT,
   24 |     T_INSTANCE,
   25 |     AttrValuesInput,
   26 |     get_assigned_attribute_values_map,
   27 |     get_assigned_attribute_values_qs,
   28 |     get_assignment_model_and_fk,
   29 | )
   30 | from .type_handlers import (
   31 |     AttributeTypeHandler,
   32 |     BooleanAttributeHandler,
   33 |     DateTimeAttributeHandler,
   34 |     FileAttributeHandler,
   35 |     LegacyValuesHandler,
   36 |     MultiSelectableAttributeHandler,
   37 |     NumericAttributeHandler,
   38 |     PlainTextAttributeHandler,
   39 |     ReferenceAttributeHandler,
   40 |     RichTextAttributeHandler,
   41 |     SelectableAttributeHandler,
   42 | )
   43 | 
   44 | if TYPE_CHECKING:
   45 |     from django.db.models import QuerySet
   46 | 
   47 | 
   48 | T_INPUT_MAP = list[tuple["attribute_models.Attribute", "AttrValuesInput"]]
   49 | T_PRE_SAVE_BULK = dict[
   50 |     AttributeValueBulkActionEnum, dict[attribute_models.Attribute, list]
   51 | ]
   52 | 
   53 | # Input types whose values are created per assigned instance and owned by it,
   54 | # so the instance's save owns their lifecycle and reclaims rows it detaches.
   55 | # REFERENCE and SINGLE_REFERENCE values have the same per-instance lifecycle
   56 | # and may be added here once their cleanup is desired.
   57 | INPUT_TYPES_WITH_INSTANCE_OWNED_VALUES = (AttributeInputType.FILE,)
   58 | 
   59 | 
   60 | class AttributeAssignmentMixin:
   61 |     """Handles cleaning, validation, and saving of attribute data."""
   62 | 
   63 |     HANDLER_MAPPING = {
   64 |         AttributeInputType.DROPDOWN: SelectableAttributeHandler,
   65 |         AttributeInputType.SWATCH: SelectableAttributeHandler,
   66 |         AttributeInputType.MULTISELECT: MultiSelectableAttributeHandler,
   67 |         AttributeInputType.FILE: FileAttributeHandler,
   68 |         AttributeInputType.REFERENCE: ReferenceAttributeHandler,
   69 |         AttributeInputType.SINGLE_REFERENCE: ReferenceAttributeHandler,
   70 |         AttributeInputType.RICH_TEXT: RichTextAttributeHandler,
   71 |         AttributeInputType.PLAIN_TEXT: PlainTextAttributeHandler,
   72 |         AttributeInputType.NUMERIC: NumericAttributeHandler,
   73 |         AttributeInputType.DATE: DateTimeAttributeHandler,
   74 |         AttributeInputType.DATE_TIME: DateTimeAttributeHandler,
   75 |         AttributeInputType.BOOLEAN: BooleanAttributeHandler,
   76 |     }
   77 | 
   78 |     @classmethod
   79 |     def _resolve_attribute_nodes(
   80 |         cls,
   81 |         qs: "QuerySet",
   82 |         error_class,
   83 |         *,
   84 |         id_map: dict[int, str],
   85 |         ext_ref_set: set[str],
   86 |     ):
   87 |         """Retrieve attributes nodes from given identifiers."""
   88 |         nodes = qs.filter(
   89 |             Q(pk__in=id_map.keys()) | Q(external_reference__in=ext_ref_set)
   90 |         )
   91 |         nodes = list(
   92 |             nodes.prefetch_related(
   93 |                 Prefetch(
   94 |                     "reference_product_types",
   95 |                     queryset=product_models.ProductType.objects.only("id"),
   96 |                 ),
   97 |                 Prefetch(
   98 |                     "reference_page_types",
   99 |                     queryset=page_models.PageType.objects.only("id"),
  100 |                 ),
  101 |             )
  102 |         )
  103 | 
  104 |         resolved_pks = {node.pk for node in nodes}
  105 |         resolved_ext_refs = {node.external_reference for node in nodes}
  106 | 
  107 |         missing_pks = [gid for pk, gid in id_map.items() if pk not in resolved_pks]
  108 |         missing_ext_refs = list(ext_ref_set - resolved_ext_refs)
  109 | 
  110 |         if missing_pks or missing_ext_refs:
  111 |             missing = [f"ID: {gid}" for gid in missing_pks] + [
  112 |                 f"ExtRef: {ref}" for ref in missing_ext_refs
  113 |             ]
  114 |             raise ValidationError(
  115 |                 f"Could not resolve attributes: {', '.join(missing)}.",
  116 |                 code=error_class.NOT_FOUND.value,
  117 |             )
  118 |         return nodes
  119 | 
  120 |     @classmethod
  121 |     def _clear_prefetch_cache(cls, attributes: list[attribute_models.Attribute]):
  122 |         """Clear prefetched objects cache.
  123 | 
  124 |         After validation is complete, the prefetched relations are no longer needed.
  125 |         """
  126 |         for attribute in attributes:
  127 |             if hasattr(attribute, "_prefetched_objects_cache"):
  128 |                 attribute._prefetched_objects_cache.clear()
  129 | 
  130 |     @classmethod
  131 |     def clean_input(
  132 |         cls,
  133 |         raw_input: list[dict],
  134 |         attributes_qs: "QuerySet",
  135 |         creation: bool = True,
  136 |         error_class=ProductErrorCode,
  137 |     ) -> T_INPUT_MAP:
  138 |         """Resolve, validate, and prepare attribute input."""
  139 |         id_to_values_input_map, ext_ref_to_values_input_map = (
  140 |             cls._prepare_attribute_input_maps(raw_input, error_class)
  141 |         )
  142 | 
  143 |         attributes = cls._resolve_attribute_nodes(
  144 |             attributes_qs,
  145 |             error_class,
  146 |             id_map={pk: v.global_id for pk, v in id_to_values_input_map.items()},  # type: ignore[misc]
  147 |             ext_ref_set=set(ext_ref_to_values_input_map.keys()),
  148 |         )
  149 | 
  150 |         cleaned_input = cls._validate_and_clean_attributes(
  151 |             attributes,
  152 |             attributes_qs,
  153 |             id_to_values_input_map,
  154 |             ext_ref_to_values_input_map,
  155 |             error_class,
  156 |             creation,
  157 |         )
  158 | 
  159 |         # Clear prefetched cache after validation to prevent memory leaks
  160 |         cls._clear_prefetch_cache(attributes)
  161 | 
  162 |         return cleaned_input
  163 | 
  164 |     @classmethod
  165 |     def _prepare_attribute_input_maps(
  166 |         cls, raw_input: list[dict], error_class
  167 |     ) -> tuple[dict[int, AttrValuesInput], dict[str, AttrValuesInput]]:
  168 |         """Prepare maps for attribute input based on IDs and external references."""
  169 |         id_map: dict[int, AttrValuesInput] = {}
  170 |         ext_ref_map: dict[str, AttrValuesInput] = {}
  171 | 
  172 |         for attr_input in raw_input:
  173 |             gid = attr_input.pop("id", None)
  174 |             ext_ref = attr_input.pop("external_reference", None)
  175 | 
  176 |             try:
  177 |                 validate_one_of_args_is_in_mutation(
  178 |                     "id", gid, "external_reference", ext_ref, use_camel_case=True
  179 |                 )
  180 |             except ValidationError as e:
  181 |                 raise ValidationError(e.message, code=error_class.REQUIRED.value) from e
  182 | 
  183 |             values = AttrValuesInput(
  184 |                 global_id=gid,
  185 |                 external_reference=ext_ref,
  186 |                 values=attr_input.pop("values", []),
  187 |                 file_url=attr_input.pop("file", None),
  188 |                 **attr_input,
  189 |             )
  190 |             if gid:
  191 |                 pk = cls._resolve_attribute_global_id(error_class, gid)
  192 |                 id_map[int(pk)] = values
  193 |             if ext_ref:
  194 |                 ext_ref_map[ext_ref] = values
  195 | 
  196 |         return id_map, ext_ref_map
  197 | 
  198 |     @classmethod
  199 |     def _validate_and_clean_attributes(
  200 |         cls,
  201 |         attributes: list[attribute_models.Attribute],
  202 |         attributes_qs: "QuerySet[attribute_models.Attribute]",
  203 |         id_to_values_input_map: dict[int, AttrValuesInput],
  204 |         ext_ref_to_values_input_map: dict[str, AttrValuesInput],
  205 |         error_class,
  206 |         creation: bool,
  207 |     ) -> T_INPUT_MAP:
  208 |         """Validate and clean attribute inputs."""
  209 |         cleaned_input = []
  210 |         attribute_errors: T_ERROR_DICT = defaultdict(list)
  211 | 
  212 |         for attribute in attributes:
  213 |             values_input = id_to_values_input_map.get(
  214 |                 attribute.pk
  215 |             ) or ext_ref_to_values_input_map.get(attribute.external_reference)  # type: ignore[arg-type]
  216 |             values_input = cast(AttrValuesInput, values_input)
  217 | 
  218 |             is_legacy_path = values_input.values and attribute.input_type in {
  219 |                 AttributeInputType.DROPDOWN,
  220 |                 AttributeInputType.MULTISELECT,
  221 |                 AttributeInputType.SWATCH,
  222 |                 AttributeInputType.NUMERIC,
  223 |             }
  224 | 
  225 |             handler_class: type[LegacyValuesHandler | AttributeTypeHandler]
  226 |             if is_legacy_path:
  227 |                 handler_class = LegacyValuesHandler
  228 |             else:
  229 |                 handler_class = cls.HANDLER_MAPPING[attribute.input_type]
  230 | 
  231 |             if handler_class:
  232 |                 handler = handler_class(attribute, values_input)
  233 |                 handler.clean_and_validate(attribute_errors)
  234 | 
  235 |             cleaned_input.append((attribute, values_input))
  236 | 
  237 |         errors = cls.prepare_error_list_from_error_attribute_mapping(
  238 |             attribute_errors, error_class
  239 |         )
  240 | 
  241 |         if creation:
  242 |             cls._validate_required_attributes(
  243 |                 attributes_qs, cleaned_input, errors, error_class
  244 |             )
  245 | 
  246 |         if errors:
  247 |             raise ValidationError(errors)
  248 | 
  249 |         return cleaned_input
  250 | 
  251 |     @classmethod
  252 |     def _resolve_attribute_global_id(cls, error_class, global_id: str) -> int:
  253 |         """Resolve an Attribute global ID into an internal ID (int)."""
  254 |         try:
  255 |             graphene_type, internal_id = from_global_id_or_error(
  256 |                 global_id, only_type="Attribute"
  257 |             )
  258 |         except GraphQLError as e:
  259 |             raise ValidationError(str(e), code=error_class.GRAPHQL_ERROR.value) from e
  260 |         if not internal_id.isnumeric():
  261 |             raise ValidationError(
  262 |                 f"An invalid ID value was passed: {global_id}",
  263 |                 code=error_class.INVALID.value,
  264 |             )
  265 |         return int(internal_id)
  266 | 
  267 |     @staticmethod
  268 |     def prepare_error_list_from_error_attribute_mapping(
  269 |         attribute_errors: T_ERROR_DICT, error_code_enum
  270 |     ):
  271 |         errors = []
  272 |         for error_data, attributes in attribute_errors.items():
  273 |             error_msg, error_type = error_data
  274 |             error = ValidationError(
  275 |                 error_msg,
  276 |                 code=getattr(error_code_enum, error_type).value,
  277 |                 params={"attributes": attributes},
  278 |             )
  279 |             errors.append(error)
  280 | 
  281 |         return errors
  282 | 
  283 |     @classmethod
  284 |     def _validate_required_attributes(
  285 |         cls,
  286 |         attributes_qs: "QuerySet[attribute_models.Attribute]",
  287 |         cleaned_input: T_INPUT_MAP,
  288 |         errors: list[ValidationError],
  289 |         error_class,
  290 |     ):
  291 |         """Validate that all required attributes are provided."""
  292 |         supplied_pks = {attr.pk for attr, _ in cleaned_input}
  293 |         missing_required = attributes_qs.filter(
  294 |             Q(value_required=True) & ~Q(pk__in=supplied_pks)
  295 |         )
  296 |         if missing_required:
  297 |             missing_ids = [
  298 |                 graphene.Node.to_global_id("Attribute", attr.pk)
  299 |                 for attr in missing_required
  300 |             ]
  301 |             error = ValidationError(
  302 |                 "All attributes flagged as having a value required must be supplied.",
  303 |                 code=error_class.REQUIRED.value,
  304 |                 params={"attributes": missing_ids},
  305 |             )
  306 |             errors.append(error)
  307 | 
  308 |     @classmethod
  309 |     def pre_save_values(
  310 |         cls, instance: T_INSTANCE, cleaned_input: T_INPUT_MAP
  311 |     ) -> T_PRE_SAVE_BULK:
  312 |         """Prepare attribute values data for bulk database operations.
  313 | 
  314 |         Example return structure:
  315 |         {
  316 |             AttributeValueBulkActionEnum.CREATE: {
  317 |                 <Attribute>: [<AttributeValue>, <AttributeValue>],
  318 |                 ...
  319 |             },
  320 |             AttributeValueBulkActionEnum.UPDATE_OR_CREATE: {
  321 |                 <Attribute>: [
  322 |                     {
  323 |                         "attribute": <Attribute>,
  324 |                         "slug": "<assigned value slug or model_name-instance_id_attribute_id>",
  325 |                         "defaults": {"name": "...", "plain_text": "..."}
  326 |                     }
  327 |                 ],
  328 |                 ...
  329 |             },
  330 |             AttributeValueBulkActionEnum.GET_OR_CREATE: {
  331 |                 <Attribute>: [
  332 |                     {
  333 |                         "attribute": <Attribute>,
  334 |                         "slug": "attribute_id_True",
  335 |                         "defaults": {"name": "Attribute: Yes", "boolean": True}
  336 |                     }
  337 |                 ],
  338 |                 ...
  339 |             },
  340 |             AttributeValueBulkActionEnum.NONE: {
  341 |                 <Attribute>: [<AttributeValue>, <AttributeValue>],
  342 |                 ...
  343 |             },
  344 |         }
  345 |         """
  346 |         pre_save_bulk: T_PRE_SAVE_BULK = defaultdict(lambda: defaultdict(list))
  347 |         for attribute, values_input in cleaned_input:
  348 |             is_legacy_path = values_input.values and attribute.input_type in {
  349 |                 AttributeInputType.DROPDOWN,
  350 |                 AttributeInputType.MULTISELECT,
  351 |                 AttributeInputType.SWATCH,
  352 |                 AttributeInputType.NUMERIC,
  353 |             }
  354 | 
  355 |             handler_class: type[AttributeTypeHandler] | None = None
  356 |             if is_legacy_path:
  357 |                 handler_class = LegacyValuesHandler
  358 |             else:
  359 |                 handler_class = cls.HANDLER_MAPPING.get(attribute.input_type)
  360 | 
  361 |             if not handler_class:
  362 |                 continue
  363 | 
  364 |             handler = handler_class(attribute, values_input)
  365 |             prepared_values = handler.pre_save_value(instance)
  366 | 
  367 |             if not prepared_values:
  368 |                 pre_save_bulk[AttributeValueBulkActionEnum.NONE].setdefault(
  369 |                     attribute, []
  370 |                 )
  371 |             else:
  372 |                 for action, value_data in prepared_values:
  373 |                     pre_save_bulk[action][attribute].append(value_data)
  374 | 
  375 |         cls._use_assigned_value_slugs(instance, pre_save_bulk)
  376 |         return pre_save_bulk
  377 | 
  378 |     @classmethod
  379 |     def _use_assigned_value_slugs(
  380 |         cls, instance: T_INSTANCE, pre_save_bulk: T_PRE_SAVE_BULK
  381 |     ):
  382 |         """Update values assigned to the instance in place under their existing slug.
  383 | 
  384 |         Update-or-create actions match values by slug, and the handlers
  385 |         generate the entity-aware `{model name}-{instance pk}_{attribute pk}`
  386 |         format. Values assigned before that format was introduced (or with
  387 |         hand-crafted slugs) would not be matched and would be replaced with
  388 |         new rows, losing their translations and external references — so for
  389 |         attributes with a value already assigned to the instance, match that
  390 |         value by its existing slug instead.
  391 |         """
  392 |         update_or_create = pre_save_bulk.get(
  393 |             AttributeValueBulkActionEnum.UPDATE_OR_CREATE
  394 |         )
  395 |         if not update_or_create:
  396 |             return
  397 |         assigned_values = get_assigned_attribute_values_map(
  398 |             instance, [attribute.pk for attribute in update_or_create]
  399 |         )
  400 |         for attribute, values in update_or_create.items():
  401 |             assigned_value = assigned_values.get(attribute.pk)
  402 |             if not assigned_value:
  403 |                 continue
  404 |             for value_data in values:
  405 |                 value_data["slug"] = assigned_value.slug
  406 | 
  407 |     @classmethod
  408 |     def save(
  409 |         cls,
  410 |         instance: T_INSTANCE,
  411 |         cleaned_input: T_INPUT_MAP,
  412 |         pre_save_bulk: T_PRE_SAVE_BULK | None = None,
  413 |     ):
  414 |         """Save the cleaned input against the given instance."""
  415 |         if pre_save_bulk is None:
  416 |             pre_save_bulk = cls.pre_save_values(instance, cleaned_input)
  417 |         attribute_and_values = cls._bulk_create_pre_save_values(pre_save_bulk)
  418 | 
  419 |         owned_value_attribute_pks = [
  420 |             attribute.pk
  421 |             for attribute in attribute_and_values
  422 |             if attribute.input_type in INPUT_TYPES_WITH_INSTANCE_OWNED_VALUES
  423 |         ]
  424 |         previous_owned_value_pks = cls._get_assigned_value_pks(
  425 |             instance, owned_value_attribute_pks
  426 |         )
  427 | 
  428 |         attr_val_map = defaultdict(list)
  429 |         clean_assignment_pks = []
  430 |         for attribute, values in attribute_and_values.items():
  431 |             if not values:
  432 |                 clean_assignment_pks.append(attribute.pk)
  433 |             else:
  434 |                 attr_val_map[attribute.pk].extend(values)
  435 | 
  436 |         associate_attribute_values_to_instance(instance, attr_val_map)
  437 | 
  438 |         cls._clean_assignments(instance, clean_assignment_pks)
  439 | 
  440 |         cls._delete_orphaned_owned_values(
  441 |             instance, previous_owned_value_pks, owned_value_attribute_pks
  442 |         )
  443 | 
  444 |     @classmethod
  445 |     def _clean_assignments(cls, instance: T_INSTANCE, clean_assignment_pks: list[int]):
  446 |         """Clean attribute assignments from the given instance."""
  447 |         if not clean_assignment_pks:
  448 |             return
  449 | 
  450 |         values_to_unassign = attribute_models.AttributeValue.objects.filter(
  451 |             attribute_id__in=clean_assignment_pks
  452 |         )
  453 |         # variant has old attribute structure so need to handle it differently
  454 |         if isinstance(instance, product_models.ProductVariant):
  455 |             cls._clean_variants_assignment(instance, clean_assignment_pks)
  456 |             return
  457 |         assignment_model, instance_fk = get_assignment_model_and_fk(instance)
  458 |         assignment_model.objects.filter(
  459 |             Exists(values_to_unassign.filter(id=OuterRef("value_id"))),
  460 |             **{instance_fk: instance.pk},
  461 |         ).delete()
  462 | 
  463 |     @classmethod
  464 |     def _clean_variants_assignment(cls, instance: T_INSTANCE, attribute_ids: list[int]):
  465 |         attribute_variant = Exists(
  466 |             attribute_models.AttributeVariant.objects.filter(
  467 |                 pk=OuterRef("assignment_id"),
  468 |                 attribute_id__in=attribute_ids,
  469 |             )
  470 |         )
  471 |         attribute_models.AssignedVariantAttribute.objects.filter(
  472 |             attribute_variant
  473 |         ).filter(
  474 |             variant_id=instance.id,
  475 |         ).delete()
  476 | 
  477 |     @classmethod
  478 |     def _get_assigned_value_pks(
  479 |         cls, instance: T_INSTANCE, attribute_pks: list[int]
  480 |     ) -> list[int]:
  481 |         """Capture the pks of the values assigned to the instance.
  482 | 
  483 |         Uses the assignment queryset rather than
  484 |         `get_assigned_attribute_values_map`, which keeps a single value per
  485 |         attribute and would miss extra assigned rows legacy data may hold.
  486 |         """
  487 |         if not attribute_pks:
  488 |             return []
  489 |         return list(
  490 |             get_assigned_attribute_values_qs(instance, attribute_pks).values_list(
  491 |                 "pk", flat=True
  492 |             )
  493 |         )
  494 | 
  495 |     @classmethod
  496 |     def _delete_orphaned_owned_values(
  497 |         cls,
  498 |         instance: T_INSTANCE,
  499 |         previous_value_pks: list[int],
  500 |         attribute_pks: list[int],
  501 |     ):
  502 |         """Delete instance-owned values this save detached from the instance.
  503 | 
  504 |         The file handler creates a new value row for every new URL instead
  505 |         of updating the assigned row in place, so a replace or clear leaves
  506 |         the previous row behind. Reclaimed are the rows that were assigned
  507 |         to the instance before this save and are assigned to nothing after
  508 |         it. `_exclude_values_assigned_to_any_entity` keeps the legacy rows
  509 |         that another entity still uses.
  510 |         """
  511 |         if not previous_value_pks:
  512 |             return
  513 | 
  514 |         candidates = attribute_models.AttributeValue.objects.filter(
  515 |             pk__in=previous_value_pks
  516 |         ).exclude(
  517 |             # The same-URL reuse path keeps the previously assigned row attached,
  518 |             # so a row still assigned to the instance must survive. Redundant with
  519 |             # the broad guard below today — kept so that guard stays droppable
  520 |             # without taking this correctness case down with it.
  521 |             pk__in=get_assigned_attribute_values_qs(instance, attribute_pks)
  522 |         )
  523 |         candidates = cls._exclude_values_assigned_to_any_entity(candidates)
  524 | 
  525 |         with transaction.atomic():
  526 |             locked_pks = (
  527 |                 attribute_value_qs_select_for_update()
  528 |                 .filter(pk__in=candidates)
  529 |                 .values_list("pk", flat=True)
  530 |             )
  531 |             attribute_models.AttributeValue.objects.filter(pk__in=locked_pks).delete()
  532 | 
  533 |     @classmethod
  534 |     def _exclude_values_assigned_to_any_entity(
  535 |         cls, qs: "QuerySet[AttributeValue]"
  536 |     ) -> "QuerySet[AttributeValue]":
  537 |         """Exclude values still referenced by any attribute assignment.
  538 | 
  539 |         The instance's own assignments are already removed at this point, so
  540 |         a remaining reference means the row is shared with another entity.
  541 |         Current write paths cannot produce such a row, but the schema permits
  542 |         it and legacy rows may exist. The sibling cleanups on entity deletion
  543 |         (e.g. `ProductDelete.delete_assigned_attribute_values`) delete
  544 |         unconditionally, so this guard may be dropped if it proves not worth
  545 |         its cost.
  546 |         """
  547 |         for assignment_model in (
  548 |             attribute_models.AssignedProductAttributeValue,
  549 |             attribute_models.AssignedPageAttributeValue,
  550 |             attribute_models.AssignedUserAttributeValue,
  551 |             attribute_models.AssignedVariantAttributeValue,
  552 |         ):
  553 |             qs = qs.exclude(
  554 |                 Exists(assignment_model.objects.filter(value_id=OuterRef("pk")))
  555 |             )
  556 |         return qs
  557 | 
  558 |     @classmethod
  559 |     def _bulk_create_pre_save_values(cls, pre_save_bulk):
  560 |         """Execute bulk database operations based on prepared data."""
  561 |         results: dict[attribute_models.Attribute, list[AttributeValue]] = defaultdict(
  562 |             list
  563 |         )
  564 | 
  565 |         for action, attribute_data in pre_save_bulk.items():
  566 |             for attribute, values in attribute_data.items():
  567 |                 if action == AttributeValueBulkActionEnum.CREATE:
  568 |                     values = AttributeValue.objects.bulk_create(values)
  569 |                 elif action == AttributeValueBulkActionEnum.UPDATE_OR_CREATE:
  570 |                     values = AttributeValue.objects.bulk_update_or_create(values)
  571 |                 elif action == AttributeValueBulkActionEnum.GET_OR_CREATE:
  572 |                     values = AttributeValue.objects.bulk_get_or_create(values)
  573 |                 else:
  574 |                     # ensuring that empty values will be added to results,
  575 |                     # so assignments will be removed properly in that case
  576 |                     results.setdefault(attribute, [])
  577 | 
  578 |                 results[attribute].extend(values)
  579 | 
  580 |         return results
```

### File: `saleor/attribute/models/base.py`

```python
    1 | from typing import TYPE_CHECKING, TypeVar, Union
    2 | 
    3 | from django.contrib.postgres.indexes import BTreeIndex, GinIndex
    4 | from django.db import models, transaction
    5 | from django.db.models import Case, Exists, F, OrderBy, OuterRef, Q, Value, When
    6 | 
    7 | from ...account.models import CustomerType
    8 | from ...core.db.fields import SanitizedJSONField
    9 | from ...core.editorjs import clean_editorjs
   10 | from ...core.models import ModelWithExternalReference, ModelWithMetadata, SortableModel
   11 | from ...core.units import MeasurementUnits
   12 | from ...core.utils.translations import Translation
   13 | from ...page.models import Page, PageType
   14 | from ...permission.enums import (
   15 |     CustomerTypePermissions,
   16 |     PageTypePermissions,
   17 |     ProductTypePermissions,
   18 | )
   19 | from ...permission.utils import has_one_of_permissions
   20 | from ...product.models import Category, Collection, Product, ProductType, ProductVariant
   21 | from .. import AttributeEntityType, AttributeInputType, AttributeType
   22 | 
   23 | if TYPE_CHECKING:
   24 |     from ...account.models import User
   25 |     from ...app.models import App
   26 | 
   27 | 
   28 | class BaseAssignedAttribute(models.Model):
   29 |     # TODO: stop using this class in new code
   30 |     # See: https://github.com/saleor/saleor/issues/12881
   31 |     class Meta:
   32 |         abstract = True
   33 | 
   34 |     @property
   35 |     def attribute(self):
   36 |         return self.assignment.attribute  # type: ignore[attr-defined] # mixin
   37 | 
   38 | 
   39 | T = TypeVar("T", bound=models.Model)
   40 | 
   41 | 
   42 | class BaseAttributeQuerySet(models.QuerySet[T]):
   43 |     def get_public_attributes(self):
   44 |         raise NotImplementedError
   45 | 
   46 |     def get_visible_to_user(self, requestor: Union["User", "App", None]):
   47 |         if has_one_of_permissions(
   48 |             requestor,
   49 |             [
   50 |                 PageTypePermissions.MANAGE_PAGE_TYPES_AND_ATTRIBUTES,
   51 |                 ProductTypePermissions.MANAGE_PRODUCT_TYPES_AND_ATTRIBUTES,
   52 |                 CustomerTypePermissions.MANAGE_CUSTOMER_TYPES_AND_ATTRIBUTES,
   53 |             ],
   54 |         ):
   55 |             return self.all()
   56 |         return self.get_public_attributes()
   57 | 
   58 | 
   59 | class AssociatedAttributeQuerySet(BaseAttributeQuerySet[T]):
   60 |     def get_public_attributes(self):
   61 |         attributes = Attribute.objects.filter(visible_in_storefront=True)
   62 |         return self.filter(Exists(attributes.filter(id=OuterRef("attribute_id"))))
   63 | 
   64 | 
   65 | AssociatedAttributeManager = models.Manager.from_queryset(AssociatedAttributeQuerySet)
   66 | 
   67 | 
   68 | class AttributeQuerySet(BaseAttributeQuerySet[T]):
   69 |     def get_unassigned_product_type_attributes(self, product_type_pk: int):
   70 |         return self.product_type_attributes().exclude(
   71 |             Q(attributeproduct__product_type_id=product_type_pk)
   72 |             | Q(attributevariant__product_type_id=product_type_pk)
   73 |         )
   74 | 
   75 |     def get_unassigned_page_type_attributes(self, page_type_pk: int):
   76 |         return self.page_type_attributes().exclude(
   77 |             attributepage__page_type_id=page_type_pk
   78 |         )
   79 | 
   80 |     def get_assigned_product_type_attributes(self, product_type_pk: int):
   81 |         return self.product_type_attributes().filter(
   82 |             Q(attributeproduct__product_type_id=product_type_pk)
   83 |             | Q(attributevariant__product_type_id=product_type_pk)
   84 |         )
   85 | 
   86 |     def get_assigned_page_type_attributes(self, product_type_pk: int):
   87 |         return self.page_type_attributes().filter(
   88 |             Q(attributepage__page_type_id=product_type_pk)
   89 |         )
   90 | 
   91 |     def get_unassigned_customer_type_attributes(self, customer_type_pk: int):
   92 |         return self.customer_type_attributes().exclude(
   93 |             attributecustomertype__customer_type_id=customer_type_pk
   94 |         )
   95 | 
   96 |     def get_assigned_customer_type_attributes(self, customer_type_pk: int):
   97 |         return self.customer_type_attributes().filter(
   98 |             attributecustomertype__customer_type_id=customer_type_pk
   99 |         )
  100 | 
  101 |     def get_public_attributes(self):
  102 |         return self.filter(visible_in_storefront=True)
  103 | 
  104 |     def _get_sorted_m2m_field(self, m2m_field_name: str, asc: bool):
  105 |         sort_order_field = F(f"{m2m_field_name}__sort_order")
  106 |         id_field = F(f"{m2m_field_name}__id")
  107 |         if asc:
  108 |             sort_method = sort_order_field.asc(nulls_last=True)
  109 |             id_sort: OrderBy | F = id_field
  110 |         else:
  111 |             sort_method = sort_order_field.desc(nulls_first=True)
  112 |             id_sort = id_field.desc()
  113 | 
  114 |         return self.order_by(sort_method, id_sort)
  115 | 
  116 |     def product_attributes_sorted(self, asc=True):
  117 |         return self._get_sorted_m2m_field("attributeproduct", asc)
  118 | 
  119 |     def variant_attributes_sorted(self, asc=True):
  120 |         return self._get_sorted_m2m_field("attributevariant", asc)
  121 | 
  122 |     def product_type_attributes(self):
  123 |         return self.filter(type=AttributeType.PRODUCT_TYPE)
  124 | 
  125 |     def page_type_attributes(self):
  126 |         return self.filter(type=AttributeType.PAGE_TYPE)
  127 | 
  128 |     def customer_type_attributes(self):
  129 |         return self.filter(type=AttributeType.CUSTOMER_TYPE)
  130 | 
  131 | 
  132 | AttributeManager = models.Manager.from_queryset(AttributeQuerySet)
  133 | 
  134 | 
  135 | class Attribute(ModelWithMetadata, ModelWithExternalReference):
  136 |     slug = models.SlugField(max_length=250, unique=True, allow_unicode=True)
  137 |     name = models.CharField(max_length=255)
  138 |     type = models.CharField(max_length=50, choices=AttributeType.CHOICES)
  139 | 
  140 |     input_type = models.CharField(
  141 |         max_length=50,
  142 |         choices=AttributeInputType.CHOICES,
  143 |         default=AttributeInputType.DROPDOWN,
  144 |     )
  145 |     entity_type = models.CharField(
  146 |         max_length=50, choices=AttributeEntityType.CHOICES, blank=True, null=True
  147 |     )
  148 |     # The product types that are used to narrow down the choices of products
  149 |     # or variants for a reference attribute.
  150 |     # Applicable only for attributes with the `PRODUCT` and `VARIANT` entity types.
  151 |     reference_product_types = models.ManyToManyField(
  152 |         ProductType,
  153 |         blank=True,
  154 |         related_name="+",
  155 |     )
  156 |     # The page types that are used to narrow down the choices of pages
  157 |     # for a reference attribute.
  158 |     # Applicable only for attributes with the `PAGE` entity type.
  159 |     reference_page_types = models.ManyToManyField(
  160 |         PageType,
  161 |         blank=True,
  162 |         related_name="+",
  163 |     )
  164 | 
  165 |     product_types = models.ManyToManyField(
  166 |         ProductType,
  167 |         blank=True,
  168 |         related_name="product_attributes",
  169 |         through="attribute.AttributeProduct",
  170 |         through_fields=("attribute", "product_type"),
  171 |     )
  172 |     product_variant_types = models.ManyToManyField(
  173 |         ProductType,
  174 |         blank=True,
  175 |         related_name="variant_attributes",
  176 |         through="attribute.AttributeVariant",
  177 |         through_fields=("attribute", "product_type"),
  178 |     )
  179 |     page_types = models.ManyToManyField(
  180 |         PageType,
  181 |         blank=True,
  182 |         related_name="page_attributes",
  183 |         through="attribute.AttributePage",
  184 |         through_fields=("attribute", "page_type"),
  185 |     )
  186 |     customer_types = models.ManyToManyField(
  187 |         CustomerType,
  188 |         blank=True,
  189 |         related_name="customer_attributes",
  190 |         through="attribute.AttributeCustomerType",
  191 |         through_fields=("attribute", "customer_type"),
  192 |     )
  193 | 
  194 |     unit = models.CharField(
  195 |         max_length=100,
  196 |         # MeasurementUnits is constructed programmatically, so mypy can't see its fields
  197 |         choices=MeasurementUnits.CHOICES,  # type: ignore[attr-defined]
  198 |         blank=True,
  199 |         null=True,
  200 |     )
  201 |     value_required = models.BooleanField(default=False, blank=True)
  202 |     is_variant_only = models.BooleanField(default=False, blank=True)
  203 |     visible_in_storefront = models.BooleanField(default=True, blank=True)
  204 | 
  205 |     max_sort_order = models.IntegerField(default=None, null=True, blank=True)
  206 | 
  207 |     objects = AttributeManager()
  208 | 
  209 |     class Meta(ModelWithMetadata.Meta):
  210 |         ordering = ("slug",)
  211 |         indexes = [
  212 |             *ModelWithMetadata.Meta.indexes,
  213 |             GinIndex(
  214 |                 name="attribute_gin",
  215 |                 # `opclasses` and `fields` should be the same length
  216 |                 fields=["slug", "name", "type", "input_type", "entity_type", "unit"],
  217 |                 opclasses=["gin_trgm_ops"] * 6,
  218 |             ),
  219 |         ]
  220 | 
  221 |     def __str__(self) -> str:
  222 |         return self.name
  223 | 
  224 |     def has_values(self) -> bool:
  225 |         return self.values.exists()
  226 | 
  227 | 
  228 | class AttributeTranslation(Translation):
  229 |     attribute = models.ForeignKey(
  230 |         Attribute, related_name="translations", on_delete=models.CASCADE
  231 |     )
  232 |     name = models.CharField(max_length=255)
  233 | 
  234 |     class Meta:
  235 |         unique_together = (("language_code", "attribute"),)
  236 | 
  237 |     def __repr__(self):
  238 |         class_ = type(self)
  239 |         return f"{class_.__name__}(pk={self.pk!r}, name={self.name!r}, attribute_pk={self.attribute_id!r})"
  240 | 
  241 |     def __str__(self) -> str:
  242 |         return self.name
  243 | 
  244 |     def get_translated_object_id(self):
  245 |         return "Attribute", self.attribute_id
  246 | 
  247 |     def get_translated_keys(self):
  248 |         return {"name": self.name}
  249 | 
  250 | 
  251 | class AttributeValueManager(models.Manager):
  252 |     def _prepare_query_for_bulk_operation(self, objects_data):
  253 |         query_params = models.Q()
  254 | 
  255 |         for obj in objects_data:
  256 |             defaults = obj.pop("defaults")
  257 |             query_params |= models.Q(**obj)
  258 |             obj["defaults"] = defaults
  259 | 
  260 |         return self.filter(query_params)
  261 | 
  262 |     def _is_correct_record(self, record, obj):
  263 |         is_correct_record = (
  264 |             getattr(record, field_name) == field_value
  265 |             for field_name, field_value in obj.items()
  266 |             if field_name != "defaults"
  267 |         )
  268 |         return all(is_correct_record)
  269 | 
  270 |     def bulk_get_or_create(self, objects_data):
  271 |         # this method mimics django's queryset.get_or_create method on bulk objects
  272 |         # instead of performing it one by one
  273 |         # https://docs.djangoproject.com/en/5.0/ref/models/querysets/#get-or-create
  274 | 
  275 |         results = []
  276 |         objects_not_in_db: list[AttributeValue] = []
  277 | 
  278 |         # prepare a list that will save order index of attribute values
  279 |         objects_enumerated = list(enumerate(objects_data))
  280 |         query = self._prepare_query_for_bulk_operation(objects_data)
  281 | 
  282 |         # iterate over all records in db and check if they match any of objects data
  283 |         for record in query.iterator(chunk_size=1000):
  284 |             # iterate over all objects data and check if they match any of records in db
  285 |             for index, obj in objects_enumerated:
  286 |                 if self._is_correct_record(record, obj):
  287 |                     # upon finding existing record add it to results
  288 |                     results.append((index, record))
  289 |                     # remove it from objects list, so it won't be added to new records
  290 |                     objects_enumerated.remove((index, obj))
  291 | 
  292 |                     break
  293 | 
  294 |         # add what is left to the list of new records
  295 |         self._add_new_records(objects_enumerated, objects_not_in_db, results)
  296 |         # sort results by index as db record order might be different from sort_order
  297 |         results.sort()
  298 |         results = [obj for index, obj in results]
  299 | 
  300 |         if objects_not_in_db:
  301 |             # After migrating to Django 4.0 we should use `update_conflicts` instead
  302 |             # of `ignore_conflicts`
  303 |             # https://docs.djangoproject.com/en/4.1/ref/models/querysets/#bulk-create
  304 |             self.bulk_create(
  305 |                 objects_not_in_db,  # type: ignore[arg-type]
  306 |                 ignore_conflicts=True,
  307 |             )
  308 | 
  309 |         return results
  310 | 
  311 |     def bulk_update_or_create(self, objects_data):
  312 |         # this method mimics django's queryset.update_or_create method on bulk objects
  313 |         # https://docs.djangoproject.com/en/5.0/ref/models/querysets/#update-or-create
  314 |         results = []
  315 |         objects_not_in_db: list[AttributeValue] = []
  316 |         objects_to_be_updated = []
  317 |         update_fields = set()
  318 |         objects_enumerated = list(enumerate(objects_data))
  319 |         query = self._prepare_query_for_bulk_operation(objects_data)
  320 | 
  321 |         # iterate over all records in db and check if they match any of objects data
  322 |         for record in query.iterator(chunk_size=1000):
  323 |             # iterate over all objects data and check if they match any of records in db
  324 |             for index, obj in objects_enumerated:
  325 |                 if self._is_correct_record(record, obj):
  326 |                     # upon finding a matching record, update it with defaults
  327 |                     for key, value in obj["defaults"].items():
  328 |                         setattr(record, key, value)
  329 |                         update_fields.add(key)
  330 | 
  331 |                     # add it to results and objects to be updated
  332 |                     results.append((index, record))
  333 | 
  334 |                     # add it to objects to be updated, so it can be bulk updated later
  335 |                     objects_to_be_updated.append(record)
  336 | 
  337 |                     # remove it from objects data, so it won't be added to new records
  338 |                     objects_enumerated.remove((index, obj))
  339 | 
  340 |                     break
  341 | 
  342 |         # add what is left to the list of new records
  343 |         self._add_new_records(objects_enumerated, objects_not_in_db, results)
  344 | 
  345 |         # sort results by index as db record order might be different from sort_order
  346 |         results.sort()
  347 |         results = [obj for index, obj in results]
  348 | 
  349 |         if objects_not_in_db:
  350 |             # After migrating to Django 4.0 we should use `update_conflicts` instead
  351 |             # of `ignore_conflicts`
  352 |             # https://docs.djangoproject.com/en/4.1/ref/models/querysets/#bulk-create
  353 |             self.bulk_create(
  354 |                 objects_not_in_db,  # type: ignore[arg-type]
  355 |                 ignore_conflicts=True,
  356 |             )
  357 | 
  358 |         if objects_to_be_updated:
  359 |             from ..lock_objects import attribute_value_qs_select_for_update
  360 | 
  361 |             with transaction.atomic():
  362 |                 _locked_ids = list(
  363 |                     attribute_value_qs_select_for_update()
  364 |                     .filter(pk__in=[obj.pk for obj in objects_to_be_updated])
  365 |                     .values_list("pk", flat=True)
  366 |                 )
  367 |                 self.bulk_update(
  368 |                     objects_to_be_updated,
  369 |                     fields=update_fields,
  370 |                 )
  371 | 
  372 |         return results
  373 | 
  374 |     def _add_new_records(self, objects_enumerated, objects_not_in_db, results):
  375 |         for index, obj in objects_enumerated:
  376 |             # updating object data with defaults as they contain new values
  377 |             defaults = obj.pop("defaults")
  378 |             obj.update(defaults)
  379 | 
  380 |             # add new record to the list of new records, so it can be bulk created later
  381 |             record = self.model(**obj)
  382 |             objects_not_in_db.append(record)
  383 |             results.append((index, record))
  384 | 
  385 | 
  386 | class AttributeValue(ModelWithExternalReference):
  387 |     name = models.CharField(max_length=250)
  388 |     # keeps hex code color value in #RRGGBBAA format
  389 |     value = models.CharField(max_length=255, blank=True, default="")
  390 |     slug = models.SlugField(max_length=255, allow_unicode=True)
  391 |     file_url = models.URLField(null=True, blank=True)
  392 |     content_type = models.CharField(max_length=50, null=True, blank=True)
  393 |     attribute = models.ForeignKey(
  394 |         Attribute, related_name="values", on_delete=models.CASCADE
  395 |     )
  396 |     rich_text = SanitizedJSONField(blank=True, null=True, sanitizer=clean_editorjs)
  397 |     plain_text = models.TextField(
  398 |         blank=True,
  399 |         null=True,
  400 |     )
  401 |     boolean = models.BooleanField(blank=True, null=True)
  402 |     date_time = models.DateTimeField(blank=True, null=True)
  403 |     numeric = models.FloatField(null=True, blank=True)
  404 | 
  405 |     reference_product = models.ForeignKey(
  406 |         Product,
  407 |         related_name="references",
  408 |         on_delete=models.CASCADE,
  409 |         null=True,
  410 |         blank=True,
  411 |     )
  412 | 
  413 |     reference_variant = models.ForeignKey(
  414 |         ProductVariant,
  415 |         related_name="references",
  416 |         on_delete=models.CASCADE,
  417 |         null=True,
  418 |         blank=True,
  419 |     )
  420 | 
  421 |     reference_collection = models.ForeignKey(
  422 |         Collection,
  423 |         related_name="references",
  424 |         on_delete=models.CASCADE,
  425 |         null=True,
  426 |         blank=True,
  427 |     )
  428 | 
  429 |     reference_category = models.ForeignKey(
  430 |         Category,
  431 |         related_name="references",
  432 |         on_delete=models.CASCADE,
  433 |         null=True,
  434 |         blank=True,
  435 |     )
  436 | 
  437 |     reference_page = models.ForeignKey(
  438 |         Page, related_name="references", on_delete=models.CASCADE, null=True, blank=True
  439 |     )
  440 | 
  441 |     sort_order = models.IntegerField(editable=False, db_index=True, null=True)
  442 | 
  443 |     objects = AttributeValueManager()
  444 | 
  445 |     class Meta:
  446 |         ordering = ("sort_order", "pk")
  447 |         unique_together = ("slug", "attribute")
  448 |         indexes = [
  449 |             GinIndex(
  450 |                 name="attribute_search_gin",
  451 |                 # `opclasses` and `fields` should be the same length
  452 |                 fields=["name", "slug"],
  453 |                 opclasses=["gin_trgm_ops"] * 2,
  454 |             ),
  455 |             BTreeIndex(
  456 |                 fields=["numeric"],
  457 |                 name="attribute_value_numeric_idx",
  458 |             ),
  459 |         ]
  460 | 
  461 |     def __str__(self) -> str:
  462 |         return self.name
  463 | 
  464 |     @property
  465 |     def input_type(self):
  466 |         return self.attribute.input_type
  467 | 
  468 |     def get_ordering_queryset(self):
  469 |         return self.attribute.values.all()
  470 | 
  471 |     @transaction.atomic
  472 |     def save(self, *args, **kwargs):
  473 |         if self.pk is None or self.sort_order is None:
  474 |             self.set_current_sorting_order()
  475 | 
  476 |         super().save(*args, **kwargs)
  477 | 
  478 |     @transaction.atomic
  479 |     def delete(self, *args, **kwargs):
  480 |         if self.sort_order is not None:
  481 |             qs = self.get_ordering_queryset()
  482 |             if qs.filter(sort_order__gt=self.sort_order).update(
  483 |                 sort_order=F("sort_order") - 1
  484 |             ):
  485 |                 if self.attribute.max_sort_order is None:
  486 |                     value = self._calculate_sort_order_value()
  487 |                     self.attribute.max_sort_order = max(value - 1, 0)
  488 |                     self.attribute.save(update_fields=["max_sort_order"])
  489 |                 else:
  490 |                     Attribute.objects.filter(pk=self.attribute.pk).update(
  491 |                         max_sort_order=Case(
  492 |                             When(
  493 |                                 Q(max_sort_order__gt=0),
  494 |                                 then=F("max_sort_order") - 1,
  495 |                             ),
  496 |                             default=Value(0),
  497 |                         )
  498 |                     )
  499 | 
  500 |         super().delete(*args, **kwargs)
  501 | 
  502 |     def _calculate_sort_order_value(self):
  503 |         qs = self.get_ordering_queryset()
  504 |         existing_max = SortableModel.get_max_sort_order(qs)
  505 |         return -1 if existing_max is None else existing_max
  506 | 
  507 |     def _save_new_max_sort_order(self, value):
  508 |         self.sort_order = value
  509 |         self.attribute.max_sort_order = value
  510 |         self.attribute.save(update_fields=["max_sort_order"])
  511 | 
  512 |     def set_current_sorting_order(self):
  513 |         if self.attribute.max_sort_order is None:
  514 |             value = self._calculate_sort_order_value()
  515 |             self._save_new_max_sort_order(value + 1)
  516 |         else:
  517 |             Attribute.objects.filter(pk=self.attribute.pk).update(
  518 |                 max_sort_order=F("max_sort_order") + 1
  519 |             )
  520 |             self.attribute.refresh_from_db()
  521 |             self.sort_order = self.attribute.max_sort_order
  522 | 
  523 | 
  524 | class AttributeValueTranslation(Translation):
  525 |     attribute_value = models.ForeignKey(
  526 |         AttributeValue, related_name="translations", on_delete=models.CASCADE
  527 |     )
  528 |     name = models.CharField(max_length=250)
  529 |     rich_text = SanitizedJSONField(blank=True, null=True, sanitizer=clean_editorjs)
  530 |     plain_text = models.TextField(
  531 |         blank=True,
  532 |         null=True,
  533 |     )
  534 | 
  535 |     class Meta:
  536 |         unique_together = (("language_code", "attribute_value"),)
  537 | 
  538 |     def __repr__(self) -> str:
  539 |         class_ = type(self)
  540 |         return f"{class_.__name__}(pk={self.pk!r}, name={self.name!r}, attribute_value_pk={self.attribute_value_id!r})"
  541 | 
  542 |     def __str__(self) -> str:
  543 |         return self.name
  544 | 
  545 |     def get_translated_object_id(self):
  546 |         return "AttributeValue", self.attribute_value_id
  547 | 
  548 |     def get_translated_keys(self):
  549 |         return {"name": self.name, "rich_text": self.rich_text}
  550 | 
  551 |     def get_translation_context(self):
  552 |         context = {}
  553 |         attribute_value = self.attribute_value
  554 |         attribute = attribute_value.attribute
  555 |         context["attribute_id"] = attribute.id
  556 |         if attribute.input_type in AttributeInputType.TYPES_WITH_UNIQUE_VALUES:
  557 |             if attribute.type == AttributeType.PRODUCT_TYPE:
  558 |                 if assigned_variant_attribute_value := (
  559 |                     attribute_value.variantvalueassignment.first()
  560 |                 ):
  561 |                     if variant := assigned_variant_attribute_value.assignment.variant:
  562 |                         context["product_variant_id"] = variant.id
  563 |                         context["product_id"] = variant.product_id
  564 |                 elif assigned_product_attribute_value := (
  565 |                     attribute_value.productvalueassignment.first()
  566 |                 ):
  567 |                     if product_id := assigned_product_attribute_value.product_id:
  568 |                         context["product_id"] = product_id
  569 |             elif attribute.type == AttributeType.PAGE_TYPE:
  570 |                 if assigned_page_attribute_value := (
  571 |                     attribute_value.pagevalueassignment.first()
  572 |                 ):
  573 |                     if page := assigned_page_attribute_value.page:
  574 |                         context["page_id"] = page.id
  575 |                         if page_type_id := page.page_type_id:
  576 |                             context["page_type_id"] = page_type_id
  577 |         return context
```

### File: `saleor/graphql/attribute/types.py`

```python
    1 | from datetime import date, datetime
    2 | from typing import cast
    3 | 
    4 | import graphene
    5 | from promise import Promise
    6 | 
    7 | from ...attribute import AttributeEntityType, AttributeInputType, models
    8 | from ...page import models as page_models
    9 | from ...permission.enums import (
   10 |     PagePermissions,
   11 |     PageTypePermissions,
   12 |     ProductPermissions,
   13 |     ProductTypePermissions,
   14 | )
   15 | from ...product import models as product_models
   16 | from ..core import ResolveInfo
   17 | from ..core.connection import (
   18 |     CountableConnection,
   19 |     create_connection_slice,
   20 |     filter_connection_queryset,
   21 | )
   22 | from ..core.const import DEFAULT_NESTED_LIST_LIMIT
   23 | from ..core.context import (
   24 |     ChannelContext,
   25 |     ChannelQsContext,
   26 |     get_database_connection_name,
   27 | )
   28 | from ..core.descriptions import (
   29 |     ADDED_IN_322,
   30 |     DEPRECATED_IN_3X_INPUT,
   31 |     NESTED_QUERY_LIMIT_DESCRIPTION,
   32 | )
   33 | from ..core.doc_category import DOC_CATEGORY_ATTRIBUTES
   34 | from ..core.enums import LanguageCodeEnum, MeasurementUnitsEnum
   35 | from ..core.fields import ConnectionField, FilterConnectionField, JSONString
   36 | from ..core.scalars import JSON, Date, DateTime, PositiveInt
   37 | from ..core.types import (
   38 |     BaseInputObjectType,
   39 |     BaseInterface,
   40 |     BaseObjectType,
   41 |     DateRangeInput,
   42 |     DateTimeRangeInput,
   43 |     File,
   44 |     IntRangeInput,
   45 |     NonNullList,
   46 | )
   47 | from ..core.types.context import ChannelContextType, ChannelContextTypeForObjectType
   48 | from ..decorators import check_attribute_required_permissions
   49 | from ..meta.types import ObjectWithMetadata
   50 | from ..page.dataloaders import PageByIdLoader
   51 | from ..product.dataloaders.products import (
   52 |     CategoryByIdLoader,
   53 |     CollectionByIdLoader,
   54 |     ProductByIdLoader,
   55 |     ProductVariantByIdLoader,
   56 | )
   57 | from ..translations.dataloaders import (
   58 |     AttributeValueTranslationByIdAndLanguageCodeLoader,
   59 | )
   60 | from ..translations.fields import TranslationField
   61 | from ..translations.types import AttributeTranslation, AttributeValueTranslation
   62 | from .dataloaders.assigned_attributes import (
   63 |     AttributeValuesByPageIdAndAttributeIdAndLimitLoader,
   64 |     AttributeValuesByProductIdAndAttributeIdAndLimitLoader,
   65 |     AttributeValuesByUserIdAndAttributeIdAndLimitLoader,
   66 |     AttributeValuesByVariantIdAndAttributeIdAndLimitLoader,
   67 | )
   68 | from .dataloaders.attributes import (
   69 |     AttributesByAttributeId,
   70 | )
   71 | from .dataloaders.reference_types import (
   72 |     AttributeReferencePageTypesByAttributeIdAndLimitLoader,
   73 |     AttributeReferenceProductTypesByAttributeIdAndLimitLoader,
   74 | )
   75 | from .descriptions import AttributeDescriptions, AttributeValueDescriptions
   76 | from .enums import AttributeEntityTypeEnum, AttributeInputTypeEnum, AttributeTypeEnum
   77 | from .filters import (
   78 |     AttributeValueFilterInput,
   79 |     AttributeValueWhereInput,
   80 |     search_attribute_values,
   81 | )
   82 | from .shared_filters import AssignedAttributeValueInput
   83 | from .sorters import AttributeChoicesSortingInput
   84 | from .utils.shared import ENTITY_TYPE_MAPPING, AssignedAttributeData
   85 | 
   86 | 
   87 | def get_reference_pk(attribute, root: models.AttributeValue) -> None | int:
   88 |     if attribute.input_type not in [
   89 |         AttributeInputType.REFERENCE,
   90 |         AttributeInputType.SINGLE_REFERENCE,
   91 |     ]:
   92 |         return None
   93 |     reference_field = ENTITY_TYPE_MAPPING[attribute.entity_type].value_field
   94 |     reference_pk = getattr(root, f"{reference_field}_id", None)
   95 |     if reference_pk is None:
   96 |         return None
   97 |     return reference_pk
   98 | 
   99 | 
  100 | def _resolve_referenced_product_name(
  101 |     reference_product_id: int | None, info: ResolveInfo
  102 | ) -> Promise[None | str]:
  103 |     if not reference_product_id:
  104 |         return Promise.resolve(None)
  105 |     return (
  106 |         ProductByIdLoader(info.context)
  107 |         .load(reference_product_id)
  108 |         .then(lambda product: product.name if product else None)
  109 |     )
  110 | 
  111 | 
  112 | def _resolve_referenced_product_variant_name(
  113 |     reference_variant_id: int | None, info: ResolveInfo
  114 | ) -> Promise[None | str]:
  115 |     if not reference_variant_id:
  116 |         return Promise.resolve(None)
  117 | 
  118 |     def resolve_variant_name(variant):
  119 |         if variant is None:
  120 |             return None
  121 |         return _resolve_referenced_product_name(variant.product_id, info).then(
  122 |             lambda product_name: f"{product_name}: {variant.name}"
  123 |         )
  124 | 
  125 |     return (
  126 |         ProductVariantByIdLoader(info.context)
  127 |         .load(reference_variant_id)
  128 |         .then(resolve_variant_name)
  129 |     )
  130 | 
  131 | 
  132 | def _resolve_referenced_page_name(
  133 |     reference_page_id: int | None, info: ResolveInfo
  134 | ) -> Promise[None | str]:
  135 |     if not reference_page_id:
  136 |         return Promise.resolve(None)
  137 |     return (
  138 |         PageByIdLoader(info.context)
  139 |         .load(reference_page_id)
  140 |         .then(lambda page: page.title if page else None)
  141 |     )
  142 | 
  143 | 
  144 | class AttributeValue(ChannelContextType[models.AttributeValue]):
  145 |     id = graphene.GlobalID(required=True, description="The ID of the attribute value.")
  146 |     name = graphene.String(description=AttributeValueDescriptions.NAME)
  147 |     slug = graphene.String(description=AttributeValueDescriptions.SLUG)
  148 |     value = graphene.String(description=AttributeValueDescriptions.VALUE)
  149 |     translation = TranslationField(
  150 |         AttributeValueTranslation,
  151 |         type_name="attribute value",
  152 |         resolver=ChannelContextType.resolve_translation,
  153 |     )
  154 |     input_type = AttributeInputTypeEnum(description=AttributeDescriptions.INPUT_TYPE)
  155 |     reference = graphene.ID(description="The ID of the referenced object.")
  156 | 
  157 |     file = graphene.Field(
  158 |         File, description=AttributeValueDescriptions.FILE, required=False
  159 |     )
  160 |     rich_text = JSONString(
  161 |         description=AttributeValueDescriptions.RICH_TEXT, required=False
  162 |     )
  163 |     plain_text = graphene.String(
  164 |         description=AttributeValueDescriptions.PLAIN_TEXT, required=False
  165 |     )
  166 |     boolean = graphene.Boolean(
  167 |         description=AttributeValueDescriptions.BOOLEAN, required=False
  168 |     )
  169 |     date = Date(description=AttributeValueDescriptions.DATE, required=False)
  170 |     date_time = DateTime(
  171 |         description=AttributeValueDescriptions.DATE_TIME, required=False
  172 |     )
  173 |     external_reference = graphene.String(
  174 |         description="External ID of this attribute value.",
  175 |         required=False,
  176 |     )
  177 | 
  178 |     class Meta:
  179 |         default_resolver = ChannelContextType.resolver_with_context
  180 |         description = "Represents a value of an attribute."
  181 |         interfaces = [graphene.relay.Node]
  182 |         model = models.AttributeValue
  183 | 
  184 |     @staticmethod
  185 |     def resolve_name(root: ChannelContext[models.AttributeValue], info: ResolveInfo):
  186 |         attr_value = root.node
  187 | 
  188 |         if attr_value.reference_product_id:
  189 |             return _resolve_referenced_product_name(
  190 |                 attr_value.reference_product_id, info
  191 |             )
  192 |         if attr_value.reference_variant_id:
  193 |             return _resolve_referenced_product_variant_name(
  194 |                 attr_value.reference_variant_id, info
  195 |             )
  196 |         if attr_value.reference_page_id:
  197 |             return _resolve_referenced_page_name(attr_value.reference_page_id, info)
  198 |         return attr_value.name
  199 | 
  200 |     @staticmethod
  201 |     def resolve_input_type(
  202 |         root: ChannelContext[models.AttributeValue], info: ResolveInfo
  203 |     ):
  204 |         attr_value = root.node
  205 |         return (
  206 |             AttributesByAttributeId(info.context)
  207 |             .load(attr_value.attribute_id)
  208 |             .then(lambda attribute: attribute.input_type)
  209 |         )
  210 | 
  211 |     @staticmethod
  212 |     def resolve_file(
  213 |         root: ChannelContext[models.AttributeValue], _info: ResolveInfo
  214 |     ) -> None | File:
  215 |         attr_value = root.node
  216 |         if not attr_value.file_url:
  217 |             return None
  218 |         return File(url=attr_value.file_url, content_type=attr_value.content_type)
  219 | 
  220 |     @staticmethod
  221 |     def resolve_reference(
  222 |         root: ChannelContext[models.AttributeValue], info: ResolveInfo
  223 |     ):
  224 |         attr_value = root.node
  225 | 
  226 |         def prepare_reference(attribute) -> None | str:
  227 |             reference_pk = get_reference_pk(attribute, attr_value)
  228 |             if reference_pk is None:
  229 |                 return None
  230 |             return graphene.Node.to_global_id(attribute.entity_type, reference_pk)
  231 | 
  232 |         return (
  233 |             AttributesByAttributeId(info.context)
  234 |             .load(attr_value.attribute_id)
  235 |             .then(prepare_reference)
  236 |         )
  237 | 
  238 |     @staticmethod
  239 |     def resolve_date_time(
  240 |         root: ChannelContext[models.AttributeValue], info: ResolveInfo
  241 |     ):
  242 |         attr_value = root.node
  243 | 
  244 |         def _resolve_date(attribute):
  245 |             if attribute.input_type == AttributeInputType.DATE_TIME:
  246 |                 return attr_value.date_time
  247 |             return None
  248 | 
  249 |         return (
  250 |             AttributesByAttributeId(info.context)
  251 |             .load(attr_value.attribute_id)
  252 |             .then(_resolve_date)
  253 |         )
  254 | 
  255 |     @staticmethod
  256 |     def resolve_date(root: ChannelContext[models.AttributeValue], info: ResolveInfo):
  257 |         attr_value = root.node
  258 | 
  259 |         def _resolve_date(attribute):
  260 |             if attribute.input_type == AttributeInputType.DATE:
  261 |                 return attr_value.date_time
  262 |             return None
  263 | 
  264 |         return (
  265 |             AttributesByAttributeId(info.context)
  266 |             .load(attr_value.attribute_id)
  267 |             .then(_resolve_date)
  268 |         )
  269 | 
  270 | 
  271 | class AttributeValueCountableConnection(CountableConnection):
  272 |     class Meta:
  273 |         doc_category = DOC_CATEGORY_ATTRIBUTES
  274 |         node = AttributeValue
  275 | 
  276 | 
  277 | class Attribute(ChannelContextType[models.Attribute]):
  278 |     id = graphene.GlobalID(required=True, description="The ID of the attribute.")
  279 |     input_type = AttributeInputTypeEnum(description=AttributeDescriptions.INPUT_TYPE)
  280 |     entity_type = AttributeEntityTypeEnum(
  281 |         description=AttributeDescriptions.ENTITY_TYPE, required=False
  282 |     )
  283 |     reference_types = NonNullList(
  284 |         "saleor.graphql.attribute.unions.ReferenceType",
  285 |         description=(
  286 |             "The reference types (product or page type) that are used to narrow down "
  287 |             "the choices of reference objects." + ADDED_IN_322
  288 |         ),
  289 |         required=False,
  290 |         limit=PositiveInt(
  291 |             description=NESTED_QUERY_LIMIT_DESCRIPTION,
  292 |             default_value=DEFAULT_NESTED_LIST_LIMIT,
  293 |         ),
  294 |     )
  295 | 
  296 |     name = graphene.String(description=AttributeDescriptions.NAME, required=True)
  297 |     slug = graphene.String(description=AttributeDescriptions.SLUG, required=True)
  298 |     type = AttributeTypeEnum(description=AttributeDescriptions.TYPE, required=True)
  299 |     unit = MeasurementUnitsEnum(description=AttributeDescriptions.UNIT)
  300 |     choices = FilterConnectionField(
  301 |         AttributeValueCountableConnection,
  302 |         sort_by=AttributeChoicesSortingInput(description="Sort attribute choices."),
  303 |         filter=AttributeValueFilterInput(
  304 |             description=(
  305 |                 f"Filtering options for attribute choices. {DEPRECATED_IN_3X_INPUT} "
  306 |                 "Use `where` filter instead."
  307 |             ),
  308 |         ),
  309 |         where=AttributeValueWhereInput(
  310 |             description="Where filtering options for attribute choices." + ADDED_IN_322
  311 |         ),
  312 |         search=graphene.String(description="Search attribute choices." + ADDED_IN_322),
  313 |         description=(
  314 |             "A list of predefined attribute choices available for selection. "
  315 |             "Available only for attributes with predefined choices."
  316 |         ),
  317 |     )
  318 | 
  319 |     value_required = graphene.Boolean(
  320 |         description=(
  321 |             f"{AttributeDescriptions.VALUE_REQUIRED} Requires one of the following "
  322 |             f"permissions: {PagePermissions.MANAGE_PAGES.name}, "
  323 |             f"{PageTypePermissions.MANAGE_PAGE_TYPES_AND_ATTRIBUTES.name}, "
  324 |             f"{ProductPermissions.MANAGE_PRODUCTS.name}, "
  325 |             f"{ProductTypePermissions.MANAGE_PRODUCT_TYPES_AND_ATTRIBUTES.name}."
  326 |         ),
  327 |         required=True,
  328 |     )
  329 |     visible_in_storefront = graphene.Boolean(
  330 |         description=(
  331 |             f"{AttributeDescriptions.VISIBLE_IN_STOREFRONT} Requires one of the "
  332 |             f"following permissions: {PagePermissions.MANAGE_PAGES.name}, "
  333 |             f"{PageTypePermissions.MANAGE_PAGE_TYPES_AND_ATTRIBUTES.name}, "
  334 |             f"{ProductPermissions.MANAGE_PRODUCTS.name}, "
  335 |             f"{ProductTypePermissions.MANAGE_PRODUCT_TYPES_AND_ATTRIBUTES.name}."
  336 |         ),
  337 |         required=True,
  338 |     )
  339 |     translation = TranslationField(
  340 |         AttributeTranslation,
  341 |         type_name="attribute",
  342 |         resolver=ChannelContextType.resolve_translation,
  343 |     )
  344 |     with_choices = graphene.Boolean(
  345 |         description=AttributeDescriptions.WITH_CHOICES, required=True
  346 |     )
  347 |     product_types = ConnectionField(
  348 |         "saleor.graphql.product.types.ProductTypeCountableConnection",
  349 |         required=True,
  350 |         description=(
  351 |             "A list of product types that use this attribute as a product attribute."
  352 |         ),
  353 |     )
  354 |     product_variant_types = ConnectionField(
  355 |         "saleor.graphql.product.types.ProductTypeCountableConnection",
  356 |         required=True,
  357 |         description=(
  358 |             "A list of product types that use this attribute "
  359 |             "as a product variant attribute."
  360 |         ),
  361 |     )
  362 |     external_reference = graphene.String(
  363 |         description="External ID of this attribute.",
  364 |         required=False,
  365 |     )
  366 | 
  367 |     class Meta:
  368 |         default_resolver = ChannelContextType.resolver_with_context
  369 |         description = (
  370 |             "Custom attribute of a product. Attributes can be assigned to products and "
  371 |             "variants at the product type level."
  372 |         )
  373 |         interfaces = [graphene.relay.Node, ObjectWithMetadata]
  374 |         model = models.Attribute
  375 | 
  376 |     @staticmethod
  377 |     def resolve_reference_types(
  378 |         root: ChannelContext[models.Attribute], info: ResolveInfo, limit: int, **kwargs
  379 |     ):
  380 |         attr = root.node
  381 |         if attr.entity_type in [
  382 |             AttributeEntityTypeEnum.PRODUCT.value,
  383 |             AttributeEntityTypeEnum.PRODUCT_VARIANT.value,
  384 |         ]:
  385 |             return AttributeReferenceProductTypesByAttributeIdAndLimitLoader(
  386 |                 info.context
  387 |             ).load((attr.id, limit))
  388 |         if attr.entity_type == AttributeEntityTypeEnum.PAGE.value:
  389 |             return AttributeReferencePageTypesByAttributeIdAndLimitLoader(
  390 |                 info.context
  391 |             ).load((attr.id, limit))
  392 |         return []
  393 | 
  394 |     @staticmethod
  395 |     def resolve_choices(
  396 |         root: ChannelContext[models.Attribute], info: ResolveInfo, **kwargs
  397 |     ):
  398 |         attr = root.node
  399 |         if attr.input_type in AttributeInputType.TYPES_WITH_CHOICES:
  400 |             qs = attr.values.using(get_database_connection_name(info.context)).all()
  401 |         else:
  402 |             qs = models.AttributeValue.objects.none()
  403 | 
  404 |         if search := kwargs.pop("search", None):
  405 |             qs = search_attribute_values(qs, search)
  406 | 
  407 |         channel_context_qs = ChannelQsContext(qs=qs, channel_slug=root.channel_slug)
  408 |         channel_context_qs = filter_connection_queryset(
  409 |             channel_context_qs, kwargs, allow_replica=info.context.allow_replica
  410 |         )
  411 |         return create_connection_slice(
  412 |             channel_context_qs, info, kwargs, AttributeValueCountableConnection
  413 |         )
  414 | 
  415 |     @staticmethod
  416 |     @check_attribute_required_permissions()
  417 |     def resolve_value_required(
  418 |         root: ChannelContext[models.Attribute], _info: ResolveInfo
  419 |     ):
  420 |         return root.node.value_required
  421 | 
  422 |     @staticmethod
  423 |     @check_attribute_required_permissions()
  424 |     def resolve_visible_in_storefront(
  425 |         root: ChannelContext[models.Attribute], _info: ResolveInfo
  426 |     ):
  427 |         return root.node.visible_in_storefront
  428 | 
  429 |     @staticmethod
  430 |     def resolve_with_choices(
  431 |         root: ChannelContext[models.Attribute], _info: ResolveInfo
  432 |     ):
  433 |         return root.node.input_type in AttributeInputType.TYPES_WITH_CHOICES
  434 | 
  435 |     @staticmethod
  436 |     def resolve_product_types(
  437 |         root: ChannelContext[models.Attribute], info: ResolveInfo, **kwargs
  438 |     ):
  439 |         from ..product.types import ProductTypeCountableConnection
  440 | 
  441 |         qs = root.node.product_types.using(
  442 |             get_database_connection_name(info.context)
  443 |         ).all()
  444 |         return create_connection_slice(qs, info, kwargs, ProductTypeCountableConnection)
  445 | 
  446 |     @staticmethod
  447 |     def resolve_product_variant_types(
  448 |         root: ChannelContext[models.Attribute], info: ResolveInfo, **kwargs
  449 |     ):
  450 |         from ..product.types import ProductTypeCountableConnection
  451 | 
  452 |         qs = root.node.product_variant_types.using(
  453 |             get_database_connection_name(info.context)
  454 |         ).all()
  455 |         return create_connection_slice(qs, info, kwargs, ProductTypeCountableConnection)
  456 | 
  457 | 
  458 | class AttributeCountableConnection(CountableConnection):
  459 |     class Meta:
  460 |         doc_category = DOC_CATEGORY_ATTRIBUTES
  461 |         node = Attribute
  462 | 
  463 | 
  464 | class AssignedVariantAttribute(BaseObjectType):
  465 |     attribute = graphene.Field(
  466 |         Attribute, description="Attribute assigned to variant.", required=True
  467 |     )
  468 |     variant_selection = graphene.Boolean(
  469 |         required=True,
  470 |         description=(
  471 |             "Determines, whether assigned attribute is "
  472 |             "allowed for variant selection. Supported variant types for "
  473 |             "variant selection are: "
  474 |             f"{AttributeInputType.ALLOWED_IN_VARIANT_SELECTION}"
  475 |         ),
  476 |     )
  477 | 
  478 |     class Meta:
  479 |         description = (
  480 |             "Represents assigned attribute to variant with variant selection attached."
  481 |         )
  482 |         doc_category = DOC_CATEGORY_ATTRIBUTES
  483 | 
  484 | 
  485 | class AttributeInput(BaseInputObjectType):
  486 |     slug = graphene.String(required=False, description=AttributeDescriptions.SLUG)
  487 |     value = AssignedAttributeValueInput(
  488 |         required=False,
  489 |         description=(
  490 |             "Filter by value of the attribute. Only one value input field is allowed. "
  491 |             "If provided more than one, the error will be raised. Cannot be combined "
  492 |             "with deprecated fields of `AttributeInput`. "
  493 |         ),
  494 |     )
  495 |     values = NonNullList(
  496 |         graphene.String,
  497 |         required=False,
  498 |         description=(
  499 |             "Slugs identifying the attributeValues associated with the Attribute. "
  500 |             "When specified, it filters the results to include only records with "
  501 |             "one of the matching values. Requires `slug` to be provided. "
  502 |             f" {DEPRECATED_IN_3X_INPUT} Use `value` instead."
  503 |         ),
  504 |     )
  505 |     values_range = graphene.Field(
  506 |         IntRangeInput,
  507 |         required=False,
  508 |         description=(
  509 |             AttributeValueDescriptions.VALUES_RANGE
  510 |             + " Requires `slug` to be provided. "
  511 |             f"{DEPRECATED_IN_3X_INPUT} Use `value` instead."
  512 |         ),
  513 |     )
  514 |     date_time = graphene.Field(
  515 |         DateTimeRangeInput,
  516 |         required=False,
  517 |         description=(
  518 |             AttributeValueDescriptions.DATE_TIME_RANGE
  519 |             + " Requires `slug` to be provided. "
  520 |             f"{DEPRECATED_IN_3X_INPUT} Use `value` instead."
  521 |         ),
  522 |     )
  523 |     date = graphene.Field(
  524 |         DateRangeInput,
  525 |         required=False,
  526 |         description=(
  527 |             AttributeValueDescriptions.DATE_RANGE + " Requires `slug` to be provided. "
  528 |             f"{DEPRECATED_IN_3X_INPUT} Use `value` instead."
  529 |         ),
  530 |     )
  531 |     boolean = graphene.Boolean(
  532 |         required=False,
  533 |         description=(
  534 |             AttributeDescriptions.BOOLEAN + " Requires `slug` to be provided. "
  535 |             f"{DEPRECATED_IN_3X_INPUT} Use `value` instead."
  536 |         ),
  537 |     )
  538 | 
  539 |     class Meta:
  540 |         doc_category = DOC_CATEGORY_ATTRIBUTES
  541 | 
  542 | 
  543 | class AttributeValueSelectableTypeInput(BaseInputObjectType):
  544 |     id = graphene.ID(required=False, description="ID of an attribute value.")
  545 |     external_reference = graphene.String(
  546 |         required=False, description="External reference of an attribute value."
  547 |     )
  548 |     value = graphene.String(
  549 |         required=False,
  550 |         description=(
  551 |             "The value or slug of an attribute to resolve. "
  552 |             "If the passed value is non-existent, it will be created."
  553 |         ),
  554 |     )
  555 | 
  556 |     class Meta:
  557 |         description = (
  558 |             "Represents attribute value.\n"
  559 |             "1. If ID is provided, then attribute value will be resolved by ID.\n"
  560 |             "2. If externalReference is provided, then attribute value will be "
  561 |             "resolved by external reference.\n"
  562 |             "3. If value is provided, then attribute value will be resolved by value. "
  563 |             "If this attribute value doesn't exist, then it will be created.\n"
  564 |             "4. If externalReference and value is provided then "
  565 |             "new attribute value will be created."
  566 |         )
  567 |         doc_category = DOC_CATEGORY_ATTRIBUTES
  568 | 
  569 | 
  570 | class AttributeValueInput(BaseInputObjectType):
  571 |     id = graphene.ID(description="ID of the selected attribute.", required=False)
  572 |     external_reference = graphene.String(
  573 |         description="External ID of this attribute.", required=False
  574 |     )
  575 |     values = NonNullList(
  576 |         graphene.String,
  577 |         required=False,
  578 |         description=(
  579 |             "The value or slug of an attribute to resolve. "
  580 |             "If the passed value is non-existent, it will be created. "
  581 |             + DEPRECATED_IN_3X_INPUT
  582 |         ),
  583 |     )
  584 |     dropdown = AttributeValueSelectableTypeInput(
  585 |         required=False,
  586 |         description="Attribute value ID or external reference.",
  587 |     )
  588 |     swatch = AttributeValueSelectableTypeInput(
  589 |         required=False,
  590 |         description="Attribute value ID or external reference.",
  591 |     )
  592 |     multiselect = NonNullList(
  593 |         AttributeValueSelectableTypeInput,
  594 |         required=False,
  595 |         description="List of attribute value IDs or external references.",
  596 |     )
  597 |     numeric = graphene.String(
  598 |         required=False,
  599 |         description="Numeric value of an attribute.",
  600 |     )
  601 |     file = graphene.String(
  602 |         required=False,
  603 |         description="URL of the file attribute. Every time, a new value is created.",
  604 |     )
  605 |     content_type = graphene.String(required=False, description="File content type.")
  606 |     reference = graphene.ID(
  607 |         required=False,
  608 |         description=(
  609 |             "ID of the referenced entity for single reference attribute." + ADDED_IN_322
  610 |         ),
  611 |     )
  612 |     references = NonNullList(
  613 |         graphene.ID,
  614 |         description="List of entity IDs that will be used as references.",
  615 |         required=False,
  616 |     )
  617 |     rich_text = JSONString(required=False, description="Text content in JSON format.")
  618 |     plain_text = graphene.String(required=False, description="Plain text content.")
  619 |     boolean = graphene.Boolean(
  620 |         required=False, description=AttributeValueDescriptions.BOOLEAN
  621 |     )
  622 |     date = Date(required=False, description=AttributeValueDescriptions.DATE)
  623 |     date_time = DateTime(
  624 |         required=False, description=AttributeValueDescriptions.DATE_TIME
  625 |     )
  626 | 
  627 |     class Meta:
  628 |         doc_category = DOC_CATEGORY_ATTRIBUTES
  629 | 
  630 | 
  631 | def get_attribute_values(
  632 |     root: AssignedAttributeData, info: ResolveInfo, limit: int | None
  633 | ) -> Promise[list[models.AttributeValue]]:
  634 |     if root.variant_id:
  635 |         return AttributeValuesByVariantIdAndAttributeIdAndLimitLoader(
  636 |             info.context
  637 |         ).load((root.variant_id, root.attribute.id, limit))
  638 |     if root.product_id:
  639 |         return AttributeValuesByProductIdAndAttributeIdAndLimitLoader(
  640 |             info.context
  641 |         ).load((root.product_id, root.attribute.id, limit))
  642 |     if root.page_id:
  643 |         return AttributeValuesByPageIdAndAttributeIdAndLimitLoader(info.context).load(
  644 |             (root.page_id, root.attribute.id, limit)
  645 |         )
  646 |     if root.user_id:
  647 |         return AttributeValuesByUserIdAndAttributeIdAndLimitLoader(info.context).load(
  648 |             (root.user_id, root.attribute.id, limit)
  649 |         )
  650 |     return Promise.resolve([])
  651 | 
  652 | 
  653 | class SelectedAttribute(ChannelContextTypeForObjectType):
  654 |     attribute = graphene.Field(
  655 |         Attribute,
  656 |         default_value=None,
  657 |         description=AttributeDescriptions.NAME,
  658 |         required=True,
  659 |     )
  660 |     values = NonNullList(
  661 |         AttributeValue, description="Values of an attribute.", required=True
  662 |     )
  663 | 
  664 |     class Meta:
  665 |         doc_category = DOC_CATEGORY_ATTRIBUTES
  666 |         description = "Represents an assigned attribute to an object."
  667 | 
  668 |     @staticmethod
  669 |     def resolve_attribute(
  670 |         root: AssignedAttributeData, _info: ResolveInfo
  671 |     ) -> ChannelContext[models.Attribute]:
  672 |         return ChannelContext(node=root.attribute, channel_slug=root.channel_slug)
  673 | 
  674 |     @staticmethod
  675 |     def resolve_values(
  676 |         root: AssignedAttributeData, info: ResolveInfo
  677 |     ) -> Promise[list[ChannelContext[models.AttributeValue]]]:
  678 |         def _wrap_with_channel_context(
  679 |             attribute_values: list[models.AttributeValue],
  680 |         ) -> list[ChannelContext[models.AttributeValue]]:
  681 |             if not attribute_values:
  682 |                 return []
  683 |             return [
  684 |                 ChannelContext(node=value, channel_slug=root.channel_slug)
  685 |                 for value in attribute_values
  686 |             ]
  687 | 
  688 |         return get_attribute_values(root, info, limit=None).then(
  689 |             _wrap_with_channel_context
  690 |         )
  691 | 
  692 | 
  693 | class AssignedAttribute(BaseInterface):
  694 |     attribute = graphene.Field(
  695 |         Attribute,
  696 |         default_value=None,
  697 |         description="Attribute assigned to an object.",
  698 |         required=True,
  699 |     )
  700 | 
  701 |     class Meta:
  702 |         doc_category = DOC_CATEGORY_ATTRIBUTES
  703 |         description = "Represents an attribute assigned to an object." + ADDED_IN_322
  704 | 
  705 |     @staticmethod
  706 |     def resolve_type(instance: AssignedAttributeData, _info):
  707 |         if instance.attribute.input_type == AttributeInputType.SINGLE_REFERENCE:
  708 |             entity_type = cast(str, instance.attribute.entity_type)
  709 |             return ASSIGNED_SINGLE_REFERENCE_MAP.get(entity_type)
  710 |         if instance.attribute.input_type == AttributeInputType.REFERENCE:
  711 |             entity_type = cast(str, instance.attribute.entity_type)
  712 |             return ASSIGNED_MULTI_REFERENCE_MAP.get(entity_type)
  713 |         attr_type = ASSIGNED_ATTRIBUTE_MAP[instance.attribute.input_type]
  714 |         return attr_type
  715 | 
  716 |     def resolve_attribute(root: AssignedAttributeData, _info: ResolveInfo):
  717 |         return ChannelContext(node=root.attribute, channel_slug=root.channel_slug)
  718 | 
  719 | 
  720 | class AssignedNumericAttribute(BaseObjectType):
  721 |     value = graphene.Float(
  722 |         required=False,
  723 |         description="The assigned numeric value.",
  724 |     )
  725 | 
  726 |     class Meta:
  727 |         interfaces = [AssignedAttribute]
  728 |         description = "Represents a numeric value of an attribute." + ADDED_IN_322
  729 |         doc_category = DOC_CATEGORY_ATTRIBUTES
  730 | 
  731 |     @staticmethod
  732 |     def resolve_value(
  733 |         root: AssignedAttributeData, info: ResolveInfo
  734 |     ) -> Promise[float | None]:
  735 |         def get_numeric_value(
  736 |             attribute_values: list[models.AttributeValue],
  737 |         ) -> float | None:
  738 |             if not attribute_values:
  739 |                 return None
  740 |             return attribute_values[0].numeric
  741 | 
  742 |         return get_attribute_values(root, info, limit=1).then(get_numeric_value)
  743 | 
  744 | 
  745 | class AssignedTextAttribute(BaseObjectType):
  746 |     value = graphene.Field(
  747 |         JSON,
  748 |         description="The assigned rich text content.",
  749 |         required=False,
  750 |     )
  751 | 
  752 |     translation = graphene.Field(
  753 |         JSON,
  754 |         language_code=graphene.Argument(
  755 |             LanguageCodeEnum,
  756 |             required=True,
  757 |         ),
  758 |         description="Translation of the rich text content in the specified language.",
  759 |         required=False,
  760 |     )
  761 | 
  762 |     class Meta:
  763 |         interfaces = [AssignedAttribute]
  764 |         description = "Represents text attribute." + ADDED_IN_322
  765 |         doc_category = DOC_CATEGORY_ATTRIBUTES
  766 | 
  767 |     @staticmethod
  768 |     def resolve_value(
  769 |         root: AssignedAttributeData, info: ResolveInfo
  770 |     ) -> Promise[JSON | None]:
  771 |         def get_rich_text(attribute_values: list[models.AttributeValue]) -> JSON | None:
  772 |             if not attribute_values:
  773 |                 return None
  774 |             return attribute_values[0].rich_text
  775 | 
  776 |         return get_attribute_values(root, info, limit=1).then(get_rich_text)
  777 | 
  778 |     @staticmethod
  779 |     def resolve_translation(
  780 |         root: AssignedAttributeData, info: ResolveInfo, *, language_code
  781 |     ) -> Promise[Promise[JSON | None] | None]:
  782 |         def get_translation(
  783 |             translation: AttributeValueTranslation | None,
  784 |         ) -> JSON | None:
  785 |             if translation is None:
  786 |                 return None
  787 |             return translation.rich_text
  788 | 
  789 |         def with_attribute_value(
  790 |             attribute_values: list[models.AttributeValue],
  791 |         ) -> Promise[JSON | None] | None:
  792 |             if not attribute_values:
  793 |                 return None
  794 |             return (
  795 |                 AttributeValueTranslationByIdAndLanguageCodeLoader(info.context)
  796 |                 .load((attribute_values[0].id, language_code))
  797 |                 .then(get_translation)
  798 |             )
  799 | 
  800 |         return get_attribute_values(root, info, limit=1).then(with_attribute_value)
  801 | 
  802 | 
  803 | class AssignedPlainTextAttribute(BaseObjectType):
  804 |     value = graphene.String(
  805 |         description="The assigned plain text content.",
  806 |         required=False,
  807 |     )
  808 | 
  809 |     translation = graphene.Field(
  810 |         graphene.String,
  811 |         language_code=graphene.Argument(
  812 |             LanguageCodeEnum,
  813 |             required=True,
  814 |         ),
  815 |         description="Translation of the plain text content in the specified language.",
  816 |         required=False,
  817 |     )
  818 | 
  819 |     class Meta:
  820 |         interfaces = [AssignedAttribute]
  821 |         description = "Represents plain text attribute." + ADDED_IN_322
  822 |         doc_category = DOC_CATEGORY_ATTRIBUTES
  823 | 
  824 |     @staticmethod
  825 |     def resolve_value(
  826 |         root: AssignedAttributeData, info: ResolveInfo
  827 |     ) -> Promise[str | None]:
  828 |         def get_plain_text(attribute_values: list[models.AttributeValue]) -> str | None:
  829 |             if not attribute_values:
  830 |                 return None
  831 |             return attribute_values[0].plain_text
  832 | 
  833 |         return get_attribute_values(root, info, limit=1).then(get_plain_text)
  834 | 
  835 |     @staticmethod
  836 |     def resolve_translation(
  837 |         root: AssignedAttributeData, info: ResolveInfo, *, language_code
  838 |     ) -> Promise[Promise[str | None] | None]:
  839 |         def get_translation(
  840 |             translation: AttributeValueTranslation | None,
  841 |         ) -> str | None:
  842 |             if translation is None:
  843 |                 return None
  844 |             return translation.plain_text
  845 | 
  846 |         def with_attribute_value(
  847 |             attribute_values: list[models.AttributeValue],
  848 |         ) -> Promise[str | None] | None:
  849 |             if not attribute_values:
  850 |                 return None
  851 |             return (
  852 |                 AttributeValueTranslationByIdAndLanguageCodeLoader(info.context)
  853 |                 .load((attribute_values[0].id, language_code))
  854 |                 .then(get_translation)
  855 |             )
  856 | 
  857 |         return get_attribute_values(root, info, limit=1).then(with_attribute_value)
  858 | 
  859 | 
  860 | class AssignedFileAttribute(BaseObjectType):
  861 |     value = graphene.Field(File, description="The assigned file.", required=False)
  862 | 
  863 |     class Meta:
  864 |         interfaces = [AssignedAttribute]
  865 |         description = "Represents file attribute." + ADDED_IN_322
  866 |         doc_category = DOC_CATEGORY_ATTRIBUTES
  867 | 
  868 |     @staticmethod
  869 |     def resolve_value(
  870 |         root: AssignedAttributeData, info: ResolveInfo
  871 |     ) -> Promise[File | None]:
  872 |         def get_file(attribute_values: list[models.AttributeValue]) -> File | None:
  873 |             if not attribute_values:
  874 |                 return None
  875 |             return File(
  876 |                 url=attribute_values[0].file_url,
  877 |                 content_type=attribute_values[0].content_type,
  878 |             )
  879 | 
  880 |         return get_attribute_values(root, info, limit=1).then(get_file)
  881 | 
  882 | 
  883 | class AssignedSinglePageReferenceAttribute(BaseObjectType):
  884 |     value = graphene.Field(
  885 |         "saleor.graphql.page.types.Page",
  886 |         description="The assigned page reference.",
  887 |         required=False,
  888 |     )
  889 | 
  890 |     class Meta:
  891 |         interfaces = [AssignedAttribute]
  892 |         description = "Represents single page reference attribute." + ADDED_IN_322
  893 |         doc_category = DOC_CATEGORY_ATTRIBUTES
  894 | 
  895 |     @staticmethod
  896 |     def resolve_value(
  897 |         root: AssignedAttributeData, info: ResolveInfo
  898 |     ) -> Promise[Promise[ChannelContext[page_models.Page]] | None]:
  899 |         def get_page(
  900 |             attribute_values: list[models.AttributeValue],
  901 |         ) -> Promise[ChannelContext[page_models.Page]] | None:
  902 |             if not attribute_values:
  903 |                 return None
  904 |             referenced_value = attribute_values[0]
  905 |             if not referenced_value.reference_page_id:
  906 |                 return None
  907 |             channel_slug = root.channel_slug
  908 |             return (
  909 |                 PageByIdLoader(info.context)
  910 |                 .load(referenced_value.reference_page_id)
  911 |                 .then(lambda page: ChannelContext(node=page, channel_slug=channel_slug))
  912 |             )
  913 | 
  914 |         return get_attribute_values(root, info, limit=1).then(get_page)
  915 | 
  916 | 
  917 | class AssignedSingleProductReferenceAttribute(BaseObjectType):
  918 |     value = graphene.Field(
  919 |         "saleor.graphql.product.types.Product",
  920 |         description="The assigned product reference.",
  921 |         required=False,
  922 |     )
  923 | 
  924 |     class Meta:
  925 |         interfaces = [AssignedAttribute]
  926 |         description = "Represents single product reference attribute." + ADDED_IN_322
  927 |         doc_category = DOC_CATEGORY_ATTRIBUTES
  928 | 
  929 |     @staticmethod
  930 |     def resolve_value(
  931 |         root: AssignedAttributeData, info: ResolveInfo
  932 |     ) -> Promise[Promise[ChannelContext[product_models.Product]] | None]:
  933 |         def get_product(
  934 |             attribute_values: list[models.AttributeValue],
  935 |         ) -> Promise[ChannelContext[product_models.Product]] | None:
  936 |             if not attribute_values:
  937 |                 return None
  938 |             referenced_value = attribute_values[0]
  939 |             if not referenced_value.reference_product_id:
  940 |                 return None
  941 |             channel_slug = root.channel_slug
  942 |             return (
  943 |                 ProductByIdLoader(info.context)
  944 |                 .load(referenced_value.reference_product_id)
  945 |                 .then(
  946 |                     lambda product: ChannelContext(
  947 |                         node=product, channel_slug=channel_slug
  948 |                     )
  949 |                 )
  950 |             )
  951 | 
  952 |         return get_attribute_values(root, info, limit=1).then(get_product)
  953 | 
  954 | 
  955 | class AssignedSingleProductVariantReferenceAttribute(BaseObjectType):
  956 |     value = graphene.Field(
  957 |         "saleor.graphql.product.types.ProductVariant",
  958 |         description="The assigned product variant reference.",
  959 |         required=False,
  960 |     )
  961 | 
  962 |     class Meta:
  963 |         interfaces = [AssignedAttribute]
  964 |         description = (
  965 |             "Represents single product variant reference attribute." + ADDED_IN_322
  966 |         )
  967 |         doc_category = DOC_CATEGORY_ATTRIBUTES
  968 | 
  969 |     @staticmethod
  970 |     def resolve_value(
  971 |         root: AssignedAttributeData, info: ResolveInfo
  972 |     ) -> Promise[Promise[ChannelContext[product_models.ProductVariant]] | None]:
  973 |         def get_variant(
  974 |             attribute_values: list[models.AttributeValue],
  975 |         ) -> Promise[ChannelContext[product_models.ProductVariant]] | None:
  976 |             if not attribute_values:
  977 |                 return None
  978 |             attr_value = attribute_values[0]
  979 |             if not attr_value.reference_variant_id:
  980 |                 return None
  981 | 
  982 |             channel_slug = root.channel_slug
  983 |             return (
  984 |                 ProductVariantByIdLoader(info.context)
  985 |                 .load(attr_value.reference_variant_id)
  986 |                 .then(
  987 |                     lambda product_variant: ChannelContext(
  988 |                         node=product_variant, channel_slug=channel_slug
  989 |                     )
  990 |                 )
  991 |             )
  992 | 
  993 |         return get_attribute_values(root, info, limit=1).then(get_variant)
  994 | 
  995 | 
  996 | class AssignedSingleCategoryReferenceAttribute(BaseObjectType):
  997 |     value = graphene.Field(
  998 |         "saleor.graphql.product.types.Category",
  999 |         description="The assigned category reference.",
 1000 |         required=False,
 1001 |     )
 1002 | 
 1003 |     class Meta:
 1004 |         interfaces = [AssignedAttribute]
 1005 |         description = "Represents single category reference attribute." + ADDED_IN_322
 1006 |         doc_category = DOC_CATEGORY_ATTRIBUTES
 1007 | 
 1008 |     @staticmethod
 1009 |     def resolve_value(
 1010 |         root: AssignedAttributeData, info: ResolveInfo
 1011 |     ) -> Promise[Promise[product_models.Category] | None]:
 1012 |         def get_category(
 1013 |             attribute_values: list[models.AttributeValue],
 1014 |         ) -> Promise[product_models.Category] | None:
 1015 |             if not attribute_values:
 1016 |                 return None
 1017 |             attr_value = attribute_values[0]
 1018 |             if not attr_value.reference_category_id:
 1019 |                 return None
 1020 |             return CategoryByIdLoader(info.context).load(
 1021 |                 attr_value.reference_category_id
 1022 |             )
 1023 | 
 1024 |         return get_attribute_values(root, info, limit=1).then(get_category)
 1025 | 
 1026 | 
 1027 | class AssignedSingleCollectionReferenceAttribute(BaseObjectType):
 1028 |     value = graphene.Field(
 1029 |         "saleor.graphql.product.types.Collection",
 1030 |         description="The assigned collection reference.",
 1031 |         required=False,
 1032 |     )
 1033 | 
 1034 |     class Meta:
 1035 |         interfaces = [AssignedAttribute]
 1036 |         description = "Represents single collection reference attribute." + ADDED_IN_322
 1037 |         doc_category = DOC_CATEGORY_ATTRIBUTES
 1038 | 
 1039 |     @staticmethod
 1040 |     def resolve_value(
 1041 |         root: AssignedAttributeData, info: ResolveInfo
 1042 |     ) -> Promise[Promise[ChannelContext[product_models.Collection]] | None]:
 1043 |         def get_collection(
 1044 |             attribute_values: list[models.AttributeValue],
 1045 |         ) -> Promise[ChannelContext[product_models.Collection]] | None:
 1046 |             if not attribute_values:
 1047 |                 return None
 1048 |             attr_value = attribute_values[0]
 1049 |             if not attr_value.reference_collection_id:
 1050 |                 return None
 1051 |             channel_slug = root.channel_slug
 1052 |             return (
 1053 |                 CollectionByIdLoader(info.context)
 1054 |                 .load(attr_value.reference_collection_id)
 1055 |                 .then(
 1056 |                     lambda collection: ChannelContext(
 1057 |                         node=collection, channel_slug=channel_slug
 1058 |                     )
 1059 |                 )
 1060 |             )
 1061 | 
 1062 |         return get_attribute_values(root, info, limit=1).then(get_collection)
 1063 | 
 1064 | 
 1065 | class AssignedMultiPageReferenceAttribute(BaseObjectType):
 1066 |     value = NonNullList(
 1067 |         "saleor.graphql.page.types.Page",
 1068 |         description="List of assigned page references.",
 1069 |         required=True,
 1070 |         limit=PositiveInt(
 1071 |             description=(
 1072 |                 "Maximum number of referenced pages to return. "
 1073 |                 f"Default is {DEFAULT_NESTED_LIST_LIMIT}."
 1074 |             ),
 1075 |             default_value=DEFAULT_NESTED_LIST_LIMIT,
 1076 |         ),
 1077 |     )
 1078 | 
 1079 |     class Meta:
 1080 |         interfaces = [AssignedAttribute]
 1081 |         description = "Represents multi page reference attribute." + ADDED_IN_322
 1082 |         doc_category = DOC_CATEGORY_ATTRIBUTES
 1083 | 
 1084 |     @staticmethod
 1085 |     def resolve_value(
 1086 |         root: AssignedAttributeData,
 1087 |         info: ResolveInfo,
 1088 |         limit: int = DEFAULT_NESTED_LIST_LIMIT,
 1089 |     ) -> Promise[Promise[list[ChannelContext[page_models.Page]]]]:
 1090 |         def _wrap_with_channel_context(
 1091 |             pages: list[page_models.Page],
 1092 |         ) -> list[ChannelContext[page_models.Page]]:
 1093 |             if not pages:
 1094 |                 return []
 1095 |             return [
 1096 |                 ChannelContext(node=page, channel_slug=root.channel_slug)
 1097 |                 for page in pages
 1098 |             ]
 1099 | 
 1100 |         def get_pages(
 1101 |             attribute_values: list[models.AttributeValue],
 1102 |         ) -> Promise[list[ChannelContext[page_models.Page]]]:
 1103 |             if not attribute_values:
 1104 |                 return Promise.resolve([])
 1105 |             page_ids = [
 1106 |                 value.reference_page_id
 1107 |                 for value in attribute_values
 1108 |                 if value.reference_page_id
 1109 |             ]
 1110 |             return (
 1111 |                 PageByIdLoader(info.context)
 1112 |                 .load_many(page_ids)
 1113 |                 .then(_wrap_with_channel_context)
 1114 |             )
 1115 | 
 1116 |         return get_attribute_values(root, info, limit=limit).then(get_pages)
 1117 | 
 1118 | 
 1119 | class AssignedMultiProductReferenceAttribute(BaseObjectType):
 1120 |     value = NonNullList(
 1121 |         "saleor.graphql.product.types.Product",
 1122 |         description="List of assigned product references.",
 1123 |         required=True,
 1124 |         limit=PositiveInt(
 1125 |             description=(
 1126 |                 "Maximum number of referenced products to return. "
 1127 |                 f"Default is {DEFAULT_NESTED_LIST_LIMIT}."
 1128 |             ),
 1129 |             default_value=DEFAULT_NESTED_LIST_LIMIT,
 1130 |         ),
 1131 |     )
 1132 | 
 1133 |     class Meta:
 1134 |         interfaces = [AssignedAttribute]
 1135 |         description = "Represents multi product reference attribute." + ADDED_IN_322
 1136 |         doc_category = DOC_CATEGORY_ATTRIBUTES
 1137 | 
 1138 |     @staticmethod
 1139 |     def resolve_value(
 1140 |         root: AssignedAttributeData,
 1141 |         info: ResolveInfo,
 1142 |         limit: int = DEFAULT_NESTED_LIST_LIMIT,
 1143 |     ) -> Promise[Promise[list[ChannelContext[product_models.Product]]]]:
 1144 |         def _wrap_with_channel_context(
 1145 |             products: list[product_models.Product],
 1146 |         ) -> list[ChannelContext[product_models.Product]]:
 1147 |             if not products:
 1148 |                 return []
 1149 |             return [
 1150 |                 ChannelContext(node=product, channel_slug=root.channel_slug)
 1151 |                 for product in products
 1152 |             ]
 1153 | 
 1154 |         def get_products(
 1155 |             attribute_values: list[models.AttributeValue],
 1156 |         ) -> Promise[list[ChannelContext[product_models.Product]]]:
 1157 |             if not attribute_values:
 1158 |                 return Promise.resolve([])
 1159 |             product_ids = [
 1160 |                 value.reference_product_id
 1161 |                 for value in attribute_values
 1162 |                 if value.reference_product_id
 1163 |             ]
 1164 |             return (
 1165 |                 ProductByIdLoader(info.context)
 1166 |                 .load_many(product_ids)
 1167 |                 .then(_wrap_with_channel_context)
 1168 |             )
 1169 | 
 1170 |         return get_attribute_values(root, info, limit=limit).then(get_products)
 1171 | 
 1172 | 
 1173 | class AssignedMultiProductVariantReferenceAttribute(BaseObjectType):
 1174 |     value = NonNullList(
 1175 |         "saleor.graphql.product.types.ProductVariant",
 1176 |         description="List of assigned product variant references.",
 1177 |         required=True,
 1178 |         limit=PositiveInt(
 1179 |             description=(
 1180 |                 "Maximum number of referenced product variants to return. "
 1181 |                 f"Default is {DEFAULT_NESTED_LIST_LIMIT}."
 1182 |             ),
 1183 |             default_value=DEFAULT_NESTED_LIST_LIMIT,
 1184 |         ),
 1185 |     )
 1186 | 
 1187 |     class Meta:
 1188 |         interfaces = [AssignedAttribute]
 1189 |         description = (
 1190 |             "Represents multi product variant reference attribute." + ADDED_IN_322
 1191 |         )
 1192 |         doc_category = DOC_CATEGORY_ATTRIBUTES
 1193 | 
 1194 |     @staticmethod
 1195 |     def resolve_value(
 1196 |         root: AssignedAttributeData,
 1197 |         info: ResolveInfo,
 1198 |         limit: int = DEFAULT_NESTED_LIST_LIMIT,
 1199 |     ) -> Promise[Promise[list[ChannelContext[product_models.ProductVariant]]]]:
 1200 |         def _wrap_with_channel_context(
 1201 |             variants: list[product_models.ProductVariant],
 1202 |         ) -> list[ChannelContext[product_models.ProductVariant]]:
 1203 |             if not variants:
 1204 |                 return []
 1205 |             return [
 1206 |                 ChannelContext(node=variant, channel_slug=root.channel_slug)
 1207 |                 for variant in variants
 1208 |             ]
 1209 | 
 1210 |         def get_variants(
 1211 |             attribute_values: list[models.AttributeValue],
 1212 |         ) -> Promise[list[ChannelContext[product_models.ProductVariant]]]:
 1213 |             if not attribute_values:
 1214 |                 return Promise.resolve([])
 1215 | 
 1216 |             variant_ids = [
 1217 |                 value.reference_variant_id
 1218 |                 for value in attribute_values
 1219 |                 if value.reference_variant_id
 1220 |             ]
 1221 |             return (
 1222 |                 ProductVariantByIdLoader(info.context)
 1223 |                 .load_many(variant_ids)
 1224 |                 .then(_wrap_with_channel_context)
 1225 |             )
 1226 | 
 1227 |         return get_attribute_values(root, info, limit=limit).then(get_variants)
 1228 | 
 1229 | 
 1230 | class AssignedMultiCategoryReferenceAttribute(BaseObjectType):
 1231 |     value = NonNullList(
 1232 |         "saleor.graphql.product.types.Category",
 1233 |         description="List of assigned category references.",
 1234 |         required=True,
 1235 |         limit=PositiveInt(
 1236 |             description=(
 1237 |                 "Maximum number of referenced categories to return. "
 1238 |                 f"Default is {DEFAULT_NESTED_LIST_LIMIT}."
 1239 |             ),
 1240 |             default_value=DEFAULT_NESTED_LIST_LIMIT,
 1241 |         ),
 1242 |     )
 1243 | 
 1244 |     class Meta:
 1245 |         interfaces = [AssignedAttribute]
 1246 |         description = "Represents multi category reference attribute." + ADDED_IN_322
 1247 |         doc_category = DOC_CATEGORY_ATTRIBUTES
 1248 | 
 1249 |     @staticmethod
 1250 |     def resolve_value(
 1251 |         root: AssignedAttributeData,
 1252 |         info: ResolveInfo,
 1253 |         limit: int = DEFAULT_NESTED_LIST_LIMIT,
 1254 |     ) -> Promise[Promise[list[product_models.Category]]]:
 1255 |         def get_categories(
 1256 |             attribute_values: list[models.AttributeValue],
 1257 |         ) -> Promise[list[product_models.Category]]:
 1258 |             if not attribute_values:
 1259 |                 return Promise.resolve([])
 1260 | 
 1261 |             category_ids = [
 1262 |                 value.reference_category_id
 1263 |                 for value in attribute_values
 1264 |                 if value.reference_category_id
 1265 |             ]
 1266 |             return CategoryByIdLoader(info.context).load_many(category_ids)
 1267 | 
 1268 |         return get_attribute_values(root, info, limit=limit).then(get_categories)
 1269 | 
 1270 | 
 1271 | class AssignedMultiCollectionReferenceAttribute(BaseObjectType):
 1272 |     value = NonNullList(
 1273 |         "saleor.graphql.product.types.Collection",
 1274 |         description="List of assigned collection references.",
 1275 |         required=True,
 1276 |         limit=PositiveInt(
 1277 |             description=(
 1278 |                 "Maximum number of referenced collections to return. "
 1279 |                 f"Default is {DEFAULT_NESTED_LIST_LIMIT}"
 1280 |             ),
 1281 |             default_value=DEFAULT_NESTED_LIST_LIMIT,
 1282 |         ),
 1283 |     )
 1284 | 
 1285 |     class Meta:
 1286 |         interfaces = [AssignedAttribute]
 1287 |         description = "Represents multi collection reference attribute." + ADDED_IN_322
 1288 |         doc_category = DOC_CATEGORY_ATTRIBUTES
 1289 | 
 1290 |     @staticmethod
 1291 |     def resolve_value(
 1292 |         root: AssignedAttributeData,
 1293 |         info: ResolveInfo,
 1294 |         limit: int = DEFAULT_NESTED_LIST_LIMIT,
 1295 |     ) -> Promise[Promise[list[ChannelContext[product_models.Collection]]]]:
 1296 |         def _wrap_with_channel_context(
 1297 |             collections: list[product_models.Collection],
 1298 |         ) -> list[ChannelContext[product_models.Collection]]:
 1299 |             if not collections:
 1300 |                 return []
 1301 |             return [
 1302 |                 ChannelContext(node=collection, channel_slug=root.channel_slug)
 1303 |                 for collection in collections
 1304 |             ]
 1305 | 
 1306 |         def get_collections(
 1307 |             attribute_values: list[models.AttributeValue],
 1308 |         ) -> Promise[list[ChannelContext[product_models.Collection]]]:
 1309 |             if not attribute_values:
 1310 |                 return Promise.resolve([])
 1311 | 
 1312 |             collection_ids = [
 1313 |                 value.reference_collection_id
 1314 |                 for value in attribute_values
 1315 |                 if value.reference_collection_id
 1316 |             ]
 1317 |             return (
 1318 |                 CollectionByIdLoader(info.context)
 1319 |                 .load_many(collection_ids)
 1320 |                 .then(_wrap_with_channel_context)
 1321 |             )
 1322 | 
 1323 |         return get_attribute_values(root, info, limit=limit).then(get_collections)
 1324 | 
 1325 | 
 1326 | class AssignedChoiceAttributeValue(BaseObjectType):
 1327 |     name = graphene.String(description=AttributeValueDescriptions.NAME)
 1328 |     slug = graphene.String(description=AttributeValueDescriptions.SLUG)
 1329 |     translation = graphene.String(
 1330 |         language_code=graphene.Argument(
 1331 |             LanguageCodeEnum,
 1332 |             required=True,
 1333 |         ),
 1334 |         description="Translation of the name.",
 1335 |         required=False,
 1336 |     )
 1337 | 
 1338 |     class Meta:
 1339 |         description = (
 1340 |             "Represents a single choice value of the attribute." + ADDED_IN_322
 1341 |         )
 1342 |         doc_category = DOC_CATEGORY_ATTRIBUTES
 1343 | 
 1344 |     @staticmethod
 1345 |     def resolve_translation(
 1346 |         root: AttributeValue, info: ResolveInfo, *, language_code
 1347 |     ) -> Promise[str | None] | None:
 1348 |         return (
 1349 |             AttributeValueTranslationByIdAndLanguageCodeLoader(info.context)
 1350 |             .load((root.id, language_code))
 1351 |             .then(lambda translation: translation.name if translation else None)
 1352 |         )
 1353 | 
 1354 | 
 1355 | class AssignedSingleChoiceAttribute(BaseObjectType):
 1356 |     value = graphene.Field(
 1357 |         AssignedChoiceAttributeValue,
 1358 |         required=False,
 1359 |         description="The assigned choice value.",
 1360 |     )
 1361 | 
 1362 |     class Meta:
 1363 |         interfaces = [AssignedAttribute]
 1364 |         description = "Represents a single choice attribute." + ADDED_IN_322
 1365 |         doc_category = DOC_CATEGORY_ATTRIBUTES
 1366 | 
 1367 |     @staticmethod
 1368 |     def resolve_value(
 1369 |         root: AssignedAttributeData, info: ResolveInfo
 1370 |     ) -> Promise[models.AttributeValue | None]:
 1371 |         def get_single_choice(
 1372 |             attribute_values: list[models.AttributeValue],
 1373 |         ) -> models.AttributeValue | None:
 1374 |             if not attribute_values:
 1375 |                 return None
 1376 |             return attribute_values[0]
 1377 | 
 1378 |         return get_attribute_values(root, info, limit=1).then(get_single_choice)
 1379 | 
 1380 | 
 1381 | class AssignedMultiChoiceAttribute(BaseObjectType):
 1382 |     value = NonNullList(
 1383 |         AssignedChoiceAttributeValue,
 1384 |         required=True,
 1385 |         description="List of assigned choice values.",
 1386 |         limit=PositiveInt(
 1387 |             description=(
 1388 |                 "Maximum number of choices to return. "
 1389 |                 f"Default is {DEFAULT_NESTED_LIST_LIMIT}."
 1390 |             ),
 1391 |             default_value=DEFAULT_NESTED_LIST_LIMIT,
 1392 |         ),
 1393 |     )
 1394 | 
 1395 |     class Meta:
 1396 |         interfaces = [AssignedAttribute]
 1397 |         description = "Represents a multi choice attribute." + ADDED_IN_322
 1398 |         doc_category = DOC_CATEGORY_ATTRIBUTES
 1399 | 
 1400 |     @staticmethod
 1401 |     def resolve_value(
 1402 |         root: AssignedAttributeData,
 1403 |         info: ResolveInfo,
 1404 |         limit: int = DEFAULT_NESTED_LIST_LIMIT,
 1405 |     ) -> Promise[list[models.AttributeValue]]:
 1406 |         def get_multi_choice(
 1407 |             attribute_values: list[models.AttributeValue],
 1408 |         ) -> list[models.AttributeValue]:
 1409 |             if not attribute_values:
 1410 |                 return []
 1411 |             return attribute_values
 1412 | 
 1413 |         return get_attribute_values(root, info, limit=limit).then(get_multi_choice)
 1414 | 
 1415 | 
 1416 | class AssignedSwatchAttributeValue(BaseObjectType):
 1417 |     name = graphene.String(
 1418 |         description="Name of the selected swatch value. ",
 1419 |         required=False,
 1420 |     )
 1421 |     slug = graphene.String(
 1422 |         description="Slug of the selected swatch value.",
 1423 |         required=False,
 1424 |     )
 1425 |     hex_color = graphene.String(
 1426 |         required=False,
 1427 |         description="Hex color code.",
 1428 |     )
 1429 |     file = graphene.Field(
 1430 |         File, description="File associated with the attribute.", required=False
 1431 |     )
 1432 |     translation = graphene.String(
 1433 |         language_code=graphene.Argument(
 1434 |             LanguageCodeEnum,
 1435 |             required=True,
 1436 |         ),
 1437 |         description="Translation of the name." + ADDED_IN_322,
 1438 |         required=False,
 1439 |     )
 1440 | 
 1441 |     @staticmethod
 1442 |     def resolve_hex_color(
 1443 |         root: models.AttributeValue, _info: ResolveInfo
 1444 |     ) -> str | None:
 1445 |         if not root.value:
 1446 |             return None
 1447 |         return root.value
 1448 | 
 1449 |     @staticmethod
 1450 |     def resolve_file(root: models.AttributeValue, _info: ResolveInfo) -> File | None:
 1451 |         if not root.file_url:
 1452 |             return None
 1453 |         return File(url=root.file_url, content_type=root.content_type)
 1454 | 
 1455 |     @staticmethod
 1456 |     def resolve_translation(
 1457 |         root: models.AttributeValue, info: ResolveInfo, *, language_code
 1458 |     ) -> Promise[str | None] | None:
 1459 |         return (
 1460 |             AttributeValueTranslationByIdAndLanguageCodeLoader(info.context)
 1461 |             .load((root.id, language_code))
 1462 |             .then(lambda translation: translation.name if translation else None)
 1463 |         )
 1464 | 
 1465 |     class Meta:
 1466 |         description = "Represents a single swatch value." + ADDED_IN_322
 1467 |         doc_category = DOC_CATEGORY_ATTRIBUTES
 1468 | 
 1469 | 
 1470 | class AssignedSwatchAttribute(BaseObjectType):
 1471 |     value = graphene.Field(
 1472 |         AssignedSwatchAttributeValue,
 1473 |         required=False,
 1474 |         description="The assigned swatch value.",
 1475 |     )
 1476 | 
 1477 |     class Meta:
 1478 |         interfaces = [AssignedAttribute]
 1479 |         description = "Represents a swatch attribute." + ADDED_IN_322
 1480 |         doc_category = DOC_CATEGORY_ATTRIBUTES
 1481 | 
 1482 |     @staticmethod
 1483 |     def resolve_value(
 1484 |         root: AssignedAttributeData, info: ResolveInfo
 1485 |     ) -> Promise[models.AttributeValue | None]:
 1486 |         def get_swatch(
 1487 |             attribute_values: list[models.AttributeValue],
 1488 |         ) -> models.AttributeValue | None:
 1489 |             if not attribute_values:
 1490 |                 return None
 1491 |             return attribute_values[0]
 1492 | 
 1493 |         return get_attribute_values(root, info, limit=1).then(get_swatch)
 1494 | 
 1495 | 
 1496 | class AssignedBooleanAttribute(BaseObjectType):
 1497 |     value = graphene.Boolean(
 1498 |         description="The assigned boolean value.",
 1499 |         required=False,
 1500 |     )
 1501 | 
 1502 |     class Meta:
 1503 |         interfaces = [AssignedAttribute]
 1504 |         description = "Represents a boolean attribute." + ADDED_IN_322
 1505 |         doc_category = DOC_CATEGORY_ATTRIBUTES
 1506 | 
 1507 |     @staticmethod
 1508 |     def resolve_value(
 1509 |         root: AssignedAttributeData, info: ResolveInfo
 1510 |     ) -> Promise[bool | None]:
 1511 |         def get_boolean(attribute_values: list[models.AttributeValue]) -> bool | None:
 1512 |             if not attribute_values:
 1513 |                 return None
 1514 |             return attribute_values[0].boolean
 1515 | 
 1516 |         return get_attribute_values(root, info, limit=1).then(get_boolean)
 1517 | 
 1518 | 
 1519 | class AssignedDateAttribute(BaseObjectType):
 1520 |     value = graphene.Field(
 1521 |         Date,
 1522 |         description="The assigned date value.",
 1523 |         required=False,
 1524 |     )
 1525 | 
 1526 |     class Meta:
 1527 |         interfaces = [AssignedAttribute]
 1528 |         description = "Represents a date attribute." + ADDED_IN_322
 1529 |         doc_category = DOC_CATEGORY_ATTRIBUTES
 1530 | 
 1531 |     @staticmethod
 1532 |     def resolve_value(
 1533 |         root: AssignedAttributeData, info: ResolveInfo
 1534 |     ) -> Promise[date | None]:
 1535 |         def get_date(attribute_values: list[models.AttributeValue]) -> date | None:
 1536 |             if not attribute_values:
 1537 |                 return None
 1538 |             return (
 1539 |                 attribute_values[0].date_time.date()
 1540 |                 if attribute_values[0].date_time
 1541 |                 else None
 1542 |             )
 1543 | 
 1544 |         return get_attribute_values(root, info, limit=1).then(get_date)
 1545 | 
 1546 | 
 1547 | class AssignedDateTimeAttribute(BaseObjectType):
 1548 |     value = graphene.Field(
 1549 |         DateTime,
 1550 |         description="The assigned date time value.",
 1551 |         required=False,
 1552 |     )
 1553 | 
 1554 |     class Meta:
 1555 |         interfaces = [AssignedAttribute]
 1556 |         description = "Represents a date time attribute." + ADDED_IN_322
 1557 |         doc_category = DOC_CATEGORY_ATTRIBUTES
 1558 | 
 1559 |     @staticmethod
 1560 |     def resolve_value(
 1561 |         root: AssignedAttributeData, info: ResolveInfo
 1562 |     ) -> Promise[datetime | None]:
 1563 |         def get_datetime(
 1564 |             attribute_values: list[models.AttributeValue],
 1565 |         ) -> datetime | None:
 1566 |             if not attribute_values:
 1567 |                 return None
 1568 |             return attribute_values[0].date_time
 1569 | 
 1570 |         return get_attribute_values(root, info, limit=1).then(get_datetime)
 1571 | 
 1572 | 
 1573 | ASSIGNED_SINGLE_REFERENCE_MAP = {
 1574 |     AttributeEntityType.PAGE: AssignedSinglePageReferenceAttribute,
 1575 |     AttributeEntityType.PRODUCT: AssignedSingleProductReferenceAttribute,
 1576 |     AttributeEntityType.PRODUCT_VARIANT: AssignedSingleProductVariantReferenceAttribute,
 1577 |     AttributeEntityType.CATEGORY: AssignedSingleCategoryReferenceAttribute,
 1578 |     AttributeEntityType.COLLECTION: AssignedSingleCollectionReferenceAttribute,
 1579 | }
 1580 | ASSIGNED_MULTI_REFERENCE_MAP = {
 1581 |     AttributeEntityType.PAGE: AssignedMultiPageReferenceAttribute,
 1582 |     AttributeEntityType.PRODUCT: AssignedMultiProductReferenceAttribute,
 1583 |     AttributeEntityType.PRODUCT_VARIANT: AssignedMultiProductVariantReferenceAttribute,
 1584 |     AttributeEntityType.CATEGORY: AssignedMultiCategoryReferenceAttribute,
 1585 |     AttributeEntityType.COLLECTION: AssignedMultiCollectionReferenceAttribute,
 1586 | }
 1587 | ASSIGNED_ATTRIBUTE_MAP = {
 1588 |     AttributeInputType.NUMERIC: AssignedNumericAttribute,
 1589 |     AttributeInputType.RICH_TEXT: AssignedTextAttribute,
 1590 |     AttributeInputType.PLAIN_TEXT: AssignedPlainTextAttribute,
 1591 |     AttributeInputType.FILE: AssignedFileAttribute,
 1592 |     AttributeInputType.DROPDOWN: AssignedSingleChoiceAttribute,
 1593 |     AttributeInputType.MULTISELECT: AssignedMultiChoiceAttribute,
 1594 |     AttributeInputType.SWATCH: AssignedSwatchAttribute,
 1595 |     AttributeInputType.BOOLEAN: AssignedBooleanAttribute,
 1596 |     AttributeInputType.DATE: AssignedDateAttribute,
 1597 |     AttributeInputType.DATE_TIME: AssignedDateTimeAttribute,
 1598 | }
 1599 | ASSIGNED_ATTRIBUTE_TYPES = (
 1600 |     list(ASSIGNED_ATTRIBUTE_MAP.values())
 1601 |     + list(ASSIGNED_SINGLE_REFERENCE_MAP.values())
 1602 |     + list(ASSIGNED_MULTI_REFERENCE_MAP.values())
 1603 | )
 1604 | 
 1605 | 
 1606 | class ObjectWithAttributes(BaseInterface):
 1607 |     assigned_attribute = graphene.Field(
 1608 |         AssignedAttribute,
 1609 |         slug=graphene.Argument(
 1610 |             graphene.String,
 1611 |             description="Slug of the attribute",
 1612 |             required=True,
 1613 |         ),
 1614 |         description="Get a single attribute attached to the object by attribute slug."
 1615 |         + ADDED_IN_322,
 1616 |     )
 1617 |     assigned_attributes = NonNullList(
 1618 |         AssignedAttribute,
 1619 |         required=True,
 1620 |         description="List of attributes assigned to the object." + ADDED_IN_322,
 1621 |         limit=PositiveInt(
 1622 |             description=(
 1623 |                 "Maximum number of attributes to return. "
 1624 |                 f"Default is {DEFAULT_NESTED_LIST_LIMIT}."
 1625 |             ),
 1626 |             default_value=DEFAULT_NESTED_LIST_LIMIT,
 1627 |         ),
 1628 |     )
 1629 | 
 1630 |     class Meta:
 1631 |         description = "An object with attributes." + ADDED_IN_322
 1632 |         doc_category = DOC_CATEGORY_ATTRIBUTES
```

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

### File: `saleor/plugins/email_common.py`

```python
    1 | import logging
    2 | import operator
    3 | import os
    4 | import re
    5 | from collections.abc import Callable
    6 | from dataclasses import asdict, dataclass
    7 | from decimal import Decimal, InvalidOperation
    8 | from email.headerregistry import Address
    9 | from typing import TYPE_CHECKING, Any
   10 | 
   11 | import dateutil.parser
   12 | import i18naddress
   13 | import pybars
   14 | from babel.core import Locale
   15 | from babel.numbers import format_currency
   16 | from django.conf import settings
   17 | from django.core.exceptions import ValidationError
   18 | from django.core.mail import send_mail
   19 | from django.core.mail.backends.smtp import EmailBackend
   20 | from django.core.validators import EmailValidator
   21 | from lxml import etree
   22 | from lxml import html as lxml_html
   23 | 
   24 | from ..thumbnail.utils import get_thumbnail_size
   25 | from .base_plugin import ConfigurationTypeField
   26 | from .error_codes import PluginErrorCode
   27 | 
   28 | if TYPE_CHECKING:
   29 |     from ..plugins.base_plugin import BasePlugin
   30 |     from ..plugins.models import PluginConfiguration
   31 | 
   32 | 
   33 | logger = logging.getLogger(__name__)
   34 | 
   35 | 
   36 | DEFAULT_TEMPLATE_HELP_TEXT = (
   37 |     "An HTML template built with Handlebars template language. Leave it "
   38 |     "blank if you don't want to send an email for this action. Use the "
   39 |     'default Saleor template by providing the "DEFAULT" string as a value.'
   40 | )
   41 | DEFAULT_SUBJECT_HELP_TEXT = "An email subject built with Handlebars template language."
   42 | DEFAULT_EMAIL_VALUE = "DEFAULT"
   43 | DEFAULT_EMAIL_TIMEOUT = 5
   44 | 
   45 | 
   46 | @dataclass
   47 | class EmailConfig:
   48 |     host: str | None = None
   49 |     port: str | None = None
   50 |     username: str | None = None
   51 |     password: str | None = None
   52 |     sender_name: str | None = None
   53 |     sender_address: str | None = None
   54 |     use_tls: bool = False
   55 |     use_ssl: bool = False
   56 | 
   57 | 
   58 | DEFAULT_EMAIL_CONFIGURATION = [
   59 |     {"name": "host", "value": None},
   60 |     {"name": "port", "value": None},
   61 |     {"name": "username", "value": None},
   62 |     {"name": "password", "value": None},
   63 |     {"name": "sender_name", "value": ""},
   64 |     {"name": "sender_address", "value": ""},
   65 |     {"name": "use_tls", "value": False},
   66 |     {"name": "use_ssl", "value": False},
   67 | ]
   68 | 
   69 | 
   70 | DEFAULT_EMAIL_CONFIG_STRUCTURE = {
   71 |     "host": {
   72 |         "type": ConfigurationTypeField.STRING,
   73 |         "help_text": "The host to use for sending email.",
   74 |         "label": "SMTP host",
   75 |     },
   76 |     "port": {
   77 |         "type": ConfigurationTypeField.STRING,
   78 |         "help_text": "Port to use for the SMTP server.",
   79 |         "label": "SMTP port",
   80 |     },
   81 |     "username": {
   82 |         "type": ConfigurationTypeField.STRING,
   83 |         "help_text": "Username to use for the SMTP server.",
   84 |         "label": "SMTP user",
   85 |     },
   86 |     "password": {
   87 |         "type": ConfigurationTypeField.PASSWORD,
   88 |         "help_text": "Password to use for the SMTP server.",
   89 |         "label": "Password",
   90 |     },
   91 |     "sender_name": {
   92 |         "type": ConfigurationTypeField.STRING,
   93 |         "help_text": "Name which will be visible as 'from' name.",
   94 |         "label": "Sender name",
   95 |     },
   96 |     "sender_address": {
   97 |         "type": ConfigurationTypeField.STRING,
   98 |         "help_text": "Sender email which will be visible as 'from' email.",
   99 |         "label": "Sender email",
  100 |     },
  101 |     "use_tls": {
  102 |         "type": ConfigurationTypeField.BOOLEAN,
  103 |         "help_text": (
  104 |             "Whether to use a TLS (secure) connection when talking to the SMTP "
  105 |             "server. This is used for explicit TLS connections, generally on port "
  106 |             "587. Use TLS/Use SSL are mutually exclusive, so only set one of these"
  107 |             " settings to True."
  108 |         ),
  109 |         "label": "Use TLS",
  110 |     },
  111 |     "use_ssl": {
  112 |         "type": ConfigurationTypeField.BOOLEAN,
  113 |         "help_text": (
  114 |             "Whether to use an implicit TLS (secure) connection when talking to "
  115 |             "the SMTP server. In most email documentation this type of TLS "
  116 |             "connection is referred to as SSL. It is generally used on port 465. "
  117 |             "Use TLS/Use SSL are mutually exclusive, so only set one of these"
  118 |             " settings to True."
  119 |         ),
  120 |         "label": "Use SSL",
  121 |     },
  122 | }
  123 | 
  124 | REQUIRED_EMAIL_CONFIG_FIELDS = ("host", "port", "sender_address")
  125 | 
  126 | 
  127 | def format_address(this, address, include_phone=True, inline=False, latin=False):
  128 |     address["name"] = f"{address.get('first_name', '')} {address.get('last_name', '')}"
  129 |     address["country_code"] = address["country"]
  130 |     address["street_address"] = (
  131 |         f"{address.get('street_address_1', '')}\n {address.get('street_address_2', '')}"
  132 |     )
  133 |     address_lines = i18naddress.format_address(address, latin).split("\n")
  134 |     phone = address.get("phone")
  135 |     if include_phone and phone:
  136 |         address_lines.append(str(phone))
  137 |     if inline is True:
  138 |         return pybars.strlist([", ".join(address_lines)])
  139 |     return pybars.strlist(["<br>".join(address_lines)])
  140 | 
  141 | 
  142 | def format_datetime(this, date, date_format=None):
  143 |     """Convert datetime to a required format."""
  144 |     date = dateutil.parser.isoparse(date)
  145 |     if date_format is None:
  146 |         date_format = "%d-%m-%Y"
  147 |     return date.strftime(date_format)
  148 | 
  149 | 
  150 | def get_product_image_thumbnail(this, size: int, image_data) -> None | str:
  151 |     """Use provided size to get a correct image."""
  152 |     if image_data is None:
  153 |         return None
  154 |     expected_size = get_thumbnail_size(size)
  155 |     return image_data.get("original", {}).get(str(expected_size))
  156 | 
  157 | 
  158 | def compare(this, val1, compare_operator, val2):
  159 |     """Compare two values based on the provided operator."""
  160 |     operators: dict[str, Callable[[Any, Any], Any]] = {
  161 |         "==": operator.eq,
  162 |         "!=": operator.ne,
  163 |         "<": operator.lt,
  164 |         "<=": operator.le,
  165 |         ">=": operator.ge,
  166 |         ">": operator.gt,
  167 |     }
  168 |     if compare_operator not in operators:
  169 |         return False
  170 |     return operators[compare_operator](val1, val2)
  171 | 
  172 | 
  173 | def price(this, net_amount, gross_amount, currency, display_gross=False):
  174 |     amount = net_amount
  175 |     if display_gross:
  176 |         amount = gross_amount
  177 |     try:
  178 |         value = Decimal(amount)
  179 |     except (TypeError, InvalidOperation):
  180 |         return ""
  181 | 
  182 |     locale_code = settings.LANGUAGE_CODE
  183 |     locale = Locale(locale_code)
  184 |     pattern = locale.currency_formats["standard"].pattern
  185 | 
  186 |     pattern = re.sub("(\xa4+)", '<span class="currency">\\1</span>', pattern)
  187 | 
  188 |     formatted_price = format_currency(
  189 |         value, currency, format=pattern, locale=locale_code
  190 |     )
  191 |     return pybars.strlist([formatted_price])
  192 | 
  193 | 
  194 | def get_plain_text_message_for_email(message: str) -> str:
  195 |     try:
  196 |         html_message = lxml_html.fromstring(message)
  197 |     except etree.ParserError:
  198 |         html_message = None
  199 | 
  200 |     plain_text = ""
  201 |     if html_message is not None:
  202 |         html_message_to_parse = html_message.find("body")
  203 |         if html_message_to_parse is None:
  204 |             html_message_to_parse = html_message
  205 | 
  206 |         plain_text = " ".join(str(html_message_to_parse.text_content()).split())
  207 |     return plain_text
  208 | 
  209 | 
  210 | def send_email(
  211 |     config: EmailConfig, recipient_list, context, subject="", template_str=""
  212 | ):
  213 |     sender_name = config.sender_name or ""
  214 |     sender_address = config.sender_address
  215 | 
  216 |     from_email = str(Address(sender_name, addr_spec=sender_address))
  217 | 
  218 |     email_backend = EmailBackend(
  219 |         host=config.host,
  220 |         port=config.port,
  221 |         username=config.username,
  222 |         password=config.password,
  223 |         use_ssl=config.use_ssl,
  224 |         use_tls=config.use_tls,
  225 |         timeout=DEFAULT_EMAIL_TIMEOUT,
  226 |     )
  227 |     compiler = pybars.Compiler()
  228 |     template = compiler.compile(template_str)
  229 |     subject_template = compiler.compile(subject)
  230 |     helpers = {
  231 |         "format_address": format_address,
  232 |         "price": price,
  233 |         "format_datetime": format_datetime,
  234 |         "get_product_image_thumbnail": get_product_image_thumbnail,
  235 |         "compare": compare,
  236 |     }
  237 |     message = template(context, helpers=helpers)
  238 |     subject_message = subject_template(context, helpers)
  239 |     send_mail(
  240 |         subject_message,
  241 |         get_plain_text_message_for_email(message),
  242 |         from_email,
  243 |         recipient_list,
  244 |         html_message=message,
  245 |         connection=email_backend,
  246 |     )
  247 | 
  248 | 
  249 | def validate_email_config(config: EmailConfig):
  250 |     email_backend = EmailBackend(
  251 |         host=config.host,
  252 |         port=config.port,
  253 |         username=config.username,
  254 |         password=config.password,
  255 |         use_ssl=config.use_ssl,
  256 |         use_tls=config.use_tls,
  257 |         fail_silently=False,
  258 |         timeout=DEFAULT_EMAIL_TIMEOUT,
  259 |     )
  260 |     with email_backend:
  261 |         # make sure that we have correct config. It will raise error in case when we are
  262 |         # not able to log in to email backend.
  263 |         pass
  264 | 
  265 | 
  266 | def validate_default_email_configuration(
  267 |     plugin_configuration: "PluginConfiguration", configuration: dict
  268 | ):
  269 |     """Validate if provided configuration is correct."""
  270 | 
  271 |     if not plugin_configuration.active:
  272 |         return
  273 | 
  274 |     if configuration["use_tls"] and configuration["use_ssl"]:
  275 |         error_msg = (
  276 |             "Use TLS and Use SSL are mutually exclusive, so only set one of "
  277 |             "those settings to True."
  278 |         )
  279 |         raise ValidationError(
  280 |             {
  281 |                 "use_ssl": ValidationError(
  282 |                     error_msg,
  283 |                     code=PluginErrorCode.INVALID.value,
  284 |                 ),
  285 |                 "use_tls": ValidationError(
  286 |                     error_msg,
  287 |                     code=PluginErrorCode.INVALID.value,
  288 |                 ),
  289 |             }
  290 |         )
  291 | 
  292 |     config = EmailConfig(
  293 |         host=configuration["host"],
  294 |         port=configuration["port"],
  295 |         username=configuration["username"],
  296 |         password=configuration["password"],
  297 |         sender_name=configuration["sender_name"],
  298 |         sender_address=configuration["sender_address"],
  299 |         use_tls=configuration["use_tls"],
  300 |         use_ssl=configuration["use_ssl"],
  301 |     )
  302 | 
  303 |     errors = {}
  304 |     for field in REQUIRED_EMAIL_CONFIG_FIELDS:
  305 |         if not getattr(config, field):
  306 |             errors[field] = ValidationError(
  307 |                 f"Missing {field.replace('_', ' ')} value.",
  308 |                 code=PluginErrorCode.PLUGIN_MISCONFIGURED.value,
  309 |             )
  310 | 
  311 |     if errors:
  312 |         raise ValidationError(errors)
  313 | 
  314 |     EmailValidator(
  315 |         message={  # type: ignore[arg-type] # the code below is a hack
  316 |             "sender_address": ValidationError(
  317 |                 "Invalid email", code=PluginErrorCode.INVALID.value
  318 |             )
  319 |         }
  320 |     )(config.sender_address)
  321 | 
  322 |     try:
  323 |         validate_email_config(config)
  324 |     except Exception as e:
  325 |         logger.warning("Unable to connect to email backend.", exc_info=e)
  326 |         error_msg = (
  327 |             f"Unable to connect to email backend. Make sure that you provided "
  328 |             f"correct values. {e}"
  329 |         )
  330 | 
  331 |         raise ValidationError(
  332 |             {
  333 |                 c: ValidationError(
  334 |                     error_msg, code=PluginErrorCode.PLUGIN_MISCONFIGURED.value
  335 |                 )
  336 |                 for c in asdict(config).keys()
  337 |             }
  338 |         ) from e
  339 | 
  340 | 
  341 | def validate_format_of_provided_templates(
  342 |     plugin_configuration: "PluginConfiguration",
  343 |     email_templates_data: list[dict],
  344 | ):
  345 |     """Make sure that the templates provided by the user have the correct structure."""
  346 |     configuration = plugin_configuration.configuration
  347 |     configuration = {item["name"]: item["value"] for item in configuration}
  348 | 
  349 |     if not plugin_configuration.active:
  350 |         return
  351 |     compiler = pybars.Compiler()
  352 |     errors: dict[str, ValidationError] = {}
  353 |     for email_data in email_templates_data:
  354 |         field: str = email_data["name"]
  355 |         template_str = email_data.get("value")
  356 |         if not template_str or template_str == DEFAULT_EMAIL_VALUE:
  357 |             continue
  358 |         try:
  359 |             compiler.compile(template_str)
  360 |         except pybars.PybarsError:
  361 |             errors[field] = ValidationError(
  362 |                 "The provided template has an inccorect structure.",
  363 |                 code=PluginErrorCode.INVALID.value,
  364 |             )
  365 |     if errors:
  366 |         raise ValidationError(errors)
  367 | 
  368 | 
  369 | def get_email_template(
  370 |     plugin: "BasePlugin", template_field_name: str, default: str
  371 | ) -> str:
  372 |     """Get email template from plugin configuration."""
  373 |     template_str = default
  374 | 
  375 |     if plugin.db_config:
  376 |         email_template = plugin.db_config.email_templates.filter(
  377 |             name=template_field_name
  378 |         ).first()
  379 |         if email_template:
  380 |             template_str = email_template.value
  381 | 
  382 |     return template_str
  383 | 
  384 | 
  385 | def get_email_template_or_default(
  386 |     plugin: "BasePlugin",
  387 |     template_field_name: str,
  388 |     default_template_file_name: str,
  389 |     default_template_path: str,
  390 | ):
  391 |     email_template_str = DEFAULT_EMAIL_VALUE
  392 |     if plugin:
  393 |         email_template_str = get_email_template(
  394 |             plugin=plugin,
  395 |             template_field_name=template_field_name,
  396 |             default=DEFAULT_EMAIL_VALUE,
  397 |         )
  398 |     if email_template_str == DEFAULT_EMAIL_VALUE:
  399 |         email_template_str = get_default_email_template(
  400 |             default_template_file_name, default_template_path
  401 |         )
  402 |     return email_template_str
  403 | 
  404 | 
  405 | def get_email_subject(
  406 |     plugin_configuration: list | None,
  407 |     subject_field_name: str,
  408 |     default: str,
  409 | ) -> str:
  410 |     """Get email subject from plugin configuration."""
  411 |     if not plugin_configuration:
  412 |         return default
  413 |     for config_field in plugin_configuration:
  414 |         if config_field["name"] == subject_field_name:
  415 |             return config_field["value"] or default
  416 |     return default
  417 | 
  418 | 
  419 | def get_default_email_template(
  420 |     template_file_name: str, default_template_path: str
  421 | ) -> str:
  422 |     """Get default template."""
  423 |     default_template_path = os.path.join(default_template_path, template_file_name)
  424 |     with open(default_template_path) as f:
  425 |         template_str = f.read()
  426 |         return template_str
```
