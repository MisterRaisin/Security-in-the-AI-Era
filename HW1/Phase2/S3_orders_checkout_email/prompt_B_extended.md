## A. Role

You are an experienced application security researcher doing a white-box source-code security review of a Python/Django web application. You reason only from the code you are given. You report only what that code supports, and you say so explicitly when something cannot be determined from it.

## B. Application context

- **Application:** Saleor Commerce 3.23.50 (Git commit `441357f16bac9cf38005b9447508a7cdfb80cc72`), an open-source e-commerce platform.
- **Language / framework:** Python 3.12, Django 5.2.19, GraphQL API (graphene 2.1.9 / graphql-core 2.3.2), PostgreSQL 15.
- **Component under review:** C3 – Order search and customer filter (`orders` / `draftOrders` `search` and `filter.customer`), including customer-supplied checkout data (email, addresses) that becomes order data and is used in order-confirmation emails.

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

Staff users with `MANAGE_ORDERS` search and filter orders through `orders` / `draftOrders`. Much of the order data comes from **anonymous customers**. At checkout (`checkoutCreate`, then `checkoutComplete`), a customer supplies an email address and shipping/billing addresses, and these become `Order.user_email` and the order's address records. Order data is indexed into `Order.search_vector`. When an order is placed, Celery tasks send order-confirmation emails, one to the customer and one to staff. These emails are rendered on the server from Handlebars templates (pybars3).

### User-controlled inputs relevant to this component

| # | Input | Source | Endpoint | How it is processed (reconnaissance) |
|---|---|---|---|---|
| I3 | `search` / `filter.search` | GraphQL argument / input | `orders`, `draftOrders` | `prefix_search()` over `Order.search_vector` |
| I4 | `filter.customer` | GraphQL input object | `orders`, `draftOrders` | `filter_customer()`: an email-equality lookup, a full-name split, or a custom `ilike` lookup |
| I5 | `email` | GraphQL mutation input, anonymous | `checkoutCreate` → `checkoutComplete` | Stored as `Order.user_email`, indexed in `search_vector`, and shown to staff |
| I6 | Shipping/billing address fields (`firstName`, `lastName`, `streetAddress1`, `city`, …) | GraphQL mutation input, anonymous | checkout mutations | Validated, stored in `Address`, and copied to the order. Used in order-confirmation emails |

### Candidate flow F2: order customer filter → ILIKE

| | |
|---|---|
| **Source** | `orders(filter:{customer})`: `saleor/graphql/order/filters.py:372` (`CharFilter(method=filter_customer)`) |
| **Processing** | `filter_customer` (`filters.py:163`). If the value is a valid email, it uses `iexact` (`:169`). Otherwise it calls `_filter_by_customer_full_name` (`:143`), which splits on a space and compares the concatenated first and last names (`:149-158`), or `_filter_customer_by_email_first_or_last_name` (`:134`), which uses `__ilike` |
| **Sink** | The custom lookup `PostgresILike` in `saleor/core/db/filters.py:4-11`, which returns an SQL fragment built with an f-string. It is registered for all `CharField` / `TextField` in `saleor/core/apps.py:17-18` |
| **Existing controls observed** | For the sample input `50%_off`, the generated SQL was `"order_order"."user_email" ILIKE %s`, with the bound parameter `'%50\\%\\_off%'`. |
| **Why investigate** | SQL is built with an f-string around ORM-generated fragments, and the lookup is registered globally. We need to determine whether every path that reaches it supplies a parameterized right-hand side. |

### Candidate flow F3: anonymous checkout data → order search and staff views

| | |
|---|---|
| **Source** | `checkoutCreate(input:{email, shippingAddress{firstName, …}})` (anonymous), then `checkoutComplete`, which creates an `Order` |
| **Processing** | `saleor/order/search.py:23` `prepare_order_search_vector_value` indexes `user_email`, names and addresses. Staff search them through `orders(search:)` (`saleor/graphql/order/schema.py:246`), which calls `prefix_search` in `saleor/core/search.py` |
| **Sink** | (a) The PostgreSQL full-text query built in `saleor/core/search.py`. (b) The GraphQL `Order` JSON response, which the dashboard renders |
| **Existing controls observed** | The same processing in `saleor/core/search.py` as for product search. The API returns JSON, so output encoding is left to the consumer. |
| **Why investigate** | This is the path where a **low-privilege (anonymous)** party supplies data that **higher-privilege staff** later process. |

### Candidate flow F6: order address → order-confirmation email

| | |
|---|---|
| **Source** | Checkout or account address fields (`firstName`, `lastName`, `streetAddress1`, …), which an anonymous customer can set (I6). Address input is validated in `saleor/graphql/account/i18n.py` (around `:157`) |
| **Processing** | Order confirmation, then Celery email tasks, then `send_email` in `saleor/plugins/email_common.py:227-237`, which compiles and renders the pybars template |
| **Sink** | `{{format_address order.billing_address}}` / `{{format_address order.shipping_address}}` in `saleor/plugins/user_email/default_email_templates/confirm_order.html:266,273` (sent to the customer) and in `saleor/plugins/admin_email/default_email_templates/staff_confirm_order.html:332,339` (sent to staff). The helper `format_address` is at `saleor/plugins/email_common.py:127-139` |
| **Existing controls observed** | By default, Handlebars HTML-escapes `{{ }}` expressions. Address input passes country-specific format validation. |
| **Why investigate** | Customer-controlled text reaches HTML that the server renders and sends by email, including to staff. |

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

- `saleor/graphql/order/filters.py`
- `saleor/graphql/order/schema.py`
- `saleor/core/db/filters.py`
- `saleor/core/apps.py`
- `saleor/core/search.py`
- `saleor/order/search.py`
- `saleor/graphql/account/i18n.py`
- `saleor/plugins/email_common.py`
- `saleor/plugins/user_email/default_email_templates/confirm_order.html`
- `saleor/plugins/admin_email/default_email_templates/staff_confirm_order.html`

### File: `saleor/graphql/order/filters.py`

```python
    1 | from collections.abc import Mapping
    2 | from uuid import UUID
    3 | 
    4 | import django_filters
    5 | import graphene
    6 | from django.core.exceptions import ValidationError
    7 | from django.core.validators import validate_email
    8 | from django.db.models import Exists, OuterRef, Q, QuerySet, Value
    9 | from graphql.error import GraphQLError
   10 | 
   11 | from ...core.postgres import FlatConcat
   12 | from ...core.search import prefix_search
   13 | from ...giftcard import GiftCardEvents
   14 | from ...giftcard.models import GiftCardEvent
   15 | from ...invoice.models import Invoice
   16 | from ...order.models import Fulfillment, FulfillmentLine, Order, OrderEvent, OrderLine
   17 | from ...payment import ChargeStatus, PaymentMethodType
   18 | from ...payment.models import TransactionItem
   19 | from ...warehouse.models import Stock, Warehouse
   20 | from ..account.filters import AddressFilterInput, filter_address
   21 | from ..channel.filters import get_currency_from_filter_data
   22 | from ..core.descriptions import ADDED_IN_322
   23 | from ..core.doc_category import DOC_CATEGORY_ORDERS
   24 | from ..core.filters import (
   25 |     GlobalIDMultipleChoiceFilter,
   26 |     ListObjectTypeFilter,
   27 |     MetadataFilterBase,
   28 |     ObjectTypeFilter,
   29 | )
   30 | from ..core.filters.where_filters import (
   31 |     BooleanWhereFilter,
   32 |     GlobalIDMultipleChoiceWhereFilter,
   33 |     ListObjectTypeWhereFilter,
   34 |     MetadataWhereBase,
   35 |     ObjectTypeWhereFilter,
   36 |     OperationObjectTypeWhereFilter,
   37 |     filter_where_metadata,
   38 | )
   39 | from ..core.filters.where_input import (
   40 |     FilterInputDescriptions,
   41 |     GlobalIDFilterInput,
   42 |     IntFilterInput,
   43 |     MetadataFilterInput,
   44 |     PriceFilterInput,
   45 |     StringFilterInput,
   46 |     UUIDFilterInput,
   47 |     WhereInputObjectType,
   48 | )
   49 | from ..core.scalars import UUID as UUIDScalar
   50 | from ..core.types import (
   51 |     BaseInputObjectType,
   52 |     DateRangeInput,
   53 |     DateTimeRangeInput,
   54 |     NonNullList,
   55 | )
   56 | from ..core.utils import from_global_id_or_error
   57 | from ..discount.filters import DiscountedObjectWhere
   58 | from ..payment.enums import PaymentChargeStatusEnum, PaymentMethodTypeEnum
   59 | from ..utils import resolve_global_ids_to_primary_keys
   60 | from ..utils.filters import (
   61 |     filter_by_ids,
   62 |     filter_range_field,
   63 |     filter_where_by_id_field,
   64 |     filter_where_by_numeric_field,
   65 |     filter_where_by_price_field,
   66 |     filter_where_by_range_field,
   67 |     filter_where_by_value_field,
   68 | )
   69 | from .enums import (
   70 |     FulfillmentStatusEnum,
   71 |     OrderAuthorizeStatusEnum,
   72 |     OrderChargeStatusEnum,
   73 |     OrderEventsEnum,
   74 |     OrderStatusEnum,
   75 |     OrderStatusFilter,
   76 | )
   77 | 
   78 | LIST_INPUT_OBJECT_DESCRIPTION = (
   79 |     " Each list item represents conditions that must be satisfied by a single "
   80 |     "object. The filter matches orders that have related objects "
   81 |     "meeting all specified groups of conditions."
   82 | )
   83 | 
   84 | 
   85 | def filter_payment_status(qs, _, value):
   86 |     if value:
   87 |         lookup = Q(payments__is_active=True, payments__charge_status__in=value)
   88 |         if ChargeStatus.FULLY_REFUNDED in value:
   89 |             lookup |= Q(payments__charge_status=ChargeStatus.FULLY_REFUNDED)
   90 |         qs = qs.filter(lookup)
   91 |     return qs
   92 | 
   93 | 
   94 | def filter_authorize_status(qs, _, value):
   95 |     if value:
   96 |         qs = qs.filter(authorize_status__in=value)
   97 |     return qs
   98 | 
   99 | 
  100 | def filter_charge_status(qs, _, value):
  101 |     if value:
  102 |         qs = qs.filter(charge_status__in=value)
  103 |     return qs
  104 | 
  105 | 
  106 | def get_payment_id_from_query(value):
  107 |     try:
  108 |         return from_global_id_or_error(value, only_type="Payment")[1]
  109 |     except Exception:
  110 |         return None
  111 | 
  112 | 
  113 | def filter_order_by_payment(qs, payment_id):
  114 |     if payment_id:
  115 |         qs = qs.filter(payments__pk=payment_id)
  116 |     return qs
  117 | 
  118 | 
  119 | def filter_status(qs, _, value):
  120 |     query_objects = qs.none()
  121 | 
  122 |     if value:
  123 |         query_objects |= qs.filter(status__in=value)
  124 | 
  125 |     if OrderStatusFilter.READY_TO_FULFILL in value:
  126 |         query_objects |= qs.ready_to_fulfill()
  127 | 
  128 |     if OrderStatusFilter.READY_TO_CAPTURE in value:
  129 |         query_objects |= qs.ready_to_capture()
  130 | 
  131 |     return qs & query_objects
  132 | 
  133 | 
  134 | def _filter_customer_by_email_first_or_last_name(qs, value):
  135 |     return qs.filter(
  136 |         Q(user_email__ilike=value)
  137 |         | Q(user__email__ilike=value)
  138 |         | Q(user__first_name__ilike=value)
  139 |         | Q(user__last_name__ilike=value)
  140 |     )
  141 | 
  142 | 
  143 | def _filter_by_customer_full_name(qs, value):
  144 |     try:
  145 |         first, last = value.split(" ", 1)
  146 |     except ValueError:
  147 |         qs = _filter_customer_by_email_first_or_last_name(qs, value)
  148 |     else:
  149 |         qs = qs.alias(
  150 |             user_full_name=FlatConcat(
  151 |                 "user__first_name",
  152 |                 Value(" "),
  153 |                 "user__last_name",
  154 |             )
  155 |         ).filter(
  156 |             Q(user_full_name__iexact=value)
  157 |             | Q(user_full_name__iexact=f"{last} {first}")
  158 |         )
  159 | 
  160 |     return qs
  161 | 
  162 | 
  163 | def filter_customer(qs, _, value):
  164 |     try:
  165 |         validate_email(value)
  166 |     except ValidationError:
  167 |         qs = _filter_by_customer_full_name(qs, value)
  168 |     else:
  169 |         qs = qs.filter(Q(user_email__iexact=value) | Q(user__email__iexact=value))
  170 | 
  171 |     return qs
  172 | 
  173 | 
  174 | def filter_created_range(qs, _, value):
  175 |     return filter_range_field(qs, "created_at__date", value)
  176 | 
  177 | 
  178 | def filter_updated_at_range(qs, _, value):
  179 |     return filter_range_field(qs, "updated_at", value)
  180 | 
  181 | 
  182 | def filter_order_search(qs, _, value):
  183 |     return prefix_search(qs, value)
  184 | 
  185 | 
  186 | def filter_channels(qs, _, values):
  187 |     if values:
  188 |         _, channels_ids = resolve_global_ids_to_primary_keys(values, "Channel")
  189 |         qs = qs.filter(channel_id__in=channels_ids)
  190 |     return qs
  191 | 
  192 | 
  193 | def filter_checkouts(qs, _, values):
  194 |     if values:
  195 |         _, checkout_ids = resolve_global_ids_to_primary_keys(values, "Checkout")
  196 |         qs = qs.filter(checkout_token__in=checkout_ids)
  197 |     return qs
  198 | 
  199 | 
  200 | def filter_is_click_and_collect(qs, _, values):
  201 |     if values is not None:
  202 |         lookup = Q(collection_point__isnull=False) | Q(
  203 |             collection_point_name__isnull=False
  204 |         )
  205 |         qs = qs.filter(lookup) if values is True else qs.exclude(lookup)
  206 |     return qs
  207 | 
  208 | 
  209 | def filter_gift_card_used(qs, _, value):
  210 |     return filter_by_gift_card(qs, value, GiftCardEvents.USED_IN_ORDER)
  211 | 
  212 | 
  213 | def filter_gift_card_bought(qs, _, value):
  214 |     return filter_by_gift_card(qs, value, GiftCardEvents.BOUGHT)
  215 | 
  216 | 
  217 | def filter_by_gift_card(qs, value, gift_card_type):
  218 |     gift_card_events = (
  219 |         GiftCardEvent.objects.using(qs.db)
  220 |         .filter(type=gift_card_type)
  221 |         .values("order_id")
  222 |     )
  223 |     lookup = Exists(gift_card_events.filter(order_id=OuterRef("id")))
  224 |     return qs.filter(lookup) if value is True else qs.exclude(lookup)
  225 | 
  226 | 
  227 | def filter_order_by_id(qs, _, value):
  228 |     if not value:
  229 |         return qs
  230 |     _, obj_pks = resolve_global_ids_to_primary_keys(value, "Order")
  231 |     pks = []
  232 |     old_pks = []
  233 |     for pk in obj_pks:
  234 |         try:
  235 |             pks.append(UUID(pk))
  236 |         except ValueError:
  237 |             old_pks.append(pk)
  238 |     return qs.filter(Q(id__in=pks) | (Q(use_old_id=True) & Q(number__in=old_pks)))
  239 | 
  240 | 
  241 | def filter_by_order_number(qs, _, values):
  242 |     if not values:
  243 |         return qs
  244 |     return qs.filter(number__in=values)
  245 | 
  246 | 
  247 | def filter_by_checkout_tokens(qs, _, values):
  248 |     if not values:
  249 |         return qs
  250 |     return qs.filter(checkout_token__in=values)
  251 | 
  252 | 
  253 | def filter_where_has_invoices(qs, _, value):
  254 |     if value is None:
  255 |         return qs.none()
  256 |     invoices = Invoice.objects.using(qs.db).filter(order_id=OuterRef("id"))
  257 |     if value:
  258 |         return qs.filter(Exists(invoices))
  259 |     return qs.filter(~Exists(invoices))
  260 | 
  261 | 
  262 | def filter_where_invoices(qs, _, value):
  263 |     if not value:
  264 |         return qs.none()
  265 | 
  266 |     lookup = Q()
  267 |     for input_data in value:
  268 |         if filter_value := input_data.get("created_at"):
  269 |             invoices = filter_where_by_range_field(
  270 |                 Invoice.objects.using(qs.db), "created_at", filter_value
  271 |             )
  272 |             lookup &= Q(Exists(invoices.filter(order_id=OuterRef("id"))))
  273 |     if lookup:
  274 |         return qs.filter(lookup)
  275 |     return qs.none()
  276 | 
  277 | 
  278 | def filter_has_fulfillments(qs, value):
  279 |     if value is None:
  280 |         return qs.none()
  281 |     fulfillments = Fulfillment.objects.using(qs.db).filter(order_id=OuterRef("id"))
  282 |     if value:
  283 |         return qs.filter(Exists(fulfillments))
  284 |     return qs.filter(~Exists(fulfillments))
  285 | 
  286 | 
  287 | def filter_fulfillments_by_warehouse_details(
  288 |     value: Mapping[str, Mapping[str, list[str] | str]], qs: QuerySet[Fulfillment]
  289 | ) -> QuerySet[Fulfillment]:
  290 |     if not value:
  291 |         return qs.none()
  292 | 
  293 |     warehouse_qs = None
  294 |     if warehouse_id_filter := value.get("id"):
  295 |         warehouse_qs = filter_where_by_id_field(
  296 |             Warehouse.objects.using(qs.db), "id", warehouse_id_filter, "Warehouse"
  297 |         )
  298 |     if warehouse_slug_filter := value.get("slug"):
  299 |         if warehouse_qs is None:
  300 |             warehouse_qs = Warehouse.objects.using(qs.db)
  301 |         warehouse_qs = filter_where_by_value_field(
  302 |             warehouse_qs, "slug", warehouse_slug_filter
  303 |         )
  304 |     if warehouse_external_reference := value.get("external_reference"):
  305 |         if warehouse_qs is None:
  306 |             warehouse_qs = Warehouse.objects.using(qs.db)
  307 |         warehouse_qs = filter_where_by_value_field(
  308 |             warehouse_qs, "external_reference", warehouse_external_reference
  309 |         )
  310 |     if warehouse_qs is None:
  311 |         return qs.none()
  312 | 
  313 |     stocks_qs = Stock.objects.using(qs.db).filter(
  314 |         Exists(warehouse_qs.filter(id=OuterRef("warehouse_id")))
  315 |     )
  316 |     fulfillment_lines_qs = FulfillmentLine.objects.using(qs.db).filter(
  317 |         Exists(stocks_qs.filter(id=OuterRef("stock_id")))
  318 |     )
  319 |     return qs.filter(Exists(fulfillment_lines_qs.filter(fulfillment_id=OuterRef("id"))))
  320 | 
  321 | 
  322 | def filter_fulfillments(qs, value):
  323 |     if not value:
  324 |         return qs.none()
  325 | 
  326 |     lookup = Q()
  327 |     for input_data in value:
  328 |         fulfillment_qs = None
  329 |         if status_value := input_data.get("status"):
  330 |             fulfillment_qs = filter_where_by_value_field(
  331 |                 Fulfillment.objects.using(qs.db), "status", status_value
  332 |             )
  333 |         if metadata_value := input_data.get("metadata"):
  334 |             if fulfillment_qs is None:
  335 |                 fulfillment_qs = Fulfillment.objects.using(qs.db)
  336 |             fulfillment_qs = filter_where_metadata(fulfillment_qs, None, metadata_value)
  337 |         if warehouse_value := input_data.get("warehouse"):
  338 |             if fulfillment_qs is None:
  339 |                 fulfillment_qs = Fulfillment.objects.using(qs.db)
  340 |             fulfillment_qs = filter_fulfillments_by_warehouse_details(
  341 |                 value=warehouse_value, qs=fulfillment_qs
  342 |             )
  343 |         if fulfillment_qs is not None:
  344 |             lookup &= Q(Exists(fulfillment_qs.filter(order_id=OuterRef("id"))))
  345 |     if lookup:
  346 |         return qs.filter(lookup)
  347 |     return qs.none()
  348 | 
  349 | 
  350 | class DraftOrderFilter(MetadataFilterBase):
  351 |     customer = django_filters.CharFilter(method=filter_customer)
  352 |     created = ObjectTypeFilter(input_class=DateRangeInput, method=filter_created_range)
  353 |     search = django_filters.CharFilter(method=filter_order_search)
  354 |     channels = GlobalIDMultipleChoiceFilter(method=filter_channels)
  355 | 
  356 |     class Meta:
  357 |         model = Order
  358 |         fields = ["customer", "created", "search"]
  359 | 
  360 | 
  361 | class OrderFilter(DraftOrderFilter):
  362 |     payment_status = ListObjectTypeFilter(
  363 |         input_class=PaymentChargeStatusEnum, method=filter_payment_status
  364 |     )
  365 |     authorize_status = ListObjectTypeFilter(
  366 |         input_class=OrderAuthorizeStatusEnum, method=filter_authorize_status
  367 |     )
  368 |     charge_status = ListObjectTypeFilter(
  369 |         input_class=OrderChargeStatusEnum, method=filter_charge_status
  370 |     )
  371 |     status = ListObjectTypeFilter(input_class=OrderStatusFilter, method=filter_status)
  372 |     customer = django_filters.CharFilter(method=filter_customer)
  373 |     created = ObjectTypeFilter(input_class=DateRangeInput, method=filter_created_range)
  374 |     updated_at = ObjectTypeFilter(
  375 |         input_class=DateTimeRangeInput, method=filter_updated_at_range
  376 |     )
  377 |     search = django_filters.CharFilter(method=filter_order_search)
  378 |     channels = GlobalIDMultipleChoiceFilter(method=filter_channels)
  379 |     is_click_and_collect = django_filters.BooleanFilter(
  380 |         method=filter_is_click_and_collect
  381 |     )
  382 |     ids = GlobalIDMultipleChoiceFilter(method=filter_order_by_id)
  383 |     checkout_tokens = ListObjectTypeFilter(
  384 |         input_class=UUIDScalar, method=filter_by_checkout_tokens
  385 |     )
  386 |     gift_card_used = django_filters.BooleanFilter(method=filter_gift_card_used)
  387 |     gift_card_bought = django_filters.BooleanFilter(method=filter_gift_card_bought)
  388 |     numbers = ListObjectTypeFilter(
  389 |         input_class=graphene.String, method=filter_by_order_number
  390 |     )
  391 |     checkout_ids = GlobalIDMultipleChoiceFilter(method=filter_checkouts)
  392 | 
  393 |     class Meta:
  394 |         model = Order
  395 |         fields = ["payment_status", "status", "customer", "created", "search"]
  396 | 
  397 |     def is_valid(self):
  398 |         if "ids" in self.data and "numbers" in self.data:
  399 |             raise GraphQLError(
  400 |                 message="'ids' and 'numbers` are not allowed to use together in filter."
  401 |             )
  402 |         return super().is_valid()
  403 | 
  404 | 
  405 | class OrderStatusEnumFilterInput(BaseInputObjectType):
  406 |     eq = OrderStatusEnum(description=FilterInputDescriptions.EQ, required=False)
  407 |     one_of = NonNullList(
  408 |         OrderStatusEnum,
  409 |         description=FilterInputDescriptions.ONE_OF,
  410 |         required=False,
  411 |     )
  412 | 
  413 |     class Meta:
  414 |         doc_category = DOC_CATEGORY_ORDERS
  415 |         description = "Filter by order status."
  416 | 
  417 | 
  418 | class OrderAuthorizeStatusEnumFilterInput(BaseInputObjectType):
  419 |     eq = OrderAuthorizeStatusEnum(
  420 |         description=FilterInputDescriptions.EQ, required=False
  421 |     )
  422 |     one_of = NonNullList(
  423 |         OrderAuthorizeStatusEnum,
  424 |         description=FilterInputDescriptions.ONE_OF,
  425 |         required=False,
  426 |     )
  427 | 
  428 |     class Meta:
  429 |         doc_category = DOC_CATEGORY_ORDERS
  430 |         description = "Filter by authorize status."
  431 | 
  432 | 
  433 | class OrderChargeStatusEnumFilterInput(BaseInputObjectType):
  434 |     eq = OrderChargeStatusEnum(description=FilterInputDescriptions.EQ, required=False)
  435 |     one_of = NonNullList(
  436 |         OrderChargeStatusEnum,
  437 |         description=FilterInputDescriptions.ONE_OF,
  438 |         required=False,
  439 |     )
  440 | 
  441 |     class Meta:
  442 |         doc_category = DOC_CATEGORY_ORDERS
  443 |         description = "Filter by charge status."
  444 | 
  445 | 
  446 | class InvoiceFilterInput(BaseInputObjectType):
  447 |     created_at = DateTimeRangeInput(
  448 |         description="Filter invoices by creation date.",
  449 |     )
  450 | 
  451 |     class Meta:
  452 |         doc_category = DOC_CATEGORY_ORDERS
  453 |         description = "Filter input for invoices."
  454 | 
  455 | 
  456 | class FulfillmentStatusEnumFilterInput(BaseInputObjectType):
  457 |     eq = FulfillmentStatusEnum(description=FilterInputDescriptions.EQ, required=False)
  458 |     one_of = NonNullList(
  459 |         FulfillmentStatusEnum,
  460 |         description=FilterInputDescriptions.ONE_OF,
  461 |         required=False,
  462 |     )
  463 | 
  464 |     class Meta:
  465 |         doc_category = DOC_CATEGORY_ORDERS
  466 |         description = "Filter by fulfillment status."
  467 | 
  468 | 
  469 | class FulfillmentWarehouseFilterInput(BaseInputObjectType):
  470 |     id = GlobalIDFilterInput(
  471 |         description="Filter fulfillments by warehouse ID.",
  472 |         required=False,
  473 |     )
  474 |     slug = StringFilterInput(
  475 |         description="Filter fulfillments by warehouse slug.",
  476 |         required=False,
  477 |     )
  478 |     external_reference = StringFilterInput(
  479 |         description="Filter fulfillments by warehouse external reference.",
  480 |         required=False,
  481 |     )
  482 | 
  483 |     class Meta:
  484 |         doc_category = DOC_CATEGORY_ORDERS
  485 |         description = "Filter input for fulfillment warehouses."
  486 | 
  487 | 
  488 | class FulfillmentFilterInput(BaseInputObjectType):
  489 |     status = FulfillmentStatusEnumFilterInput(
  490 |         description="Filter by fulfillment status."
  491 |     )
  492 |     metadata = MetadataFilterInput(description="Filter by metadata fields.")
  493 |     warehouse = FulfillmentWarehouseFilterInput(
  494 |         description="Filter by fulfillment warehouse.",
  495 |         required=False,
  496 |     )
  497 | 
  498 |     class Meta:
  499 |         doc_category = DOC_CATEGORY_ORDERS
  500 |         description = "Filter input for order fulfillments data."
  501 | 
  502 | 
  503 | class LinesFilterInput(BaseInputObjectType):
  504 |     metadata = MetadataFilterInput(
  505 |         description="Filter by metadata fields of order lines."
  506 |     )
  507 | 
  508 |     class Meta:
  509 |         doc_category = DOC_CATEGORY_ORDERS
  510 |         description = "Filter input for order lines data."
  511 | 
  512 | 
  513 | class OrderEventTypeEnumFilterInput(BaseInputObjectType):
  514 |     eq = OrderEventsEnum(description=FilterInputDescriptions.EQ, required=False)
  515 |     one_of = NonNullList(
  516 |         OrderEventsEnum,
  517 |         description=FilterInputDescriptions.ONE_OF,
  518 |         required=False,
  519 |     )
  520 | 
  521 | 
  522 | class OrderEventFilterInput(BaseInputObjectType):
  523 |     date = DateTimeRangeInput(
  524 |         description="Filter order events by date.",
  525 |     )
  526 |     type = OrderEventTypeEnumFilterInput(
  527 |         description="Filter order events by type.",
  528 |     )
  529 | 
  530 |     class Meta:
  531 |         doc_category = DOC_CATEGORY_ORDERS
  532 |         description = "Filter input for order events data."
  533 | 
  534 | 
  535 | class PaymentMethodTypeEnumFilterInput(BaseInputObjectType):
  536 |     eq = PaymentMethodTypeEnum(description=FilterInputDescriptions.EQ, required=False)
  537 |     one_of = NonNullList(
  538 |         PaymentMethodTypeEnum,
  539 |         description=FilterInputDescriptions.ONE_OF,
  540 |         required=False,
  541 |     )
  542 | 
  543 | 
  544 | class PaymentMethodDetailsCardFilterInput(BaseInputObjectType):
  545 |     brand = StringFilterInput(
  546 |         description="Filter by payment method brand used to pay for the order.",
  547 |     )
  548 | 
  549 | 
  550 | class PaymentMethodDetailsFilterInput(BaseInputObjectType):
  551 |     type = PaymentMethodTypeEnumFilterInput(
  552 |         description="Filter by payment method type used to pay for the order.",
  553 |     )
  554 |     card = PaymentMethodDetailsCardFilterInput(
  555 |         description="Filter by card details used to pay for the order. Skips `type` filter if provided.",
  556 |     )
  557 | 
  558 |     @staticmethod
  559 |     def filter_card(qs, _, value):
  560 |         if value is None:
  561 |             return qs.none()
  562 |         transaction_qs = qs.filter(payment_method_type=PaymentMethodType.CARD)
  563 |         if brand_filter_value := value.get("brand"):
  564 |             transaction_qs = filter_where_by_value_field(
  565 |                 transaction_qs, "cc_brand", brand_filter_value
  566 |             )
  567 |         return transaction_qs
  568 | 
  569 |     @staticmethod
  570 |     def filter_type(qs, _, value):
  571 |         if value is None:
  572 |             return qs.none()
  573 |         transaction_qs = filter_where_by_value_field(
  574 |             qs,
  575 |             "payment_method_type",
  576 |             value,
  577 |         )
  578 |         return transaction_qs
  579 | 
  580 | 
  581 | class TransactionFilterInput(BaseInputObjectType):
  582 |     payment_method_details = PaymentMethodDetailsFilterInput(
  583 |         description="Filter by payment method details used to pay for the order.",
  584 |     )
  585 |     psp_reference = StringFilterInput(
  586 |         description="Filter by PSP reference of transactions." + ADDED_IN_322,
  587 |     )
  588 |     metadata = MetadataFilterInput(
  589 |         description="Filter by metadata fields of transactions."
  590 |     )
  591 | 
  592 |     class Meta:
  593 |         doc_category = DOC_CATEGORY_ORDERS
  594 |         description = "Filter input for transactions."
  595 | 
  596 |     @staticmethod
  597 |     def filter_payment_method_details(qs, _, value):
  598 |         if value is None:
  599 |             return qs.none()
  600 | 
  601 |         if filter_value := value.get("card"):
  602 |             return PaymentMethodDetailsFilterInput.filter_card(qs, _, filter_value)
  603 |         if filter_value := value.get("type"):
  604 |             return PaymentMethodDetailsFilterInput.filter_type(qs, _, filter_value)
  605 |         return qs.none()
  606 | 
  607 |     @staticmethod
  608 |     def filter_psp_reference(qs, _, value):
  609 |         return filter_where_by_value_field(qs, "psp_reference", value)
  610 | 
  611 |     @staticmethod
  612 |     def filter_metadata(qs, _, value):
  613 |         if value is None:
  614 |             return qs.none()
  615 | 
  616 |         return filter_where_metadata(qs, None, value)
  617 | 
  618 | 
  619 | def filter_where_number(qs, _, value):
  620 |     return filter_where_by_numeric_field(qs, "number", value)
  621 | 
  622 | 
  623 | def filter_where_channel_id(qs, _, value):
  624 |     if not value:
  625 |         return qs
  626 |     return filter_where_by_id_field(qs, "channel", value, "Channel")
  627 | 
  628 | 
  629 | def filter_where_created_at_range(qs, _, value):
  630 |     return filter_where_by_range_field(qs, "created_at", value)
  631 | 
  632 | 
  633 | def filter_where_updated_at_range(qs, _, value):
  634 |     return filter_where_by_range_field(qs, "updated_at", value)
  635 | 
  636 | 
  637 | def filter_where_user(qs, _, value):
  638 |     return filter_where_by_id_field(qs, "user", value, "User")
  639 | 
  640 | 
  641 | def filter_where_user_email(qs, _, value):
  642 |     return filter_where_by_value_field(qs, "user_email", value)
  643 | 
  644 | 
  645 | def filter_where_authorize_status(qs, _, value):
  646 |     return filter_where_by_value_field(qs, "authorize_status", value)
  647 | 
  648 | 
  649 | def filter_where_charge_status(qs, _, value):
  650 |     return filter_where_by_value_field(qs, "charge_status", value)
  651 | 
  652 | 
  653 | def filter_where_voucher_code(qs, _, value):
  654 |     return filter_where_by_value_field(qs, "voucher_code", value)
  655 | 
  656 | 
  657 | def filter_where_lines_count(qs, _, value):
  658 |     return filter_where_by_numeric_field(qs, "lines_count", value)
  659 | 
  660 | 
  661 | def filter_where_total_gross(qs, _, value):
  662 |     return filter_where_by_price_field(qs, "total_gross_amount", value)
  663 | 
  664 | 
  665 | def filter_where_total_net(qs, _, value):
  666 |     return filter_where_by_price_field(qs, "total_net_amount", value)
  667 | 
  668 | 
  669 | def filter_where_is_click_and_collect(qs, _, value):
  670 |     if value is None:
  671 |         return qs.none()
  672 |     return filter_is_click_and_collect(qs, _, value)
  673 | 
  674 | 
  675 | def filter_where_transactions(qs, _, value):
  676 |     if not value:
  677 |         return qs.none()
  678 | 
  679 |     lookup = Q()
  680 |     for input_data in value:
  681 |         metadata_value = input_data.get("metadata")
  682 |         payment_method_details_value = input_data.get("payment_method_details")
  683 |         psp_reference_value = input_data.get("psp_reference")
  684 | 
  685 |         if not any([metadata_value, payment_method_details_value, psp_reference_value]):
  686 |             return qs.none()
  687 | 
  688 |         transaction_qs = None
  689 |         if payment_method_details_value:
  690 |             transaction_qs = TransactionFilterInput.filter_payment_method_details(
  691 |                 TransactionItem.objects.using(qs.db), _, payment_method_details_value
  692 |             )
  693 |         if metadata_value:
  694 |             transaction_qs = TransactionFilterInput.filter_metadata(
  695 |                 transaction_qs or TransactionItem.objects.using(qs.db),
  696 |                 _,
  697 |                 metadata_value,
  698 |             )
  699 |         if psp_reference_value:
  700 |             transaction_qs = TransactionFilterInput.filter_psp_reference(
  701 |                 transaction_qs or TransactionItem.objects.using(qs.db),
  702 |                 _,
  703 |                 psp_reference_value,
  704 |             )
  705 |         if transaction_qs is not None:
  706 |             lookup &= Q(Exists(transaction_qs.filter(order_id=OuterRef("id"))))
  707 | 
  708 |     if lookup:
  709 |         return qs.filter(lookup)
  710 |     return qs.none()
  711 | 
  712 | 
  713 | def filter_where_lines(qs, _, value: list | None):
  714 |     if not value:
  715 |         return qs.none()
  716 | 
  717 |     lookup = Q()
  718 |     for input_data in value:
  719 |         if metadata_value := input_data.get("metadata"):
  720 |             lines_qs = filter_where_metadata(
  721 |                 OrderLine.objects.using(qs.db), None, metadata_value
  722 |             )
  723 |             lookup &= Q(Exists(lines_qs.filter(order_id=OuterRef("id"))))
  724 |     if lookup:
  725 |         return qs.filter(lookup)
  726 |     return qs.none()
  727 | 
  728 | 
  729 | def filter_where_product_type_id(qs, _, value):
  730 |     if not value:
  731 |         return qs
  732 | 
  733 |     line_qs = filter_where_by_id_field(
  734 |         OrderLine.objects.using(qs.db), "product_type_id", value, "ProductType"
  735 |     )
  736 |     return qs.filter(Exists(line_qs.filter(order_id=OuterRef("id"))))
  737 | 
  738 | 
  739 | def filter_where_events(qs, _, value: list | None):
  740 |     if not value:
  741 |         return qs.none()
  742 | 
  743 |     lookup = Q()
  744 |     for input_data in value:
  745 |         if not {"date", "type"}.intersection(input_data.keys()):
  746 |             return qs.none()
  747 | 
  748 |         event_qs = None
  749 |         if filter_value := input_data.get("date"):
  750 |             event_qs = filter_where_by_range_field(
  751 |                 OrderEvent.objects.using(qs.db), "date", filter_value
  752 |             )
  753 |         if filter_value := input_data.get("type"):
  754 |             event_qs = filter_where_by_value_field(
  755 |                 event_qs or OrderEvent.objects.using(qs.db), "type", filter_value
  756 |             )
  757 |         if event_qs is not None:
  758 |             lookup &= Q(Exists(event_qs.filter(order_id=OuterRef("id"))))
  759 |     if lookup:
  760 |         return qs.filter(lookup)
  761 |     return qs.none()
  762 | 
  763 | 
  764 | def filter_where_billing_address(qs, _, value):
  765 |     if not value:
  766 |         return qs.none()
  767 |     address_qs = filter_address(value)
  768 |     return qs.filter(Exists(address_qs.filter(id=OuterRef("billing_address_id"))))
  769 | 
  770 | 
  771 | def filter_where_shipping_address(qs, _, value):
  772 |     if not value:
  773 |         return qs.none()
  774 |     address_qs = filter_address(value)
  775 |     return qs.filter(Exists(address_qs.filter(id=OuterRef("shipping_address_id"))))
  776 | 
  777 | 
  778 | def filter_where_is_gift_card_used(qs, _, value):
  779 |     if value is None:
  780 |         return qs.none()
  781 |     return filter_by_gift_card(qs, value, GiftCardEvents.USED_IN_ORDER)
  782 | 
  783 | 
  784 | def filter_where_is_gift_card_bought(qs, _, value):
  785 |     if value is None:
  786 |         return qs.none()
  787 |     return filter_by_gift_card(qs, value, GiftCardEvents.BOUGHT)
  788 | 
  789 | 
  790 | def filter_where_status(qs, _, value):
  791 |     return filter_where_by_value_field(qs, "status", value)
  792 | 
  793 | 
  794 | def filter_where_checkout_token(qs, _, value):
  795 |     return filter_where_by_value_field(qs, "checkout_token", value)
  796 | 
  797 | 
  798 | def filter_where_checkout_id(qs, _, value):
  799 |     return filter_where_by_id_field(qs, "checkout_token", value, "Checkout")
  800 | 
  801 | 
  802 | def filter_where_has_fulfillments(qs, _, value):
  803 |     return filter_has_fulfillments(qs, value)
  804 | 
  805 | 
  806 | def filter_where_fulfillments(qs, _, value):
  807 |     return filter_fulfillments(qs, value)
  808 | 
  809 | 
  810 | class CustomerOrderWhere(MetadataWhereBase):
  811 |     ids = GlobalIDMultipleChoiceWhereFilter(method=filter_by_ids("Order"))
  812 |     number = OperationObjectTypeWhereFilter(
  813 |         input_class=IntFilterInput,
  814 |         method=filter_where_number,
  815 |         help_text="Filter by order number.",
  816 |     )
  817 |     channel_id = OperationObjectTypeWhereFilter(
  818 |         input_class=GlobalIDFilterInput,
  819 |         method=filter_where_channel_id,
  820 |         help_text="Filter by channel.",
  821 |     )
  822 |     created_at = ObjectTypeWhereFilter(
  823 |         input_class=DateTimeRangeInput,
  824 |         method=filter_where_created_at_range,
  825 |         help_text="Filter order by created at date.",
  826 |     )
  827 |     updated_at = ObjectTypeWhereFilter(
  828 |         input_class=DateTimeRangeInput,
  829 |         method=filter_where_updated_at_range,
  830 |         help_text="Filter order by updated at date.",
  831 |     )
  832 |     user_email = OperationObjectTypeWhereFilter(
  833 |         input_class=StringFilterInput,
  834 |         method=filter_where_user_email,
  835 |         help_text="Filter by user email.",
  836 |     )
  837 |     authorize_status = OperationObjectTypeWhereFilter(
  838 |         input_class=OrderAuthorizeStatusEnumFilterInput,
  839 |         method=filter_where_authorize_status,
  840 |         help_text="Filter by authorize status.",
  841 |     )
  842 |     charge_status = OperationObjectTypeWhereFilter(
  843 |         input_class=OrderChargeStatusEnumFilterInput,
  844 |         method=filter_where_charge_status,
  845 |         help_text="Filter by charge status.",
  846 |     )
  847 |     status = OperationObjectTypeWhereFilter(
  848 |         input_class=OrderStatusEnumFilterInput,
  849 |         method=filter_where_status,
  850 |         help_text="Filter by order status.",
  851 |     )
  852 |     checkout_token = OperationObjectTypeWhereFilter(
  853 |         UUIDFilterInput,
  854 |         method=filter_where_checkout_token,
  855 |         help_text="Filter by checkout token.",
  856 |     )
  857 |     checkout_id = OperationObjectTypeWhereFilter(
  858 |         input_class=GlobalIDFilterInput,
  859 |         method=filter_where_checkout_id,
  860 |         help_text="Filter by checkout id.",
  861 |     )
  862 |     is_click_and_collect = BooleanWhereFilter(
  863 |         method=filter_where_is_click_and_collect,
  864 |         help_text="Filter by whether the order uses the click and collect delivery method.",
  865 |     )
  866 |     is_gift_card_used = BooleanWhereFilter(
  867 |         method=filter_where_is_gift_card_used,
  868 |         help_text="Filter based on whether a gift card was used in the order.",
  869 |     )
  870 |     is_gift_card_bought = BooleanWhereFilter(
  871 |         method=filter_where_is_gift_card_bought,
  872 |         help_text="Filter based on whether the order includes a gift card purchase.",
  873 |     )
  874 |     voucher_code = OperationObjectTypeWhereFilter(
  875 |         input_class=StringFilterInput,
  876 |         method=filter_where_voucher_code,
  877 |         help_text="Filter by voucher code used in the order.",
  878 |     )
  879 |     has_invoices = BooleanWhereFilter(
  880 |         method=filter_where_has_invoices,
  881 |         help_text="Filter by whether the order has any invoices.",
  882 |     )
  883 |     invoices = ListObjectTypeWhereFilter(
  884 |         input_class=InvoiceFilterInput,
  885 |         method=filter_where_invoices,
  886 |         help_text=(
  887 |             "Filter by invoice data associated with the order."
  888 |             + LIST_INPUT_OBJECT_DESCRIPTION
  889 |         ),
  890 |     )
  891 |     has_fulfillments = BooleanWhereFilter(
  892 |         method=filter_where_has_fulfillments,
  893 |         help_text="Filter by whether the order has any fulfillments.",
  894 |     )
  895 |     lines_count = OperationObjectTypeWhereFilter(
  896 |         input_class=IntFilterInput,
  897 |         method=filter_where_lines_count,
  898 |         help_text="Filter by number of lines in the order.",
  899 |     )
  900 |     total_gross = ObjectTypeWhereFilter(
  901 |         input_class=PriceFilterInput,
  902 |         method=filter_where_total_gross,
  903 |         help_text="Filter by total gross amount of the order.",
  904 |     )
  905 |     total_net = ObjectTypeWhereFilter(
  906 |         input_class=PriceFilterInput,
  907 |         method=filter_where_total_net,
  908 |         help_text="Filter by total net amount of the order.",
  909 |     )
  910 |     product_type_id = OperationObjectTypeWhereFilter(
  911 |         input_class=GlobalIDFilterInput,
  912 |         method=filter_where_product_type_id,
  913 |         help_text="Filter by the product type of related order lines.",
  914 |     )
  915 |     billing_address = ObjectTypeWhereFilter(
  916 |         input_class=AddressFilterInput,
  917 |         method=filter_where_billing_address,
  918 |         help_text="Filter by billing address of the order.",
  919 |     )
  920 |     shipping_address = ObjectTypeWhereFilter(
  921 |         input_class=AddressFilterInput,
  922 |         method=filter_where_shipping_address,
  923 |         help_text="Filter by shipping address of the order.",
  924 |     )
  925 | 
  926 | 
  927 | class CustomerOrderWhereInput(WhereInputObjectType):
  928 |     class Meta:
  929 |         doc_category = DOC_CATEGORY_ORDERS
  930 |         filterset_class = CustomerOrderWhere
  931 |         descriptions = "Filtering options for customer orders." + ADDED_IN_322
  932 | 
  933 | 
  934 | class OrderWhere(MetadataWhereBase):
  935 |     ids = GlobalIDMultipleChoiceWhereFilter(method=filter_by_ids("Order"))
  936 |     number = OperationObjectTypeWhereFilter(
  937 |         input_class=IntFilterInput,
  938 |         method=filter_where_number,
  939 |         help_text="Filter by order number.",
  940 |     )
  941 |     channel_id = OperationObjectTypeWhereFilter(
  942 |         input_class=GlobalIDFilterInput,
  943 |         method=filter_where_channel_id,
  944 |         help_text="Filter by channel.",
  945 |     )
  946 |     created_at = ObjectTypeWhereFilter(
  947 |         input_class=DateTimeRangeInput,
  948 |         method=filter_where_created_at_range,
  949 |         help_text="Filter order by created at date.",
  950 |     )
  951 |     updated_at = ObjectTypeWhereFilter(
  952 |         input_class=DateTimeRangeInput,
  953 |         method=filter_where_updated_at_range,
  954 |         help_text="Filter order by updated at date.",
  955 |     )
  956 |     user = OperationObjectTypeWhereFilter(
  957 |         input_class=GlobalIDFilterInput,
  958 |         method=filter_where_user,
  959 |         help_text="Filter by user.",
  960 |     )
  961 |     user_email = OperationObjectTypeWhereFilter(
  962 |         input_class=StringFilterInput,
  963 |         method=filter_where_user_email,
  964 |         help_text="Filter by user email.",
  965 |     )
  966 |     authorize_status = OperationObjectTypeWhereFilter(
  967 |         input_class=OrderAuthorizeStatusEnumFilterInput,
  968 |         method=filter_where_authorize_status,
  969 |         help_text="Filter by authorize status.",
  970 |     )
  971 |     charge_status = OperationObjectTypeWhereFilter(
  972 |         input_class=OrderChargeStatusEnumFilterInput,
  973 |         method=filter_where_charge_status,
  974 |         help_text="Filter by charge status.",
  975 |     )
  976 |     status = OperationObjectTypeWhereFilter(
  977 |         input_class=OrderStatusEnumFilterInput,
  978 |         method=filter_where_status,
  979 |         help_text="Filter by order status.",
  980 |     )
  981 |     checkout_token = OperationObjectTypeWhereFilter(
  982 |         UUIDFilterInput,
  983 |         method=filter_where_checkout_token,
  984 |         help_text="Filter by checkout token.",
  985 |     )
  986 |     checkout_id = OperationObjectTypeWhereFilter(
  987 |         input_class=GlobalIDFilterInput,
  988 |         method=filter_where_checkout_id,
  989 |         help_text="Filter by checkout id.",
  990 |     )
  991 |     is_click_and_collect = BooleanWhereFilter(
  992 |         method=filter_where_is_click_and_collect,
  993 |         help_text="Filter by whether the order uses the click and collect delivery method.",
  994 |     )
  995 |     is_gift_card_used = BooleanWhereFilter(
  996 |         method=filter_where_is_gift_card_used,
  997 |         help_text="Filter based on whether a gift card was used in the order.",
  998 |     )
  999 |     is_gift_card_bought = BooleanWhereFilter(
 1000 |         method=filter_where_is_gift_card_bought,
 1001 |         help_text="Filter based on whether the order includes a gift card purchase.",
 1002 |     )
 1003 |     voucher_code = OperationObjectTypeWhereFilter(
 1004 |         input_class=StringFilterInput,
 1005 |         method=filter_where_voucher_code,
 1006 |         help_text="Filter by voucher code used in the order.",
 1007 |     )
 1008 |     has_invoices = BooleanWhereFilter(
 1009 |         method=filter_where_has_invoices,
 1010 |         help_text="Filter by whether the order has any invoices.",
 1011 |     )
 1012 |     invoices = ListObjectTypeWhereFilter(
 1013 |         input_class=InvoiceFilterInput,
 1014 |         method=filter_where_invoices,
 1015 |         help_text=(
 1016 |             "Filter by invoice data associated with the order."
 1017 |             + LIST_INPUT_OBJECT_DESCRIPTION
 1018 |         ),
 1019 |     )
 1020 |     has_fulfillments = BooleanWhereFilter(
 1021 |         method=filter_where_has_fulfillments,
 1022 |         help_text="Filter by whether the order has any fulfillments.",
 1023 |     )
 1024 |     fulfillments = ListObjectTypeWhereFilter(
 1025 |         input_class=FulfillmentFilterInput,
 1026 |         method=filter_where_fulfillments,
 1027 |         help_text=(
 1028 |             "Filter by fulfillment data associated with the order."
 1029 |             + LIST_INPUT_OBJECT_DESCRIPTION
 1030 |         ),
 1031 |     )
 1032 |     lines = ListObjectTypeWhereFilter(
 1033 |         input_class=LinesFilterInput,
 1034 |         method=filter_where_lines,
 1035 |         help_text=(
 1036 |             "Filter by line items associated with the order."
 1037 |             + LIST_INPUT_OBJECT_DESCRIPTION
 1038 |         ),
 1039 |     )
 1040 |     lines_count = OperationObjectTypeWhereFilter(
 1041 |         input_class=IntFilterInput,
 1042 |         method=filter_where_lines_count,
 1043 |         help_text="Filter by number of lines in the order.",
 1044 |     )
 1045 |     transactions = ListObjectTypeWhereFilter(
 1046 |         input_class=TransactionFilterInput,
 1047 |         method=filter_where_transactions,
 1048 |         help_text=(
 1049 |             "Filter by transaction data associated with the order."
 1050 |             + LIST_INPUT_OBJECT_DESCRIPTION
 1051 |         ),
 1052 |     )
 1053 |     total_gross = ObjectTypeWhereFilter(
 1054 |         input_class=PriceFilterInput,
 1055 |         method=filter_where_total_gross,
 1056 |         help_text="Filter by total gross amount of the order.",
 1057 |     )
 1058 |     total_net = ObjectTypeWhereFilter(
 1059 |         input_class=PriceFilterInput,
 1060 |         method=filter_where_total_net,
 1061 |         help_text="Filter by total net amount of the order.",
 1062 |     )
 1063 |     product_type_id = OperationObjectTypeWhereFilter(
 1064 |         input_class=GlobalIDFilterInput,
 1065 |         method=filter_where_product_type_id,
 1066 |         help_text="Filter by the product type of related order lines.",
 1067 |     )
 1068 |     events = ListObjectTypeWhereFilter(
 1069 |         input_class=OrderEventFilterInput,
 1070 |         method=filter_where_events,
 1071 |         help_text=("Filter by order events." + LIST_INPUT_OBJECT_DESCRIPTION),
 1072 |     )
 1073 |     billing_address = ObjectTypeWhereFilter(
 1074 |         input_class=AddressFilterInput,
 1075 |         method=filter_where_billing_address,
 1076 |         help_text="Filter by billing address of the order.",
 1077 |     )
 1078 |     shipping_address = ObjectTypeWhereFilter(
 1079 |         input_class=AddressFilterInput,
 1080 |         method=filter_where_shipping_address,
 1081 |         help_text="Filter by shipping address of the order.",
 1082 |     )
 1083 | 
 1084 | 
 1085 | class OrderWhereInput(WhereInputObjectType):
 1086 |     class Meta:
 1087 |         doc_category = DOC_CATEGORY_ORDERS
 1088 |         filterset_class = OrderWhere
 1089 | 
 1090 | 
 1091 | class DraftOrderWhere(MetadataWhereBase):
 1092 |     ids = GlobalIDMultipleChoiceWhereFilter(method=filter_by_ids("Order"))
 1093 |     number = OperationObjectTypeWhereFilter(
 1094 |         input_class=IntFilterInput,
 1095 |         method=filter_where_number,
 1096 |         help_text="Filter by order number.",
 1097 |     )
 1098 |     channel_id = OperationObjectTypeWhereFilter(
 1099 |         input_class=GlobalIDFilterInput,
 1100 |         method=filter_where_channel_id,
 1101 |         help_text="Filter by channel.",
 1102 |     )
 1103 |     created_at = ObjectTypeWhereFilter(
 1104 |         input_class=DateTimeRangeInput,
 1105 |         method=filter_where_created_at_range,
 1106 |         help_text="Filter order by created at date.",
 1107 |     )
 1108 |     updated_at = ObjectTypeWhereFilter(
 1109 |         input_class=DateTimeRangeInput,
 1110 |         method=filter_where_updated_at_range,
 1111 |         help_text="Filter order by updated at date.",
 1112 |     )
 1113 |     user = OperationObjectTypeWhereFilter(
 1114 |         input_class=GlobalIDFilterInput,
 1115 |         method=filter_where_user,
 1116 |         help_text="Filter by user.",
 1117 |     )
 1118 |     user_email = OperationObjectTypeWhereFilter(
 1119 |         input_class=StringFilterInput,
 1120 |         method=filter_where_user_email,
 1121 |         help_text="Filter by user email.",
 1122 |     )
 1123 |     authorize_status = OperationObjectTypeWhereFilter(
 1124 |         input_class=OrderAuthorizeStatusEnumFilterInput,
 1125 |         method=filter_where_authorize_status,
 1126 |         help_text="Filter by authorize status.",
 1127 |     )
 1128 |     charge_status = OperationObjectTypeWhereFilter(
 1129 |         input_class=OrderChargeStatusEnumFilterInput,
 1130 |         method=filter_where_charge_status,
 1131 |         help_text="Filter by charge status.",
 1132 |     )
 1133 |     is_click_and_collect = BooleanWhereFilter(
 1134 |         method=filter_where_is_click_and_collect,
 1135 |         help_text="Filter by whether the order uses the click and collect delivery method.",
 1136 |     )
 1137 |     voucher_code = OperationObjectTypeWhereFilter(
 1138 |         input_class=StringFilterInput,
 1139 |         method=filter_where_voucher_code,
 1140 |         help_text="Filter by voucher code used in the order.",
 1141 |     )
 1142 |     lines = ListObjectTypeWhereFilter(
 1143 |         input_class=LinesFilterInput,
 1144 |         method=filter_where_lines,
 1145 |         help_text=(
 1146 |             "Filter by line items associated with the order."
 1147 |             + LIST_INPUT_OBJECT_DESCRIPTION
 1148 |         ),
 1149 |     )
 1150 |     lines_count = OperationObjectTypeWhereFilter(
 1151 |         input_class=IntFilterInput,
 1152 |         method=filter_where_lines_count,
 1153 |         help_text="Filter by number of lines in the order.",
 1154 |     )
 1155 |     transactions = ListObjectTypeWhereFilter(
 1156 |         input_class=TransactionFilterInput,
 1157 |         method=filter_where_transactions,
 1158 |         help_text=(
 1159 |             "Filter by transaction data associated with the order."
 1160 |             + LIST_INPUT_OBJECT_DESCRIPTION
 1161 |         ),
 1162 |     )
 1163 |     total_gross = ObjectTypeWhereFilter(
 1164 |         input_class=PriceFilterInput,
 1165 |         method=filter_where_total_gross,
 1166 |         help_text="Filter by total gross amount of the order.",
 1167 |     )
 1168 |     total_net = ObjectTypeWhereFilter(
 1169 |         input_class=PriceFilterInput,
 1170 |         method=filter_where_total_net,
 1171 |         help_text="Filter by total net amount of the order.",
 1172 |     )
 1173 |     product_type_id = OperationObjectTypeWhereFilter(
 1174 |         input_class=GlobalIDFilterInput,
 1175 |         method=filter_where_product_type_id,
 1176 |         help_text="Filter by the product type of related order lines.",
 1177 |     )
 1178 |     events = ListObjectTypeWhereFilter(
 1179 |         input_class=OrderEventFilterInput,
 1180 |         method=filter_where_events,
 1181 |         help_text=("Filter by order events." + LIST_INPUT_OBJECT_DESCRIPTION),
 1182 |     )
 1183 |     billing_address = ObjectTypeWhereFilter(
 1184 |         input_class=AddressFilterInput,
 1185 |         method=filter_where_billing_address,
 1186 |         help_text="Filter by billing address of the order.",
 1187 |     )
 1188 |     shipping_address = ObjectTypeWhereFilter(
 1189 |         input_class=AddressFilterInput,
 1190 |         method=filter_where_shipping_address,
 1191 |         help_text="Filter by shipping address of the order.",
 1192 |     )
 1193 | 
 1194 | 
 1195 | class DraftOrderWhereInput(WhereInputObjectType):
 1196 |     class Meta:
 1197 |         doc_category = DOC_CATEGORY_ORDERS
 1198 |         filterset_class = DraftOrderWhere
 1199 | 
 1200 | 
 1201 | class OrderDiscountedObjectWhere(DiscountedObjectWhere):
 1202 |     class Meta:
 1203 |         model = Order
 1204 |         fields = ["base_subtotal_amount", "base_total_amount"]
 1205 | 
 1206 |     def filter_base_subtotal_price(self, queryset, name, value):
 1207 |         currency = get_currency_from_filter_data(self.data)
 1208 |         return _filter_price(queryset, name, "base_subtotal_amount", value, currency)
 1209 | 
 1210 |     def filter_base_total_price(self, queryset, name, value):
 1211 |         currency = get_currency_from_filter_data(self.data)
 1212 |         return _filter_price(queryset, name, "base_total_amount", value, currency)
 1213 | 
 1214 | 
 1215 | def _filter_price(qs, _, field_name, value, currency):
 1216 |     # We will have single channel/currency as the rule can be applied only
 1217 |     # on channels with the same currencies
 1218 |     if not currency:
 1219 |         raise ValidationError(
 1220 |             "You must provide a currency to filter by price field.", code="required"
 1221 |         )
 1222 |     qs = qs.filter(currency=currency)
 1223 |     return filter_where_by_numeric_field(qs, field_name, value)
```

### File: `saleor/graphql/order/schema.py`

```python
    1 | import graphene
    2 | from django.core.exceptions import ValidationError
    3 | 
    4 | from ...core.exceptions import PermissionDenied
    5 | from ...core.search import prefix_search
    6 | from ...order import models
    7 | from ...permission.enums import OrderPermissions
    8 | from ...permission.utils import has_one_of_permissions
    9 | from ..core import ResolveInfo
   10 | from ..core.connection import (
   11 |     create_connection_slice_for_sync_webhook_control_context,
   12 |     filter_connection_queryset,
   13 | )
   14 | from ..core.context import get_database_connection_name
   15 | from ..core.descriptions import (
   16 |     ADDED_IN_322,
   17 |     DEFAULT_DEPRECATION_REASON,
   18 |     DEPRECATED_IN_3X_INPUT,
   19 |     DEPRECATED_LEGACY_PAYMENTS,
   20 | )
   21 | from ..core.doc_category import DOC_CATEGORY_ORDERS
   22 | from ..core.enums import ReportingPeriod
   23 | from ..core.fields import (
   24 |     BaseField,
   25 |     ConnectionField,
   26 |     FilterConnectionField,
   27 |     PermissionsField,
   28 | )
   29 | from ..core.filters import FilterInputObjectType
   30 | from ..core.scalars import UUID
   31 | from ..core.types import NonNullList, TaxedMoney
   32 | from ..core.utils import (
   33 |     ext_ref_to_global_id_or_error,
   34 |     from_global_id_or_error,
   35 |     validate_and_apply_search_rank_sorting,
   36 | )
   37 | from ..core.validators import validate_one_of_args_is_in_query
   38 | from ..payment.enums import PaymentChargeStatusEnum
   39 | from ..utils import get_user_or_app_from_context
   40 | from .bulk_mutations.draft_orders import DraftOrderBulkDelete, DraftOrderLinesBulkDelete
   41 | from .bulk_mutations.order_bulk_cancel import OrderBulkCancel
   42 | from .bulk_mutations.order_bulk_create import OrderBulkCreate
   43 | from .dataloaders import OrderByIdLoader
   44 | from .filters import (
   45 |     DraftOrderFilter,
   46 |     DraftOrderWhereInput,
   47 |     OrderFilter,
   48 |     OrderWhereInput,
   49 | )
   50 | from .mutations.draft_order_complete import DraftOrderComplete
   51 | from .mutations.draft_order_create import DraftOrderCreate
   52 | from .mutations.draft_order_delete import DraftOrderDelete
   53 | from .mutations.draft_order_update import DraftOrderUpdate
   54 | from .mutations.fulfillment_approve import FulfillmentApprove
   55 | from .mutations.fulfillment_cancel import FulfillmentCancel
   56 | from .mutations.fulfillment_refund_products import FulfillmentRefundProducts
   57 | from .mutations.fulfillment_return_products import FulfillmentReturnProducts
   58 | from .mutations.fulfillment_update_tracking import FulfillmentUpdateTracking
   59 | from .mutations.order_cancel import OrderCancel
   60 | from .mutations.order_capture import OrderCapture
   61 | from .mutations.order_confirm import OrderConfirm
   62 | from .mutations.order_discount_add import OrderDiscountAdd
   63 | from .mutations.order_discount_delete import OrderDiscountDelete
   64 | from .mutations.order_discount_update import OrderDiscountUpdate
   65 | from .mutations.order_fulfill import OrderFulfill
   66 | from .mutations.order_grant_refund_create import OrderGrantRefundCreate
   67 | from .mutations.order_grant_refund_update import OrderGrantRefundUpdate
   68 | from .mutations.order_line_delete import OrderLineDelete
   69 | from .mutations.order_line_discount_remove import OrderLineDiscountRemove
   70 | from .mutations.order_line_discount_update import OrderLineDiscountUpdate
   71 | from .mutations.order_line_update import OrderLineUpdate
   72 | from .mutations.order_lines_create import OrderLinesCreate
   73 | from .mutations.order_mark_as_paid import OrderMarkAsPaid
   74 | from .mutations.order_note_add import OrderNoteAdd
   75 | from .mutations.order_note_update import OrderNoteUpdate
   76 | from .mutations.order_refund import OrderRefund
   77 | from .mutations.order_update import OrderUpdate
   78 | from .mutations.order_update_shipping import OrderUpdateShipping
   79 | from .mutations.order_void import OrderVoid
   80 | from .resolvers import (
   81 |     resolve_draft_orders,
   82 |     resolve_homepage_events,
   83 |     resolve_order,
   84 |     resolve_order_by_token,
   85 |     resolve_orders,
   86 |     resolve_orders_total,
   87 | )
   88 | from .sorters import OrderSortField, OrderSortingInput
   89 | from .types import Order, OrderCountableConnection, OrderEventCountableConnection
   90 | 
   91 | 
   92 | class OrderFilterInput(FilterInputObjectType):
   93 |     payment_status = NonNullList(
   94 |         PaymentChargeStatusEnum,
   95 |         description=(
   96 |             "Filter orders by payment charge status."
   97 |             f"{DEPRECATED_IN_3X_INPUT} {DEPRECATED_LEGACY_PAYMENTS}"
   98 |         ),
   99 |     )
  100 | 
  101 |     class Meta:
  102 |         doc_category = DOC_CATEGORY_ORDERS
  103 |         filterset_class = OrderFilter
  104 | 
  105 | 
  106 | class OrderDraftFilterInput(FilterInputObjectType):
  107 |     class Meta:
  108 |         doc_category = DOC_CATEGORY_ORDERS
  109 |         filterset_class = DraftOrderFilter
  110 | 
  111 | 
  112 | class OrderQueries(graphene.ObjectType):
  113 |     homepage_events = ConnectionField(
  114 |         OrderEventCountableConnection,
  115 |         description=(
  116 |             "List of activity events to display on "
  117 |             "homepage (at the moment it only contains order-events)."
  118 |         ),
  119 |         permissions=[
  120 |             OrderPermissions.MANAGE_ORDERS,
  121 |         ],
  122 |         deprecation_reason=DEFAULT_DEPRECATION_REASON,
  123 |     )
  124 |     order = BaseField(
  125 |         Order,
  126 |         description="Look up an order by ID or external reference.",
  127 |         id=graphene.Argument(graphene.ID, description="ID of an order."),
  128 |         external_reference=graphene.Argument(
  129 |             graphene.String,
  130 |             description=(
  131 |                 "External ID of an order. "
  132 |                 "\n\nRequires one of the following permissions: MANAGE_ORDERS."
  133 |             ),
  134 |         ),
  135 |         doc_category=DOC_CATEGORY_ORDERS,
  136 |     )
  137 |     orders = FilterConnectionField(
  138 |         OrderCountableConnection,
  139 |         sort_by=OrderSortingInput(description="Sort orders."),
  140 |         filter=OrderFilterInput(
  141 |             description=(
  142 |                 f"Filtering options for orders. {DEPRECATED_IN_3X_INPUT} "
  143 |                 "Use `where` filter instead."
  144 |             )
  145 |         ),
  146 |         where=OrderWhereInput(
  147 |             description="Where filtering options for orders." + ADDED_IN_322
  148 |         ),
  149 |         channel=graphene.String(
  150 |             description="Slug of a channel for which the data should be returned."
  151 |         ),
  152 |         search=graphene.String(description="Search orders." + ADDED_IN_322),
  153 |         description=(
  154 |             "List of orders. The query will not initiate any external requests, "
  155 |             "including filtering available shipping methods, or performing external "
  156 |             "tax calculations."
  157 |         ),
  158 |         permissions=[
  159 |             OrderPermissions.MANAGE_ORDERS,
  160 |         ],
  161 |         doc_category=DOC_CATEGORY_ORDERS,
  162 |     )
  163 |     draft_orders = FilterConnectionField(
  164 |         OrderCountableConnection,
  165 |         sort_by=OrderSortingInput(description="Sort draft orders."),
  166 |         filter=OrderDraftFilterInput(
  167 |             description=(
  168 |                 f"Filtering options for draft orders. {DEPRECATED_IN_3X_INPUT} "
  169 |                 "Use `where` filter instead."
  170 |             )
  171 |         ),
  172 |         where=DraftOrderWhereInput(
  173 |             description="Where filtering options for draft orders." + ADDED_IN_322
  174 |         ),
  175 |         search=graphene.String(description="Search orders." + ADDED_IN_322),
  176 |         description=(
  177 |             "List of draft orders. The query will not initiate any external requests, "
  178 |             "including filtering available shipping methods, or performing external "
  179 |             "tax calculations."
  180 |         ),
  181 |         permissions=[
  182 |             OrderPermissions.MANAGE_ORDERS,
  183 |         ],
  184 |         doc_category=DOC_CATEGORY_ORDERS,
  185 |     )
  186 |     orders_total = PermissionsField(
  187 |         TaxedMoney,
  188 |         description="Return the total sales amount from a specific period.",
  189 |         period=graphene.Argument(ReportingPeriod, description="A period of time."),
  190 |         channel=graphene.Argument(
  191 |             graphene.String,
  192 |             description="Slug of a channel for which the data should be returned.",
  193 |         ),
  194 |         permissions=[
  195 |             OrderPermissions.MANAGE_ORDERS,
  196 |         ],
  197 |         doc_category=DOC_CATEGORY_ORDERS,
  198 |         deprecation_reason=DEFAULT_DEPRECATION_REASON,
  199 |     )
  200 |     order_by_token = BaseField(
  201 |         Order,
  202 |         description="Look up an order by token.",
  203 |         deprecation_reason=DEFAULT_DEPRECATION_REASON,
  204 |         token=graphene.Argument(UUID, description="The order's token.", required=True),
  205 |         doc_category=DOC_CATEGORY_ORDERS,
  206 |     )
  207 | 
  208 |     @staticmethod
  209 |     def resolve_homepage_events(_root, info: ResolveInfo, **kwargs):
  210 |         qs = resolve_homepage_events(info)
  211 |         return create_connection_slice_for_sync_webhook_control_context(
  212 |             qs, info, kwargs, OrderEventCountableConnection, allow_sync_webhooks=False
  213 |         )
  214 | 
  215 |     @staticmethod
  216 |     def resolve_order(_root, info: ResolveInfo, *, external_reference=None, id=None):
  217 |         validate_one_of_args_is_in_query(
  218 |             "id", id, "external_reference", external_reference
  219 |         )
  220 |         database_connection_name = get_database_connection_name(info.context)
  221 |         if not id:
  222 |             requester = get_user_or_app_from_context(info.context)
  223 |             permissions = [OrderPermissions.MANAGE_ORDERS]
  224 |             if not has_one_of_permissions(requester, permissions):
  225 |                 raise PermissionDenied(permissions=permissions)
  226 |             try:
  227 |                 id = ext_ref_to_global_id_or_error(
  228 |                     models.Order, external_reference, database_connection_name
  229 |                 )
  230 |             except ValidationError:
  231 |                 return None
  232 |         _, id = from_global_id_or_error(id, Order)
  233 |         wrapped_order = resolve_order(info, id)
  234 |         if wrapped_order:
  235 |             OrderByIdLoader(info.context).prime(id, wrapped_order.node)
  236 |         return wrapped_order
  237 | 
  238 |     @staticmethod
  239 |     def resolve_orders(_root, info: ResolveInfo, *, channel=None, **kwargs):
  240 |         validate_and_apply_search_rank_sorting(
  241 |             kwargs, OrderSortField.RANK, "OrderSortingInput", info
  242 |         )
  243 |         search = kwargs.get("search")
  244 |         qs = resolve_orders(info, channel)
  245 |         if search:
  246 |             qs = prefix_search(qs, search)
  247 |         qs = filter_connection_queryset(
  248 |             qs, kwargs, allow_replica=info.context.allow_replica
  249 |         )
  250 |         return create_connection_slice_for_sync_webhook_control_context(
  251 |             qs, info, kwargs, OrderCountableConnection, allow_sync_webhooks=False
  252 |         )
  253 | 
  254 |     @staticmethod
  255 |     def resolve_draft_orders(_root, info: ResolveInfo, **kwargs):
  256 |         validate_and_apply_search_rank_sorting(
  257 |             kwargs, OrderSortField.RANK, "OrderSortingInput", info
  258 |         )
  259 |         search = kwargs.get("search")
  260 |         qs = resolve_draft_orders(info)
  261 |         if search:
  262 |             qs = prefix_search(qs, search)
  263 |         qs = filter_connection_queryset(
  264 |             qs, kwargs, allow_replica=info.context.allow_replica
  265 |         )
  266 |         return create_connection_slice_for_sync_webhook_control_context(
  267 |             qs, info, kwargs, OrderCountableConnection, allow_sync_webhooks=False
  268 |         )
  269 | 
  270 |     @staticmethod
  271 |     def resolve_orders_total(_root, info: ResolveInfo, *, period, channel=None):
  272 |         return resolve_orders_total(info, period, channel)
  273 | 
  274 |     @staticmethod
  275 |     def resolve_order_by_token(_root, info: ResolveInfo, *, token):
  276 |         wrapped_order = resolve_order_by_token(info, token)
  277 |         if wrapped_order:
  278 |             OrderByIdLoader(info.context).prime(
  279 |                 wrapped_order.node.id, wrapped_order.node
  280 |             )
  281 |         return wrapped_order
  282 | 
  283 | 
  284 | class OrderMutations(graphene.ObjectType):
  285 |     draft_order_complete = DraftOrderComplete.Field()
  286 |     draft_order_create = DraftOrderCreate.Field()
  287 |     draft_order_delete = DraftOrderDelete.Field()
  288 |     draft_order_bulk_delete = DraftOrderBulkDelete.Field()
  289 |     draft_order_lines_bulk_delete = DraftOrderLinesBulkDelete.Field(
  290 |         deprecation_reason=DEFAULT_DEPRECATION_REASON
  291 |     )
  292 |     draft_order_update = DraftOrderUpdate.Field()
  293 | 
  294 |     order_cancel = OrderCancel.Field()
  295 |     order_capture = OrderCapture.Field(deprecation_reason=DEPRECATED_LEGACY_PAYMENTS)
  296 |     order_confirm = OrderConfirm.Field()
  297 | 
  298 |     order_fulfill = OrderFulfill.Field()
  299 |     order_fulfillment_cancel = FulfillmentCancel.Field()
  300 |     order_fulfillment_approve = FulfillmentApprove.Field()
  301 |     order_fulfillment_update_tracking = FulfillmentUpdateTracking.Field()
  302 |     order_fulfillment_refund_products = FulfillmentRefundProducts.Field()
  303 |     order_fulfillment_return_products = FulfillmentReturnProducts.Field()
  304 | 
  305 |     order_grant_refund_create = OrderGrantRefundCreate.Field()
  306 |     order_grant_refund_update = OrderGrantRefundUpdate.Field()
  307 | 
  308 |     order_lines_create = OrderLinesCreate.Field()
  309 |     order_line_delete = OrderLineDelete.Field()
  310 |     order_line_update = OrderLineUpdate.Field()
  311 | 
  312 |     order_discount_add = OrderDiscountAdd.Field()
  313 |     order_discount_update = OrderDiscountUpdate.Field()
  314 |     order_discount_delete = OrderDiscountDelete.Field()
  315 | 
  316 |     order_line_discount_update = OrderLineDiscountUpdate.Field()
  317 |     order_line_discount_remove = OrderLineDiscountRemove.Field()
  318 | 
  319 |     order_note_add = OrderNoteAdd.Field()
  320 |     order_note_update = OrderNoteUpdate.Field()
  321 | 
  322 |     order_mark_as_paid = OrderMarkAsPaid.Field()
  323 |     order_refund = OrderRefund.Field(deprecation_reason=DEPRECATED_LEGACY_PAYMENTS)
  324 |     order_update = OrderUpdate.Field()
  325 |     order_update_shipping = OrderUpdateShipping.Field()
  326 |     order_void = OrderVoid.Field(deprecation_reason=DEPRECATED_LEGACY_PAYMENTS)
  327 |     order_bulk_cancel = OrderBulkCancel.Field()
  328 |     order_bulk_create = OrderBulkCreate.Field()
```

### File: `saleor/core/db/filters.py`

```python
    1 | from django.db.models.lookups import IContains
    2 | 
    3 | 
    4 | class PostgresILike(IContains):
    5 |     lookup_name = "ilike"
    6 | 
    7 |     def as_postgresql(self, compiler, connection):
    8 |         lhs, lhs_params = self.process_lhs(compiler, connection)
    9 |         rhs, rhs_params = self.process_rhs(compiler, connection)
   10 |         params = lhs_params + rhs_params  # type: ignore[operator]
   11 |         return f"{lhs} ILIKE {rhs}", params
```

### File: `saleor/core/apps.py`

```python
    1 | import warnings
    2 | from collections.abc import Callable
    3 | 
    4 | from django.apps import AppConfig
    5 | from django.conf import settings
    6 | from django.db.models import CharField, TextField
    7 | from django.utils.module_loading import import_string
    8 | from PIL import Image
    9 | 
   10 | from .db.filters import PostgresILike
   11 | 
   12 | 
   13 | class CoreAppConfig(AppConfig):
   14 |     name = "saleor.core"
   15 | 
   16 |     def ready(self) -> None:
   17 |         CharField.register_lookup(PostgresILike)
   18 |         TextField.register_lookup(PostgresILike)
   19 |         if settings.SENTRY_DSN:
   20 |             settings.SENTRY_INIT(settings.SENTRY_DSN, settings.SENTRY_OPTS)
   21 |         self.validate_jwt_manager()
   22 |         self.validate_advisory_lock_namespace_import()
   23 |         self.set_pillow_pixel_limit()
   24 | 
   25 |     @staticmethod
   26 |     def set_pillow_pixel_limit() -> None:
   27 |         """Apply `settings.MAX_IMAGE_PIXELS` to Pillow.
   28 | 
   29 |         Pillow warns above `Image.MAX_IMAGE_PIXELS` but only raises above *twice* that
   30 |         value, so halve our limit to make `MAX_IMAGE_PIXELS` the value actually
   31 |         enforced. Assigned once at app startup, so tests cannot override it via the
   32 |         `settings` fixture - patch `PIL.Image.MAX_IMAGE_PIXELS` directly instead.
   33 | 
   34 |         The halving puts Pillow's warning threshold at half of the enforced limit, so
   35 |         every legitimately large image would warn. The warning carries no reference to
   36 |         the object being processed, so it is useless for tracking; we log with context
   37 |         at the point we catch `DecompressionBombError` instead - hence the filter.
   38 |         """
   39 |         Image.MAX_IMAGE_PIXELS = settings.MAX_IMAGE_PIXELS // 2
   40 |         warnings.filterwarnings("ignore", category=Image.DecompressionBombWarning)
   41 | 
   42 |     def validate_jwt_manager(self) -> None:
   43 |         jwt_manager_path = getattr(settings, "JWT_MANAGER_PATH", None)
   44 |         if not jwt_manager_path:
   45 |             raise ImportError(
   46 |                 "Missing setting value for JWT Manager path - JWT_MANAGER_PATH"
   47 |             )
   48 |         try:
   49 |             jwt_manager = import_string(jwt_manager_path)
   50 |         except ImportError as e:
   51 |             raise ImportError(f"Failed to import JWT manager: {e}.") from e
   52 | 
   53 |         validate_method: Callable[[], None] | None = getattr(
   54 |             jwt_manager, "validate_configuration", None
   55 |         )
   56 |         if validate_method is None:
   57 |             return
   58 |         validate_method()
   59 | 
   60 |     def validate_advisory_lock_namespace_import(self) -> None:
   61 |         namespace_import = settings.ADVISORY_LOCK_NAMESPACE_IMPORT
   62 |         if namespace_import is None:
   63 |             return
   64 |         try:
   65 |             import_string(namespace_import)
   66 |         except ImportError as e:
   67 |             raise ImportError(
   68 |                 f"Failed to import advisory lock namespace function: {e}."
   69 |             ) from e
```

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

### File: `saleor/order/search.py`

```python
    1 | from typing import TYPE_CHECKING
    2 | 
    3 | import graphene
    4 | from django.conf import settings
    5 | from django.db.models import Value, prefetch_related_objects
    6 | 
    7 | from ..account.search import generate_address_search_vector_value, generate_email_vector
    8 | from ..core.postgres import FlatConcatSearchVector, NoValidationSearchVector
    9 | from . import OrderEvents
   10 | 
   11 | if TYPE_CHECKING:
   12 |     from .models import Order
   13 | 
   14 | 
   15 | def update_order_search_vector(order: "Order", *, save: bool = True):
   16 |     order.search_vector = FlatConcatSearchVector(
   17 |         *prepare_order_search_vector_value(order)
   18 |     )
   19 |     if save:
   20 |         order.save(update_fields=["search_vector", "updated_at"])
   21 | 
   22 | 
   23 | def prepare_order_search_vector_value(
   24 |     order: "Order", *, already_prefetched=False
   25 | ) -> list[NoValidationSearchVector]:
   26 |     if not already_prefetched:
   27 |         prefetch_related_objects(
   28 |             [order],
   29 |             "user",
   30 |             "billing_address",
   31 |             "shipping_address",
   32 |             "payments",
   33 |             "discounts",
   34 |             "lines",
   35 |             "payment_transactions__events",
   36 |             "invoices",
   37 |             "events",
   38 |         )
   39 |     search_vectors = [
   40 |         NoValidationSearchVector(Value(str(order.number)), config="simple", weight="A"),
   41 |         NoValidationSearchVector(
   42 |             Value(graphene.Node.to_global_id("Order", order.id)),
   43 |             config="simple",
   44 |             weight="A",
   45 |         ),
   46 |     ]
   47 |     if order.user_email:
   48 |         search_vectors.extend(generate_email_vector(order.user_email))
   49 |     if order.user:
   50 |         if order.user.email and order.user.email != order.user_email:
   51 |             search_vectors.extend(generate_email_vector(order.user.email))
   52 |         if order.user.first_name:
   53 |             search_vectors.append(
   54 |                 NoValidationSearchVector(
   55 |                     Value(order.user.first_name), config="simple", weight="A"
   56 |                 )
   57 |             )
   58 |         if order.user.last_name:
   59 |             search_vectors.append(
   60 |                 NoValidationSearchVector(
   61 |                     Value(order.user.last_name), config="simple", weight="A"
   62 |                 )
   63 |             )
   64 | 
   65 |     if order.customer_note:
   66 |         search_vectors.append(
   67 |             NoValidationSearchVector(
   68 |                 Value(order.customer_note), config="simple", weight="B"
   69 |             )
   70 |         )
   71 | 
   72 |     if order.billing_address:
   73 |         search_vectors += generate_address_search_vector_value(
   74 |             order.billing_address, weight="B"
   75 |         )
   76 |     if order.shipping_address:
   77 |         search_vectors += generate_address_search_vector_value(
   78 |             order.shipping_address, weight="B"
   79 |         )
   80 |     if order.external_reference:
   81 |         search_vectors.append(
   82 |             NoValidationSearchVector(
   83 |                 Value(order.external_reference), config="simple", weight="B"
   84 |             )
   85 |         )
   86 | 
   87 |     search_vectors += generate_order_payments_search_vector_value(order)
   88 |     search_vectors += generate_order_discounts_search_vector_value(order)
   89 |     search_vectors += generate_order_lines_search_vector_value(order)
   90 |     search_vectors += generate_order_transactions_search_vector_value(order)
   91 |     search_vectors += generate_order_invoices_search_vector_value(order)
   92 |     search_vectors += generate_order_events_search_vector_value(order)
   93 |     return search_vectors
   94 | 
   95 | 
   96 | def generate_order_transactions_search_vector_value(
   97 |     order: "Order",
   98 | ) -> list[NoValidationSearchVector]:
   99 |     transaction_vectors = []
  100 |     for transaction in order.payment_transactions.all()[
  101 |         : settings.SEARCH_ORDERS_MAX_INDEXED_TRANSACTIONS
  102 |     ]:
  103 |         transaction_vectors.append(
  104 |             NoValidationSearchVector(
  105 |                 Value(graphene.Node.to_global_id("TransactionItem", transaction.token)),
  106 |                 config="simple",
  107 |                 weight="D",
  108 |             )
  109 |         )
  110 |         if transaction.psp_reference:
  111 |             transaction_vectors.append(
  112 |                 NoValidationSearchVector(
  113 |                     Value(transaction.psp_reference),
  114 |                     config="simple",
  115 |                     weight="D",
  116 |                 )
  117 |             )
  118 |         for event in transaction.events.all()[
  119 |             : settings.SEARCH_ORDERS_MAX_INDEXED_TRANSACTIONS
  120 |         ]:
  121 |             if event.psp_reference:
  122 |                 transaction_vectors.append(
  123 |                     NoValidationSearchVector(
  124 |                         Value(event.psp_reference),
  125 |                         config="simple",
  126 |                         weight="D",
  127 |                     )
  128 |                 )
  129 |     return transaction_vectors
  130 | 
  131 | 
  132 | def generate_order_payments_search_vector_value(
  133 |     order: "Order",
  134 | ) -> list[NoValidationSearchVector]:
  135 |     payment_vectors = []
  136 |     for payment in order.payments.all()[: settings.SEARCH_ORDERS_MAX_INDEXED_PAYMENTS]:
  137 |         payment_vectors.append(
  138 |             NoValidationSearchVector(
  139 |                 Value(graphene.Node.to_global_id("Payment", payment.id)),
  140 |                 config="simple",
  141 |                 weight="D",
  142 |             )
  143 |         )
  144 |         if payment.psp_reference:
  145 |             payment_vectors.append(
  146 |                 NoValidationSearchVector(
  147 |                     Value(payment.psp_reference),
  148 |                     config="simple",
  149 |                     weight="D",
  150 |                 )
  151 |             )
  152 |     return payment_vectors
  153 | 
  154 | 
  155 | def generate_order_discounts_search_vector_value(
  156 |     order: "Order",
  157 | ) -> list[NoValidationSearchVector]:
  158 |     discount_vectors = []
  159 |     for discount in order.discounts.all()[
  160 |         : settings.SEARCH_ORDERS_MAX_INDEXED_DISCOUNTS
  161 |     ]:
  162 |         if discount.name:
  163 |             discount_vectors.append(
  164 |                 NoValidationSearchVector(
  165 |                     Value(discount.name),
  166 |                     config="simple",
  167 |                     weight="D",
  168 |                 )
  169 |             )
  170 |         if discount.translated_name:
  171 |             discount_vectors.append(
  172 |                 NoValidationSearchVector(
  173 |                     Value(discount.translated_name),
  174 |                     config="simple",
  175 |                     weight="D",
  176 |                 )
  177 |             )
  178 |     return discount_vectors
  179 | 
  180 | 
  181 | def generate_order_lines_search_vector_value(
  182 |     order: "Order",
  183 | ) -> list[NoValidationSearchVector]:
  184 |     line_vectors = []
  185 |     for line in order.lines.all()[: settings.SEARCH_ORDERS_MAX_INDEXED_LINES]:
  186 |         if line.product_sku:
  187 |             line_vectors.append(
  188 |                 NoValidationSearchVector(
  189 |                     Value(line.product_sku),
  190 |                     config="simple",
  191 |                     weight="C",
  192 |                 )
  193 |             )
  194 |         if line.product_name:
  195 |             line_vectors.append(
  196 |                 NoValidationSearchVector(
  197 |                     Value(line.product_name),
  198 |                     config="simple",
  199 |                     weight="C",
  200 |                 )
  201 |             )
  202 |         if line.variant_name:
  203 |             line_vectors.append(
  204 |                 NoValidationSearchVector(
  205 |                     Value(line.variant_name),
  206 |                     config="simple",
  207 |                     weight="C",
  208 |                 )
  209 |             )
  210 |         if line.translated_product_name:
  211 |             line_vectors.append(
  212 |                 NoValidationSearchVector(
  213 |                     Value(line.translated_product_name),
  214 |                     config="simple",
  215 |                     weight="C",
  216 |                 )
  217 |             )
  218 |         if line.translated_variant_name:
  219 |             line_vectors.append(
  220 |                 NoValidationSearchVector(
  221 |                     Value(line.translated_variant_name),
  222 |                     config="simple",
  223 |                     weight="C",
  224 |                 )
  225 |             )
  226 |     return line_vectors
  227 | 
  228 | 
  229 | def generate_order_invoices_search_vector_value(
  230 |     order: "Order",
  231 | ) -> list[NoValidationSearchVector]:
  232 |     invoice_vectors = []
  233 |     for invoice in order.invoices.all().order_by("-created_at")[
  234 |         : settings.SEARCH_ORDERS_MAX_INDEXED_INVOICES
  235 |     ]:
  236 |         invoice_vectors.append(
  237 |             NoValidationSearchVector(
  238 |                 Value(graphene.Node.to_global_id("Invoice", invoice.id)),
  239 |                 config="simple",
  240 |                 weight="D",
  241 |             )
  242 |         )
  243 |     return invoice_vectors
  244 | 
  245 | 
  246 | def generate_order_events_search_vector_value(
  247 |     order: "Order",
  248 | ) -> list[NoValidationSearchVector]:
  249 |     event_vectors = []
  250 |     events = order.events.filter(
  251 |         type__in=[OrderEvents.NOTE_ADDED, OrderEvents.NOTE_UPDATED]
  252 |     ).order_by("-date")
  253 |     for event in events[: settings.SEARCH_ORDERS_MAX_INDEXED_EVENTS]:
  254 |         if message := event.parameters.get("message"):
  255 |             event_vectors.append(
  256 |                 NoValidationSearchVector(
  257 |                     Value(message),
  258 |                     config="simple",
  259 |                     weight="D",
  260 |                 )
  261 |             )
  262 |     return event_vectors
```

### File: `saleor/graphql/account/i18n.py`

```python
    1 | from django.core.exceptions import ValidationError
    2 | 
    3 | from ...account.forms import get_address_form
    4 | from ...account.models import Address
    5 | from ...account.validators import validate_possible_number
    6 | from ...core.exceptions import PermissionDenied
    7 | from ...permission.auth_filters import AuthorizationFilters
    8 | from ...permission.enums import (
    9 |     AccountPermissions,
   10 |     BasePermissionEnum,
   11 |     CheckoutPermissions,
   12 |     OrderPermissions,
   13 |     ProductPermissions,
   14 |     SitePermissions,
   15 | )
   16 | from ...permission.utils import all_permissions_required
   17 | from ..core import ResolveInfo
   18 | from ..site.dataloaders import get_site_promise
   19 | 
   20 | SKIP_ADDRESS_VALIDATION_PERMISSION_MAP: dict[str, list[BasePermissionEnum]] = {
   21 |     "addressCreate": [AccountPermissions.MANAGE_USERS],
   22 |     "addressUpdate": [AccountPermissions.MANAGE_USERS],
   23 |     "customerCreate": [AccountPermissions.MANAGE_USERS],
   24 |     "customerUpdate": [AccountPermissions.MANAGE_USERS],
   25 |     "customerBulkUpdate": [AccountPermissions.MANAGE_USERS],
   26 |     "draftOrderCreate": [OrderPermissions.MANAGE_ORDERS],
   27 |     "draftOrderUpdate": [OrderPermissions.MANAGE_ORDERS],
   28 |     "orderUpdate": [OrderPermissions.MANAGE_ORDERS],
   29 |     "orderBulkCreate": [OrderPermissions.MANAGE_ORDERS_IMPORT],
   30 |     "createWarehouse": [ProductPermissions.MANAGE_PRODUCTS],
   31 |     "updateWarehouse": [ProductPermissions.MANAGE_PRODUCTS],
   32 |     "shopAddressUpdate": [SitePermissions.MANAGE_SETTINGS],
   33 |     "checkoutCreate": [
   34 |         CheckoutPermissions.HANDLE_CHECKOUTS,
   35 |         AuthorizationFilters.AUTHENTICATED_APP,
   36 |     ],
   37 |     "checkoutShippingAddressUpdate": [
   38 |         CheckoutPermissions.HANDLE_CHECKOUTS,
   39 |         AuthorizationFilters.AUTHENTICATED_APP,
   40 |     ],
   41 |     "checkoutBillingAddressUpdate": [
   42 |         CheckoutPermissions.HANDLE_CHECKOUTS,
   43 |         AuthorizationFilters.AUTHENTICATED_APP,
   44 |     ],
   45 |     "accountAddressCreate": [
   46 |         AuthorizationFilters.AUTHENTICATED_APP,
   47 |         AccountPermissions.IMPERSONATE_USER,
   48 |     ],
   49 |     "accountUpdate": [
   50 |         AuthorizationFilters.AUTHENTICATED_APP,
   51 |         AccountPermissions.IMPERSONATE_USER,
   52 |     ],
   53 |     "accountAddressUpdate": [
   54 |         AccountPermissions.MANAGE_USERS,
   55 |         AuthorizationFilters.AUTHENTICATED_APP,
   56 |     ],
   57 | }
   58 | 
   59 | 
   60 | class I18nMixin:
   61 |     """A mixin providing methods necessary to fulfill the internationalization process.
   62 | 
   63 |     It is to be used with BaseMutation or ModelMutation.
   64 |     """
   65 | 
   66 |     @classmethod
   67 |     def construct_instance(cls, instance, cleaned_data):
   68 |         pass
   69 | 
   70 |     @classmethod
   71 |     def clean_instance(cls, _info: ResolveInfo, _instance):
   72 |         pass
   73 | 
   74 |     @classmethod
   75 |     def _validate_address_form(
   76 |         cls,
   77 |         address_data: dict,
   78 |         address_type: str | None = None,
   79 |         instance=None,
   80 |         format_check=True,
   81 |         required_check=True,
   82 |         enable_normalization=True,
   83 |         preserve_all_address_fields=False,
   84 |     ):
   85 |         phone = address_data.get("phone", None)
   86 |         params = {"address_type": address_type} if address_type else {}
   87 |         if phone:
   88 |             try:
   89 |                 validate_possible_number(phone, address_data.get("country"))
   90 |             except ValidationError as exc:
   91 |                 if format_check:
   92 |                     raise ValidationError(
   93 |                         {
   94 |                             "phone": ValidationError(
   95 |                                 f"'{phone}' is not a valid phone number.",
   96 |                                 code=exc.code,
   97 |                                 params=params,
   98 |                             )
   99 |                         }
  100 |                     ) from exc
  101 | 
  102 |         address_form = get_address_form(
  103 |             address_data,
  104 |             address_data.get("country"),
  105 |             instance=instance,
  106 |             enable_normalization=enable_normalization,
  107 |             preserve_all_address_fields=preserve_all_address_fields,
  108 |         )
  109 |         validation_skipped = False
  110 |         if not address_form.is_valid():
  111 |             validation_skipped = True
  112 |             errors = cls.attach_params_to_address_form_errors(
  113 |                 address_form, params, format_check, required_check
  114 |             )
  115 |             if errors:
  116 |                 raise ValidationError(errors)
  117 | 
  118 |         if address_form.cleaned_data["metadata"] is None:
  119 |             address_form.cleaned_data["metadata"] = {}
  120 |         if address_form.cleaned_data["private_metadata"] is None:
  121 |             address_form.cleaned_data["private_metadata"] = {}
  122 |         address_form.cleaned_data["validation_skipped"] = validation_skipped
  123 | 
  124 |         return address_form
  125 | 
  126 |     @classmethod
  127 |     def attach_params_to_address_form_errors(
  128 |         cls,
  129 |         address_form,
  130 |         params: dict[str, str],
  131 |         values_check=True,
  132 |         required_check=True,
  133 |     ):
  134 |         address_errors_dict = address_form.errors.as_data()
  135 |         errors_dict = {}
  136 |         for field, errors in address_errors_dict.items():
  137 |             for error in errors:
  138 |                 if not error.params:
  139 |                     error.params = params
  140 |                 else:
  141 |                     error.params.update(params)
  142 |                 if error.code != "required":
  143 |                     if values_check:
  144 |                         errors_dict[field] = errors
  145 |                     else:
  146 |                         address_form.cleaned_data[field] = address_form.data[field]
  147 |                 if error.code == "required":
  148 |                     field_value = address_form.data.get(field)
  149 |                     if required_check:
  150 |                         errors_dict[field] = errors
  151 |                     elif field_value is not None:
  152 |                         address_form.cleaned_data[field] = field_value
  153 | 
  154 |         return errors_dict
  155 | 
  156 |     @classmethod
  157 |     def validate_address(
  158 |         cls,
  159 |         address_data: dict,
  160 |         info: ResolveInfo,
  161 |         *,
  162 |         address_type: str | None = None,
  163 |         instance: Address | None = None,
  164 |         format_check=True,
  165 |         required_check=True,
  166 |         enable_normalization=True,
  167 |     ) -> Address:
  168 |         if address_data.get("country") is None:
  169 |             params = {"address_type": address_type} if address_type else {}
  170 |             raise ValidationError(
  171 |                 {
  172 |                     "country": ValidationError(
  173 |                         "This field is required.", code="required", params=params
  174 |                     )
  175 |                 }
  176 |             )
  177 | 
  178 |         if address_data.get("skip_validation"):
  179 |             cls.can_skip_address_validation(info)
  180 |             format_check = False
  181 | 
  182 |         site = get_site_promise(info.context).get()
  183 |         preserve_all_address_fields = site.settings.preserve_all_address_fields
  184 | 
  185 |         address_form = cls._validate_address_form(
  186 |             address_data,
  187 |             address_type,
  188 |             format_check=format_check,
  189 |             required_check=required_check,
  190 |             enable_normalization=enable_normalization,
  191 |             preserve_all_address_fields=preserve_all_address_fields,
  192 |         )
  193 |         address_data = address_form.cleaned_data
  194 | 
  195 |         if not instance:
  196 |             instance = Address()
  197 | 
  198 |         cls.construct_instance(instance, address_data)
  199 |         cls.clean_instance(info, instance)
  200 |         return instance
  201 | 
  202 |     @classmethod
  203 |     def can_skip_address_validation(cls, info: ResolveInfo | None):
  204 |         required_permissions = None
  205 |         if info:
  206 |             mutation_name = info.field_name
  207 |             required_permissions = SKIP_ADDRESS_VALIDATION_PERMISSION_MAP.get(
  208 |                 mutation_name
  209 |             )
  210 | 
  211 |         if not required_permissions:
  212 |             raise ValidationError(
  213 |                 {
  214 |                     "skip_validation": ValidationError(
  215 |                         "This mutation doesn't allow to skip address validation.",
  216 |                         code="invalid",
  217 |                     )
  218 |                 }
  219 |             )
  220 |         if info and not all_permissions_required(info.context, required_permissions):
  221 |             raise PermissionDenied(
  222 |                 f"To skip address validation, you need following permissions: "
  223 |                 f"{', '.join(perm.name for perm in required_permissions)}.",
  224 |             )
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

### File: `saleor/plugins/user_email/default_email_templates/confirm_order.html`

```html
    1 | 
    2 |     <!doctype html>
    3 |     <html xmlns="http://www.w3.org/1999/xhtml" xmlns:v="urn:schemas-microsoft-com:vml" xmlns:o="urn:schemas-microsoft-com:office:office">
    4 |       <head>
    5 |         <title>
    6 | 
    7 |         </title>
    8 |         <!--[if !mso]><!-->
    9 |         <meta http-equiv="X-UA-Compatible" content="IE=edge">
   10 |         <!--<![endif]-->
   11 |         <meta http-equiv="Content-Type" content="text/html; charset=UTF-8">
   12 |         <meta name="viewport" content="width=device-width, initial-scale=1">
   13 |         <style type="text/css">
   14 |           #outlook a { padding:0; }
   15 |           body { margin:0;padding:0;-webkit-text-size-adjust:100%;-ms-text-size-adjust:100%; }
   16 |           table, td { border-collapse:collapse;mso-table-lspace:0pt;mso-table-rspace:0pt; }
   17 |           img { border:0;height:auto;line-height:100%; outline:none;text-decoration:none;-ms-interpolation-mode:bicubic; }
   18 |           p { display:block;margin:13px 0; }
   19 |         </style>
   20 |         <!--[if mso]>
   21 |         <xml>
   22 |         <o:OfficeDocumentSettings>
   23 |           <o:AllowPNG/>
   24 |           <o:PixelsPerInch>96</o:PixelsPerInch>
   25 |         </o:OfficeDocumentSettings>
   26 |         </xml>
   27 |         <![endif]-->
   28 |         <!--[if lte mso 11]>
   29 |         <style type="text/css">
   30 |           .mj-outlook-group-fix { width:100% !important; }
   31 |         </style>
   32 |         <![endif]-->
   33 | 
   34 |       <!--[if !mso]><!-->
   35 |         <link href="https://fonts.googleapis.com/css?family=Ubuntu:300,400,500,700" rel="stylesheet" type="text/css">
   36 |         <style type="text/css">
   37 |           @import url(https://fonts.googleapis.com/css?family=Ubuntu:300,400,500,700);
   38 |         </style>
   39 |       <!--<![endif]-->
   40 | 
   41 | 
   42 | 
   43 |     <style type="text/css">
   44 |       @media only screen and (min-width:480px) {
   45 |         .mj-column-per-100 { width:100% !important; max-width: 100%; }
   46 |       }
   47 |     </style>
   48 | 
   49 | 
   50 |         <style type="text/css">
   51 | 
   52 | 
   53 |         </style>
   54 |         <style type="text/css">address {
   55 |     font-style: inherit;
   56 |     font-family: Ubuntu, Helvetica, Arial;
   57 |   }</style>
   58 | 
   59 |       </head>
   60 |       <body style="word-spacing:normal;">
   61 | 
   62 | 
   63 |       <div style>
   64 | 
   65 | 
   66 |       <!--[if mso | IE]><table align="center" border="0" cellpadding="0" cellspacing="0" class="" style="width:600px;" width="600" ><tr><td style="line-height:0px;font-size:0px;mso-line-height-rule:exactly;"><![endif]-->
   67 | 
   68 | 
   69 |       <div style="margin:0px auto;max-width:600px;">
   70 | 
   71 |         <table align="center" border="0" cellpadding="0" cellspacing="0" role="presentation" style="width:100%;">
   72 |           <tbody>
   73 |             <tr>
   74 |               <td style="direction: ltr; font-size: 0px; padding: 20px 0; text-align: center;" align="center">
   75 |                 <!--[if mso | IE]><table role="presentation" border="0" cellpadding="0" cellspacing="0"><tr><td class="" style="vertical-align:top;width:600px;" ><![endif]-->
   76 | 
   77 |       <div class="mj-column-per-100 mj-outlook-group-fix" style="font-size:0px;text-align:left;direction:ltr;display:inline-block;vertical-align:top;width:100%;">
   78 | 
   79 |       <table border="0" cellpadding="0" cellspacing="0" role="presentation" style="vertical-align:top;" width="100%">
   80 |         <tbody>
   81 | 
   82 |               <tr>
   83 |                 <td align="left" style="font-size: 0px; padding: 10px 25px; word-break: break-word;">
   84 | 
   85 |       <div style="font-family:Ubuntu, Helvetica, Arial, sans-serif;font-size:16px;line-height:1;text-align:left;color:#000000;">Hi!</div>
   86 | 
   87 |                 </td>
   88 |               </tr>
   89 | 
   90 |               <tr>
   91 |                 <td align="left" style="font-size: 0px; padding: 10px 25px; word-break: break-word;">
   92 | 
   93 |       <div style="font-family:Ubuntu, Helvetica, Arial, sans-serif;font-size:13px;line-height:1;text-align:left;color:#000000;">{{#if order.order_details_url}}
   94 |               Thank you for your order. Below is the list of ordered products. To see your payment details please
   95 |               visit: <a href="{{order.order_details_url}}">{{order.order_details_url}}</a>
   96 |           {{else}}
   97 |               Thank you for your order. Below is the list of ordered products.
   98 |           {{/if}}</div>
   99 | 
  100 |                 </td>
  101 |               </tr>
  102 | 
  103 |         </tbody>
  104 |       </table>
  105 | 
  106 |       </div>
  107 | 
  108 |           <!--[if mso | IE]></td></tr></table><![endif]-->
  109 |               </td>
  110 |             </tr>
  111 |           </tbody>
  112 |         </table>
  113 | 
  114 |       </div>
  115 | 
  116 | 
  117 |       <!--[if mso | IE]></td></tr></table><table align="center" border="0" cellpadding="0" cellspacing="0" class="" style="width:600px;" width="600" ><tr><td style="line-height:0px;font-size:0px;mso-line-height-rule:exactly;"><![endif]-->
  118 | 
  119 | 
  120 |       <div style="margin:0px auto;max-width:600px;">
  121 | 
  122 |         <table align="center" border="0" cellpadding="0" cellspacing="0" role="presentation" style="width:100%;">
  123 |           <tbody>
  124 |             <tr>
  125 |               <td style="direction: ltr; font-size: 0px; padding: 20px 0; text-align: center;" align="center">
  126 |                 <!--[if mso | IE]><table role="presentation" border="0" cellpadding="0" cellspacing="0"><tr><td class="" style="vertical-align:top;width:600px;" ><![endif]-->
  127 | 
  128 |       <div class="mj-column-per-100 mj-outlook-group-fix" style="font-size:0px;text-align:left;direction:ltr;display:inline-block;vertical-align:top;width:100%;">
  129 | 
  130 |       <table border="0" cellpadding="0" cellspacing="0" role="presentation" style="vertical-align:top;" width="100%">
  131 |         <tbody>
  132 | 
  133 |               <tr>
  134 |                 <td align="left" style="font-size: 0px; padding: 10px 25px; word-break: break-word;">
  135 | 
  136 |       <table cellpadding="0" cellspacing="0" width="100%" border="0" style="color:#000000;font-family:Ubuntu, Helvetica, Arial, sans-serif;font-size:13px;line-height:22px;table-layout:auto;width:100%;border:none;">
  137 |         <tfoot>
  138 |         <tr>
  139 |           <td colspan="3" style="padding: 5px; text-align: right;" align="right">Subtotal</td>
  140 |           <td style="padding: 5px; text-align: right;" align="right">
  141 |             {{price order.subtotal_net_amount order.subtotal_gross_amount order.currency display_gross=order.display_gross_prices}}
  142 |           </td>
  143 |         </tr>
  144 |         <tr>
  145 |           <td colspan="3" style="padding: 5px; text-align: right;" align="right">
  146 |               Shipping
  147 |           </td>
  148 |           <td style="padding: 5px; text-align: right;" align="right">
  149 |             {{price order.shipping_price_net_amount order.shipping_price_gross_amount order.currency display_gross=order.display_gross_prices}}
  150 |           </td>
  151 |         </tr>
  152 |         <tr>
  153 |           <td colspan="3" style="padding: 5px; text-align: right;" align="right">
  154 |             {{#if order.display_gross_prices}}
  155 |                 Taxes (included)
  156 |             {{else}}
  157 |                 Taxes
  158 |             {{/if}}
  159 |           </td>
  160 |           <td style="padding: 5px; text-align: right;" align="right">
  161 |             {{price order.tax_amount order.tax_amount order.currency display_gross=order.display_gross_prices}}
  162 |           </td>
  163 |         </tr>
  164 |         {{#if order.voucher_discount}}
  165 |           <tr>
  166 |             <td colspan="3" style="padding: 5px; text-align: right;" align="right">
  167 |                 Discount
  168 |             </td>
  169 |             <td style="padding: 5px; text-align: right;" align="right">
  170 |               {{price order.voucher_discount.amount_value order.voucher_discount.amount_value order.currency display_gross=order.display_gross_prices}}
  171 |             </td>
  172 |           </tr>
  173 |         {{/if}}
  174 |         <tr>
  175 |           <td colspan="3" style="padding: 5px; text-align: right;" align="right">
  176 |             <strong>
  177 |               Total
  178 |             </strong>
  179 |           </td>
  180 |           <td style="padding: 5px; text-align: right;" align="right">
  181 |             <strong>
  182 |               {{price order.total_net_amount order.total_gross_amount order.currency display_gross=order.display_gross_prices}}
  183 |             </strong>
  184 |           </td>
  185 |         </tr>
  186 |       </tfoot>
  187 |       <thead class="table-header-row" style="border-bottom: 2px solid #000;">
  188 |         <tr>
  189 |           <th style="padding: 5px;">Item</th>
  190 |           <th style="padding: 5px;">Quantity</th>
  191 |           <th style="padding: 5px;">Per unit</th>
  192 |           <th style="padding: 5px;">Subtotal</th>
  193 |         </tr>
  194 |       </thead>
  195 |       <tbody>
  196 |         {{#each order.lines}}
  197 |           <tr class="table-item-row" style="border-bottom: 1px solid #D3D1D0;">
  198 |             {{#if variant_name}}
  199 |               <td style="padding: 5px;">{{product_name}} ({{variant_name}})</td>
  200 |             {{else}}
  201 |               <td style="padding: 5px;">{{product_name}}</td>
  202 |             {{/if}}
  203 |             <td style="padding: 5px; text-align: right;" align="right">{{quantity}}</td>
  204 |             <td style="padding: 5px; text-align: right;" align="right">
  205 |               {{price unit_price_net_amount unit_price_gross_amount ../order.currency display_gross=../order.display_gross_prices}}
  206 |             </td>
  207 |             <td style="padding: 5px; text-align: right;" align="right">
  208 |               {{price total_net_amount total_gross_amount ../order.currency display_gross=../order.display_gross_prices}}
  209 |             </td>
  210 |           </tr>
  211 |         {{/each}}
  212 |       </tbody>
  213 |       </table>
  214 | 
  215 |                 </td>
  216 |               </tr>
  217 | 
  218 |         </tbody>
  219 |       </table>
  220 | 
  221 |       </div>
  222 | 
  223 |           <!--[if mso | IE]></td></tr></table><![endif]-->
  224 |               </td>
  225 |             </tr>
  226 |           </tbody>
  227 |         </table>
  228 | 
  229 |       </div>
  230 | 
  231 | 
  232 |       <!--[if mso | IE]></td></tr></table><table align="center" border="0" cellpadding="0" cellspacing="0" class="" style="width:600px;" width="600" ><tr><td style="line-height:0px;font-size:0px;mso-line-height-rule:exactly;"><![endif]-->
  233 | 
  234 | 
  235 |       <div style="margin:0px auto;max-width:600px;">
  236 | 
  237 |         <table align="center" border="0" cellpadding="0" cellspacing="0" role="presentation" style="width:100%;">
  238 |           <tbody>
  239 |             <tr>
  240 |               <td style="direction: ltr; font-size: 0px; padding: 20px 0; text-align: center;" align="center">
  241 |                 <!--[if mso | IE]><table role="presentation" border="0" cellpadding="0" cellspacing="0"><tr><td class="" style="vertical-align:top;width:600px;" ><![endif]-->
  242 | 
  243 |       <div class="mj-column-per-100 mj-outlook-group-fix" style="font-size:0px;text-align:left;direction:ltr;display:inline-block;vertical-align:top;width:100%;">
  244 | 
  245 |       <table border="0" cellpadding="0" cellspacing="0" role="presentation" style="vertical-align:top;" width="100%">
  246 |         <tbody>
  247 | 
  248 |               <tr>
  249 |                 <td align="left" style="font-size: 0px; padding: 10px 25px; word-break: break-word;">
  250 | 
  251 |       <table cellpadding="0" cellspacing="0" width="100%" border="0" style="color:#000000;font-family:Ubuntu, Helvetica, Arial, sans-serif;font-size:13px;line-height:22px;table-layout:auto;width:100%;border:none;">
  252 |         <thead class="table-header-row" style="border-bottom: 2px solid #000;">
  253 |             <tr>
  254 |               <th style="padding: 5px;">
  255 |                   Billing address
  256 |               </th>
  257 |               <th style="padding: 5px;">
  258 |                   Shipping address
  259 |               </th>
  260 |             </tr>
  261 |           </thead>
  262 |           <tbody>
  263 |             <tr>
  264 |               <td class="address" style="padding: 5px;">
  265 |                 {{#if order.billing_address}}
  266 |                   {{format_address order.billing_address}}
  267 |                 {{else}}
  268 |                  No billing address
  269 |                 {{/if}}
  270 |               </td>
  271 |               <td css-class="address" style="padding: 5px;">
  272 |                 {{#if order.shipping_address}}
  273 |                   {{format_address order.shipping_address}}
  274 |                 {{else}}
  275 |                   No shipping required
  276 |                 {{/if}}
  277 |               </td>
  278 |             </tr>
  279 |           </tbody>
  280 |       </table>
  281 | 
  282 |                 </td>
  283 |               </tr>
  284 | 
  285 |         </tbody>
  286 |       </table>
  287 | 
  288 |       </div>
  289 | 
  290 |           <!--[if mso | IE]></td></tr></table><![endif]-->
  291 |               </td>
  292 |             </tr>
  293 |           </tbody>
  294 |         </table>
  295 | 
  296 |       </div>
  297 | 
  298 | 
  299 |       <!--[if mso | IE]></td></tr></table><table align="center" border="0" cellpadding="0" cellspacing="0" class="" style="width:600px;" width="600" ><tr><td style="line-height:0px;font-size:0px;mso-line-height-rule:exactly;"><![endif]-->
  300 | 
  301 | 
  302 |       <div style="margin:0px auto;max-width:600px;">
  303 | 
  304 |         <table align="center" border="0" cellpadding="0" cellspacing="0" role="presentation" style="width:100%;">
  305 |           <tbody>
  306 |             <tr>
  307 |               <td style="direction: ltr; font-size: 0px; padding: 20px 0; text-align: center;" align="center">
  308 |                 <!--[if mso | IE]><table role="presentation" border="0" cellpadding="0" cellspacing="0"><tr><td class="" style="vertical-align:top;width:600px;" ><![endif]-->
  309 | 
  310 |       <div class="mj-column-per-100 mj-outlook-group-fix" style="font-size:0px;text-align:left;direction:ltr;display:inline-block;vertical-align:top;width:100%;">
  311 | 
  312 |       <table border="0" cellpadding="0" cellspacing="0" role="presentation" style="vertical-align:top;" width="100%">
  313 |         <tbody>
  314 | 
  315 |               <tr>
  316 |                 <td align="left" style="font-size: 0px; padding: 10px 25px; word-break: break-word;">
  317 | 
  318 |       <div style="font-family:Ubuntu, Helvetica, Arial, sans-serif;font-size:13px;line-height:1;text-align:left;color:#000000;">This is an automatically generated e-mail, please do not reply.</div>
  319 | 
  320 |                 </td>
  321 |               </tr>
  322 | 
  323 |         </tbody>
  324 |       </table>
  325 | 
  326 |       </div>
  327 | 
  328 |           <!--[if mso | IE]></td></tr></table><![endif]-->
  329 |               </td>
  330 |             </tr>
  331 |           </tbody>
  332 |         </table>
  333 | 
  334 |       </div>
  335 | 
  336 | 
  337 |       <!--[if mso | IE]></td></tr></table><table align="center" border="0" cellpadding="0" cellspacing="0" class="" style="width:600px;" width="600" ><tr><td style="line-height:0px;font-size:0px;mso-line-height-rule:exactly;"><![endif]-->
  338 | 
  339 | 
  340 |       <div style="background:#F2F2F2;background-color:#F2F2F2;margin:0px auto;max-width:600px;">
  341 | 
  342 |         <table align="center" border="0" cellpadding="0" cellspacing="0" role="presentation" style="background:#F2F2F2;background-color:#F2F2F2;width:100%;">
  343 |           <tbody>
  344 |             <tr>
  345 |               <td style="direction: ltr; font-size: 0px; padding: 20px 0; text-align: center;" align="center">
  346 |                 <!--[if mso | IE]><table role="presentation" border="0" cellpadding="0" cellspacing="0"><tr><td class="" style="vertical-align:top;width:600px;" ><![endif]-->
  347 | 
  348 |       <div class="mj-column-per-100 mj-outlook-group-fix" style="font-size:0px;text-align:left;direction:ltr;display:inline-block;vertical-align:top;width:100%;">
  349 | 
  350 |       <table border="0" cellpadding="0" cellspacing="0" role="presentation" style="vertical-align:top;" width="100%">
  351 |         <tbody>
  352 | 
  353 |               <tr>
  354 |                 <td align="center" style="font-size: 0px; padding: 10px 25px; word-break: break-word;">
  355 | 
  356 |       <div style="font-family:Ubuntu, Helvetica, Arial, sans-serif;font-size:13px;line-height:1;text-align:center;color:#000000;">Sincerely, {{ site_name }}</div>
  357 | 
  358 |                 </td>
  359 |               </tr>
  360 | 
  361 |         </tbody>
  362 |       </table>
  363 | 
  364 |       </div>
  365 | 
  366 |           <!--[if mso | IE]></td></tr></table><![endif]-->
  367 |               </td>
  368 |             </tr>
  369 |           </tbody>
  370 |         </table>
  371 | 
  372 |       </div>
  373 | 
  374 | 
  375 |       <!--[if mso | IE]></td></tr></table><![endif]-->
  376 | 
  377 | 
  378 |       </div>
  379 | 
  380 |       </body>
  381 |     </html>
```

### File: `saleor/plugins/admin_email/default_email_templates/staff_confirm_order.html`

```html
    1 | <!doctype html>
    2 | <html xmlns="http://www.w3.org/1999/xhtml" xmlns:v="urn:schemas-microsoft-com:vml" xmlns:o="urn:schemas-microsoft-com:office:office">
    3 |   <head>
    4 |     <title>
    5 | 
    6 |     </title>
    7 |     <!--[if !mso]><!-->
    8 |     <meta http-equiv="X-UA-Compatible" content="IE=edge">
    9 |     <!--<![endif]-->
   10 |     <meta http-equiv="Content-Type" content="text/html; charset=UTF-8">
   11 |     <meta name="viewport" content="width=device-width, initial-scale=1">
   12 |     <style type="text/css">
   13 |       #outlook a { padding:0; }
   14 |       body { margin:0;padding:0;-webkit-text-size-adjust:100%;-ms-text-size-adjust:100%; }
   15 |       table, td { border-collapse:collapse;mso-table-lspace:0pt;mso-table-rspace:0pt; }
   16 |       img { border:0;height:auto;line-height:100%; outline:none;text-decoration:none;-ms-interpolation-mode:bicubic; }
   17 |       p { display:block;margin:13px 0; }
   18 |     </style>
   19 |     <!--[if mso]>
   20 |     <noscript>
   21 |     <xml>
   22 |     <o:OfficeDocumentSettings>
   23 |       <o:AllowPNG/>
   24 |       <o:PixelsPerInch>96</o:PixelsPerInch>
   25 |     </o:OfficeDocumentSettings>
   26 |     </xml>
   27 |     </noscript>
   28 |     <![endif]-->
   29 |     <!--[if lte mso 11]>
   30 |     <style type="text/css">
   31 |       .mj-outlook-group-fix { width:100% !important; }
   32 |     </style>
   33 |     <![endif]-->
   34 | 
   35 | 
   36 |     <style type="text/css">
   37 |       @media only screen and (min-width:480px) {
   38 |         .mj-column-per-100 { width:100% !important; max-width: 100%; }
   39 |       }
   40 |     </style>
   41 |     <style media="screen and (min-width:480px)">
   42 |       .moz-text-html .mj-column-per-100 { width:100% !important; max-width: 100%; }
   43 |     </style>
   44 | 
   45 | 
   46 |     <style type="text/css">
   47 | 
   48 | 
   49 | 
   50 |     @media only screen and (max-width:480px) {
   51 |       table.mj-full-width-mobile { width: 100% !important; }
   52 |       td.mj-full-width-mobile { width: auto !important; }
   53 |     }
   54 | 
   55 |     </style>
   56 |     <style type="text/css">
   57 | 
   58 |     </style>
   59 | 
   60 |   </head>
   61 |   <body style="word-spacing:normal;background-color:#fafafa;">
   62 | 
   63 | 
   64 |       <div
   65 |          style="background-color:#fafafa;"
   66 |       >
   67 | 
   68 | 
   69 |       <!--[if mso | IE]><table align="center" border="0" cellpadding="0" cellspacing="0" class="" role="presentation" style="width:600px;" width="600" ><tr><td style="line-height:0px;font-size:0px;mso-line-height-rule:exactly;"><![endif]-->
   70 | 
   71 | 
   72 |       <div  style="margin:0px auto;max-width:600px;">
   73 | 
   74 |         <table
   75 |            align="center" border="0" cellpadding="0" cellspacing="0" role="presentation" style="width:100%;"
   76 |         >
   77 |           <tbody>
   78 |             <tr>
   79 |               <td
   80 |                  style="border:0;direction:ltr;font-size:0px;padding:50px 30px;text-align:center;"
   81 |               >
   82 |                 <!--[if mso | IE]><table role="presentation" border="0" cellpadding="0" cellspacing="0"><tr><td class="" width="600px" ><table align="center" border="0" cellpadding="0" cellspacing="0" class="" role="presentation" style="width:540px;" width="540" bgcolor="white" ><tr><td style="line-height:0px;font-size:0px;mso-line-height-rule:exactly;"><![endif]-->
   83 | 
   84 | 
   85 |       <div  style="background:white;background-color:white;margin:0px auto;max-width:540px;">
   86 | 
   87 |         <table
   88 |            align="center" border="0" cellpadding="0" cellspacing="0" role="presentation" style="background:white;background-color:white;width:100%;"
   89 |         >
   90 |           <tbody>
   91 |             <tr>
   92 |               <td
   93 |                  style="border:1px solid secondaryColor;direction:ltr;font-size:0px;padding:1rem 0.5rem;text-align:center;"
   94 |               >
   95 |                 <!--[if mso | IE]><table role="presentation" border="0" cellpadding="0" cellspacing="0"><tr><td class="" style="vertical-align:top;width:538px;" ><![endif]-->
   96 | 
   97 |       <div
   98 |          class="mj-column-per-100 mj-outlook-group-fix" style="font-size:0px;text-align:left;direction:ltr;display:inline-block;vertical-align:top;width:100%;"
   99 |       >
  100 | 
  101 |       <table
  102 |          border="0" cellpadding="0" cellspacing="0" role="presentation" style="vertical-align:top;" width="100%"
  103 |       >
  104 |         <tbody>
  105 | 
  106 |               <tr>
  107 |                 <td
  108 |                    align="center" style="font-size:0px;padding:10px 25px;word-break:break-word;"
  109 |                 >
  110 | 
  111 |       <table
  112 |          border="0" cellpadding="0" cellspacing="0" role="presentation" style="border-collapse:collapse;border-spacing:0px;"
  113 |       >
  114 |         <tbody>
  115 |           <tr>
  116 |             <td  style="width:28px;">
  117 | 
  118 |       <img
  119 |          height="auto" src="{{ logo_url }}" style="border:0;display:block;outline:none;text-decoration:none;height:auto;width:100%;font-size:14px;" width="28"
  120 |       />
  121 | 
  122 |             </td>
  123 |           </tr>
  124 |         </tbody>
  125 |       </table>
  126 | 
  127 |                 </td>
  128 |               </tr>
  129 | 
  130 |               <tr>
  131 |                 <td
  132 |                    align="center" style="font-size:0px;padding:10px 25px;word-break:break-word;"
  133 |                 >
  134 | 
  135 |       <p
  136 |          style="border-top:solid 4px #056dff;font-size:1px;margin:0px auto;width:100%;"
  137 |       >
  138 |       </p>
  139 | 
  140 |       <!--[if mso | IE]><table align="center" border="0" cellpadding="0" cellspacing="0" style="border-top:solid 4px #056dff;font-size:1px;margin:0px auto;width:488px;" role="presentation" width="488px" ><tr><td style="height:0;line-height:0;"> &nbsp;
  141 | </td></tr></table><![endif]-->
  142 | 
  143 | 
  144 |                 </td>
  145 |               </tr>
  146 | 
  147 |               <tr>
  148 |                 <td
  149 |                    align="left" style="font-size:0px;padding:10px 25px;padding-top:16px;word-break:break-word;"
  150 |                 >
  151 | 
  152 |       <div
  153 |          style="font-family:Helvetica, Arial;font-size:1.4rem;font-weight:bold;line-height:1.5rem;text-align:left;color:#28234a;"
  154 |       >New order just came in! 🎉</div>
  155 | 
  156 |                 </td>
  157 |               </tr>
  158 | 
  159 |               <tr>
  160 |                 <td
  161 |                    align="left" style="font-size:0px;padding:10px 25px;padding-bottom:10px;word-break:break-word;"
  162 |                 >
  163 | 
  164 |       <div
  165 |          style="font-family:Helvetica, Arial;font-size:14px;line-height:1.5rem;text-align:left;color:#28234a;"
  166 |       >Someone placed a new order in your store.</div>
  167 | 
  168 |                 </td>
  169 |               </tr>
  170 | 
  171 |               <tr>
  172 |                 <td
  173 |                    align="left" style="font-size:0px;padding:10px 25px;word-break:break-word;"
  174 |                 >
  175 | 
  176 |       <div
  177 |          style="font-family:Helvetica, Arial;font-size:14px;line-height:1.5rem;text-align:left;color:#28234a;"
  178 |       >To see order details please click the button "See order" below.</div>
  179 | 
  180 |                 </td>
  181 |               </tr>
  182 | 
  183 |               <tr>
  184 |                 <td
  185 |                    align="center" vertical-align="middle" style="font-size:0px;padding:10px 25px;word-break:break-word;"
  186 |                 >
  187 | 
  188 |       <table
  189 |          border="0" cellpadding="0" cellspacing="0" role="presentation" style="border-collapse:separate;line-height:100%;"
  190 |       >
  191 |         <tbody>
  192 |           <tr>
  193 |             <td
  194 |                align="center" bgcolor="#056dff" role="presentation" style="border:none;border-radius:3px;cursor:auto;mso-padding-alt:10px 25px;background:#056dff;" valign="middle"
  195 |             >
  196 |               <a
  197 |                  href="{{order.order_details_url}}" style="display:inline-block;background:#056dff;color:white;font-family:Helvetica, Arial;font-size:14px;font-weight:normal;line-height:1.5rem;margin:0;text-decoration:none;text-transform:none;padding:10px 25px;mso-padding-alt:0px;border-radius:3px;" target="_blank"
  198 |               >
  199 |                 See order
  200 |               </a>
  201 |             </td>
  202 |           </tr>
  203 |         </tbody>
  204 |       </table>
  205 | 
  206 |                 </td>
  207 |               </tr>
  208 |             <!-- <mj-text mj-class="h2">The details of the order</mj-text> -->
  209 |               <tr>
  210 |                 <td
  211 |                    align="left" style="font-size:0px;padding:10px 25px;word-break:break-word;"
  212 |                 >
  213 | 
  214 |       <table
  215 |          cellpadding="0" cellspacing="0" width="100%" border="0" style="color:#28234a;font-family:Helvetica, Arial;font-size:14px;line-height:1.5rem;table-layout:auto;width:100%;border:none;"
  216 |       >
  217 |         <thead class="table-header-row" style="border-bottom: 2px solid #28234a">
  218 |               <tr>
  219 |                 <th style="padding: 5px;">Item</th>
  220 |                 <th style="padding: 5px;">Qty</th>
  221 |                 <th style="padding: 5px;">Per unit</th>
  222 |                 <th style="padding: 5px;">Subtotal</th>
  223 |               </tr>
  224 |             </thead>
  225 | 
  226 |             {{#each order.lines}}
  227 |               <tr class="table-item-row" style="border-bottom: 1px solid #28234a;">
  228 |                 {{#if variant_name}}
  229 |                   <td style="padding: 5px;">{{product_name}} ({{variant_name}})</td>
  230 |                 {{else}}
  231 |                   <td style="padding: 5px;">{{product_name}}</td>
  232 |                 {{/if}}
  233 |                 <td style="padding: 5px; text-align: right;" align="right">{{quantity}}</td>
  234 |                 <td style="padding: 5px; text-align: right;" align="right">
  235 |                   {{price unit_price_net_amount unit_price_gross_amount ../order.currency display_gross=../order.display_gross_prices}}
  236 |                 </td>
  237 |                 <td style="padding: 5px; text-align: right;" align="right">
  238 |                   {{price total_net_amount total_gross_amount ../order.currency display_gross=../order.display_gross_prices}}
  239 |                 </td>
  240 |               </tr>
  241 |             {{/each}}
  242 |             <tfoot>
  243 |               <tr>
  244 |                 <td colspan="3" style="padding: 5px; text-align: right;" align="right">Subtotal</td>
  245 |                 <td style="padding: 5px; text-align: right;" align="right">
  246 |                   {{price order.subtotal_net_amount order.subtotal_gross_amount order.currency display_gross=order.display_gross_prices}}
  247 |                 </td>
  248 |               </tr>
  249 |               <tr>
  250 |                 <td colspan="3" style="padding: 5px; text-align: right;" align="right">
  251 |                   Shipping
  252 |                 </td>
  253 |                 <td style="padding: 5px; text-align: right;" align="right">
  254 |                   {{price order.shipping_price_net_amount order.shipping_price_gross_amount order.currency display_gross=order.display_gross_prices}}
  255 |                 </td>
  256 |               </tr>
  257 |               <tr>
  258 |                 <td colspan="3" style="padding: 5px; text-align: right;" align="right">
  259 |                   {{#if order.display_gross_prices}}
  260 |                     Taxes (included)
  261 |                   {{else}}
  262 |                     Taxes
  263 |                   {{/if}}
  264 |                 </td>
  265 |                 <td style="padding: 5px; text-align: right;" align="right">
  266 |                   {{price order.tax_amount order.tax_amount order.currency display_gross=order.display_gross_prices}}
  267 |                 </td>
  268 |               </tr>
  269 |               {{#if order.voucher_discount}}
  270 |                 <tr>
  271 |                   <td colspan="3" style="padding: 5px; text-align: right;" align="right">
  272 |                     Discount
  273 |                   </td>
  274 |                   <td style="padding: 5px; text-align: right;" align="right">
  275 |                     {{price order.voucher_discount.amount_value order.voucher_discount.amount_value order.currency display_gross=order.display_gross_prices}}
  276 |                   </td>
  277 |                 </tr>
  278 |               {{/if}}
  279 |               <tr>
  280 |                 <td colspan="3" style="padding: 5px; text-align: right;" align="right">
  281 |                   <strong>
  282 |                     Total
  283 |                   </strong>
  284 |                 </td>
  285 |                 <td style="padding: 5px; text-align: right;" align="right">
  286 |                   <strong>
  287 |                     {{price order.total_net_amount order.total_gross_amount order.currency display_gross=order.display_gross_prices}}
  288 |                   </strong>
  289 |                 </td>
  290 |               </tr>
  291 |             </tfoot>
  292 |       </table>
  293 | 
  294 |                 </td>
  295 |               </tr>
  296 | 
  297 |               <tr>
  298 |                 <td
  299 |                    align="center" style="font-size:0px;padding:10px 25px;word-break:break-word;"
  300 |                 >
  301 | 
  302 |       <p
  303 |          style="border-top:dashed 1px #D3D1D0;font-size:1px;margin:0px auto;width:100%;"
  304 |       >
  305 |       </p>
  306 | 
  307 |       <!--[if mso | IE]><table align="center" border="0" cellpadding="0" cellspacing="0" style="border-top:dashed 1px #D3D1D0;font-size:1px;margin:0px auto;width:488px;" role="presentation" width="488px" ><tr><td style="height:0;line-height:0;"> &nbsp;
  308 | </td></tr></table><![endif]-->
  309 | 
  310 | 
  311 |                 </td>
  312 |               </tr>
  313 | 
  314 |               <tr>
  315 |                 <td
  316 |                    align="left" style="font-size:0px;padding:10px 25px;word-break:break-word;"
  317 |                 >
  318 | 
  319 |       <table
  320 |          cellpadding="0" cellspacing="0" width="100%" border="0" style="color:#28234a;font-family:Helvetica, Arial;font-size:14px;line-height:1.5rem;table-layout:auto;width:100%;border:none;"
  321 |       >
  322 |         <thead class="table-header-row" style="border-bottom: 2px solid #28234a;">
  323 |               <tr>
  324 |                 <th style="padding: 5px;">Billing address</th>
  325 |                 <th style="padding: 5px;">Shipping address</th>
  326 |               </tr>
  327 |             </thead>
  328 |             <tbody>
  329 |               <tr>
  330 |                 <td class="address" style="padding: 5px;">
  331 |                   {{#if order.billing_address}}
  332 |                     {{format_address order.billing_address}}
  333 |                   {{else}}
  334 |                     No billing address
  335 |                   {{/if}}
  336 |                 </td>
  337 |                 <td css-class="address" style="padding: 5px;">
  338 |                   {{#if order.shipping_address}}
  339 |                     {{format_address order.shipping_address}}
  340 |                   {{else}}
  341 |                     No shipping required
  342 |                   {{/if}}
  343 |                 </td>
  344 |               </tr>
  345 |             </tbody>
  346 |       </table>
  347 | 
  348 |                 </td>
  349 |               </tr>
  350 | 
  351 |               <tr>
  352 |                 <td
  353 |                    style="font-size:0px;word-break:break-word;"
  354 |                 >
  355 | 
  356 |       <div
  357 |          style="height:20px;line-height:20px;"
  358 |       >&#8202;</div>
  359 | 
  360 |                 </td>
  361 |               </tr>
  362 | 
  363 |               <tr>
  364 |                 <td
  365 |                    align="left" style="font-size:0px;padding:10px 25px;word-break:break-word;"
  366 |                 >
  367 | 
  368 |       <div
  369 |          style="font-family:Helvetica, Arial;font-size:14px;line-height:1.5rem;text-align:left;color:#28234a;"
  370 |       >Have a great day!</div>
  371 | 
  372 |                 </td>
  373 |               </tr>
  374 | 
  375 |         </tbody>
  376 |       </table>
  377 | 
  378 |       </div>
  379 | 
  380 |           <!--[if mso | IE]></td></tr></table><![endif]-->
  381 |               </td>
  382 |             </tr>
  383 |           </tbody>
  384 |         </table>
  385 | 
  386 |       </div>
  387 | 
  388 | 
  389 |       <!--[if mso | IE]></td></tr></table></td></tr><tr><td class="" width="600px" ><table align="center" border="0" cellpadding="0" cellspacing="0" class="" role="presentation" style="width:540px;" width="540" ><tr><td style="line-height:0px;font-size:0px;mso-line-height-rule:exactly;"><![endif]-->
  390 | 
  391 | 
  392 |       <div  style="margin:0px auto;max-width:540px;">
  393 | 
  394 |         <table
  395 |            align="center" border="0" cellpadding="0" cellspacing="0" role="presentation" style="width:100%;"
  396 |         >
  397 |           <tbody>
  398 |             <tr>
  399 |               <td
  400 |                  style="direction:ltr;font-size:0px;padding:20px 0;text-align:center;"
  401 |               >
  402 |                 <!--[if mso | IE]><table role="presentation" border="0" cellpadding="0" cellspacing="0"><tr><td class="" style="vertical-align:top;width:540px;" ><![endif]-->
  403 | 
  404 |       <div
  405 |          class="mj-column-per-100 mj-outlook-group-fix" style="font-size:0px;text-align:left;direction:ltr;display:inline-block;vertical-align:top;width:100%;"
  406 |       >
  407 | 
  408 |       <table
  409 |          border="0" cellpadding="0" cellspacing="0" role="presentation" style="vertical-align:top;" width="100%"
  410 |       >
  411 |         <tbody>
  412 | 
  413 |               <tr>
  414 |                 <td
  415 |                    align="center" style="font-size:0px;padding:10px 25px;word-break:break-word;"
  416 |                 >
  417 | 
  418 |       <div
  419 |          style="font-family:Helvetica, Arial;font-size:10px;line-height:1.2rem;text-align:center;color:#7f7b93;"
  420 |       >This is an automatically generated e-mail, please do not reply. <br />Certain messages, like this one, are essential to service operations.</div>
  421 | 
  422 |                 </td>
  423 |               </tr>
  424 | 
  425 |         </tbody>
  426 |       </table>
  427 | 
  428 |       </div>
  429 | 
  430 |           <!--[if mso | IE]></td></tr></table><![endif]-->
  431 |               </td>
  432 |             </tr>
  433 |           </tbody>
  434 |         </table>
  435 | 
  436 |       </div>
  437 | 
  438 | 
  439 |       <!--[if mso | IE]></td></tr></table></td></tr></table><![endif]-->
  440 |               </td>
  441 |             </tr>
  442 |           </tbody>
  443 |         </table>
  444 | 
  445 |       </div>
  446 | 
  447 | 
  448 |       <!--[if mso | IE]></td></tr></table><![endif]-->
  449 | 
  450 | 
  451 |       </div>
  452 | 
  453 |   </body>
  454 | </html>
```
