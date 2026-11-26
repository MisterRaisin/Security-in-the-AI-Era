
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
