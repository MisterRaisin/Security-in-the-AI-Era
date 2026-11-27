# ZAP GraphQL coverage: explore_anon_history.har

Requests to /graphql/: **2473**; distinct root fields: **463**; root fields whose resolver ran at least once: **26**.

| Outcome | Requests |
|---|---|
| validation_error | 1346 |
| permission_denied | 952 |
| executed | 162 |
| query_cost_rejected | 13 |

| Operation type | Requests |
|---|---|
| query | 1137 |
| ? | 3 |
| subscription | 303 |
| mutation | 1030 |

## Root fields relevant to the Phase 1 flows

| Root field | Outcomes seen |
|---|---|
| products | validation_error |
| productVariants | validation_error |
| orders | validation_error |
| draftOrders | validation_error |
| pages | validation_error |
| pageCreate | validation_error |
| pageUpdate | validation_error |
| productCreate | validation_error |
| productUpdate | validation_error |
| checkoutCreate | validation_error |
| checkoutShippingAddressUpdate | validation_error |
| checkoutBillingAddressUpdate | validation_error |
| checkoutComplete | validation_error |
| attributes | validation_error |
| customers | validation_error |
| accountRegister | validation_error |
| tokenCreate | executed |
| categories | validation_error |
| collections | validation_error |
