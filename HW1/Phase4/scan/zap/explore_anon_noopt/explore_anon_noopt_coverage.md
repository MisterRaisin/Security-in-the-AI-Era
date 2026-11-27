# ZAP GraphQL coverage: explore_anon_noopt_history.har

Requests to /graphql/: **2473**; distinct root fields: **463**; root fields whose resolver ran at least once: **43**.

| Outcome | Requests |
|---|---|
| validation_error | 1209 |
| permission_denied | 1058 |
| executed | 187 |
| query_cost_rejected | 13 |
| resolver_error | 6 |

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
| orders | permission_denied |
| draftOrders | permission_denied |
| pages | executed, validation_error |
| pageCreate | validation_error |
| pageUpdate | validation_error |
| productCreate | validation_error |
| productUpdate | validation_error |
| checkoutCreate | validation_error |
| checkoutShippingAddressUpdate | validation_error |
| checkoutBillingAddressUpdate | validation_error |
| checkoutComplete | executed |
| attributes | executed, validation_error |
| customers | permission_denied |
| accountRegister | validation_error |
| tokenCreate | executed |
| categories | executed, validation_error |
| collections | validation_error |
