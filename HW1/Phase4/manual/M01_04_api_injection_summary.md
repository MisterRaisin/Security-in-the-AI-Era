| Test | Input | Observed | Note |
|---|---|---|---|
| M01 | `?seed=S10_token_create" AND "1"="1 / ="2` | 6 requests (3 values x 2), 2 distinct response bodies | responses differ, see log |
| M02 | `products(search: juice)` | totalCount = 4 |  |
| M02 | `products(search: juice%)` | totalCount = 4 |  |
| M02 | `products(search: juiceXYZABCDEFGHIJ)` | totalCount = 0 |  |
| M02 | `products(search: juice')` | totalCount = 4 |  |
| M02 | `products(search: juice' OR '1'='1)` | totalCount = 16 |  |
| M02 | `products(search: juice' AND '1'='2)` | totalCount = 1 |  |
| M02 | `products(search: juice" OR "1"="1)` | totalCount = 4 |  |
| M02 | `products(search: juice;--)` | totalCount = 4 |  |
| M02 | `products(search: ' OR 1=1--)` | totalCount = 0 |  |
| M02 | `products(search: %)` | totalCount = 0 |  |
| M02 | `products(search: %%)` | totalCount = 0 |  |
| M02 | `products(search: _)` | totalCount = 0 |  |
| M02 | `orders(filter:{customer: payne})` | totalCount = 1 |  |
| M02 | `orders(search: payne)` | totalCount = 1 |  |
| M02 | `orders(filter:{customer: %})` | totalCount = 0 |  |
| M02 | `orders(search: %)` | totalCount = 0 |  |
| M02 | `orders(filter:{customer: _})` | totalCount = 0 |  |
| M02 | `orders(search: _)` | totalCount = 0 |  |
| M02 | `orders(filter:{customer: pay%e})` | totalCount = 0 |  |
| M02 | `orders(search: pay%e)` | totalCount = 0 |  |
| M02 | `orders(filter:{customer: pay_e})` | totalCount = 0 |  |
| M02 | `orders(search: pay_e)` | totalCount = 0 |  |
| M02 | `orders(filter:{customer: payne' OR '1'='1})` | totalCount = 0 |  |
| M02 | `orders(search: payne' OR '1'='1)` | totalCount = 19 |  |
| M02 | `orders(filter:{customer: \})` | totalCount = 0 |  |
| M02 | `orders(search: \)` | totalCount = 0 |  |
| M03 | `jui` | HTTP 200, totalCount = 4 |  |
| M03 | `jui\` | HTTP 200, totalCount = 0 |  |
| M03 | `juice` | HTTP 200, totalCount = 4 |  |
| M03 | `juice\` | HTTP 200, totalCount = 4 |  |
| M03 | `\` | HTTP 200, totalCount = 0 |  |
| M03 | `a\ b` | HTTP 200, totalCount = 8 |  |
| M03 | `"juice\"` | HTTP 200, error: there is no escaped character: "juice\" |  |
| M03 | `"apple juice\"` | HTTP 200, error: syntax error in tsquery: "(apple <-> juice\)" |  |
| M03 | `-\` | HTTP 200, totalCount = 0 |  |
| M03 | `juice OR \` | HTTP 200, totalCount = 4 |  |
| M03 | `"\"` | HTTP 200, error: there is no escaped character: "\" |  |
| M03 | `"a\ b\"` | HTTP 200, error: syntax error in tsquery: "(a\ <-> b\)" |  |
| M03 | `x\:y` | HTTP 200, totalCount = 0 |  |
| M04 | `phone: +12025550123` | HTTP 200, checkout created |  |
| M04 | `phone: %s` | HTTP 200, INVALID: '{'address_type': 'shipping'}' is not a valid phone number. |  |
| M04 | `phone: %(phone)s` | HTTP 200, GraphQL error: 'phone' |  |
| M04 | `phone: %(x)s` | HTTP 200, GraphQL error: 'x' |  |
| M04 | `phone: %d` | HTTP 200, GraphQL error: %d format: a real number is required, not dict |  |
| M04 | `phone: +1202555%(x)s` | HTTP 200, GraphQL error: 'x' |  |
