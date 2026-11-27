| Seed | Caller | Phase 1 input | HTTP | Baseline |
|---|---|---|---|---|
| S01_products_search | anonymous | C1 products(search) | 200 | executes |
| S02_products_filter_search | anonymous | C1 products(filter.search) | 200 | executes |
| S03_products_where_name | anonymous | C1 products(where.name) | 200 | executes |
| S04_variants_search | anonymous | C1 productVariants(filter.search) | 200 | executes |
| S05_product_by_slug | anonymous | C1 product(slug) | 200 | executes |
| S06_pages_search | anonymous | C2 pages(filter.search) | 200 | executes |
| S07_collections_search | anonymous | C1 collections(filter.search) | 200 | executes |
| S08_categories_search | anonymous | C1 categories(filter.search) | 200 | executes |
| S09_checkout_create_address | anonymous | C3 checkoutCreate(email, address fields) | 200 | executes |
| S10_token_create | anonymous | auth input (login fields) | 200 | ERROR: {"data":{"tokenCreate":{"token":null,"errors":[{"field":"email","code":"INVALID_CREDENTIALS"}]}},"extensions":{"cost":{" |
| S11_account_register | anonymous | accountRegister(firstName, redirectUrl) | 200 | executes |
| S12_orders_search | staff (scanner App) | C3 orders(search) | 200 | executes |
| S13_orders_filter_customer | staff (scanner App) | C3 orders(filter.customer) | 200 | executes |
| S14_draft_orders_search | staff (scanner App) | C3 draftOrders(search) | 200 | executes |
| S15_customers_search | staff (scanner App) | customers(search) | 200 | executes |
| S16_staff_search | staff (scanner App) | staffUsers(filter.search) | 200 | executes |
| S17_attributes_search | staff (scanner App) | C4 attributes(search) | 200 | executes |
| S18_page_create_content | staff (scanner App) | C2 pageCreate(title, content) | 200 | executes |
| S19_product_update_desc | staff (scanner App) | C2 productUpdate(name, description) | 200 | executes |
| S20_product_update_plaintext | staff (scanner App) | C4 attributes[].plainText | 200 | executes |
| S21_product_update_richtext | staff (scanner App) | C4 attributes[].richText | 200 | executes |
| S22_product_update_file | staff (scanner App) | C4 attributes[].file | 200 | executes |
