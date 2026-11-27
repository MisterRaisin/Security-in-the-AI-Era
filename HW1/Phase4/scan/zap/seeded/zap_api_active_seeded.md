# ZAP by Checkmarx Scanning Report

ZAP by [Checkmarx](https://checkmarx.com/).


## Summary of Alerts

| Risk Level | Number of Alerts |
| --- | --- |
| High | 1 |
| Medium | 0 |
| Low | 2 |
| Informational | 0 |




## Insights

| Level | Reason | Site | Description | Statistic |
| --- | --- | --- | --- | --- |
| Low | Warning |  | ZAP warnings logged - see the zap.log file for details | 2    |
| Info | Informational | http://localhost:8000 | Percentage of responses with status code 2xx | 28 % |
| Info | Informational | http://localhost:8000 | Percentage of responses with status code 4xx | 71 % |
| Info | Informational | http://localhost:8000 | Percentage of endpoints with content type application/json | 100 % |
| Info | Informational | http://localhost:8000 | Percentage of endpoints with method POST | 100 % |
| Info | Informational | http://localhost:8000 | Count of total endpoints | 34    |
| Info | Informational | http://localhost:8000 | Percentage of slow responses | 15 % |







## Alerts

| Name | Risk Level | Number of Instances |
| --- | --- | --- |
| SQL Injection | High | 2 |
| Cross Site Scripting Weakness (Reflected in JSON Response) | Low | 57 |
| X-Content-Type-Options Header Missing | Low | Systemic |




## Alert Detail



### [ SQL Injection ](https://www.zaproxy.org/docs/alerts/40018/)



##### High (Medium)

### Description

SQL injection may be possible.

* URL: http://localhost:8000/graphql/%3Fseed=S10_token_create%2522+AND+%25221%2522%253D%25221
  * Node Name: `http://localhost:8000/graphql/ (seed)({query,variables:{e,p}})`
  * Method: `POST`
  * Parameter: `seed`
  * Attack: `S10_token_create" AND "1"="1`
  * Evidence: ``
  * Other Info: `The page results were successfully manipulated using the boolean conditions [S10_token_create" AND "1"="1] and [S10_token_create" AND "1"="2]
The parameter value being modified was stripped from the HTML output for the purposes of the comparison.
Data was returned for the original parameter.
The vulnerability was detected by successfully restricting the data originally returned, by manipulating the parameter.`
* URL: http://localhost:8000/graphql/%3Fseed=S01_products_search
  * Node Name: `http://localhost:8000/graphql/ (seed)({query,variables:{s,c}})`
  * Method: `POST`
  * Parameter: `s`
  * Attack: `juice%`
  * Evidence: ``
  * Other Info: `The page results were successfully manipulated using the boolean conditions [juice%] and [juiceXYZABCDEFGHIJ]
The parameter value being modified was stripped from the HTML output for the purposes of the comparison.
Data was returned for the original parameter.
The vulnerability was detected by successfully restricting the data originally returned, by manipulating the parameter.`


Instances: 2

### Solution

Do not trust client side input, even if there is client side validation in place.
In general, type check all data on the server side.
If the application uses JDBC, use PreparedStatement or CallableStatement, with parameters passed by '?'
If the application uses ASP, use ADO Command Objects with strong type checking and parameterized queries.
If database Stored Procedures can be used, use them.
Do *not* concatenate strings into queries in the stored procedure, or use 'exec', 'exec immediate', or equivalent functionality!
Do not create dynamic SQL queries using simple string concatenation.
Escape all data received from the client.
Apply an 'allow list' of allowed characters, or a 'deny list' of disallowed characters in user input.
Apply the principle of least privilege by using the least privileged database user possible.
In particular, avoid using the 'sa' or 'db-owner' database users. This does not eliminate SQL injection, but minimizes its impact.
Grant the minimum database access that is necessary for the application.

### Reference


* [ https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html ](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html)


#### CWE Id: [ 89 ](https://cwe.mitre.org/data/definitions/89.html)


#### WASC Id: 19

#### Source ID: 1

### [ Cross Site Scripting Weakness (Reflected in JSON Response) ](https://www.zaproxy.org/docs/alerts/40012/)



##### Low (Low)

### Description

A XSS attack was reflected in a JSON response, this might leave content consumers vulnerable to attack if they don't appropriately handle the data (response).

* URL: http://localhost:8000/graphql/%3Fseed=S09_checkout_create_address
  * Node Name: `http://localhost:8000/graphql/ (seed)({query,variables:{e,a:{firstName,lastName,streetAddress1,city,postalCode,country,countryArea,phone,companyName},v,c}})`
  * Method: `POST`
  * Parameter: `c`
  * Attack: `<scrIpt>alert(1);</scRipt>`
  * Evidence: ``
  * Other Info: `Raised with LOW confidence as the Content-Type is not HTML.`
* URL: http://localhost:8000/graphql/%3Fseed=S09_checkout_create_address
  * Node Name: `http://localhost:8000/graphql/ (seed)({query,variables:{e,a:{firstName,lastName,streetAddress1,city,postalCode,country,countryArea,phone,companyName},v,c}})`
  * Method: `POST`
  * Parameter: `checkoutCreate.input`
  * Attack: `<scrIpt>alert(1);</scRipt>`
  * Evidence: ``
  * Other Info: `Raised with LOW confidence as the Content-Type is not HTML.`
* URL: http://localhost:8000/graphql/%3Fseed=S09_checkout_create_address
  * Node Name: `http://localhost:8000/graphql/ (seed)({query,variables:{e,a:{firstName,lastName,streetAddress1,city,postalCode,country,countryArea,phone,companyName},v,c}})`
  * Method: `POST`
  * Parameter: `country`
  * Attack: `<scrIpt>alert(1);</scRipt>`
  * Evidence: ``
  * Other Info: `Raised with LOW confidence as the Content-Type is not HTML.`
* URL: http://localhost:8000/graphql/%3Fseed=S09_checkout_create_address
  * Node Name: `http://localhost:8000/graphql/ (seed)({query,variables:{e,a:{firstName,lastName,streetAddress1,city,postalCode,country,countryArea,phone,companyName},v,c}})`
  * Method: `POST`
  * Parameter: `firstName`
  * Attack: `<scrIpt>alert(1);</scRipt>`
  * Evidence: ``
  * Other Info: `Raised with LOW confidence as the Content-Type is not HTML.`
* URL: http://localhost:8000/graphql/%3Fseed=S09_checkout_create_address
  * Node Name: `http://localhost:8000/graphql/ (seed)({query,variables:{e,a:{firstName,lastName,streetAddress1,city,postalCode,country,countryArea,phone,companyName},v,c}})`
  * Method: `POST`
  * Parameter: `phone`
  * Attack: `<scrIpt>alert(1);</scRipt>`
  * Evidence: ``
  * Other Info: `Raised with LOW confidence as the Content-Type is not HTML.`
* URL: http://localhost:8000/graphql/%3Fseed=S09_checkout_create_address
  * Node Name: `http://localhost:8000/graphql/ (seed)({query,variables:{e,a:{firstName,lastName,streetAddress1,city,postalCode,country,countryArea,phone,companyName},v,c}})`
  * Method: `POST`
  * Parameter: `query`
  * Attack: `<scrIpt>alert(1);</scRipt>`
  * Evidence: ``
  * Other Info: `Raised with LOW confidence as the Content-Type is not HTML.`
* URL: http://localhost:8000/graphql/%3Fseed=S09_checkout_create_address
  * Node Name: `http://localhost:8000/graphql/ (seed)({query,variables:{e,a:{firstName,lastName,streetAddress1,city,postalCode,country,countryArea,phone,companyName},v,c}})`
  * Method: `POST`
  * Parameter: `streetAddress1`
  * Attack: `<scrIpt>alert(1);</scRipt>`
  * Evidence: ``
  * Other Info: `Raised with LOW confidence as the Content-Type is not HTML.`
* URL: http://localhost:8000/graphql/%3Fseed=S09_checkout_create_address
  * Node Name: `http://localhost:8000/graphql/ (seed)({query,variables:{e,a:{firstName,lastName,streetAddress1,city,postalCode,country,countryArea,phone,companyName},v,c}})`
  * Method: `POST`
  * Parameter: `v`
  * Attack: `<scrIpt>alert(1);</scRipt>`
  * Evidence: ``
  * Other Info: `Raised with LOW confidence as the Content-Type is not HTML.`
* URL: http://localhost:8000/graphql/%3Fseed=S11_account_register
  * Node Name: `http://localhost:8000/graphql/ (seed)({query,variables:{e,f,r,c}})`
  * Method: `POST`
  * Parameter: `accountRegister.input`
  * Attack: `<scrIpt>alert(1);</scRipt>`
  * Evidence: ``
  * Other Info: `Raised with LOW confidence as the Content-Type is not HTML.`
* URL: http://localhost:8000/graphql/%3Fseed=S11_account_register
  * Node Name: `http://localhost:8000/graphql/ (seed)({query,variables:{e,f,r,c}})`
  * Method: `POST`
  * Parameter: `query`
  * Attack: `<scrIpt>alert(1);</scRipt>`
  * Evidence: ``
  * Other Info: `Raised with LOW confidence as the Content-Type is not HTML.`
* URL: http://localhost:8000/graphql/%3Fseed=S10_token_create
  * Node Name: `http://localhost:8000/graphql/ (seed)({query,variables:{e,p}})`
  * Method: `POST`
  * Parameter: `query`
  * Attack: `<scrIpt>alert(1);</scRipt>`
  * Evidence: ``
  * Other Info: `Raised with LOW confidence as the Content-Type is not HTML.`
* URL: http://localhost:8000/graphql/%3Fseed=S10_token_create
  * Node Name: `http://localhost:8000/graphql/ (seed)({query,variables:{e,p}})`
  * Method: `POST`
  * Parameter: `tokenCreate.email`
  * Attack: `<scrIpt>alert(1);</scRipt>`
  * Evidence: ``
  * Other Info: `Raised with LOW confidence as the Content-Type is not HTML.`
* URL: http://localhost:8000/graphql/%3Fseed=S10_token_create
  * Node Name: `http://localhost:8000/graphql/ (seed)({query,variables:{e,p}})`
  * Method: `POST`
  * Parameter: `tokenCreate.password`
  * Attack: `<scrIpt>alert(1);</scRipt>`
  * Evidence: ``
  * Other Info: `Raised with LOW confidence as the Content-Type is not HTML.`
* URL: http://localhost:8000/graphql/%3Fseed=S21_product_update_richtext
  * Node Name: `http://localhost:8000/graphql/ (seed)({query,variables:{id,a,v:{blocks:[{type,data:{text}}]}}})`
  * Method: `POST`
  * Parameter: `productUpdate.id`
  * Attack: `<scrIpt>alert(1);</scRipt>`
  * Evidence: ``
  * Other Info: `Raised with LOW confidence as the Content-Type is not HTML.`
* URL: http://localhost:8000/graphql/%3Fseed=S21_product_update_richtext
  * Node Name: `http://localhost:8000/graphql/ (seed)({query,variables:{id,a,v:{blocks:[{type,data:{text}}]}}})`
  * Method: `POST`
  * Parameter: `productUpdate.input`
  * Attack: `<scrIpt>alert(1);</scRipt>`
  * Evidence: ``
  * Other Info: `Raised with LOW confidence as the Content-Type is not HTML.`
* URL: http://localhost:8000/graphql/%3Fseed=S21_product_update_richtext
  * Node Name: `http://localhost:8000/graphql/ (seed)({query,variables:{id,a,v:{blocks:[{type,data:{text}}]}}})`
  * Method: `POST`
  * Parameter: `query`
  * Attack: `<scrIpt>alert(1);</scRipt>`
  * Evidence: ``
  * Other Info: `Raised with LOW confidence as the Content-Type is not HTML.`
* URL: http://localhost:8000/graphql/%3Fseed=S22_product_update_file
  * Node Name: `http://localhost:8000/graphql/ (seed)({query,variables:{id,a,v}})`
  * Method: `POST`
  * Parameter: `productUpdate.id`
  * Attack: `<scrIpt>alert(1);</scRipt>`
  * Evidence: ``
  * Other Info: `Raised with LOW confidence as the Content-Type is not HTML.`
* URL: http://localhost:8000/graphql/%3Fseed=S22_product_update_file
  * Node Name: `http://localhost:8000/graphql/ (seed)({query,variables:{id,a,v}})`
  * Method: `POST`
  * Parameter: `productUpdate.input`
  * Attack: `<scrIpt>alert(1);</scRipt>`
  * Evidence: ``
  * Other Info: `Raised with LOW confidence as the Content-Type is not HTML.`
* URL: http://localhost:8000/graphql/%3Fseed=S22_product_update_file
  * Node Name: `http://localhost:8000/graphql/ (seed)({query,variables:{id,a,v}})`
  * Method: `POST`
  * Parameter: `query`
  * Attack: `<scrIpt>alert(1);</scRipt>`
  * Evidence: ``
  * Other Info: `Raised with LOW confidence as the Content-Type is not HTML.`
* URL: http://localhost:8000/graphql/%3Fseed=S21_product_update_richtext
  * Node Name: `http://localhost:8000/graphql/ (seed)({query,variables:{id,a,v}})`
  * Method: `POST`
  * Parameter: `v`
  * Attack: `<scrIpt>alert(1);</scRipt>`
  * Evidence: ``
  * Other Info: `Raised with LOW confidence as the Content-Type is not HTML.`
* URL: http://localhost:8000/graphql/%3Fseed=S19_product_update_desc
  * Node Name: `http://localhost:8000/graphql/ (seed)({query,variables:{id,n,d:{blocks:[{type,data:{text}}]}}})`
  * Method: `POST`
  * Parameter: `productUpdate.id`
  * Attack: `<scrIpt>alert(1);</scRipt>`
  * Evidence: ``
  * Other Info: `Raised with LOW confidence as the Content-Type is not HTML.`
* URL: http://localhost:8000/graphql/%3Fseed=S19_product_update_desc
  * Node Name: `http://localhost:8000/graphql/ (seed)({query,variables:{id,n,d:{blocks:[{type,data:{text}}]}}})`
  * Method: `POST`
  * Parameter: `productUpdate.input`
  * Attack: `<scrIpt>alert(1);</scRipt>`
  * Evidence: ``
  * Other Info: `Raised with LOW confidence as the Content-Type is not HTML.`
* URL: http://localhost:8000/graphql/%3Fseed=S19_product_update_desc
  * Node Name: `http://localhost:8000/graphql/ (seed)({query,variables:{id,n,d:{blocks:[{type,data:{text}}]}}})`
  * Method: `POST`
  * Parameter: `query`
  * Attack: `<scrIpt>alert(1);</scRipt>`
  * Evidence: ``
  * Other Info: `Raised with LOW confidence as the Content-Type is not HTML.`
* URL: http://localhost:8000/graphql/%3Fseed=S19_product_update_desc
  * Node Name: `http://localhost:8000/graphql/ (seed)({query,variables:{id,n,d}})`
  * Method: `POST`
  * Parameter: `d`
  * Attack: `<scrIpt>alert(1);</scRipt>`
  * Evidence: ``
  * Other Info: `Raised with LOW confidence as the Content-Type is not HTML.`
* URL: http://localhost:8000/graphql/%3Fseed=S07_collections_search
  * Node Name: `http://localhost:8000/graphql/ (seed)({query,variables:{s,c}})`
  * Method: `POST`
  * Parameter: `collections.channel`
  * Attack: `<scrIpt>alert(1);</scRipt>`
  * Evidence: ``
  * Other Info: `Raised with LOW confidence as the Content-Type is not HTML.`
* URL: http://localhost:8000/graphql/%3Fseed=S07_collections_search
  * Node Name: `http://localhost:8000/graphql/ (seed)({query,variables:{s,c}})`
  * Method: `POST`
  * Parameter: `collections.filter`
  * Attack: `<scrIpt>alert(1);</scRipt>`
  * Evidence: ``
  * Other Info: `Raised with LOW confidence as the Content-Type is not HTML.`
* URL: http://localhost:8000/graphql/%3Fseed=S07_collections_search
  * Node Name: `http://localhost:8000/graphql/ (seed)({query,variables:{s,c}})`
  * Method: `POST`
  * Parameter: `collections.first`
  * Attack: `<scrIpt>alert(1);</scRipt>`
  * Evidence: ``
  * Other Info: `Raised with LOW confidence as the Content-Type is not HTML.`
* URL: http://localhost:8000/graphql/%3Fseed=S05_product_by_slug
  * Node Name: `http://localhost:8000/graphql/ (seed)({query,variables:{s,c}})`
  * Method: `POST`
  * Parameter: `product.channel`
  * Attack: `<scrIpt>alert(1);</scRipt>`
  * Evidence: ``
  * Other Info: `Raised with LOW confidence as the Content-Type is not HTML.`
* URL: http://localhost:8000/graphql/%3Fseed=S05_product_by_slug
  * Node Name: `http://localhost:8000/graphql/ (seed)({query,variables:{s,c}})`
  * Method: `POST`
  * Parameter: `product.slug`
  * Attack: `<scrIpt>alert(1);</scRipt>`
  * Evidence: ``
  * Other Info: `Raised with LOW confidence as the Content-Type is not HTML.`
* URL: http://localhost:8000/graphql/%3Fseed=S01_products_search
  * Node Name: `http://localhost:8000/graphql/ (seed)({query,variables:{s,c}})`
  * Method: `POST`
  * Parameter: `products.channel`
  * Attack: `<scrIpt>alert(1);</scRipt>`
  * Evidence: ``
  * Other Info: `Raised with LOW confidence as the Content-Type is not HTML.`
* URL: http://localhost:8000/graphql/%3Fseed=S02_products_filter_search
  * Node Name: `http://localhost:8000/graphql/ (seed)({query,variables:{s,c}})`
  * Method: `POST`
  * Parameter: `products.filter`
  * Attack: `<scrIpt>alert(1);</scRipt>`
  * Evidence: ``
  * Other Info: `Raised with LOW confidence as the Content-Type is not HTML.`
* URL: http://localhost:8000/graphql/%3Fseed=S01_products_search
  * Node Name: `http://localhost:8000/graphql/ (seed)({query,variables:{s,c}})`
  * Method: `POST`
  * Parameter: `products.first`
  * Attack: `<scrIpt>alert(1);</scRipt>`
  * Evidence: ``
  * Other Info: `Raised with LOW confidence as the Content-Type is not HTML.`
* URL: http://localhost:8000/graphql/%3Fseed=S01_products_search
  * Node Name: `http://localhost:8000/graphql/ (seed)({query,variables:{s,c}})`
  * Method: `POST`
  * Parameter: `products.search`
  * Attack: `<scrIpt>alert(1);</scRipt>`
  * Evidence: ``
  * Other Info: `Raised with LOW confidence as the Content-Type is not HTML.`
* URL: http://localhost:8000/graphql/%3Fseed=S03_products_where_name
  * Node Name: `http://localhost:8000/graphql/ (seed)({query,variables:{s,c}})`
  * Method: `POST`
  * Parameter: `products.where`
  * Attack: `<scrIpt>alert(1);</scRipt>`
  * Evidence: ``
  * Other Info: `Raised with LOW confidence as the Content-Type is not HTML.`
* URL: http://localhost:8000/graphql/%3Fseed=S04_variants_search
  * Node Name: `http://localhost:8000/graphql/ (seed)({query,variables:{s,c}})`
  * Method: `POST`
  * Parameter: `productVariants.channel`
  * Attack: `<scrIpt>alert(1);</scRipt>`
  * Evidence: ``
  * Other Info: `Raised with LOW confidence as the Content-Type is not HTML.`
* URL: http://localhost:8000/graphql/%3Fseed=S04_variants_search
  * Node Name: `http://localhost:8000/graphql/ (seed)({query,variables:{s,c}})`
  * Method: `POST`
  * Parameter: `productVariants.filter`
  * Attack: `<scrIpt>alert(1);</scRipt>`
  * Evidence: ``
  * Other Info: `Raised with LOW confidence as the Content-Type is not HTML.`
* URL: http://localhost:8000/graphql/%3Fseed=S04_variants_search
  * Node Name: `http://localhost:8000/graphql/ (seed)({query,variables:{s,c}})`
  * Method: `POST`
  * Parameter: `productVariants.first`
  * Attack: `<scrIpt>alert(1);</scRipt>`
  * Evidence: ``
  * Other Info: `Raised with LOW confidence as the Content-Type is not HTML.`
* URL: http://localhost:8000/graphql/%3Fseed=S07_collections_search
  * Node Name: `http://localhost:8000/graphql/ (seed)({query,variables:{s,c}})`
  * Method: `POST`
  * Parameter: `query`
  * Attack: `<scrIpt>alert(1);</scRipt>`
  * Evidence: ``
  * Other Info: `Raised with LOW confidence as the Content-Type is not HTML.`
* URL: http://localhost:8000/graphql/%3Fseed=S17_attributes_search
  * Node Name: `http://localhost:8000/graphql/ (seed)({query,variables:{s}})`
  * Method: `POST`
  * Parameter: `attributes.first`
  * Attack: `<scrIpt>alert(1);</scRipt>`
  * Evidence: ``
  * Other Info: `Raised with LOW confidence as the Content-Type is not HTML.`
* URL: http://localhost:8000/graphql/%3Fseed=S17_attributes_search
  * Node Name: `http://localhost:8000/graphql/ (seed)({query,variables:{s}})`
  * Method: `POST`
  * Parameter: `attributes.search`
  * Attack: `<scrIpt>alert(1);</scRipt>`
  * Evidence: ``
  * Other Info: `Raised with LOW confidence as the Content-Type is not HTML.`
* URL: http://localhost:8000/graphql/%3Fseed=S08_categories_search
  * Node Name: `http://localhost:8000/graphql/ (seed)({query,variables:{s}})`
  * Method: `POST`
  * Parameter: `categories.filter`
  * Attack: `<scrIpt>alert(1);</scRipt>`
  * Evidence: ``
  * Other Info: `Raised with LOW confidence as the Content-Type is not HTML.`
* URL: http://localhost:8000/graphql/%3Fseed=S08_categories_search
  * Node Name: `http://localhost:8000/graphql/ (seed)({query,variables:{s}})`
  * Method: `POST`
  * Parameter: `categories.first`
  * Attack: `<scrIpt>alert(1);</scRipt>`
  * Evidence: ``
  * Other Info: `Raised with LOW confidence as the Content-Type is not HTML.`
* URL: http://localhost:8000/graphql/%3Fseed=S15_customers_search
  * Node Name: `http://localhost:8000/graphql/ (seed)({query,variables:{s}})`
  * Method: `POST`
  * Parameter: `customers.first`
  * Attack: `<scrIpt>alert(1);</scRipt>`
  * Evidence: ``
  * Other Info: `Raised with LOW confidence as the Content-Type is not HTML.`
* URL: http://localhost:8000/graphql/%3Fseed=S15_customers_search
  * Node Name: `http://localhost:8000/graphql/ (seed)({query,variables:{s}})`
  * Method: `POST`
  * Parameter: `customers.search`
  * Attack: `<scrIpt>alert(1);</scRipt>`
  * Evidence: ``
  * Other Info: `Raised with LOW confidence as the Content-Type is not HTML.`
* URL: http://localhost:8000/graphql/%3Fseed=S14_draft_orders_search
  * Node Name: `http://localhost:8000/graphql/ (seed)({query,variables:{s}})`
  * Method: `POST`
  * Parameter: `draftOrders.first`
  * Attack: `<scrIpt>alert(1);</scRipt>`
  * Evidence: ``
  * Other Info: `Raised with LOW confidence as the Content-Type is not HTML.`
* URL: http://localhost:8000/graphql/%3Fseed=S14_draft_orders_search
  * Node Name: `http://localhost:8000/graphql/ (seed)({query,variables:{s}})`
  * Method: `POST`
  * Parameter: `draftOrders.search`
  * Attack: `<scrIpt>alert(1);</scRipt>`
  * Evidence: ``
  * Other Info: `Raised with LOW confidence as the Content-Type is not HTML.`
* URL: http://localhost:8000/graphql/%3Fseed=S13_orders_filter_customer
  * Node Name: `http://localhost:8000/graphql/ (seed)({query,variables:{s}})`
  * Method: `POST`
  * Parameter: `orders.filter`
  * Attack: `<scrIpt>alert(1);</scRipt>`
  * Evidence: ``
  * Other Info: `Raised with LOW confidence as the Content-Type is not HTML.`
* URL: http://localhost:8000/graphql/%3Fseed=S12_orders_search
  * Node Name: `http://localhost:8000/graphql/ (seed)({query,variables:{s}})`
  * Method: `POST`
  * Parameter: `orders.first`
  * Attack: `<scrIpt>alert(1);</scRipt>`
  * Evidence: ``
  * Other Info: `Raised with LOW confidence as the Content-Type is not HTML.`
* URL: http://localhost:8000/graphql/%3Fseed=S12_orders_search
  * Node Name: `http://localhost:8000/graphql/ (seed)({query,variables:{s}})`
  * Method: `POST`
  * Parameter: `orders.search`
  * Attack: `<scrIpt>alert(1);</scRipt>`
  * Evidence: ``
  * Other Info: `Raised with LOW confidence as the Content-Type is not HTML.`
* URL: http://localhost:8000/graphql/%3Fseed=S06_pages_search
  * Node Name: `http://localhost:8000/graphql/ (seed)({query,variables:{s}})`
  * Method: `POST`
  * Parameter: `pages.filter`
  * Attack: `<scrIpt>alert(1);</scRipt>`
  * Evidence: ``
  * Other Info: `Raised with LOW confidence as the Content-Type is not HTML.`
* URL: http://localhost:8000/graphql/%3Fseed=S06_pages_search
  * Node Name: `http://localhost:8000/graphql/ (seed)({query,variables:{s}})`
  * Method: `POST`
  * Parameter: `pages.first`
  * Attack: `<scrIpt>alert(1);</scRipt>`
  * Evidence: ``
  * Other Info: `Raised with LOW confidence as the Content-Type is not HTML.`
* URL: http://localhost:8000/graphql/%3Fseed=S08_categories_search
  * Node Name: `http://localhost:8000/graphql/ (seed)({query,variables:{s}})`
  * Method: `POST`
  * Parameter: `query`
  * Attack: `<scrIpt>alert(1);</scRipt>`
  * Evidence: ``
  * Other Info: `Raised with LOW confidence as the Content-Type is not HTML.`
* URL: http://localhost:8000/graphql/%3Fseed=S16_staff_search
  * Node Name: `http://localhost:8000/graphql/ (seed)({query,variables:{s}})`
  * Method: `POST`
  * Parameter: `staffUsers.filter`
  * Attack: `<scrIpt>alert(1);</scRipt>`
  * Evidence: ``
  * Other Info: `Raised with LOW confidence as the Content-Type is not HTML.`
* URL: http://localhost:8000/graphql/%3Fseed=S16_staff_search
  * Node Name: `http://localhost:8000/graphql/ (seed)({query,variables:{s}})`
  * Method: `POST`
  * Parameter: `staffUsers.first`
  * Attack: `<scrIpt>alert(1);</scRipt>`
  * Evidence: ``
  * Other Info: `Raised with LOW confidence as the Content-Type is not HTML.`
* URL: http://localhost:8000/graphql/%3Fseed=S18_page_create_content
  * Node Name: `http://localhost:8000/graphql/ (seed)({query,variables:{t,c,pt}})`
  * Method: `POST`
  * Parameter: `c`
  * Attack: `<scrIpt>alert(1);</scRipt>`
  * Evidence: ``
  * Other Info: `Raised with LOW confidence as the Content-Type is not HTML.`
* URL: http://localhost:8000/graphql/%3Fseed=S18_page_create_content
  * Node Name: `http://localhost:8000/graphql/ (seed)({query,variables:{t,c:{blocks:[{type,data:{text}}]},pt}})`
  * Method: `POST`
  * Parameter: `pageCreate.input`
  * Attack: `<scrIpt>alert(1);</scRipt>`
  * Evidence: ``
  * Other Info: `Raised with LOW confidence as the Content-Type is not HTML.`
* URL: http://localhost:8000/graphql/%3Fseed=S18_page_create_content
  * Node Name: `http://localhost:8000/graphql/ (seed)({query,variables:{t,c:{blocks:[{type,data:{text}}]},pt}})`
  * Method: `POST`
  * Parameter: `query`
  * Attack: `<scrIpt>alert(1);</scRipt>`
  * Evidence: ``
  * Other Info: `Raised with LOW confidence as the Content-Type is not HTML.`


Instances: 57

### Solution

Phase: Architecture and Design
Use a vetted library or framework that does not allow this weakness to occur or provides constructs that make this weakness easier to avoid.
Examples of libraries and frameworks that make it easier to generate properly encoded output include Microsoft's Anti-XSS library, the OWASP ESAPI Encoding module, and Apache Wicket.

Phases: Implementation; Architecture and Design
Understand the context in which your data will be used and the encoding that will be expected. This is especially important when transmitting data between different components, or when generating outputs that can contain multiple encodings at the same time, such as web pages or multi-part mail messages. Study all expected communication protocols and data representations to determine the required encoding strategies.
For any data that will be output to another web page, especially any data that was received from external inputs, use the appropriate encoding on all non-alphanumeric characters.
Consult the XSS Prevention Cheat Sheet for more details on the types of encoding and escaping that are needed.

Phase: Architecture and Design
For any security checks that are performed on the client side, ensure that these checks are duplicated on the server side, in order to avoid CWE-602. Attackers can bypass the client-side checks by modifying values after the checks have been performed, or by changing the client to remove the client-side checks entirely. Then, these modified values would be submitted to the server.

If available, use structured mechanisms that automatically enforce the separation between data and code. These mechanisms may be able to provide the relevant quoting, encoding, and validation automatically, instead of relying on the developer to provide this capability at every point where output is generated.

Phase: Implementation
For every web page that is generated, use and specify a character encoding such as ISO-8859-1 or UTF-8. When an encoding is not specified, the web browser may choose a different encoding by guessing which encoding is actually being used by the web page. This can cause the web browser to treat certain sequences as special, opening up the client to subtle XSS attacks. See CWE-116 for more mitigations related to encoding/escaping.

To help mitigate XSS attacks against the user's session cookie, set the session cookie to be HttpOnly. In browsers that support the HttpOnly feature (such as more recent versions of Internet Explorer and Firefox), this attribute can prevent the user's session cookie from being accessible to malicious client-side scripts that use document.cookie. This is not a complete solution, since HttpOnly is not supported by all browsers. More importantly, XMLHTTPRequest and other powerful browser technologies provide read access to HTTP headers, including the Set-Cookie header in which the HttpOnly flag is set.

Assume all input is malicious. Use an "accept known good" input validation strategy, i.e., use an allow list of acceptable inputs that strictly conform to specifications. Reject any input that does not strictly conform to specifications, or transform it into something that does. Do not rely exclusively on looking for malicious or malformed inputs (i.e., do not rely on a deny list). However, deny lists can be useful for detecting potential attacks or determining which inputs are so malformed that they should be rejected outright.

When performing input validation, consider all potentially relevant properties, including length, type of input, the full range of acceptable values, missing or extra inputs, syntax, consistency across related fields, and conformance to business rules. As an example of business rule logic, "boat" may be syntactically valid because it only contains alphanumeric characters, but it is not valid if you are expecting colors such as "red" or "blue."

Ensure that you perform input validation at well-defined interfaces within the application. This will help protect the application even if a component is reused or moved elsewhere.
	

### Reference


* [ https://owasp.org/www-community/attacks/xss/ ](https://owasp.org/www-community/attacks/xss/)
* [ https://cwe.mitre.org/data/definitions/79.html ](https://cwe.mitre.org/data/definitions/79.html)


#### CWE Id: [ 79 ](https://cwe.mitre.org/data/definitions/79.html)


#### WASC Id: 8

#### Source ID: 1

### [ X-Content-Type-Options Header Missing ](https://www.zaproxy.org/docs/alerts/10021/)



##### Low (Medium)

### Description

The Anti-MIME-Sniffing header X-Content-Type-Options was not set to 'nosniff'. This allows older versions of Internet Explorer and Chrome to perform MIME-sniffing on the response body, potentially causing the response body to be interpreted and displayed as a content type other than the declared content type. Current (early 2014) and legacy versions of Firefox will use the declared content type (if one is set), rather than performing MIME-sniffing.

* URL: http://localhost:8000/graphql/%3Fseed=S09_checkout_create_address
  * Node Name: `http://localhost:8000/graphql/ (seed)({query,variables:{e,a:{firstName,lastName,streetAddress1,city,postalCode,country,countryArea,phone,companyName},v,c}})`
  * Method: `POST`
  * Parameter: `x-content-type-options`
  * Attack: ``
  * Evidence: ``
  * Other Info: `This issue still applies to error type pages (401, 403, 500, etc.) as those pages are often still affected by injection issues, in which case there is still concern for browsers sniffing pages away from their actual content type.
At "High" threshold this scan rule will not alert on client or server error responses.`
* URL: http://localhost:8000/graphql/%3Fseed=S11_account_register
  * Node Name: `http://localhost:8000/graphql/ (seed)({query,variables:{e,f,r,c}})`
  * Method: `POST`
  * Parameter: `x-content-type-options`
  * Attack: ``
  * Evidence: ``
  * Other Info: `This issue still applies to error type pages (401, 403, 500, etc.) as those pages are often still affected by injection issues, in which case there is still concern for browsers sniffing pages away from their actual content type.
At "High" threshold this scan rule will not alert on client or server error responses.`
* URL: http://localhost:8000/graphql/%3Fseed=S10_token_create
  * Node Name: `http://localhost:8000/graphql/ (seed)({query,variables:{e,p}})`
  * Method: `POST`
  * Parameter: `x-content-type-options`
  * Attack: ``
  * Evidence: ``
  * Other Info: `This issue still applies to error type pages (401, 403, 500, etc.) as those pages are often still affected by injection issues, in which case there is still concern for browsers sniffing pages away from their actual content type.
At "High" threshold this scan rule will not alert on client or server error responses.`
* URL: http://localhost:8000/graphql/%3Fseed=S04_variants_search
  * Node Name: `http://localhost:8000/graphql/ (seed)({query,variables:{s,c}})`
  * Method: `POST`
  * Parameter: `x-content-type-options`
  * Attack: ``
  * Evidence: ``
  * Other Info: `This issue still applies to error type pages (401, 403, 500, etc.) as those pages are often still affected by injection issues, in which case there is still concern for browsers sniffing pages away from their actual content type.
At "High" threshold this scan rule will not alert on client or server error responses.`
* URL: http://localhost:8000/graphql/%3Fseed=S08_categories_search
  * Node Name: `http://localhost:8000/graphql/ (seed)({query,variables:{s}})`
  * Method: `POST`
  * Parameter: `x-content-type-options`
  * Attack: ``
  * Evidence: ``
  * Other Info: `This issue still applies to error type pages (401, 403, 500, etc.) as those pages are often still affected by injection issues, in which case there is still concern for browsers sniffing pages away from their actual content type.
At "High" threshold this scan rule will not alert on client or server error responses.`

Instances: Systemic


### Solution

Ensure that the application/web server sets the Content-Type header appropriately, and that it sets the X-Content-Type-Options header to 'nosniff' for all web pages.
If possible, ensure that the end user uses a standards-compliant and modern web browser that does not perform MIME-sniffing at all, or that can be directed by the web application/web server to not perform MIME-sniffing.

### Reference


* [ https://learn.microsoft.com/en-us/previous-versions/windows/internet-explorer/ie-developer/compatibility/gg622941(v=vs.85) ](https://learn.microsoft.com/en-us/previous-versions/windows/internet-explorer/ie-developer/compatibility/gg622941(v=vs.85))
* [ https://owasp.org/www-community/Security_Headers ](https://owasp.org/www-community/Security_Headers)


#### CWE Id: [ 693 ](https://cwe.mitre.org/data/definitions/693.html)


#### WASC Id: 15

#### Source ID: 3


