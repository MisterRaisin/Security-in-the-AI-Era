| redirectUrl | validate_storefront_url verdict |
|---|---|
| `http://localhost:9000/order/` | ACCEPTED |
| `https://localhost:9000/x` | ACCEPTED |
| `http://evil.example.com/x` | rejected: evil.example.com is not allowed. Please check `ALLOWED_CLIEN |
| `//evil.example.com/x` | rejected: evil.example.com is not allowed. Please check `ALLOWED_CLIEN |
| `javascript://localhost/%0aconsole.log(1)` | ACCEPTED |
| `data:text/html;base64,PHA+,localhost` | rejected: Invalid URL. Please check if URL is in RFC 1808 format. |
| `not a url` | rejected: Invalid URL. Please check if URL is in RFC 1808 format. |
| `/relative/only` | rejected: Invalid URL. Please check if URL is in RFC 1808 format. |
