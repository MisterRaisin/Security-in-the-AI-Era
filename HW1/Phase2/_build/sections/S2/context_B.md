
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
