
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
