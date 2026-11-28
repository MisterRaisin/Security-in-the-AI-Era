## F1: search inputs after the fix

| `search` value | Result |
|---|---|
| `jui` | 4 products |
| `jui\` | 4 products |
| `juice` | 4 products |
| `"juice\"` | 4 products |
| `"apple juice\"` | 1 product |
| `"apple juice"` | 1 product |
| `coffee OR tea` | 3 products |
| `-juice` | 25 products |

## F2: order emails after the fix

| Recipient | Address block in the email HTML |
|---|---|
| customer (order #26) | `&lt;b data-p4=1&gt;P4-INJECT&lt;/b&gt; Probe<br>1 Main St<br>NEW YORK, NY 10001<br>UNITED STATES<br>+12025550123` |
| staff (order #26) | `&lt;b data-p4=1&gt;P4-INJECT&lt;/b&gt; Probe<br>1 Main St<br>NEW YORK, NY 10001<br>UNITED STATES<br>+12025550123` |
