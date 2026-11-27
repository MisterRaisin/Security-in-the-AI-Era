// Summarises a ZAP HAR export of GraphQL traffic: for every generated operation, which root field it
// called and how Saleor answered (data / permission denied / validation error / other error).
// This is the "did the scanner actually reach the functionality" evidence for Phase 4.
// Usage: node Phase4/scripts/har_coverage.mjs <file.har> <out-prefix>
//   writes <out-prefix>_coverage.csv (one row per request) and <out-prefix>_coverage.md (summary)
import fs from "node:fs";

const [harFile, outPrefix] = process.argv.slice(2);
const har = JSON.parse(fs.readFileSync(harFile, "utf8"));
const rows = [];
for (const e of har.log.entries) {
  if (!/\/graphql\/?$/.test(e.request.url.split("?")[0])) continue;
  let q = "";
  try { q = JSON.parse(e.request.postData?.text || "{}").query || ""; } catch { q = e.request.postData?.text || ""; }
  const m = q.match(/^\s*(query|mutation|subscription)?\s*[^{]*\{\s*([A-Za-z_][A-Za-z0-9_]*)/);
  const opType = m ? (m[1] || "query") : "?";
  const field = m ? m[2] : "?";
  let body = {};
  let raw = e.response.content.text || "{}";
  if (e.response.content.encoding === "base64" || !/^\s*[{[]/.test(raw)) raw = Buffer.from(raw, "base64").toString("utf8");
  try { body = JSON.parse(raw); } catch { /* not json */ }
  const errs = body.errors || [];
  const codes = errs.map(x => x.extensions?.exception?.code || "").filter(Boolean);
  const msg = errs[0]?.message || "";
  let outcome;
  if (!errs.length) outcome = "executed";
  else if (codes.includes("PermissionDenied")) outcome = "permission_denied";
  else if (/cost|complexity/i.test(msg)) outcome = "query_cost_rejected";
  else if (codes.includes("GraphQLError") || /Cannot query|Unknown argument|Expected type|got invalid value|Argument .* required|Syntax Error|must have a selection|Variable/i.test(msg)) outcome = "validation_error";
  else if (body.data && Object.values(body.data).some(v => v !== null)) outcome = "executed_with_errors";
  else outcome = "resolver_error";
  rows.push({ opType, field, status: e.response.status, outcome, msg: msg.slice(0, 140).replace(/[\r\n,]/g, " ") });
}

const csv = ["op_type,root_field,http_status,outcome,first_error"]
  .concat(rows.map(r => [r.opType, r.field, r.status, r.outcome, `"${r.msg.replace(/"/g, "'")}"`].join(",")));
fs.writeFileSync(`${outPrefix}_coverage.csv`, csv.join("\n") + "\n");

const by = (k) => rows.reduce((a, r) => (a[r[k]] = (a[r[k]] || 0) + 1, a), {});
const fields = new Map();
for (const r of rows) { const k = `${r.opType} ${r.field}`; if (!fields.has(k)) fields.set(k, new Set()); fields.get(k).add(r.outcome); }
const reached = [...fields].filter(([, s]) => s.has("executed") || s.has("executed_with_errors") || s.has("resolver_error"));
const interesting = ["products", "productVariants", "orders", "draftOrders", "pages", "pageCreate", "pageUpdate",
  "productCreate", "productUpdate", "checkoutCreate", "checkoutShippingAddressUpdate", "checkoutBillingAddressUpdate",
  "checkoutComplete", "attributes", "customers", "accountRegister", "tokenCreate", "categories", "collections"];
const md = [
  `# ZAP GraphQL coverage: ${harFile.split(/[\\/]/).pop()}`, "",
  `Requests to /graphql/: **${rows.length}**; distinct root fields: **${fields.size}**; root fields whose resolver ran at least once: **${reached.length}**.`, "",
  "| Outcome | Requests |", "|---|---|",
  ...Object.entries(by("outcome")).sort((a, b) => b[1] - a[1]).map(([k, v]) => `| ${k} | ${v} |`), "",
  "| Operation type | Requests |", "|---|---|",
  ...Object.entries(by("opType")).map(([k, v]) => `| ${k} | ${v} |`), "",
  "## Root fields relevant to the Phase 1 flows", "", "| Root field | Outcomes seen |", "|---|---|",
  ...interesting.map(f => {
    const k = [...fields.keys()].find(x => x.endsWith(" " + f));
    return `| ${f} | ${k ? [...fields.get(k)].join(", ") : "not generated"} |`;
  }),
];
fs.writeFileSync(`${outPrefix}_coverage.md`, md.join("\n") + "\n");
console.log(md.join("\n"));
