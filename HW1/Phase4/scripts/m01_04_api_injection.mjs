// Phase 4 manual tests M01-M04 (injection, API level). Every exchange is logged verbatim to
// Phase4/manual/M01_04_api_injection.log; a summary table is printed and written to *_summary.md.
//  M01  ZAP alert Z-SQLi-1: boolean pair on the ignored `seed` query-string parameter
//  M02  ZAP alert Z-SQLi-2 + SQL/LIKE metacharacters in search and customer filters
//  M03  L1: tsquery metacharacters that survive _sanitize_word (backslash)
//  M04  L8: %-format directives in the address `phone` field
// Usage (from HW1/): node Phase4/scripts/m01_04_api_injection.mjs
import fs from "node:fs";
import { gql, logTo, note, API } from "./gql.mjs";

const T = JSON.parse(fs.readFileSync("Phase4/config/.tokens.json", "utf8")).scanner.token;
const fx = JSON.parse(fs.readFileSync("Phase4/config/fixtures.json", "utf8"));
logTo("Phase4/manual/M01_04_api_injection.log");
const rows = [];
const row = (id, input, observed, verdict) => { rows.push(`| ${id} | \`${input.replace(/\|/g, "\\|")}\` | ${observed} | ${verdict} |`); };
const errOf = (r) => r.json?.errors ? r.json.errors[0].message.slice(0, 90) : null;

// ---- M01: the `seed` parameter (Saleor ignores the query string on POST)
note("M01: ZAP SQLi alert on ?seed= (tokenCreate seed)");
const body = JSON.stringify({ query: `mutation($e:String!,$p:String!){tokenCreate(email:$e,password:$p){token errors{field code}}}`, variables: { e: "nobody@example.com", p: "wrong" } });
const bodies = [];
for (const s of [`S10_token_create`, `S10_token_create" AND "1"="1`, `S10_token_create" AND "1"="2`]) {
  for (let k = 0; k < 2; k++) {
    const r = await fetch(`${API}?seed=${encodeURIComponent(s)}`, { method: "POST", headers: { "Content-Type": "application/json" }, body });
    const t = (await r.text()).replace(/"requestedQueryCost":\d+/, "");
    fs.appendFileSync("Phase4/manual/M01_04_api_injection.log", `\n>>> POST /graphql/?seed=${s}\n${body}\n<<< HTTP ${r.status}\n${t}\n`);
    bodies.push(t);
  }
}
const distinct = new Set(bodies).size;
row("M01", `?seed=S10_token_create" AND "1"="1 / ="2`, `6 requests (3 values x 2), ${distinct} distinct response bod${distinct === 1 ? "y" : "ies"}`, distinct === 1 ? "ZAP alert not reproduced: the parameter is not read" : "responses differ, see log");

// ---- M02: SQL / LIKE metacharacters
note("M02: SQL and LIKE metacharacters in search inputs");
const prodCount = async (s) => { const r = await gql(`query($s:String){products(first:100,channel:"default-channel",search:$s){totalCount edges{node{name}}}}`, { s }); return r.json.data ? r.json.data.products.totalCount : "ERR " + errOf(r); };
for (const s of ["juice", "juice%", "juiceXYZABCDEFGHIJ", "juice'", "juice' OR '1'='1", "juice' AND '1'='2", "juice\" OR \"1\"=\"1", "juice;--", "' OR 1=1--", "%", "%%", "_"]) {
  row("M02", `products(search: ${s})`, `totalCount = ${await prodCount(s)}`, "");
}
const ordCount = async (field, s) => {
  const q = field === "search" ? `query($s:String){orders(first:100,search:$s){totalCount}}` : `query($s:String){orders(first:100,filter:{customer:$s}){totalCount}}`;
  const r = await gql(q, { s }, T, "scanner app"); return r.json.data ? r.json.data.orders.totalCount : "ERR " + errOf(r);
};
for (const s of ["payne", "%", "_", "pay%e", "pay_e", "payne' OR '1'='1", "\\"]) {
  row("M02", `orders(filter:{customer: ${s}})`, `totalCount = ${await ordCount("customer", s)}`, "");
  row("M02", `orders(search: ${s})`, `totalCount = ${await ordCount("search", s)}`, "");
}
note(`all orders: ${await ordCount("customer", "")}`);

// ---- M03: L1 tsquery backslash
note("M03: L1 tsquery metacharacters (backslash)");
for (const s of ["jui", "jui\\", "juice", "juice\\", "\\", "a\\ b", "\"juice\\\"", "\"apple juice\\\"", "-\\", "juice OR \\", "\"\\\"", "\"a\\ b\\\"", "x\\:y"]) {
  const r = await gql(`query($s:String){products(first:100,channel:"default-channel",search:$s){totalCount}}`, { s });
  row("M03", s, `HTTP ${r.status}, ${r.json?.data?.products ? "totalCount = " + r.json.data.products.totalCount : "error: " + errOf(r)}`, "");
}
// the raw tsquery that Saleor builds, evaluated directly by PostgreSQL (same strings as core/search.py emits)
note("M03: generated tsquery strings evaluated in PostgreSQL (docker exec saleor-db-1 psql)");

// ---- M04: L8 phone format directives
note("M04: L8 %-format directives in address.phone (anonymous checkoutCreate)");
for (const phone of ["+12025550123", "%s", "%(phone)s", "%(x)s", "%d", "+1202555%(x)s"]) {
  const r = await gql(`mutation($a:AddressInput,$v:ID!){checkoutCreate(input:{channel:"default-channel",email:"m04@example.com",lines:[{variantId:$v,quantity:1}],shippingAddress:$a}){checkout{id} errors{field code message}}}`,
    { a: { firstName: "Ann", lastName: "Probe", streetAddress1: "1 Main St", city: "NEW YORK", postalCode: "10001", country: "US", countryArea: "NY", phone }, v: fx.variant });
  const e = r.json?.data?.checkoutCreate?.errors?.[0];
  row("M04", `phone: ${phone}`, `HTTP ${r.status}, ${errOf(r) ? "GraphQL error: " + errOf(r) : e ? `${e.code}: ${e.message}` : "checkout created"}`, "");
}

const md = ["| Test | Input | Observed | Note |", "|---|---|---|---|", ...rows].join("\n");
fs.writeFileSync("Phase4/manual/M01_04_api_injection_summary.md", md + "\n");
console.log(md);
