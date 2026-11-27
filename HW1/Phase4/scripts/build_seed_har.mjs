// Builds the seed set for the guided ZAP active scan: one valid GraphQL request per Phase 1 input.
// Every user-controlled value is a GraphQL *variable*, so ZAP's JSON variant injects into exactly
// those values. Each seed gets a distinct `?seed=` query string so it is its own Sites-tree node
// (Saleor ignores the query string on POST). Each seed is sent once to prove that it executes
// (HTTP 200, no `errors`) before it goes into the HAR.
// Usage (from HW1/): node Phase4/scripts/build_seed_har.mjs <out.har> [--redact]
import fs from "node:fs";
import { API } from "./gql.mjs";

const [out, redactFlag] = process.argv.slice(2);
const tok = JSON.parse(fs.readFileSync("Phase4/config/.tokens.json", "utf8")).scanner.token;
const fx = JSON.parse(fs.readFileSync("Phase4/config/fixtures.json", "utf8"));
const CH = "default-channel";
const addr = { firstName: "Ann", lastName: "Probe", streetAddress1: "1 Main St", city: "NEW YORK", postalCode: "10001",
  country: "US", countryArea: "NY", phone: "+12025550123", companyName: "ACME" };

// [id, staff?, query, variables, Phase 1 input / component]
const seeds = [
  ["S01_products_search", 0, `query($s:String,$c:String){products(first:5,channel:$c,search:$s){totalCount edges{node{id name}}}}`, { s: "juice", c: CH }, "C1 products(search)"],
  ["S02_products_filter_search", 0, `query($s:String,$c:String){products(first:5,channel:$c,filter:{search:$s}){totalCount edges{node{name}}}}`, { s: "juice", c: CH }, "C1 products(filter.search)"],
  ["S03_products_where_name", 0, `query($s:String,$c:String){products(first:5,channel:$c,where:{name:{eq:$s}}){totalCount}}`, { s: "Apple Juice", c: CH }, "C1 products(where.name)"],
  ["S04_variants_search", 0, `query($s:String,$c:String){productVariants(first:5,channel:$c,filter:{search:$s}){totalCount edges{node{name}}}}`, { s: "juice", c: CH }, "C1 productVariants(filter.search)"],
  ["S05_product_by_slug", 0, `query($s:String,$c:String){product(slug:$s,channel:$c){id name description}}`, { s: "apple-juice", c: CH }, "C1 product(slug)"],
  ["S06_pages_search", 0, `query($s:String){pages(first:5,filter:{search:$s}){totalCount edges{node{title content}}}}`, { s: "about", }, "C2 pages(filter.search)"],
  ["S07_collections_search", 0, `query($s:String,$c:String){collections(first:5,channel:$c,filter:{search:$s}){totalCount}}`, { s: "summer", c: CH }, "C1 collections(filter.search)"],
  ["S08_categories_search", 0, `query($s:String){categories(first:5,filter:{search:$s}){totalCount}}`, { s: "juice" }, "C1 categories(filter.search)"],
  ["S09_checkout_create_address", 0, `mutation($e:String,$a:AddressInput,$v:ID!,$c:String){checkoutCreate(input:{channel:$c,email:$e,lines:[{variantId:$v,quantity:1}],shippingAddress:$a,billingAddress:$a}){checkout{id shippingAddress{firstName streetAddress1}} errors{field message code}}}`, { e: "guest@example.com", a: addr, v: fx.variant, c: CH }, "C3 checkoutCreate(email, address fields)"],
  ["S10_token_create", 0, `mutation($e:String!,$p:String!){tokenCreate(email:$e,password:$p){token errors{field code}}}`, { e: "nobody@example.com", p: "wrong" }, "auth input (login fields)"],
  ["S11_account_register", 0, `mutation($e:String!,$f:String,$r:String,$c:String){accountRegister(input:{email:$e,password:"Zap-Probe-12345",firstName:$f,redirectUrl:$r,channel:$c}){errors{field code}}}`, { e: "zap.seed@example.com", f: "Zap", r: "http://localhost:9000/", c: CH }, "accountRegister(firstName, redirectUrl)"],
  ["S12_orders_search", 1, `query($s:String){orders(first:5,search:$s){totalCount edges{node{number userEmail}}}}`, { s: "payne" }, "C3 orders(search)"],
  ["S13_orders_filter_customer", 1, `query($s:String){orders(first:5,filter:{customer:$s}){totalCount}}`, { s: "payne" }, "C3 orders(filter.customer)"],
  ["S14_draft_orders_search", 1, `query($s:String){draftOrders(first:5,search:$s){totalCount}}`, { s: "payne" }, "C3 draftOrders(search)"],
  ["S15_customers_search", 1, `query($s:String){customers(first:5,search:$s){totalCount}}`, { s: "payne" }, "customers(search)"],
  ["S16_staff_search", 1, `query($s:String){staffUsers(first:5,filter:{search:$s}){totalCount}}`, { s: "admin" }, "staffUsers(filter.search)"],
  ["S17_attributes_search", 1, `query($s:String){attributes(first:5,search:$s){totalCount}}`, { s: "phase4" }, "C4 attributes(search)"],
  ["S18_page_create_content", 1, `mutation($t:String,$c:JSONString,$pt:ID!){pageCreate(input:{title:$t,content:$c,pageType:$pt,isPublished:true}){page{id title content} errors{field message}}}`, { t: "zap seed page", c: JSON.stringify({ blocks: [{ type: "paragraph", data: { text: "hello" } }] }), pt: fx.pageType }, "C2 pageCreate(title, content)"],
  ["S19_product_update_desc", 1, `mutation($id:ID!,$n:String,$d:JSONString){productUpdate(id:$id,input:{name:$n,description:$d}){product{name description} errors{field message}}}`, { id: fx.product, n: "phase4 probe product", d: JSON.stringify({ blocks: [{ type: "paragraph", data: { text: "desc" } }] }) }, "C2 productUpdate(name, description)"],
  ["S20_product_update_plaintext", 1, `mutation($id:ID!,$a:ID!,$v:String){productUpdate(id:$id,input:{attributes:[{id:$a,plainText:$v}]}){product{attributes{values{name plainText}}} errors{field message}}}`, { id: fx.product, a: fx.attrPlain, v: "plain value" }, "C4 attributes[].plainText"],
  ["S21_product_update_richtext", 1, `mutation($id:ID!,$a:ID!,$v:JSONString){productUpdate(id:$id,input:{attributes:[{id:$a,richText:$v}]}){product{attributes{values{name richText}}} errors{field message}}}`, { id: fx.product, a: fx.attrRich, v: JSON.stringify({ blocks: [{ type: "paragraph", data: { text: "rich" } }] }) }, "C4 attributes[].richText"],
  ["S22_product_update_file", 1, `mutation($id:ID!,$a:ID!,$v:String){productUpdate(id:$id,input:{attributes:[{id:$a,file:$v}]}){product{attributes{values{name file{url}}}} errors{field message}}}`, { id: fx.product, a: fx.attrFile, v: "http://localhost:8000/media/file_upload/probe.pdf" }, "C4 attributes[].file"],
];

const entries = [], report = [];
for (const [id, staff, query, variables, input] of seeds) {
  const url = `${API}?seed=${id}`;
  const body = JSON.stringify({ query, variables });
  const headers = [{ name: "Host", value: "localhost:8000" }, { name: "Content-Type", value: "application/json" }, { name: "Accept", value: "application/json" }];
  if (staff) headers.push({ name: "Authorization", value: "Bearer __TOKEN__" });
  const t0 = Date.now();
  const r = await fetch(url, { method: "POST", body, headers: Object.fromEntries(headers.filter(h => h.name !== "Host").map(h => [h.name, h.value.replace("__TOKEN__", tok)])) });
  const text = await r.text();
  let ok = r.status === 200;
  try { const j = JSON.parse(text); ok = ok && !j.errors && !Object.values(j.data || {}).some(v => v?.errors?.length); } catch { ok = false; }
  report.push(`| ${id} | ${staff ? "staff (scanner App)" : "anonymous"} | ${input} | ${r.status} | ${ok ? "executes" : "ERROR: " + text.slice(0, 120).replace(/\|/g, "/")} |`);
  entries.push({
    startedDateTime: new Date(t0).toISOString(), time: Date.now() - t0,
    request: { method: "POST", url, httpVersion: "HTTP/1.1", cookies: [], queryString: [{ name: "seed", value: id }],
      headers: redactFlag ? headers.map(h => h.name === "Authorization" ? { ...h, value: "Bearer <scanner App token>" } : h) : headers,
      postData: { mimeType: "application/json", text: body }, headersSize: -1, bodySize: body.length },
    response: { status: r.status, statusText: r.statusText, httpVersion: "HTTP/1.1", cookies: [],
      headers: [{ name: "Content-Type", value: r.headers.get("content-type") || "application/json" }],
      content: { size: text.length, mimeType: "application/json", text }, redirectURL: "", headersSize: -1, bodySize: text.length },
    cache: {}, timings: { send: 0, wait: Date.now() - t0, receive: 0 },
  });
}
fs.writeFileSync(out, JSON.stringify({ log: { version: "1.2", creator: { name: "build_seed_har.mjs", version: "1" }, entries } }, null, 1));
console.log(["| Seed | Caller | Phase 1 input | HTTP | Baseline |", "|---|---|---|---|---|", ...report].join("\n"));
