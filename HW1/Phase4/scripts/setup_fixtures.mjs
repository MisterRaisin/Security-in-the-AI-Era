// Creates the local test fixtures used by the seeded ZAP scan and the manual tests (idempotent):
// one attribute per relevant input type (PLAIN_TEXT, RICH_TEXT, FILE), a product type that uses them,
// a published probe product, and a page type. IDs are written to Phase4/config/fixtures.json.
// Usage (from HW1/): node Phase4/scripts/setup_fixtures.mjs
import fs from "node:fs";
import { gql, logTo, note } from "./gql.mjs";

const tokens = JSON.parse(fs.readFileSync("Phase4/config/.tokens.json", "utf8"));
const T = tokens.scanner.token;
logTo("Phase4/manual/setup_fixtures.log");
const q = async (query, variables = {}) => {
  const r = await gql(query, variables, T, "scanner app");
  if (r.json?.errors) throw new Error(JSON.stringify(r.json.errors).slice(0, 400));
  return r.json.data;
};
const firstErr = (o) => Object.values(o)[0]?.errors?.length ? JSON.stringify(Object.values(o)[0].errors) : null;

const fx = {};
fx.channel = (await q(`{channels{id slug}}`)).channels.find(c => c.slug === "default-channel");

async function attribute(slug, inputType) {
  const ex = (await q(`query($s:[String!]){attributes(first:1,filter:{slugs:$s}){edges{node{id}}}}`, { s: [slug] })).attributes.edges;
  if (ex.length) return ex[0].node.id;
  const d = await q(`mutation($i:AttributeCreateInput!){attributeCreate(input:$i){attribute{id} errors{field message}}}`,
    { i: { name: slug, slug, type: "PRODUCT_TYPE", inputType } });
  if (firstErr(d)) throw new Error(firstErr(d));
  return d.attributeCreate.attribute.id;
}
fx.attrPlain = await attribute("phase4-plaintext", "PLAIN_TEXT");
fx.attrRich = await attribute("phase4-richtext", "RICH_TEXT");
fx.attrFile = await attribute("phase4-file", "FILE");

const pt = (await q(`{productTypes(first:1,filter:{search:"phase4-type"}){edges{node{id}}}}`)).productTypes.edges;
fx.productType = pt.length ? pt[0].node.id : (await q(
  `mutation($i:ProductTypeInput!){productTypeCreate(input:$i){productType{id} errors{field message}}}`,
  { i: { name: "phase4-type", slug: "phase4-type", hasVariants: false, kind: "NORMAL",
         productAttributes: [fx.attrPlain, fx.attrRich, fx.attrFile] } })).productTypeCreate.productType.id;

fx.category = (await q(`{categories(first:1){edges{node{id name}}}}`)).categories.edges[0].node.id;
const pr = (await q(`{product(slug:"phase4-probe-product",channel:"default-channel"){id}}`)).product;
if (pr) fx.product = pr.id;
else {
  const d = await q(`mutation($i:ProductCreateInput!){productCreate(input:$i){product{id} errors{field message}}}`,
    { i: { productType: fx.productType, category: fx.category, name: "phase4 probe product", slug: "phase4-probe-product" } });
  fx.product = d.productCreate.product.id;
  await q(`mutation($id:ID!,$c:ID!){productChannelListingUpdate(id:$id,input:{updateChannels:[{channelId:$c,isPublished:true,visibleInListings:true,isAvailableForPurchase:true}]}){errors{message}}}`,
    { id: fx.product, c: fx.channel.id });
}
const pgt = (await q(`{pageTypes(first:1,filter:{search:"phase4-page-type"}){edges{node{id}}}}`)).pageTypes.edges;
fx.pageType = pgt.length ? pgt[0].node.id : (await q(
  `mutation{pageTypeCreate(input:{name:"phase4-page-type",slug:"phase4-page-type"}){pageType{id} errors{message}}}`)).pageTypeCreate.pageType.id;

// a purchasable variant of the sample data, for guest checkouts
const v = (await q(`{productVariants(first:20,channel:"default-channel"){edges{node{id name product{name productType{isShippingRequired}} quantityAvailable(countryCode:US)}}}}`))
  .productVariants.edges.map(e => e.node).find(n => n.product.productType.isShippingRequired && n.quantityAvailable > 0);
fx.variant = v.id; fx.variantName = `${v.product.name} / ${v.name}`;
fs.writeFileSync("Phase4/config/fixtures.json", JSON.stringify(fx, null, 2));
note(`fixtures: ${JSON.stringify(fx)}`);
