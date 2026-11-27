// Test M13b (L9 / F6) at the real sink: a guest checkout completed with a non-http
// redirectUrl whose host is allowed, then the raw HTML of the resulting order emails is read
// from Mailpit (http://localhost:8025) and the order-details link is extracted.
// The marker is inert: console.log only, and mail clients do not run javascript: links.
// Usage (from HW1/): node Phase4/scripts/m13b_redirect_email.mjs
import fs from "node:fs";
import { gql, logTo, note } from "./gql.mjs";
const FX = JSON.parse(fs.readFileSync("Phase4/config/fixtures.json", "utf8"));
const LOG = "Phase4/manual/M13b_redirect_email.log";
logTo(LOG);
const REDIRECT = "javascript://localhost/%0aconsole.log('P4-L9')";
const EMAIL = "guest-m13b@example.com";

const addr = { firstName: "M13b", lastName: "Probe", streetAddress1: "1 Main St", city: "NEW YORK", postalCode: "10001", country: "US", countryArea: "NY", phone: "+12025550123" };
const cc = await gql(`mutation($a:AddressInput,$v:ID!,$e:String){checkoutCreate(input:{channel:"default-channel",email:$e,lines:[{variantId:$v,quantity:1}],shippingAddress:$a,billingAddress:$a}){checkout{id} errors{message code}}}`, { a: addr, v: FX.variant, e: EMAIL });
const coId = cc.json.data.checkoutCreate.checkout.id;
const dm = await gql(`query($id:ID!){checkout(id:$id){shippingMethods{id} totalPrice{gross{amount}}}}`, { id: coId });
await gql(`mutation($id:ID!,$m:ID!){checkoutDeliveryMethodUpdate(id:$id,deliveryMethodId:$m){errors{message}}}`, { id: coId, m: dm.json.data.checkout.shippingMethods[0].id });
await gql(`mutation($id:ID!,$a:PositiveDecimal!){checkoutPaymentCreate(id:$id,input:{gateway:"mirumee.payments.dummy",token:"charged",amount:$a}){errors{message}}}`, { id: coId, a: dm.json.data.checkout.totalPrice.gross.amount });
const comp = await gql(`mutation($id:ID!,$r:String){checkoutComplete(id:$id,redirectUrl:$r){order{number} errors{field message code}}}`, { id: coId, r: REDIRECT });
const res = comp.json.data.checkoutComplete;
note("checkoutComplete: " + JSON.stringify(res.order || res.errors));
if (!res.order) process.exit(1);

// wait for the Celery worker to send the emails
const subj = new RegExp(`^Order #?${res.order.number} details$`);
let found = [];
for (let i = 0; i < 30 && found.length < 2; i++) {
  await new Promise((r) => setTimeout(r, 2000));
  const list = await (await fetch("http://localhost:8025/api/v1/messages?limit=50")).json();
  found = list.messages.filter((m) => subj.test(m.Subject));
}
const lines = [];
for (const m of found) {
  const msg = await (await fetch(`http://localhost:8025/api/v1/message/${m.ID}`)).json();
  const to = m.To.map((t) => t.Address).join(",");
  const out = `Phase4/manual/email_order${res.order.number}_${to === EMAIL ? "customer" : "staff"}_body.html`;
  fs.writeFileSync(out, msg.HTML);
  const hrefs = [...msg.HTML.matchAll(/href="([^"]*)"/g)].map((x) => x[1]).filter((h) => h.startsWith("javascript"));
  lines.push(`| ${to} | ${m.Subject} | ${hrefs.length ? "`" + hrefs[0] + "`" : "no javascript: link"} |`);
  note(`${to}: ${out}; javascript hrefs: ${JSON.stringify(hrefs)}`);
}
fs.writeFileSync("Phase4/manual/M13b_redirect_email_summary.md",
  `| Recipient | Subject | Order-details link in the email HTML |\n|---|---|---|\n${lines.join("\n")}\n`);
