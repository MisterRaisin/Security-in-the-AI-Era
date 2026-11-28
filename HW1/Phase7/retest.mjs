// Retest of the two fixes (run with Phase7/remediation.patch applied and api/worker restarted).
// F1: the M03 search inputs. F2: a guest checkout with the M12 marker, then both order emails from Mailpit.
// Usage (from HW1/): node Phase7/retest.mjs
import fs from "node:fs";
import { gql } from "../Phase4/scripts/gql.mjs";
const FX = JSON.parse(fs.readFileSync("Phase4/config/fixtures.json", "utf8"));
const out = [];
const log = (l) => { out.push(l); console.log(l); };

log("## F1: search inputs after the fix\n\n| `search` value | Result |\n|---|---|");
for (const s of ["jui", "jui\\", "juice", "\"juice\\\"", "\"apple juice\\\"", "\"apple juice\"", "coffee OR tea", "-juice"]) {
  const r = await gql(`query($s:String){products(first:100,channel:"default-channel",search:$s){totalCount}}`, { s });
  const e = r.json.errors?.[0]?.message;
  log(`| \`${s}\` | ${e ? "Error: " + e : r.json.data.products.totalCount + " products"} |`);
}

log("\n## F2: order emails after the fix\n");
const MARK = "<b data-p4=1>P4-INJECT</b>";
const EMAIL = "guest-retest@example.com";
const addr = { firstName: MARK, lastName: "Probe", streetAddress1: "1 Main St", city: "NEW YORK", postalCode: "10001", country: "US", countryArea: "NY", phone: "+12025550123" };
const cc = await gql(`mutation($a:AddressInput,$v:ID!,$e:String){checkoutCreate(input:{channel:"default-channel",email:$e,lines:[{variantId:$v,quantity:1}],shippingAddress:$a,billingAddress:$a}){checkout{id} errors{message}}}`, { a: addr, v: FX.variant, e: EMAIL });
const id = cc.json.data.checkoutCreate.checkout.id;
const dm = await gql(`query($id:ID!){checkout(id:$id){shippingMethods{id} totalPrice{gross{amount}}}}`, { id });
await gql(`mutation($id:ID!,$m:ID!){checkoutDeliveryMethodUpdate(id:$id,deliveryMethodId:$m){errors{message}}}`, { id, m: dm.json.data.checkout.shippingMethods[0].id });
await gql(`mutation($id:ID!,$a:PositiveDecimal!){checkoutPaymentCreate(id:$id,input:{gateway:"mirumee.payments.dummy",token:"charged",amount:$a}){errors{message}}}`, { id, a: dm.json.data.checkout.totalPrice.gross.amount });
const comp = await gql(`mutation($id:ID!){checkoutComplete(id:$id,redirectUrl:"http://localhost:9000/order/"){order{number} errors{message}}}`, { id });
const n = comp.json.data.checkoutComplete.order.number;
const subj = new RegExp(`^Order #?${n} details$`);
let found = [];
for (let i = 0; i < 30 && found.length < 2; i++) {
  await new Promise((r) => setTimeout(r, 2000));
  found = (await (await fetch("http://localhost:8025/api/v1/messages?limit=50")).json()).messages.filter((m) => subj.test(m.Subject));
}
log(`| Recipient | Address block in the email HTML |\n|---|---|`);
for (const m of found) {
  const html = (await (await fetch(`http://localhost:8025/api/v1/message/${m.ID}`)).json()).HTML;
  const who = m.To[0].Address === EMAIL ? "customer" : "staff";
  fs.writeFileSync(`Phase7/retest_email_order${n}_${who}_body.html`, html);
  const line = html.split("\n").find((l) => l.includes("P4-INJECT")).trim();
  log(`| ${who} (order #${n}) | \`${line}\` |`);
}
fs.writeFileSync("Phase7/retest_results.md", out.join("\n") + "\n");
