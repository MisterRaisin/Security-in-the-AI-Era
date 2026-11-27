// Phase 4 test M12 (L7 HTML injection in order emails; L9 href scheme). End to end:
//  1. point user_email (per channel) + admin_email (global) SMTP at the local Mailpit catcher
//  2. add a staff notification recipient (so the admin order-confirmation email is sent)
//  3. guest checkout with an inert <b data-p4> marker in firstName + a redirectUrl, pay via the
//     active dummy gateway, complete the order
//  4. read the raw emails from Mailpit and check whether the marker is unescaped in the HTML body
// Markers are inert (a <b> tag with a data-* attribute; no script/handler). Admin token used only
// to configure plugins + recipient (store-owner setup); the checkout itself is anonymous.
import fs from "node:fs";
import { gql, staffToken, logTo, note } from "./gql.mjs";
const FX = JSON.parse(fs.readFileSync("Phase4/config/fixtures.json","utf8"));
logTo("Phase4/manual/M12_email.log");
const admin = await staffToken("admin@example.com","admin");
const ga=(q,v)=>gql(q,v,admin,"admin JWT (store setup)");
const MARK="<b data-p4=1>P4-INJECT</b>";
const SMTP={host:"phase4-mailpit",port:"1025",use_tls:"false",use_ssl:"false",sender_name:"Saleor Local",sender_address:"store@example.com"};

// 1. configure email plugins
const cfgItems=Object.entries(SMTP).map(([name,value])=>({name,value}));
await ga(`mutation($id:ID!,$ch:ID!,$c:[ConfigurationItemInput!]){pluginUpdate(id:$id,channelId:$ch,input:{active:true,configuration:$c}){errors{field message}}}`,
  {id:"mirumee.notifications.user_email",ch:FX.channel.id,c:cfgItems});
await ga(`mutation($id:ID!,$c:[ConfigurationItemInput!]){pluginUpdate(id:$id,input:{active:true,configuration:$c}){errors{field message}}}`,
  {id:"mirumee.notifications.admin_email",c:cfgItems});
note("email plugins pointed at Mailpit");

// 2. staff notification recipient
const rec=await ga(`mutation($e:String!){staffNotificationRecipientCreate(input:{email:$e,active:true}){staffNotificationRecipient{id} errors{field message}}}`,{e:"ops@example.com"});
note("staff recipient: "+JSON.stringify(rec.json.data.staffNotificationRecipientCreate));

// 3. anonymous guest checkout
const addr={firstName:MARK,lastName:"Probe",streetAddress1:"1 Main St",city:"NEW YORK",postalCode:"10001",country:"US",countryArea:"NY",phone:"+12025550123"};
const cc=await gql(`mutation($a:AddressInput,$v:ID!){checkoutCreate(input:{channel:"default-channel",email:"guest-m12@example.com",lines:[{variantId:$v,quantity:1}],shippingAddress:$a,billingAddress:$a}){checkout{id} errors{field message code}}}`,{a:addr,v:FX.variant});
const coId=cc.json.data.checkoutCreate.checkout?.id;
note("checkout: "+(coId||JSON.stringify(cc.json.data.checkoutCreate.errors)));
if(coId){
  const dm=await gql(`query($id:ID!){checkout(id:$id){shippingMethods{id name} totalPrice{gross{amount currency}}}}`,{id:coId});
  const sm=dm.json.data.checkout.shippingMethods?.[0]?.id;
  await gql(`mutation($id:ID!,$m:ID!){checkoutDeliveryMethodUpdate(id:$id,deliveryMethodId:$m){errors{field message}}}`,{id:coId,m:sm});
  const amt=dm.json.data.checkout.totalPrice.gross;
  await gql(`mutation($id:ID!,$a:PositiveDecimal!){checkoutPaymentCreate(id:$id,input:{gateway:"mirumee.payments.dummy",token:"charged",amount:$a}){errors{field message}}}`,{id:coId,a:amt.amount});
  const comp=await gql(`mutation($id:ID!,$r:String){checkoutComplete(id:$id,redirectUrl:$r){order{id number} errors{field message code}}}`,{id:coId,r:"http://localhost:9000/order/"});
  note("checkoutComplete: "+JSON.stringify(comp.json.data.checkoutComplete.order||comp.json.data.checkoutComplete.errors));
}
