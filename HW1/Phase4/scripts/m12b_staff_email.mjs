// Follow-up to M12: the staff order-confirmation email only sends to a StaffNotificationRecipient
// linked to an active staff *user*. Link it to the admin user, then run one more guest checkout.
import fs from "node:fs";
import { gql, staffToken, logTo, note } from "./gql.mjs";
const FX = JSON.parse(fs.readFileSync("Phase4/config/fixtures.json","utf8"));
logTo("Phase4/manual/M12b_staff_email.log");
const admin = await staffToken("admin@example.com","admin");
const ga=(q,v)=>gql(q,v,admin,"admin JWT");
const me=(await ga(`{me{id email}}`)).json.data.me;
const rec=await ga(`mutation($u:ID!){staffNotificationRecipientCreate(input:{user:$u,active:true}){staffNotificationRecipient{id email} errors{field message}}}`,{u:me.id});
note("recipient linked to staff user: "+JSON.stringify(rec.json.data.staffNotificationRecipientCreate));
const MARK="<b data-p4s=1>P4-STAFF</b>";
const addr={firstName:MARK,lastName:"Probe",streetAddress1:"1 Main St",city:"NEW YORK",postalCode:"10001",country:"US",countryArea:"NY",phone:"+12025550123"};
const cc=await gql(`mutation($a:AddressInput,$v:ID!){checkoutCreate(input:{channel:"default-channel",email:"guest-m12b@example.com",lines:[{variantId:$v,quantity:1}],shippingAddress:$a,billingAddress:$a}){checkout{id} errors{message code}}}`,{a:addr,v:FX.variant});
const coId=cc.json.data.checkoutCreate.checkout.id;
const dm=await gql(`query($id:ID!){checkout(id:$id){shippingMethods{id} totalPrice{gross{amount}}}}`,{id:coId});
await gql(`mutation($id:ID!,$m:ID!){checkoutDeliveryMethodUpdate(id:$id,deliveryMethodId:$m){errors{message}}}`,{id:coId,m:dm.json.data.checkout.shippingMethods[0].id});
await gql(`mutation($id:ID!,$a:PositiveDecimal!){checkoutPaymentCreate(id:$id,input:{gateway:"mirumee.payments.dummy",token:"charged",amount:$a}){errors{message}}}`,{id:coId,a:dm.json.data.checkout.totalPrice.gross.amount});
const comp=await gql(`mutation($id:ID!,$r:String){checkoutComplete(id:$id,redirectUrl:$r){order{number} errors{message code}}}`,{id:coId,r:"http://localhost:9000/order/"});
note("order: "+JSON.stringify(comp.json.data.checkoutComplete.order||comp.json.data.checkoutComplete.errors));
