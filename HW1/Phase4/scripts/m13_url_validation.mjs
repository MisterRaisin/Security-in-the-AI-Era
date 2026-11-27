// Phase 4 test M13 (L9): probe validate_storefront_url via the anonymous accountRegister.redirectUrl
// (same validator used for checkout redirectUrl -> order_details_url). Shows which URLs are accepted:
// host must be in ALLOWED_CLIENT_HOSTS, but the scheme is NOT checked.
import fs from "node:fs";
import { gql, logTo } from "./gql.mjs";
logTo("Phase4/manual/M13_url_validation.log");
const rows=[]; let n=0;
for(const url of [
  "http://localhost:9000/order/",
  "https://localhost:9000/x",
  "http://evil.example.com/x",
  "//evil.example.com/x",
  "javascript://localhost/%0aconsole.log(1)",
  "data:text/html;base64,PHA+,localhost",
  "not a url",
  "/relative/only",
]){
  const r=await gql(`mutation($e:String!,$r:String){accountRegister(input:{email:$e,password:"Zap-Probe-12345",redirectUrl:$r,channel:"default-channel"}){errors{field code message}}}`,
    {e:`m13_${n++}@example.com`,r:url});
  const errs=r.json.data.accountRegister.errors;
  const urlErr=errs.find(e=>e.field==="redirectUrl");
  rows.push(`| \`${url}\` | ${urlErr?("rejected: "+urlErr.message.slice(0,60)):(errs.length?("other error: "+errs[0].code):"ACCEPTED")} |`);
}
const md=["| redirectUrl | validate_storefront_url verdict |","|---|---|",...rows].join("\n");
fs.writeFileSync("Phase4/manual/M13_url_validation_summary.md",md+"\n");
console.log(md);
