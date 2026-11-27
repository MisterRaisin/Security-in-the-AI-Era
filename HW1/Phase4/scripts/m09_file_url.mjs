// Phase 4 test M09 (L11), corrected: the file URL must START WITH the storage root to pass
// clean_and_validate; re.sub then strips the root and the remainder is stored. On output,
// File.resolve_url returns any value with a netloc verbatim. Attacker = MANAGE_PRODUCTS App.
import fs from "node:fs";
import { gql, logTo } from "./gql.mjs";
const A = JSON.parse(fs.readFileSync("Phase4/config/.tokens.json","utf8")).attacker.token;
const fx = JSON.parse(fs.readFileSync("Phase4/config/probes.json","utf8"));
const FX = JSON.parse(fs.readFileSync("Phase4/config/fixtures.json","utf8"));
logTo("Phase4/manual/M09_file_url.log");
const g=(q,v)=>gql(q,v,A,"attacker app");
const ROOT="http://localhost:8000/media/";
const rows=[];
for(const [tag,url] of [
  ["off-storage https host", ROOT+"https://example.invalid/"+fx.urlHostMarker+".pdf"],
  ["protocol-relative host", ROOT+"//example.invalid/"+fx.urlHostMarker+".pdf"],
  ["non-netloc scheme (control)", ROOT+("java"+"script")+":void(0)"],
  ["plain in-storage (control)", ROOT+"file_upload/probe.pdf"],
]){
  const u=await g(`mutation($id:ID!,$a:ID!,$v:String){productUpdate(id:$id,input:{attributes:[{id:$a,file:$v}]}){product{attributes{attribute{slug} values{file{url}}}} errors{field message code}}}`,{id:FX.product,a:FX.attrFile,v:url});
  const errs=u.json.data?.productUpdate?.errors||[];
  const vals=(u.json.data?.productUpdate?.product?.attributes||[]).filter(a=>a.attribute.slug==="phase4-file").flatMap(a=>a.values).map(v=>v.file?.url).filter(Boolean);
  rows.push(`| ${tag} | \`${url}\` | ${errs.length?("rejected: "+errs[0].code):("returned: "+vals.join(" , "))} |`);
}
const md=["| Case | file input | Result |","|---|---|---|",...rows].join("\n");
fs.writeFileSync("Phase4/manual/M09_file_url_summary.md",md+"\n");
console.log(md);
