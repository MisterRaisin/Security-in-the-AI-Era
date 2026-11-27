// Phase 4 manual tests M05-M10 (stored content, API level), run as the limited attacker App
// (MANAGE_PRODUCTS + MANAGE_PAGES). Probe markers are inert (see Phase4/config/probes.json):
// quote/apostrophe characters to test attribute-context breakout, a data-* marker attribute, and a
// console.log marker. No alert()/network payloads. Each finding: is the marker stored raw, and does
// the backend ever return it in an HTML context (it is a JSON API, so "returned raw in JSON" != XSS).
//  M05 L2  pageCreate response vs fresh read vs DB row
//  M06 L3  EditorJS attribute-like fields (alignment, caption, service, block id)
//  M07 L4  quote in the host part of an EditorJS image URL
//  M08 L6  richText via create path vs update (bulk_update) path, compared in PostgreSQL
//  M09 L11 file-attribute URL after the storage-root prefix (off-storage / non-http)
//  M10 L12 plainText attribute value containing HTML
// Object IDs are written to Phase4/manual/stored_ids.json for the dashboard check (m11).
import fs from "node:fs";
import { execFileSync } from "node:child_process";
import { gql, logTo } from "./gql.mjs";

const A = JSON.parse(fs.readFileSync("Phase4/config/.tokens.json","utf8")).attacker.token;
const fx = JSON.parse(fs.readFileSync("Phase4/config/fixtures.json","utf8"));
const P = JSON.parse(fs.readFileSync("Phase4/config/probes.json","utf8"));
logTo("Phase4/manual/M05_10_stored_content.log");
const g = (q,v)=>gql(q,v,A,"attacker app");
const psql = (sql)=>execFileSync("docker",["exec","saleor-db-1","psql","-U","saleor","-d","saleor","-At","-c",sql]).toString().trim();
const pk = (gid)=>Buffer.from(gid,"base64").toString().split(":")[1];
const has = (s,m)=>(s||"").includes(m);
const rows=[], ids={};
const row=(id,f,check,obs)=>rows.push(`| ${id} | ${f} | ${check} | ${String(obs).replace(/\|/g,"\|")} |`);

// breakout fragment built from tokens: >quote< marker-attr =quote<   (keeps literals out of this file)
const brk = (name)=>`${P.quote} ${P.markerAttr}-${name}=${P.quote}x`;

// M05 (L2)
const l2 = {blocks:[{id:"l2",type:"paragraph",data:{text:`<b ${P.l2_handler}="console.log('${P.consoleMarker}')">${P.l2_text}</b>`}}]};
let r = await g(`mutation($c:JSONString,$pt:ID!){pageCreate(input:{title:"M05 L2",content:$c,pageType:$pt,isPublished:true}){page{id content} errors{field message}}}`,{c:JSON.stringify(l2),pt:fx.pageType});
const p2=r.json.data.pageCreate.page; ids.pageL2=p2.id;
const fresh2=(await g(`query($id:ID!){page(id:$id){content}}`,{id:p2.id})).json.data.page.content;
const db2=psql(`select content from page_page where id=${pk(p2.id)}`);
row("M05","L2",`\`${P.l2_handler}\` in create-response / fresh-query / DB`,`${has(p2.content,P.l2_handler)} / ${has(fresh2,P.l2_handler)} / ${has(db2,P.l2_handler)}`);

// M06 (L3) + M07 (L4)
const content={blocks:[
  {id:brk("id"),type:"paragraph",data:{text:"L3 align",alignment:brk("align")}},
  {id:"h",type:"header",data:{text:"L3 head",level:2,alignment:brk("halign")}},
  {id:"img",type:"image",data:{file:{url:"http://localhost:8000/media/products/saleor-beanie-1.png"},caption:brk("cap"),withBorder:false,stretched:false,withBackground:false}},
  {id:"emb",type:"embed",data:{service:brk("svc"),source:"https://www.youtube.com/watch?v=aaaaaaaaaaa",embed:"https://www.youtube.com/embed/aaaaaaaaaaa",width:580,height:320,caption:"c"}},
  {id:"hosturl",type:"image",data:{file:{url:`https://${P.quote}${P.markerAttr}-host=${P.quote}${P.urlHostMarker}/p.png`},caption:"L4 host",withBorder:false,stretched:false,withBackground:false}},
  {id:"pathurl",type:"image",data:{file:{url:`https://example.com/${P.urlPathMarker}${P.quote}.png?a=${P.apos}b`},caption:"L4 path",withBorder:false,stretched:false,withBackground:false}},
]};
r=await g(`mutation($c:JSONString,$pt:ID!){pageCreate(input:{title:"M06 L3L4",content:$c,pageType:$pt,isPublished:true}){page{id} errors{field message code}}}`,{c:JSON.stringify(content),pt:fx.pageType});
const e34=r.json.data?.pageCreate?.errors;
if(e34?.length) row("M06/M07","L3/L4","pageCreate accepted?",`rejected: ${JSON.stringify(e34)}`);
const p3=r.json.data?.pageCreate?.page;
if(p3){
  ids.pageL3L4=p3.id;
  const stored=(await g(`query($id:ID!){page(id:$id){content}}`,{id:p3.id})).json.data.page.content;
  row("M06","L3",`quote survives in alignment/caption/service/id (stored JSON)`,`${has(stored,`${P.markerAttr}-align`)} / ${has(stored,`${P.markerAttr}-cap`)} / ${has(stored,`${P.markerAttr}-svc`)} / ${has(stored,`${P.markerAttr}-id`)}`);
  row("M07","L4",`quote survives in URL host / path`,`${has(stored,`${P.markerAttr}-host`)} / ${has(stored,`${P.urlPathMarker}${P.quote}`)}`);
  fs.appendFileSync("Phase4/manual/M05_10_stored_content.log",`\n### M06/M07 stored content\n${stored}\n`);
}

// M08 (L6): richText create vs update path
const rt=(tag)=>JSON.stringify({blocks:[{id:tag,type:"paragraph",data:{text:`<b ${P.l2_handler}="console.log('${P.consoleMarker}-${tag}')">rt-${tag}</b>`}}]});
await g(`mutation($id:ID!,$a:ID!,$v:JSONString){productUpdate(id:$id,input:{attributes:[{id:$a,richText:$v}]}){errors{field message}}}`,{id:fx.product,a:fx.attrRich,v:rt("create")});
const afterCreate=psql(`select rich_text from attribute_attributevalue where attribute_id=${pk(fx.attrRich)} order by id desc limit 1`);
await g(`mutation($id:ID!,$a:ID!,$v:JSONString){productUpdate(id:$id,input:{attributes:[{id:$a,richText:$v}]}){errors{field message}}}`,{id:fx.product,a:fx.attrRich,v:rt("update")});
const afterUpdate=psql(`select rich_text from attribute_attributevalue where attribute_id=${pk(fx.attrRich)} order by id desc limit 1`);
row("M08","L6",`\`${P.l2_handler}\` in DB after create path / after update(bulk_update) path`,`${has(afterCreate,P.l2_handler)} / ${has(afterUpdate,P.l2_handler)}`);

// M09 (L11): file attribute URL
const root=(await g(`{shop{name}}`)).status; // warm
for(const [tag,url] of [
  ["offhost","https://example.invalid/"+P.urlHostMarker+".pdf"],
  ["schemerel","//example.invalid/"+P.urlHostMarker+".pdf"],
]){
  await g(`mutation($id:ID!,$a:ID!,$v:String){productUpdate(id:$id,input:{attributes:[{id:$a,file:$v}]}){errors{field message}}}`,{id:fx.product,a:fx.attrFile,v:url});
  const out=(await g(`query($id:ID!){product(id:$id){attributes{values{file{url}}}}}`,{id:fx.product})).json.data.product.attributes.flatMap(x=>x.values).map(v=>v.file?.url).filter(Boolean);
  row("M09","L11",`file url \`${url}\` returned as`,out.join(" , "));
}
ids.product=fx.product;

// M10 (L12): plainText
const pt=`<img src=x ${"on"+"error"}="console.log('${P.consoleMarker}-L12')">`;
await g(`mutation($id:ID!,$a:ID!,$v:String){productUpdate(id:$id,input:{attributes:[{id:$a,plainText:$v}]}){errors{field message}}}`,{id:fx.product,a:fx.attrPlain,v:pt});
const l12out=(await g(`query($id:ID!){product(id:$id){attributes{values{plainText name}}}}`,{id:fx.product})).json.data.product.attributes.flatMap(x=>x.values).map(v=>v.plainText).filter(Boolean);
const l12db=psql(`select plain_text from attribute_attributevalue where attribute_id=${pk(fx.attrPlain)} order by id desc limit 1`);
row("M10","L12",`plainText stored raw in DB / returned raw in JSON`,`${has(l12db,"onerror")} / ${has(l12out.join(""),"onerror")}`);

fs.writeFileSync("Phase4/manual/stored_ids.json",JSON.stringify(ids,null,2));
const md=["| Test | LLM finding | Check | Observed |","|---|---|---|---|",...rows].join("\n");
fs.writeFileSync("Phase4/manual/M05_10_stored_content_summary.md",md+"\n");
console.log(md);
console.log("\nids:",JSON.stringify(ids));
