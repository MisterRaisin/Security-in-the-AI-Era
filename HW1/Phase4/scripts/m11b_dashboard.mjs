// M11b: thorough dashboard render check. Expands the collapsed Attributes section (product) and the
// EditorJS "Show all" (page), so the stored plainText/file/richText/EditorJS values actually mount,
// then checks for (a) console P4 marker = a handler fired (live HTML), (b) attribute-breakout DOM
// nodes, (c) how plainText is held (input value vs element). Screenshots saved as evidence.
import fs from "node:fs";
import { chromium } from "playwright-core";
const CHROME="C:/Program Files/Google/Chrome/Application/chrome.exe";
const BASE="http://localhost:9000/dashboard";
const ids=JSON.parse(fs.readFileSync("Phase4/manual/stored_ids.json","utf8"));
const shotDir="Phase4/evidence/screenshots"; fs.mkdirSync(shotDir,{recursive:true});
const log=[]; const hits=[]; const rows=[];
const b=await chromium.launch({executablePath:CHROME,headless:true});
const page=await (await b.newContext({viewport:{width:1400,height:1200}})).newPage();
page.on("console",m=>{const t=m.text(); if(t.includes("P4"))hits.push(t);});
page.on("pageerror",e=>log.push("PAGEERROR "+String(e).slice(0,120)));

await page.goto(BASE+"/",{waitUntil:"domcontentloaded",timeout:60000});
await page.waitForTimeout(2500);
await page.fill('input[name="email"]','admin@example.com'); await page.fill('input[name="password"]','admin');
await page.click('button[type="submit"]'); await page.waitForTimeout(4000);
log.push("login url: "+page.url());

// ---- PRODUCT: expand Attributes ----
await page.goto(`${BASE}/products/${ids.product}/`,{waitUntil:"domcontentloaded",timeout:60000});
await page.waitForTimeout(4000);
for(const t of ["Dismiss","Attributes"]){ try{ await page.getByText(t,{exact:false}).first().click({timeout:4000}); await page.waitForTimeout(1500);}catch(e){log.push("click "+t+": "+e.message.slice(0,60));} }
await page.waitForTimeout(2500);
const before=hits.length;
try{ await (await page.$("body")).hover(); }catch{}
await page.waitForTimeout(1500);
const prodDom=await page.evaluate(()=>{
  const inputs=[...document.querySelectorAll('input,textarea')].map(i=>i.value).filter(v=>v&&(v.includes('onerror')||v.includes('img')||v.includes('P4')));
  const imgs=[...document.querySelectorAll('img')].map(i=>i.getAttribute('src')).filter(s=>s&&(s==='x'||s.includes('example.invalid')));
  const links=[...document.querySelectorAll('a')].map(a=>a.getAttribute('href')).filter(h=>h&&h.includes('example.invalid'));
  const text=document.body.innerText;
  return {plainTextInInput:inputs.slice(0,3), suspiciousImgSrc:imgs, offStorageLinks:links, hasOnerrorText:text.includes('onerror')};
});
await page.screenshot({path:shotDir+"/m11b_product_attributes.png",fullPage:true});
log.push("\n== PRODUCT L11/L12 ==\nconsole P4: "+JSON.stringify(hits.slice(before))+"\nDOM: "+JSON.stringify(prodDom));
rows.push(`| L12 plainText | ${hits.slice(before).some(h=>h.includes("L12"))?"**executed**":"not executed"} | held as input value: ${prodDom.plainTextInInput.length>0} ; as live \`onerror\` text in DOM: ${prodDom.hasOnerrorText} |`);
rows.push(`| L11 file url | n/a (link) | off-storage href rendered: ${prodDom.offStorageLinks.length>0} (${prodDom.offStorageLinks.join(",")||"none"}) |`);

// ---- PAGE: Show all + inspect image/embed ----
await page.goto(`${BASE}/pages/${ids.pageL3L4}/`,{waitUntil:"domcontentloaded",timeout:60000});
await page.waitForTimeout(4000);
try{ await page.getByText("Show all",{exact:false}).first().click({timeout:4000}); await page.waitForTimeout(2000);}catch(e){log.push("show all: "+e.message.slice(0,60));}
const before2=hits.length;
try{ await (await page.$("body")).hover(); }catch{}
await page.waitForTimeout(1500);
const pageDom=await page.evaluate(()=>{
  const el=[...document.querySelectorAll('[data-p4-align],[data-p4-cap],[data-p4-svc],[data-p4-id],[data-p4-host]')].map(e=>e.outerHTML.slice(0,100));
  const imgs=[...document.querySelectorAll('img')].map(i=>i.getAttribute('src')).filter(s=>s&&s.includes('p4host'));
  return {breakoutAttrs:el, hostInImgSrc:imgs};
});
await page.screenshot({path:shotDir+"/m11b_page_showall.png",fullPage:true});
log.push("\n== PAGE L3/L4 ==\nconsole P4: "+JSON.stringify(hits.slice(before2))+"\nDOM: "+JSON.stringify(pageDom));
rows.push(`| L3 attr fields | ${hits.slice(before2).length?"**executed**":"not executed"} | attribute-breakout DOM nodes: ${pageDom.breakoutAttrs.length} |`);
rows.push(`| L4 url host | not executed | host marker in an \`img src\`: ${pageDom.hostInImgSrc.length>0} |`);

await b.close();
fs.writeFileSync("Phase4/manual/M11_dashboard.log",log.join("\n")+"\n",{flag:"a"});
const md=["| Finding | Script execution in dashboard | Rendering detail |","|---|---|---|",...rows].join("\n");
fs.writeFileSync("Phase4/manual/M11_dashboard_summary.md",md+"\n");
console.log(md); console.log("\nall console P4 hits:",JSON.stringify(hits));
