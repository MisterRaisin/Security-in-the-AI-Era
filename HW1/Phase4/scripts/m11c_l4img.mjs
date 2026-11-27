import fs from "node:fs";
import { chromium } from "playwright-core";
const ids=JSON.parse(fs.readFileSync("Phase4/manual/stored_ids.json","utf8"));
const B="http://localhost:9000/dashboard";
const b=await chromium.launch({executablePath:"C:/Program Files/Google/Chrome/Application/chrome.exe",headless:true});
const p=await (await b.newContext({viewport:{width:1400,height:1200}})).newPage();
await p.goto(B+"/",{waitUntil:"domcontentloaded",timeout:60000}); await p.waitForTimeout(2500);
await p.fill('input[name="email"]','admin@example.com'); await p.fill('input[name="password"]','admin');
await p.click('button[type="submit"]'); await p.waitForTimeout(4000);
await p.goto(`${B}/pages/${ids.pageL3L4}/`,{waitUntil:"domcontentloaded",timeout:60000}); await p.waitForTimeout(4000);
try{ await p.getByText("Show all",{exact:false}).first().click({timeout:4000}); await p.waitForTimeout(2500);}catch{}
const imgs=await p.evaluate(()=>[...document.querySelectorAll('img')].filter(i=>(i.getAttribute('src')||'').includes('p4host')).map(i=>({outerHTML:i.outerHTML, attrCount:i.attributes.length, attrNames:[...i.attributes].map(a=>a.name)})));
console.log(JSON.stringify(imgs,null,1));
await b.close();
