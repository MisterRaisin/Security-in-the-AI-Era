// Flattens a ZAP traditional-json(-plus) report into a CSV (one row per alert instance).
// Usage: node Phase4/scripts/zap_alerts.mjs <report.json> <out.csv>
import fs from "node:fs";
const [inp, out] = process.argv.slice(2);
const r = JSON.parse(fs.readFileSync(inp, "utf8"));
const q = (s) => `"${String(s ?? "").replace(/"/g, '""').replace(/\r?\n/g, " ").slice(0, 300)}"`;
const rows = ["plugin_id,alert,risk_confidence,uri,method,param,attack,evidence,other_info"];
for (const s of r.site) for (const a of s.alerts) for (const i of a.instances)
  rows.push([a.pluginid, q(a.alert), q(a.riskdesc), q(i.uri), i.method, q(i.param), q(i.attack), q(i.evidence), q(i.otherinfo)].join(","));
fs.writeFileSync(out, rows.join("\n") + "\n");
console.log(`${rows.length - 1} instances -> ${out}`);
