// Creates the two local Apps used in Phase 4 and stores their (non-expiring) tokens.
//  - "phase4-zap-scanner": every permission, used for the authenticated ZAP / sqlmap runs.
//  - "phase4-attacker":    MANAGE_PRODUCTS + MANAGE_PAGES only, the limited attacker of models #2/#4.
// Usage: node Phase4/scripts/setup_apps.mjs   (from HW1/)
import fs from "node:fs";
import { gql, staffToken, logTo, note } from "./gql.mjs";

logTo("Phase4/manual/setup_apps.log");
const admin = await staffToken("admin@example.com", "admin");
const perms = (await gql(`{ shop { permissions { code } } }`, {}, admin, "admin JWT")).json.data.shop.permissions.map(p => p.code);
note(`permissions available: ${perms.join(", ")}`);

async function createApp(name, permissions) {
  const r = await gql(`mutation($i:AppInput!){appCreate(input:$i){authToken app{id name permissions{code}} errors{field message}}}`,
    { i: { name, permissions } }, admin, "admin JWT");
  return { id: r.json.data.appCreate.app.id, token: r.json.data.appCreate.authToken, permissions };
}
const scanner = await createApp("phase4-zap-scanner", perms);
const attacker = await createApp("phase4-attacker", ["MANAGE_PRODUCTS", "MANAGE_PAGES"]);
fs.writeFileSync("Phase4/config/.tokens.json", JSON.stringify({ scanner, attacker }, null, 2));
note(`created apps: scanner=${scanner.id} attacker=${attacker.id} (tokens in Phase4/config/.tokens.json, git-ignored)`);
