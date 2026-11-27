// Phase 7 regression + security retest for F1/L1 (tsquery injection) after the _sanitize_word fix.
// The two inputs that raised a PostgreSQL ProgrammingError in Phase 4 M03 must now return cleanly,
// and ordinary searches must still work (regression).
import { gql, logTo } from "../../Phase4/scripts/gql.mjs";
logTo("Phase7/retest_L1.log");
const inputs = [
  ['"apple juice\\"', "M03 error case 1 (syntax error in tsquery)"],
  ['"juice\\"', "M03 error case 2 (no escaped character)"],
  ["juice\\", "trailing backslash"],
  ["\\", "lone backslash"],
  ["jui", "regression: prefix match"],
  ["juice", "regression: exact word"],
  ['"apple juice"', "regression: quoted phrase"],
  ["coffee OR tea", "regression: OR"],
];
const rows = [];
for (const [s, label] of inputs) {
  const r = await gql(`query($s:String){products(first:50,channel:"default-channel",search:$s){totalCount}}`, { s });
  const res = r.json?.data?.products ? "totalCount=" + r.json.data.products.totalCount
    : "ERROR: " + (r.json?.errors?.[0]?.message || "").slice(0, 70);
  rows.push(`| \`${s}\` | ${label} | HTTP ${r.status} | ${res} |`);
}
console.log(["| input | case | http | result |", "|---|---|---|---|", ...rows].join("\n"));
