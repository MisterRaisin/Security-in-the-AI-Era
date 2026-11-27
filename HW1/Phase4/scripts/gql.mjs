// Minimal GraphQL client used by the Phase 4 manual tests.
// Every call is appended verbatim (request + raw response) to the log file given to `logTo`,
// so the evidence files contain the exact HTTP exchange, not a summary.
import fs from "node:fs";

export const API = process.env.SALEOR_API || "http://localhost:8000/graphql/";
let logFile = null;
export function logTo(path) { logFile = path; fs.writeFileSync(path, ""); }
export function note(text) { if (logFile) fs.appendFileSync(logFile, `\n### ${text}\n`); console.log(`### ${text}`); }

export async function gql(query, variables = {}, token = null, label = "") {
  const body = JSON.stringify({ query, variables });
  const headers = { "Content-Type": "application/json" };
  if (token) headers.Authorization = `Bearer ${token}`;
  const t0 = Date.now();
  const r = await fetch(API, { method: "POST", headers, body });
  const text = await r.text();
  const entry =
    `\n>>> POST /graphql/ ${token ? "(Authorization: Bearer <" + (label || "token") + ">)" : "(anonymous)"}\n` +
    `${JSON.stringify({ query: query.replace(/\s+/g, " ").trim(), variables }, null, 2)}\n` +
    `<<< HTTP ${r.status} (${Date.now() - t0} ms)\n${text.length > 6000 ? text.slice(0, 6000) + "\n…[truncated]" : text}\n`;
  if (logFile) fs.appendFileSync(logFile, entry);
  let json = null;
  try { json = JSON.parse(text); } catch { /* non-JSON body */ }
  return { status: r.status, json, text };
}

export async function staffToken(email, password) {
  const r = await gql(`mutation($e:String!,$p:String!){tokenCreate(email:$e,password:$p){token errors{message}}}`,
    { e: email, p: password });
  return r.json.data.tokenCreate.token;
}
