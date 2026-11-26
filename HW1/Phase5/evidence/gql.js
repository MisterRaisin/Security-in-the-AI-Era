// Usage: node gql.js <request.json> [token]   (request.json = {"query": "...", "variables": {...}})
// Prints the exact request and the raw HTTP response (status + body) for the evidence log.
const fs = require("fs");
const [reqFile, token] = process.argv.slice(2);
const body = fs.readFileSync(reqFile, "utf8");
const headers = { "Content-Type": "application/json" };
if (token) headers.Authorization = `Bearer ${token}`;
(async () => {
  const r = await fetch("http://localhost:8000/graphql/", { method: "POST", headers, body });
  const text = await r.text();
  console.log(`>>> POST /graphql/ ${token ? "(staff token)" : "(anonymous)"}\n${body.trim()}\n<<< HTTP ${r.status}\n${text}\n`);
})();
