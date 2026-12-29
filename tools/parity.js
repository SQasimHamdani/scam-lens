// Usage: node tools/parity.js cases.json global,pk   -> prints one answer per case as JSON.
// Used by tests/test_web_parity.py to prove the browser engine matches the Python engine.
const fs = require("fs");
const path = require("path");
require(path.join(__dirname, "..", "site", "packs.js"));
const ScamLens = require(path.join(__dirname, "..", "site", "scamlens.js"));

const cases = JSON.parse(fs.readFileSync(process.argv[2], "utf8"));
const packs = (process.argv[3] || "global").split(",");
const answers = cases.map((text) => {
  const report = ScamLens.analyze(text, packs);
  return {
    verdict: report.verdict,
    score: report.score,
    findings: report.findings.map((f) => [f.id, f.weight, f.evidence]),
    links: report.links,
  };
});
process.stdout.write(JSON.stringify(answers));
