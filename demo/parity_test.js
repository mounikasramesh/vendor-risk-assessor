// node demo/parity_test.js <demo_data.json> <python_results.json>
const fs = require("fs");
const VG = require("./engine.js");
const data = JSON.parse(fs.readFileSync(process.argv[2]));
const py = JSON.parse(fs.readFileSync(process.argv[3]));
VG.init(data);
let bad = 0;
for (const [name, exp] of Object.entries(py)) {
  const a = VG.analyze(data.samples[name], new Date("2026-11-27T00:00:00Z"));
  const got = { inh: a.inherent, res: a.residual, cert: a.cert.summary.replace("ISO 27001: ", "ISO 27001: "),
    f: a.findings.map(f => [f.id, f.severity, f.question_id || null, f.risk_score, f.title, f.rationale]),
    iso: a.iso.map(c => c.status), isms: a.isms.map(c => c.status), summary: a.summary };
  for (const k of Object.keys(exp)) {
    const e = JSON.stringify(exp[k]), g = JSON.stringify(got[k]);
    if (e !== g) { bad++; console.log(`MISMATCH ${name}.${k}\n  py: ${e.slice(0, 400)}\n  js: ${g.slice(0, 400)}`); }
  }
}
console.log(bad ? `${bad} mismatches` : "parity OK");
process.exit(bad ? 1 : 0);
