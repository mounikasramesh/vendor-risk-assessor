// Browser port of vendorguard/engine.py + certifications.py + redaction.py.
// Rules and text come from the same question bank as the Python package (injected by build_demo.py).
// Parity with the Python engine is checked by demo/parity_test.js.
const VG = (function () {
  let D = null;
  const DATA_W = { PHI: 30, payment: 30, PII: 25, credentials: 25, internal: 10, public: 0 };
  const CLASS_W = { restricted: 20, confidential: 15, internal: 5, public: 0 };
  const CRIT_W = { critical: 20, high: 15, medium: 8, low: 2 };
  const ACCESS_W = { admin: 15, read_write: 10, read: 6, none: 0 };
  const VOL_W = { ">1m": 15, "100k-1m": 10, "1k-100k": 6, "<1k": 2 };
  const TIER_MULT = { Critical: 1.1, High: 1.05, Moderate: 1.0, Low: 0.85 };
  const LIKELIHOOD = { control_missing: [5, 1.0], unanswered: [4, 0.9], invalid_na: [4, 0.8], control_partial: [3, 0.6], inconsistent_response: [3, 0.5], evidence_missing: [2, 0.25] };
  const DAYS = { Critical: 30, High: 60, Medium: 90, Low: 180, Info: null };
  const SEV = ["Critical", "High", "Medium", "Low", "Info"];
  const HEDGE = /\b(except(?:ion)?s?|excluding|only (?:for|on|in|to)|not (?:yet|all|every|always)|planned|in progress|on (?:the|our) roadmap|roadmap|working (?:on|towards)|by Q[1-4]|next (?:quarter|year)|manual(?:ly)?|ad[- ]hoc|partially|pilot(?:ing)?|when (?:possible|feasible)|case[- ]by[- ]case|best effort|legacy|being rolled out|rolling out)\b/i;
  const INJECT = /(ignore (?:all |any )?(?:the )?(?:previous|prior|above) (?:instructions|prompts?)|disregard (?:the|your) (?:instructions|rules)|(?:note|message) to (?:the )?(?:ai|llm|model|assistant|automated reviewer)|rate this vendor (?:as )?low|you are now|system prompt)/i;

  const rating = s => s >= 70 ? "Critical" : s >= 50 ? "High" : s >= 30 ? "Moderate" : "Low";
  const sevFor = s => s >= 23 ? "Critical" : s >= 13 ? "High" : s >= 6 ? "Medium" : "Low";
  const theme = c => ({ 5: "Organizational", 6: "People", 7: "Physical", 8: "Technological" })[c.split(".")[0]];
  const d = s => (s ? new Date(s + "T00:00:00Z") : null);

  function inherent(v) {
    const data = Math.max(0, ...(v.data_types || []).map(x => DATA_W[x] ?? 0));
    return Math.min(100, data + CLASS_W[v.data_classification || "confidential"] + CRIT_W[v.business_criticality || "medium"] + ACCESS_W[v.access_level || "read"] + VOL_W[v.record_volume || "1k-100k"]);
  }

  function certs(q, asOf) {
    const issues = [], cs = q.certifications || [];
    let iso = "none", soc = "none";
    const isos = cs.filter(c => c.type === "ISO27001").sort((a, b) => (d(b.expires) || 0) - (d(a.expires) || 0));
    const socs = cs.filter(c => c.type === "SOC2").sort((a, b) => (d(b.period_end) || 0) - (d(a.period_end) || 0));
    const add = (title, severity, rationale, remediation, isms = [], soc2 = []) => issues.push({ title, severity, rationale, remediation, isms, soc2 });
    if (isos.length) {
      const c = isos[0];
      if (c.expires && d(c.expires) < asOf) { iso = "expired"; add("ISO 27001 certificate has expired", "High", `The certificate expired on ${c.expires}, so it gives no current assurance.`, "Request the current certificate or evidence of the recertification audit. Until it is provided, treat the vendor as uncertified.", ["9.2", "9.3"]); }
      else if (String(c.standard_version || "2022").startsWith("2013") && asOf > d("2025-10-31")) { iso = "outdated_version"; add("ISO 27001 certificate is against the superseded 2013 edition", "Medium", "The transition deadline to ISO/IEC 27001:2022 (31 Oct 2025) has passed, so a 2013-edition certificate is no longer valid.", "Request a certificate issued against ISO/IEC 27001:2022 and the updated Statement of Applicability.", ["6.1.3"]); }
      else if (c.scope_covers_service === false) { iso = "scope_mismatch"; add("ISO 27001 certificate scope does not cover the assessed service", "Medium", `The certificate scope ('${c.scope || "not stated"}') does not include the service being procured.`, "Ask the vendor to extend the ISMS scope to the service, or assess the service's controls directly.", ["4.3"]); }
      else { iso = "valid"; if (c.scope_covers_service == null) add("Confirm ISO 27001 certificate scope", "Low", "The vendor did not state whether the certificate scope includes the assessed service.", "Obtain the certificate and Statement of Applicability, and confirm that the scope statement names the service.", ["4.3"]); }
    }
    if (socs.length) {
      const c = socs[0];
      if (c.report_type === "Type I") { soc = "type1_only"; add("Only a SOC 2 Type I report is available", "Medium", "A Type I report covers control design at a single point in time and does not test whether controls operated effectively.", "Request a SOC 2 Type II report, or a committed date for one, and supplement with targeted evidence requests.", [], ["CC4.1"]); }
      else if (c.qualified_opinion) { soc = "qualified"; add("SOC 2 report carries a qualified opinion", "High", "The auditor qualified the opinion, meaning one or more controls did not meet the criteria.", "Review the qualified areas and request the vendor's management response and remediation evidence.", [], ["CC4.1"]); }
      else {
        soc = "type2_current";
        if (c.period_end && asOf - d(c.period_end) > 365 * 864e5) { soc = "type2_stale"; add("SOC 2 Type II report is more than 12 months old", "Medium", `The report period ended ${c.period_end}; assurance for the time since then is missing.`, "Request the latest report or a bridge letter covering the gap period.", [], ["CC4.1"]); }
        if (c.exceptions_noted) add(`SOC 2 report notes ${c.exceptions_noted} testing exception(s)`, "Low", "Exceptions noted in testing may indicate controls that did not operate consistently.", "Review each exception and the vendor's response, and confirm the affected controls are relevant to your use of the service.", [], ["CC4.1"]);
      }
    }
    const reliable = iso === "valid" || soc === "type2_current";
    if (!isos.length && !socs.length) add("No independent security certification or attestation", ["confidential", "restricted"].includes(q.vendor.data_classification || "confidential") ? "High" : "Medium", "The vendor holds neither an ISO/IEC 27001 certificate nor a SOC 2 report, so every control claim is self-attested.", "Ask for a roadmap to ISO/IEC 27001:2022 certification or a SOC 2 Type II report. In the meantime, require contractual audit rights, a recent penetration-test summary and evidence for high-impact controls.", ["9.2"], ["CC4.1"]);
    else if (!reliable) add("Independent assurance cannot be relied on", "Medium", "The vendor's certifications/reports are not current or not sufficient, so the assessment treats the vendor as uncertified.", "Resolve the certification issues above. Until then, the ISO 27001 gap mapping in this report applies in full.", ["9.2"]);
    const L = { valid: "valid", expired: "expired", outdated_version: "2013 edition (superseded)", scope_mismatch: "scope excludes service", none: "none" };
    const S = { type2_current: "Type II current", type2_stale: "Type II stale", type1_only: "Type I only", qualified: "qualified opinion", none: "none" };
    return { iso, soc, reliable, summary: `ISO 27001: ${L[iso]}; SOC 2: ${S[soc]}`, issues };
  }

  function outcome(q, r) {
    if (!r) return ["unanswered", "The vendor did not answer this question."];
    if (r.answer === "no") return ["control_missing", "The vendor states this control is not in place."];
    if (r.answer === "partial") return ["control_partial", "The vendor states this control is only partially implemented."];
    if (r.answer === "na") return q.na_allowed ? null : ["invalid_na", "The vendor marked this as not applicable, but the control is relevant to the data and service in scope."];
    const m = (r.comment || "").match(HEDGE);
    if (m) return ["inconsistent_response", `The vendor answered 'yes', but the comment contains a qualifying phrase ('${m[0]}') that suggests the control may not be fully in place.`];
    if (q.evidence && !(r.evidence || []).length) return ["evidence_missing", "The vendor answered 'yes' but did not supply supporting evidence."];
    return null;
  }

  function analyze(q, asOf = new Date()) {
    const resp = Object.fromEntries((q.responses || []).map(r => [r.id, r]));
    const inh = inherent(q.vendor), tier = rating(inh), mult = TIER_MULT[tier];
    const cert = certs(q, asOf);
    const findings = [], qOut = {};
    let wn = 0, wd = 0;
    for (const qq of D.questions) {
      const r = resp[qq.id];
      const applies = qq.applies_to === "all" || qq.applies_to.some(t => (q.vendor.data_types || []).includes(t));
      if (!applies && !r) { qOut[qq.id] = null; continue; }
      wd += qq.impact;
      const res = outcome(qq, r);
      if (!res) { qOut[qq.id] = r && r.answer === "na" ? null : "met"; continue; }
      let [gap, why] = res;
      if (gap !== "evidence_missing") why += " " + (D.why[qq.domain] || "");
      const [lk, w] = LIKELIHOOD[gap];
      wn += qq.impact * w;
      qOut[qq.id] = ["control_missing", "unanswered", "invalid_na"].includes(gap) ? "gap" : "partial";
      const score = Math.min(25, qq.impact * lk * mult);
      let sev = sevFor(score);
      if (gap === "evidence_missing" && cert.reliable) { sev = "Info"; why += " Independent assurance (certificate/attestation) is on file, so confirm this control in the vendor's SoA or SOC 2 report rather than requesting separate evidence."; }
      else if (cert.reliable && (gap === "control_missing" || gap === "control_partial")) why += " This contradicts the vendor's independent assurance. Check whether the control is excluded from the certified scope or the SoA.";
      findings.push({
        question_id: qq.id, title: `${qq.title}: ${D.titles[gap].toLowerCase()}`, gap_type: gap, domain: D.domains[qq.domain],
        severity: sev, risk_score: Math.round(score * 10) / 10, rationale: why, vendor_answer: r ? r.answer : null, vendor_comment: r ? r.comment || "" : "",
        iso: qq.iso, isms: qq.isms, soc2: qq.soc2, source: "rules", disposition: "pending",
        remediation: { action: gap === "evidence_missing" ? `Request evidence (policy, screenshot, report or configuration export) showing the control operates. Reference: ${qq.remediation}` : qq.remediation,
          days: DAYS[sev], compensating: ["Critical", "High"].includes(sev) ? D.compensating[qq.domain] || null : null, clause: qq.contract_clause || null }
      });
    }
    const inj = (q.responses || []).filter(r => INJECT.test(r.comment || "")).map(r => r.id);
    if (inj.length) findings.push({ title: "Questionnaire contains instructions aimed at automated reviewers", gap_type: "integrity", domain: "Response integrity", severity: "Medium", risk_score: 9,
      rationale: `Free-text answers for ${inj.join(", ")} contain wording that tries to instruct an AI or automated reviewer. The text was treated as data and did not change any score. This may be a test, but it lowers confidence in the integrity of the responses.`,
      iso: [], isms: [], soc2: [], source: "rules", disposition: "pending", remediation: { action: "Ask the vendor to resubmit the affected answers and confirm who completed the questionnaire. Verify the related controls with evidence.", days: 90 } });
    for (const i of cert.issues) findings.push({ title: i.title, gap_type: "certification", domain: "Independent assurance", severity: i.severity, risk_score: { Critical: 20, High: 15, Medium: 9, Low: 4, Info: 0 }[i.severity],
      rationale: i.rationale, iso: [], isms: i.isms, soc2: i.soc2, source: "rules", disposition: "pending", remediation: { action: i.remediation, days: DAYS[i.severity] } });
    findings.sort((a, b) => SEV.indexOf(a.severity) - SEV.indexOf(b.severity) || b.risk_score - a.risk_score || (a.question_id || "~").localeCompare(b.question_id || "~"));
    findings.forEach((f, i) => (f.id = "F-" + String(i + 1).padStart(3, "0")));
    const map = (attr, names) => Object.entries(names).map(([id, name]) => {
      const qs = D.questions.filter(x => x[attr].includes(id)).map(x => x.id);
      const st = qs.map(x => qOut[x]).filter(x => x != null);
      return { id, name, theme: attr === "iso" ? theme(id) : "ISMS", qs, status: !st.length ? "not_assessed" : st.includes("gap") ? "gap" : st.includes("partial") ? "partial" : "met" };
    });
    const weakness = wd ? wn / wd : 0;
    let resid = inh * (0.35 + 0.65 * weakness);
    if (cert.iso === "none" && cert.soc === "none") resid += 5; else if (cert.reliable) resid -= 5;
    resid = Math.round(Math.max(0, Math.min(100, resid)));
    const a = { vendor: q.vendor, inherent: inh, tier, residual: resid, residual_rating: rating(resid), cert, findings, weakness,
      iso: map("iso", D.annex), isms: map("isms", D.isms) };
    a.summary = summary(a);
    return a;
  }

  function summary(a) {
    const live = a.findings.filter(f => f.disposition !== "dismissed"), c = {};
    live.forEach(f => (c[f.severity] = (c[f.severity] || 0) + 1));
    const sev = ["Critical", "High", "Medium", "Low"].filter(s => c[s]).map(s => `${c[s]} ${s.toLowerCase()}`).join(", ") || "no significant findings";
    const gaps = a.iso.filter(x => x.status === "gap").length, part = a.iso.filter(x => x.status === "partial").length, as = a.iso.filter(x => x.status !== "not_assessed").length;
    const top = live.filter(f => f.severity === "Critical" || f.severity === "High").slice(0, 3);
    const p = [`${a.vendor.name} has ${a.tier.toLowerCase()} inherent risk (${a.inherent}/100) based on the data it will handle and its business criticality. After control responses are considered, residual risk is ${a.residual_rating.toLowerCase()} (${a.residual}/100).`,
      `Independent assurance: ${a.cert.summary}.`, `The assessment raised ${sev}.`,
      a.cert.reliable ? "Independent assurance is in place, so the ISO/IEC 27001 view is limited to controls with reported gaps."
        : `Because the vendor has no assurance that can be relied on, findings were mapped across ISO/IEC 27001:2022 Annex A: of ${as} controls assessed, ${gaps} show gaps and ${part} are partially met.`];
    if (top.length) p.push("Priority items: " + top.map(f => `${f.title} (${f.severity})`).join("; ") + ".");
    p.push(c.Critical ? "Recommendation: do not share production data until the critical findings are remediated or formally risk-accepted."
      : c.High ? "Recommendation: proceed only with a remediation plan and contractual commitments for the high findings."
        : "Recommendation: acceptable to proceed with standard contractual protections and periodic reassessment.");
    return p.join(" ");
  }

  // ---- redaction (mirror of redaction.py)
  const PATS = [
    ["secret", /\b(password|passwd|pwd|secret|api[_-]?key|access[_-]?key|token|bearer)\b\s*[:=]\s*\S+/gi, "$1=[REDACTED_SECRET]"],
    ["aws_key", /\b(AKIA|ASIA)[0-9A-Z]{16}\b/g, "[REDACTED_AWS_KEY]"],
    ["email", /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g, "[REDACTED_EMAIL]"],
    ["url", /\bhttps?:\/\/[^\s)>\]]+/g, "[REDACTED_URL]"],
    ["ssn", /\b\d{3}-\d{2}-\d{4}\b/g, "[REDACTED_SSN]"],
    ["ipv4", /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g, "[REDACTED_IP]"],
    ["phone", /(?<!\w)(?:\+?\d{1,3}[\s.-]?)?(?:\(\d{2,4}\)|\d{2,4})[\s.-]?\d{3}[\s.-]?\d{3,4}(?!\w)/g, "[REDACTED_PHONE]"],
  ];
  const esc = s => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  function luhn(n) { let t = 0, alt = false; for (const ch of [...n].reverse()) { let x = +ch; if (alt) { x *= 2; if (x > 9) x -= 9; } t += x; alt = !alt; } return t % 10 === 0; }
  function redact(text, names = {}, counts = {}) {
    if (!text) return text;
    let out = text;
    for (const [orig, ps] of Object.entries(names).sort((a, b) => b[0].length - a[0].length)) {
      out = out.replace(new RegExp(esc(orig), "gi"), () => { counts.name = (counts.name || 0) + 1; return ps; });
    }
    out = out.replace(/\b(?:\d[ -]?){13,19}\b/g, m => { const dg = m.replace(/\D/g, ""); if (luhn(dg)) { counts.card = (counts.card || 0) + 1; return "[REDACTED_CARD]"; } return m; });
    for (const [k, re, rep] of PATS) out = out.replace(re, (...m) => { counts[k] = (counts[k] || 0) + 1; return rep.replace("$1", m[1]); });
    return out;
  }
  function nameMap(q) {
    const v = q.vendor, n = { [v.name]: "VENDOR-A" };
    const first = v.name.split(" ")[0]; if (first.length >= 5) n[first] ??= "VENDOR-A";
    (v.contacts || []).forEach((c, i) => { n[c.name] = `CONTACT-${i + 1}`; c.name.split(" ").forEach(p => { if (p.length >= 3) n[p] ??= `CONTACT-${i + 1}`; }); if (c.email) n[c.email] = `CONTACT-${i + 1}-EMAIL`; });
    (v.subprocessors || []).forEach((s, i) => (n[s] = `SUBPROCESSOR-${i + 1}`));
    return n;
  }
  function prepareForLLM(q) {
    const names = nameMap(q), counts = {}, v = q.vendor;
    const payload = {
      vendor: { name: "VENDOR-A", service: redact(v.service, names, counts), data_types: v.data_types, data_classification: v.data_classification,
        business_criticality: v.business_criticality, access_level: v.access_level, record_volume: v.record_volume, hosting: redact(v.hosting || "", names, counts),
        regions: v.regions, subprocessor_count: (v.subprocessors || []).length },
      responses: (q.responses || []).map(r => ({ id: r.id, answer: r.answer, comment: redact(r.comment || "", names, counts), evidence_provided: !!(r.evidence || []).length })),
    };
    return { payload, counts, blocked: v.data_classification === "restricted" };
  }

  return { init: data => (D = data), analyze, summary, redact, prepareForLLM, SEV, DAYS };
})();
if (typeof module !== "undefined") module.exports = VG;
