#!/usr/bin/env node
"use strict";

const fs = require("node:fs");
const path = require("node:path");
const engine = require("../src/index.js");

const SEV_RANK = { CRITICAL: 3, HIGH: 2, MEDIUM: 1 };

function printHelp() {
  console.log([
    "terraform-plan-blast-radius — Offline Terraform Plan JSON Destructive-Change & AWS IAM Auditor",
    "",
    "Usage:",
    "  terraform-plan-blast-radius --demo [--sarif] [--csv] [--json]",
    "  terraform-plan-blast-radius <tfplan.json> [--sarif] [--csv] [--fail-on critical|high|medium] [--json]",
    "",
    "Options:",
    "  --demo                Audit bundled dangerous production Terraform plan JSON demo",
    "  --sarif               Emit SARIF 2.1.0 report JSON to stdout",
    "  --csv                 Emit OWASP formula-safe CSV findings to stdout",
    "  --fail-on <severity>  Exit code 2 if any finding meets/exceeds critical, high, or medium",
    "  --json                Emit machine-readable JSON to stdout",
    "  -h, --help            Show this help message",
    "",
    "Browser UI ($0.00 USD) & Offline DevSecOps Pack ($39.00 USD - $99.00 USD):",
    "  https://tools.universomaoai.com/tools/terraform-plan-auditor/"
  ].join("\n"));
}

function parseArgs(argv) {
  const opts = { demo: false, json: false, sarif: false, csv: false, failOn: null, help: false, file: null };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--demo") opts.demo = true;
    else if (a === "--json") opts.json = true;
    else if (a === "--sarif") opts.sarif = true;
    else if (a === "--csv") opts.csv = true;
    else if (a === "-h" || a === "--help") opts.help = true;
    else if (a === "--fail-on" && argv[i + 1]) opts.failOn = String(argv[++i]).toUpperCase();
    else if (!a.startsWith("-") && !opts.file) opts.file = a;
    else throw new Error("Unknown argument: " + a);
  }
  return opts;
}

function formatTable(label, audit) {
  const c = audit.counts;
  const lines = [
    "terraform-plan-blast-radius — Blast Radius Audit (" + label + ")",
    "======================================================================================",
    "Verdict: " + audit.verdict + " — " + audit.verdictTitle,
    "Terraform: " + audit.terraformVersion + " (format " + audit.formatVersion + ") | Resources: " + audit.totalResources,
    "Findings: CRITICAL=" + c.CRITICAL + " HIGH=" + c.HIGH + " MEDIUM=" + c.MEDIUM + " (Total " + audit.findings.length + ")",
    "",
    "Rule                       | Severity | Resource Address",
    "---------------------------+----------+-----------------------------------------------"
  ];
  for (const f of audit.findings) {
    lines.push(
      String(f.ruleId).slice(0, 26).padEnd(26) + " | " +
      String(f.severity).padEnd(8) + " | " +
      String(f.address).slice(0, 48)
    );
  }
  lines.push(
    "",
    "Browser UI ($0.00 USD) & Offline DevSecOps Pack ($39.00 USD - $99.00 USD):",
    "  https://tools.universomaoai.com/tools/terraform-plan-auditor/"
  );
  return lines.join("\n");
}

function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (opts.help || (!opts.demo && !opts.file)) {
    printHelp();
    process.exit(opts.help ? 0 : 1);
  }

  let label = "demo-dangerous-prod-plan.json";
  let planObj = null;
  if (opts.demo) {
    planObj = engine.dangerousProdPlanDemo();
  } else {
    const abs = path.resolve(opts.file);
    label = path.basename(abs);
    planObj = JSON.parse(fs.readFileSync(abs, "utf8"));
  }

  const audit = engine.auditPlan(planObj, engine.defaultPolicyRules());

  if (opts.sarif) {
    console.log(JSON.stringify(engine.buildSarif(audit), null, 2));
  } else if (opts.csv) {
    process.stdout.write(engine.buildOwaspCsv(audit));
  } else if (opts.json) {
    console.log(JSON.stringify({ mode: opts.demo ? "demo" : "file", file: label, audit }, null, 2));
  } else {
    console.log(formatTable(label, audit));
  }

  if (opts.failOn && SEV_RANK[opts.failOn]) {
    const threshold = SEV_RANK[opts.failOn];
    const breached = audit.findings.some((f) => (SEV_RANK[f.severity] || 0) >= threshold);
    if (breached) process.exit(2);
  }
}

try {
  main();
} catch (err) {
  console.error("Error:", err && err.message ? err.message : String(err));
  process.exit(1);
}
