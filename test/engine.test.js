"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { execFileSync, spawnSync } = require("node:child_process");

const engine = require("../src/index.js");
const CLI_PATH = path.resolve(__dirname, "..", "bin", "cli.js");

test("auditPlan flags 19 findings and BLOCK verdict on dangerousProdPlanDemo", () => {
  const res = engine.auditPlan(engine.dangerousProdPlanDemo(), engine.defaultPolicyRules());
  assert.equal(res.verdict, "BLOCK");
  assert.equal(res.findings.length, 19);
  assert.equal(res.counts.CRITICAL, 12);
  assert.equal(res.counts.HIGH, 4);
  assert.equal(res.counts.MEDIUM, 3);

  const sarif = engine.buildSarif(res);
  assert.equal(sarif.version, "2.1.0");
  assert.equal(sarif.runs[0].results.length, 19);

  const csv = engine.buildOwaspCsv(res);
  assert.ok(csv.includes("TF-STATEFUL-DESTROY"));
  assert.ok(csv.includes("TF-IAM-WILDCARD-FULL"));
});

test("auditPlan returns CLEAR with zero findings on hardenedProdPlanDemo", () => {
  const res = engine.auditPlan(engine.hardenedProdPlanDemo(), engine.defaultPolicyRules());
  assert.equal(res.verdict, "CLEAR");
  assert.equal(res.counts.CRITICAL, 0);
  assert.equal(res.counts.HIGH, 0);
});

test("owaspCsvCell neutralizes spreadsheet formula prefixes", () => {
  assert.equal(engine.owaspCsvCell("=SUM(A1:A5)"), "'=SUM(A1:A5)");
  assert.equal(engine.owaspCsvCell("+123"), "'+123");
  assert.equal(engine.owaspCsvCell("=A1,B1"), "\"'=A1,B1\"");
});

test("CLI --demo, --demo --json, --sarif, file input, and --fail-on work end-to-end", () => {
  const out = execFileSync(process.execPath, [CLI_PATH, "--demo"], { encoding: "utf8" });
  assert.match(out, /Verdict:\s+BLOCK/);
  assert.match(out, /CRITICAL=12/);

  const demoJson = JSON.parse(
    execFileSync(process.execPath, [CLI_PATH, "--demo", "--json"], { encoding: "utf8" })
  );
  assert.equal(demoJson.audit.verdict, "BLOCK");
  assert.equal(demoJson.audit.findings.length, 19);

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "tf-plan-test-"));
  const badPlan = path.join(tmpDir, "danger.json");
  const safePlan = path.join(tmpDir, "safe.json");
  try {
    fs.writeFileSync(badPlan, JSON.stringify(engine.dangerousProdPlanDemo()), "utf8");
    fs.writeFileSync(safePlan, JSON.stringify(engine.hardenedProdPlanDemo()), "utf8");

    const blocked = spawnSync(process.execPath, [CLI_PATH, badPlan, "--fail-on", "critical", "--json"], {
      encoding: "utf8"
    });
    assert.equal(blocked.status, 2, "--fail-on critical should exit with code 2 on destructive plan");

    const cleanJson = JSON.parse(
      execFileSync(process.execPath, [CLI_PATH, safePlan, "--fail-on", "high", "--json"], { encoding: "utf8" })
    );
    assert.equal(cleanJson.audit.verdict, "CLEAR");
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
