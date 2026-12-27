# terraform-plan-blast-radius

![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)
![Node.js >=18](https://img.shields.io/badge/node-%3E%3D18-brightgreen.svg)
![Dependencies: 0](https://img.shields.io/badge/dependencies-0-informational.svg)
![Network: Offline](https://img.shields.io/badge/network-offline%20local-black.svg)

Zero-dependency Node.js CLI and pure-JavaScript blast-radius auditor for Terraform plan JSON (`terraform show -json tfplan`). Flags stateful resource destruction/replacement (RDS, DynamoDB, S3, KMS), AWS IAM `Action:*` / `Resource:*` wildcards and `AdministratorAccess` attachments, public S3 ACL/PublicAccessBlock regressions, world-open (`0.0.0.0/0`) security group ports (`22`, `3306`, `3389`, `5432`), unencrypted RDS/EBS storage, and disabled deletion protection. Emits SARIF 2.1.0 and OWASP formula-safe CSV reports offline.

- **Interactive Browser Auditor (`$0.00 USD`):** [Terraform Plan JSON Destructive-Change & AWS IAM Wildcard Auditor](https://tools.universomaoai.com/tools/terraform-plan-auditor/)

## Quickstart

```bash
git clone https://github.com/maicolortz/terraform-plan-blast-radius.git
cd terraform-plan-blast-radius
node --test

# Audit bundled dangerous production Terraform plan JSON demo
node bin/cli.js --demo

# Emit SARIF 2.1.0 or formula-safe CSV audit register
node bin/cli.js --demo --sarif > tf-blast-radius.sarif
node bin/cli.js --demo --csv > tf-findings.csv

# Audit your own Terraform plan JSON in CI (exits code 2 on CRITICAL findings)
terraform show -json tfplan > tfplan.json
node bin/cli.js ./tfplan.json --fail-on critical --json
```

## Worked Output (`node bin/cli.js --demo` — `12` Resources, Verdict `BLOCK`)

| Severity | Count | Representative Rules Triggered |
| :--- | ---: | :--- |
| `CRITICAL` | `12` | `TF-STATEFUL-DESTROY` (`4`: RDS, DynamoDB, KMS, S3), `TF-IAM-WILDCARD-FULL`, `TF-IAM-ADMIN-ATTACH`, `TF-S3-PUBLIC-ACL`, `TF-S3-PUBLIC-BLOCK-WEAK`, `TF-SG-OPEN-{22,3306,3389,5432}` |
| `HIGH` | `4` | `TF-RDS-UNENCRYPTED` (`2`), `TF-EBS-UNENCRYPTED` (`1`), `TF-S3-NO-PUBLIC-BLOCK` (`1`) |
| `MEDIUM` | `3` | `TF-DELETION-PROTECTION` (`3`: RDS instance, DynamoDB table, Aurora cluster) |
| **Total** | **`19`** | **Verdict: `BLOCK` (`CLEAR` with `0` findings on hardened plan)** |

## Programmatic Node.js API

```javascript
const tfAudit = require("./src/index.js");

const audit = tfAudit.auditPlan(tfAudit.dangerousProdPlanDemo(), tfAudit.defaultPolicyRules());
console.log({ verdict: audit.verdict, counts: audit.counts, sarifVersion: tfAudit.buildSarif(audit).version });
```

## Browser Tool & Offline Pack (Explicit USD)

| Edition | Pricing (One-Time USD) | Included Capabilities |
| :--- | :--- | :--- |
| **MIT Open-Source CLI (`this repo`)** | `$0.00 USD` | Terraform plan JSON parser, stateful destroy & IAM wildcard checks, SARIF 2.1.0 & CSV export |
| **Local Browser Auditor** | `$0.00 USD` | RAM-only browser plan reviewer with filterable findings (`connect-src 'none'`, zero storage persistence) |
| **Offline Solo / Team CI Pack** | `$39.00 USD` – `$99.00 USD` | Solo DevSecOps (`$39.00 USD`) and Team CI/CD (`$99.00 USD`) custom policy rulesets and PR gate templates |

- Launch the browser auditor or inspect Offline Packs: [https://tools.universomaoai.com/tools/terraform-plan-auditor/](https://tools.universomaoai.com/tools/terraform-plan-auditor/)

## License

MIT License. See [LICENSE](./LICENSE).
