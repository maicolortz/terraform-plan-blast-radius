/* L2D-06: Local Terraform Plan JSON Destructive-Change & AWS IAM Wildcard Auditor.
 * Strictly offline (connect-src 'none') and RAM-only (zero localStorage persistence of plan data). */
(function (root) {
  "use strict";

  var SEVERITY_RANK = { CRITICAL: 3, HIGH: 2, MEDIUM: 1 };

  function defaultPolicyRules() {
    return {
      stateful_resource_types: [
        "aws_db_instance",
        "aws_rds_cluster",
        "aws_s3_bucket",
        "aws_dynamodb_table",
        "aws_kms_key",
        "aws_efs_file_system",
        "aws_redshift_cluster",
        "google_sql_database_instance",
        "azurerm_mssql_database"
      ],
      sensitive_ports: [
        { port: 22, label: "SSH" },
        { port: 3389, label: "RDP" },
        { port: 5432, label: "PostgreSQL" },
        { port: 3306, label: "MySQL" }
      ],
      admin_managed_policy_arns: [
        "arn:aws:iam::aws:policy/AdministratorAccess",
        "arn:aws:iam::aws:policy/PowerUserAccess",
        "arn:aws:iam::aws:policy/IAMFullAccess"
      ],
      severities: {
        stateful_destroy: "CRITICAL",
        iam_wildcard_full: "CRITICAL",
        iam_wildcard_broad: "HIGH",
        sg_open_sensitive_port: "CRITICAL",
        s3_public_acl_or_unblocked: "CRITICAL",
        s3_missing_public_access_block: "HIGH",
        storage_unencrypted: "HIGH",
        deletion_protection_missing: "MEDIUM"
      }
    };
  }

  function dangerousProdPlanDemo() {
    return {
      format_version: "1.2",
      terraform_version: "1.9.8",
      resource_changes: [
        {
          address: "aws_db_instance.prod_ledger",
          type: "aws_db_instance",
          name: "prod_ledger",
          change: {
            actions: ["delete", "create"],
            before: {
              identifier: "prod-ledger-db",
              engine: "postgres",
              storage_encrypted: true,
              deletion_protection: true
            },
            after: {
              identifier: "prod-ledger-db-v2",
              engine: "postgres",
              storage_encrypted: false,
              deletion_protection: false
            }
          }
        },
        {
          address: "aws_rds_cluster.analytics_aurora",
          type: "aws_rds_cluster",
          name: "analytics_aurora",
          change: {
            actions: ["update"],
            before: {
              cluster_identifier: "analytics-aurora-prod",
              storage_encrypted: true,
              deletion_protection: true
            },
            after: {
              cluster_identifier: "analytics-aurora-prod",
              storage_encrypted: false,
              deletion_protection: false
            }
          }
        },
        {
          address: "aws_s3_bucket.customer_invoices",
          type: "aws_s3_bucket",
          name: "customer_invoices",
          change: {
            actions: ["delete"],
            before: { bucket: "acme-customer-invoices-prod", acl: "private" },
            after: null
          }
        },
        {
          address: "aws_s3_bucket.exports_public",
          type: "aws_s3_bucket",
          name: "exports_public",
          change: {
            actions: ["create"],
            before: null,
            after: { bucket: "acme-exports-public-2026", acl: "public-read" }
          }
        },
        {
          address: "aws_s3_bucket_public_access_block.staging_block",
          type: "aws_s3_bucket_public_access_block",
          name: "staging_block",
          change: {
            actions: ["update"],
            before: {
              bucket: "acme-staging-data",
              block_public_acls: true,
              ignore_public_acls: true,
              block_public_policy: true,
              restrict_public_buckets: true
            },
            after: {
              bucket: "acme-staging-data",
              block_public_acls: false,
              ignore_public_acls: true,
              block_public_policy: false,
              restrict_public_buckets: false
            }
          }
        },
        {
          address: "aws_dynamodb_table.billing_events",
          type: "aws_dynamodb_table",
          name: "billing_events",
          change: {
            actions: ["delete", "create"],
            before: { name: "billing-events-prod", deletion_protection_enabled: true },
            after: { name: "billing-events-prod-v2", deletion_protection_enabled: false }
          }
        },
        {
          address: "aws_kms_key.pii_master",
          type: "aws_kms_key",
          name: "pii_master",
          change: {
            actions: ["delete"],
            before: { description: "PII encryption master key", deletion_window_in_days: 7 },
            after: null
          }
        },
        {
          address: "aws_iam_policy.ci_deploy_admin",
          type: "aws_iam_policy",
          name: "ci_deploy_admin",
          change: {
            actions: ["create"],
            before: null,
            after: {
              name: "ci-deploy-wildcard",
              policy: JSON.stringify({
                Version: "2012-10-17",
                Statement: [
                  {
                    Sid: "FullAdminWildcard",
                    Effect: "Allow",
                    Action: "*",
                    Resource: "*"
                  }
                ]
              })
            }
          }
        },
        {
          address: "aws_iam_role_policy_attachment.ops_admin",
          type: "aws_iam_role_policy_attachment",
          name: "ops_admin",
          change: {
            actions: ["create"],
            before: null,
            after: {
              role: "ops-automation-role",
              policy_arn: "arn:aws:iam::aws:policy/AdministratorAccess"
            }
          }
        },
        {
          address: "aws_security_group.bastion_open",
          type: "aws_security_group",
          name: "bastion_open",
          change: {
            actions: ["create"],
            before: null,
            after: {
              name: "prod-bastion-sg",
              ingress: [
                {
                  description: "SSH from internet",
                  from_port: 22,
                  to_port: 22,
                  protocol: "tcp",
                  cidr_blocks: ["0.0.0.0/0"]
                },
                {
                  description: "RDP from internet",
                  from_port: 3389,
                  to_port: 3389,
                  protocol: "tcp",
                  cidr_blocks: ["0.0.0.0/0"]
                },
                {
                  description: "Postgres open",
                  from_port: 5432,
                  to_port: 5432,
                  protocol: "tcp",
                  cidr_blocks: ["0.0.0.0/0"]
                }
              ]
            }
          }
        },
        {
          address: "aws_security_group_rule.mysql_public",
          type: "aws_security_group_rule",
          name: "mysql_public",
          change: {
            actions: ["create"],
            before: null,
            after: {
              type: "ingress",
              from_port: 3306,
              to_port: 3306,
              protocol: "tcp",
              cidr_blocks: ["0.0.0.0/0"]
            }
          }
        },
        {
          address: "aws_ebs_volume.worker_scratch",
          type: "aws_ebs_volume",
          name: "worker_scratch",
          change: {
            actions: ["create"],
            before: null,
            after: {
              availability_zone: "us-east-1a",
              size: 200,
              encrypted: false
            }
          }
        }
      ]
    };
  }

  function hardenedProdPlanDemo() {
    return {
      format_version: "1.2",
      terraform_version: "1.9.8",
      resource_changes: [
        {
          address: "aws_db_instance.prod_ledger",
          type: "aws_db_instance",
          name: "prod_ledger",
          change: {
            actions: ["update"],
            before: {
              identifier: "prod-ledger-db",
              instance_class: "db.r6g.large",
              storage_encrypted: true,
              deletion_protection: true
            },
            after: {
              identifier: "prod-ledger-db",
              instance_class: "db.r6g.xlarge",
              storage_encrypted: true,
              deletion_protection: true
            }
          }
        },
        {
          address: "aws_s3_bucket.customer_invoices",
          type: "aws_s3_bucket",
          name: "customer_invoices",
          change: {
            actions: ["create"],
            before: null,
            after: { bucket: "acme-customer-invoices-prod", acl: "private" }
          }
        },
        {
          address: "aws_s3_bucket_public_access_block.customer_invoices",
          type: "aws_s3_bucket_public_access_block",
          name: "customer_invoices",
          change: {
            actions: ["create"],
            before: null,
            after: {
              bucket: "acme-customer-invoices-prod",
              block_public_acls: true,
              ignore_public_acls: true,
              block_public_policy: true,
              restrict_public_buckets: true
            }
          }
        },
        {
          address: "aws_iam_policy.ci_deploy_scoped",
          type: "aws_iam_policy",
          name: "ci_deploy_scoped",
          change: {
            actions: ["create"],
            before: null,
            after: {
              name: "ci-deploy-artifacts-scoped",
              policy: JSON.stringify({
                Version: "2012-10-17",
                Statement: [
                  {
                    Sid: "ScopedArtifactsRW",
                    Effect: "Allow",
                    Action: ["s3:GetObject", "s3:PutObject"],
                    Resource: "arn:aws:s3:::acme-customer-invoices-prod/releases/*"
                  }
                ]
              })
            }
          }
        },
        {
          address: "aws_security_group.app_private",
          type: "aws_security_group",
          name: "app_private",
          change: {
            actions: ["create"],
            before: null,
            after: {
              name: "prod-app-private-sg",
              ingress: [
                {
                  description: "Internal HTTPS from VPC",
                  from_port: 443,
                  to_port: 443,
                  protocol: "tcp",
                  cidr_blocks: ["10.20.0.0/16"]
                }
              ]
            }
          }
        },
        {
          address: "aws_ebs_volume.worker_data",
          type: "aws_ebs_volume",
          name: "worker_data",
          change: {
            actions: ["create"],
            before: null,
            after: {
              availability_zone: "us-east-1a",
              size: 200,
              encrypted: true
            }
          }
        },
        {
          address: "aws_dynamodb_table.billing_events",
          type: "aws_dynamodb_table",
          name: "billing_events",
          change: {
            actions: ["update"],
            before: { name: "billing-events-prod", deletion_protection_enabled: true },
            after: { name: "billing-events-prod", deletion_protection_enabled: true }
          }
        }
      ]
    };
  }

  function toArray(v) {
    if (Array.isArray(v)) return v;
    if (v === undefined || v === null) return [];
    return [v];
  }

  function classifyActions(actions) {
    var arr = toArray(actions).map(function (a) { return String(a).toLowerCase(); });
    var hasDel = arr.indexOf("delete") >= 0;
    var hasCre = arr.indexOf("create") >= 0;
    var hasUpd = arr.indexOf("update") >= 0;
    if (hasDel && hasCre) return "replace";
    if (hasDel) return "delete";
    if (hasCre) return "create";
    if (hasUpd) return "update";
    return arr.join(",") || "no-op";
  }

  function parsePolicyJson(raw) {
    if (!raw) return null;
    if (typeof raw === "object") return raw;
    if (typeof raw === "string") {
      try { return JSON.parse(raw); } catch (_e) { return null; }
    }
    return null;
  }

  function isWorldCidr(cidr) {
    var s = String(cidr || "").trim();
    return s === "0.0.0.0/0" || s === "::/0";
  }

  function portOverlaps(fromPort, toPort, protocol, targetPort) {
    var proto = String(protocol || "").toLowerCase();
    if (proto === "-1" || proto === "all") return true;
    var fp = Number(fromPort);
    var tp = Number(toPort);
    if (!isFinite(fp) || !isFinite(tp)) return false;
    if (fp === 0 && tp === 0) return true;
    var lo = Math.min(fp, tp);
    var hi = Math.max(fp, tp);
    return targetPort >= lo && targetPort <= hi;
  }

  function owaspCsvCell(val) {
    var s = String(val === undefined || val === null ? "" : val);
    if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;
    if (/[",\r\n]/.test(s)) s = '"' + s.replace(/"/g, '""') + '"';
    return s;
  }

  function auditPlan(planObj, policyRules) {
    if (!planObj || typeof planObj !== "object") {
      throw new Error("Plan must be a valid JSON object.");
    }
    var rules = policyRules || defaultPolicyRules();
    var sev = rules.severities || defaultPolicyRules().severities;
    var statefulSet = {};
    (rules.stateful_resource_types || []).forEach(function (t) { statefulSet[String(t).toLowerCase()] = true; });
    var adminArns = {};
    (rules.admin_managed_policy_arns || []).forEach(function (a) { adminArns[String(a).toLowerCase()] = true; });
    var sensitivePorts = rules.sensitive_ports || [];

    var changes = Array.isArray(planObj.resource_changes) ? planObj.resource_changes : [];
    var findings = [];
    var actionCounts = { create: 0, update: 0, replace: 0, delete: 0, noop: 0 };
    var findingsByAddress = {};
    var categoryCounts = {
      stateful_destroy: 0,
      iam_wildcard: 0,
      s3_public: 0,
      sg_open_ports: 0,
      unencrypted_storage: 0,
      deletion_protection: 0
    };

    function addFinding(item) {
      findings.push(item);
      findingsByAddress[item.address] = (findingsByAddress[item.address] || 0) + 1;
      if (item.category && categoryCounts[item.category] !== undefined) {
        categoryCounts[item.category] += 1;
      }
    }

    // Collect S3 public access blocks present in the plan (resource_changes or planned_values)
    var s3BlockedBuckets = {};
    var s3BlockNames = {};
    changes.forEach(function (rc) {
      if (String(rc.type || "").toLowerCase() === "aws_s3_bucket_public_access_block") {
        var act = classifyActions(rc.change && rc.change.actions);
        var aft = (rc.change && rc.change.after) || {};
        if (act !== "delete") {
          var allFour = Boolean(
            aft.block_public_acls === true &&
            aft.ignore_public_acls === true &&
            aft.block_public_policy === true &&
            aft.restrict_public_buckets === true
          );
          if (allFour) {
            if (aft.bucket) s3BlockedBuckets[String(aft.bucket)] = true;
            if (rc.name) s3BlockNames[String(rc.name)] = true;
          }
        }
      }
    });

    var resourceSummary = [];

    changes.forEach(function (rc) {
      var addr = String(rc.address || ((rc.type || "resource") + "." + (rc.name || "unnamed")));
      var rtype = String(rc.type || "").toLowerCase();
      var rname = String(rc.name || "");
      var ch = rc.change || {};
      var actionKind = classifyActions(ch.actions);
      var after = ch.after && typeof ch.after === "object" ? ch.after : null;
      var isStateful = Boolean(statefulSet[rtype]);

      if (actionCounts[actionKind] !== undefined) actionCounts[actionKind] += 1;
      else actionCounts.noop += 1;

      // (a) Stateful DESTROY or REPLACE
      if (isStateful && (actionKind === "delete" || actionKind === "replace")) {
        addFinding({
          ruleId: "TF-STATEFUL-DESTROY",
          category: "stateful_destroy",
          severity: sev.stateful_destroy || "CRITICAL",
          address: addr,
          resourceType: rtype,
          action: actionKind,
          title: "Stateful resource scheduled for " + actionKind.toUpperCase(),
          evidence: "Terraform plans to " + actionKind + " stateful resource '" + addr + "' (" + rtype + "), risking irreversible data loss or downtime.",
          remediation: "Add lifecycle { prevent_destroy = true }, verify snapshots/backups, or refactor the attribute forcing replacement."
        });
      }

      // Skip after-state checks when deleting only
      if (actionKind === "delete" || !after) {
        resourceSummary.push({ address: addr, type: rtype, action: actionKind, stateful: isStateful });
        return;
      }

      // (b) AWS IAM Wildcard Policies & AdministratorAccess
      if (
        rtype === "aws_iam_policy" ||
        rtype === "aws_iam_role_policy" ||
        rtype === "aws_iam_user_policy" ||
        rtype === "aws_iam_group_policy" ||
        rtype === "aws_iam_role"
      ) {
        var polDoc = parsePolicyJson(after.policy || after.assume_role_policy);
        var stmts = polDoc ? toArray(polDoc.Statement) : [];
        stmts.forEach(function (st, stIdx) {
          if (!st || String(st.Effect || "").toLowerCase() !== "allow") return;
          var acts = toArray(st.Action).map(String);
          var resList = toArray(st.Resource).map(String);
          var hasFullStarAction = acts.some(function (a) { return a === "*" || a.toLowerCase() === "iam:*"; });
          var hasServiceWildcard = acts.some(function (a) { return a.indexOf(":*") >= 0; });
          var hasStarResource = resList.some(function (r) { return r === "*"; });

          if (hasFullStarAction && hasStarResource) {
            addFinding({
              ruleId: "TF-IAM-WILDCARD-FULL",
              category: "iam_wildcard",
              severity: sev.iam_wildcard_full || "CRITICAL",
              address: addr,
              resourceType: rtype,
              action: actionKind,
              title: "IAM Allow policy grants wildcard Action '*' on Resource '*'",
              evidence: "Statement #" + (stIdx + 1) + " (" + (st.Sid || "unnamed") + ") permits Action=" + JSON.stringify(acts) + " on Resource=" + JSON.stringify(resList) + ".",
              remediation: "Scope Action to minimum required API operations and restrict Resource to explicit ARNs."
            });
          } else if ((hasFullStarAction || hasServiceWildcard) && hasStarResource) {
            addFinding({
              ruleId: "TF-IAM-WILDCARD-BROAD",
              category: "iam_wildcard",
              severity: sev.iam_wildcard_broad || "HIGH",
              address: addr,
              resourceType: rtype,
              action: actionKind,
              title: "IAM policy grants broad service wildcard on Resource '*'",
              evidence: "Statement #" + (stIdx + 1) + " permits Action=" + JSON.stringify(acts) + " on Resource='*'.",
              remediation: "Replace service:* with explicit least-privilege actions and scope Resource ARNs."
            });
          }
        });
      }

      if (
        rtype === "aws_iam_role_policy_attachment" ||
        rtype === "aws_iam_user_policy_attachment" ||
        rtype === "aws_iam_group_policy_attachment"
      ) {
        var arn = String(after.policy_arn || "");
        if (adminArns[arn.toLowerCase()] || /AdministratorAccess/i.test(arn)) {
          addFinding({
            ruleId: "TF-IAM-ADMIN-ATTACH",
            category: "iam_wildcard",
            severity: sev.iam_wildcard_full || "CRITICAL",
            address: addr,
            resourceType: rtype,
            action: actionKind,
            title: "Privileged AWS managed admin policy attached",
            evidence: "Attaches managed policy '" + arn + "' to target principal (" + (after.role || after.user || after.group || "principal") + ").",
            remediation: "Replace AdministratorAccess with a scoped customer-managed IAM policy and permission boundary."
          });
        }
      }

      // (c) Public S3 Buckets / Missing or Weak aws_s3_bucket_public_access_block
      if (rtype === "aws_s3_bucket" || rtype === "aws_s3_bucket_acl") {
        var acl = String(after.acl || "").toLowerCase();
        if (acl === "public-read" || acl === "public-read-write" || acl === "authenticated-read") {
          addFinding({
            ruleId: "TF-S3-PUBLIC-ACL",
            category: "s3_public",
            severity: sev.s3_public_acl_or_unblocked || "CRITICAL",
            address: addr,
            resourceType: rtype,
            action: actionKind,
            title: "S3 bucket configured with public ACL ('" + acl + "')",
            evidence: "Bucket '" + (after.bucket || rname) + "' sets acl='" + acl + "', exposing objects publicly.",
            remediation: "Set acl='private', disable bucket ACLs via BucketOwnerEnforced, and attach aws_s3_bucket_public_access_block."
          });
        }
        if (rtype === "aws_s3_bucket") {
          var bktName = String(after.bucket || "");
          var hasBlock = Boolean((bktName && s3BlockedBuckets[bktName]) || (rname && s3BlockNames[rname]));
          if (!hasBlock) {
            addFinding({
              ruleId: "TF-S3-NO-PUBLIC-BLOCK",
              category: "s3_public",
              severity: sev.s3_missing_public_access_block || "HIGH",
              address: addr,
              resourceType: rtype,
              action: actionKind,
              title: "S3 bucket missing matching aws_s3_bucket_public_access_block",
              evidence: "No aws_s3_bucket_public_access_block with all 4 public-block flags enabled was found for bucket '" + (bktName || addr) + "'.",
              remediation: "Provision aws_s3_bucket_public_access_block with block_public_acls, ignore_public_acls, block_public_policy, and restrict_public_buckets = true."
            });
          }
        }
      }

      if (rtype === "aws_s3_bucket_public_access_block") {
        var disabledFlags = ["block_public_acls", "ignore_public_acls", "block_public_policy", "restrict_public_buckets"].filter(function (f) {
          return after[f] !== true;
        });
        if (disabledFlags.length > 0) {
          addFinding({
            ruleId: "TF-S3-PUBLIC-BLOCK-WEAK",
            category: "s3_public",
            severity: sev.s3_public_acl_or_unblocked || "CRITICAL",
            address: addr,
            resourceType: rtype,
            action: actionKind,
            title: "S3 Public Access Block has disabled guardrails",
            evidence: "Flags not set to true: " + disabledFlags.join(", ") + " on bucket '" + (after.bucket || rname) + "'.",
            remediation: "Set all 4 S3 Public Access Block flags to true."
          });
        }
      }

      // (d) Open 0.0.0.0/0 or ::/0 Security Group Ingress on SSH(22)/RDP(3389)/DB(5432,3306)
      if (rtype === "aws_security_group") {
        var ingressRules = toArray(after.ingress);
        ingressRules.forEach(function (ing) {
          if (!ing) return;
          var cidrs = toArray(ing.cidr_blocks).concat(toArray(ing.ipv6_cidr_blocks));
          var worldCidrs = cidrs.filter(isWorldCidr);
          if (!worldCidrs.length) return;
          sensitivePorts.forEach(function (sp) {
            if (portOverlaps(ing.from_port, ing.to_port, ing.protocol, sp.port)) {
              addFinding({
                ruleId: "TF-SG-OPEN-" + sp.port,
                category: "sg_open_ports",
                severity: sev.sg_open_sensitive_port || "CRITICAL",
                address: addr,
                resourceType: rtype,
                action: actionKind,
                title: "Open " + worldCidrs.join("/") + " ingress on " + sp.label + " (port " + sp.port + ")",
                evidence: "Ingress rule (" + ing.from_port + "-" + ing.to_port + "/" + (ing.protocol || "tcp") + ") exposes port " + sp.port + " to " + worldCidrs.join(", ") + ".",
                remediation: "Restrict CIDR to private VPC/VPN ranges or replace direct SSH/RDP with AWS SSM Session Manager."
              });
            }
          });
        });
      }

      if (rtype === "aws_security_group_rule" || rtype === "aws_vpc_security_group_ingress_rule") {
        var isIngress = rtype === "aws_vpc_security_group_ingress_rule" || String(after.type || "").toLowerCase() === "ingress";
        if (isIngress) {
          var rCidrs = toArray(after.cidr_blocks).concat(toArray(after.ipv6_cidr_blocks)).concat(after.cidr_ipv4 ? [after.cidr_ipv4] : []).concat(after.cidr_ipv6 ? [after.cidr_ipv6] : []);
          var rWorld = rCidrs.filter(isWorldCidr);
          if (rWorld.length) {
            sensitivePorts.forEach(function (sp) {
              if (portOverlaps(after.from_port, after.to_port, after.protocol || after.ip_protocol, sp.port)) {
                addFinding({
                  ruleId: "TF-SG-OPEN-" + sp.port,
                  category: "sg_open_ports",
                  severity: sev.sg_open_sensitive_port || "CRITICAL",
                  address: addr,
                  resourceType: rtype,
                  action: actionKind,
                  title: "Open " + rWorld.join("/") + " ingress rule on " + sp.label + " (port " + sp.port + ")",
                  evidence: "Standalone ingress rule (" + after.from_port + "-" + after.to_port + ") exposes " + sp.label + " port " + sp.port + " to " + rWorld.join(", ") + ".",
                  remediation: "Limit ingress to internal security group IDs or corporate VPN CIDRs."
                });
              }
            });
          }
        }
      }

      // (e) Unencrypted RDS / EBS storage
      if ((rtype === "aws_db_instance" || rtype === "aws_rds_cluster") && after.storage_encrypted === false) {
        addFinding({
          ruleId: "TF-RDS-UNENCRYPTED",
          category: "unencrypted_storage",
          severity: sev.storage_unencrypted || "HIGH",
          address: addr,
          resourceType: rtype,
          action: actionKind,
          title: "RDS storage encryption disabled",
          evidence: "'" + addr + "' has storage_encrypted = false.",
          remediation: "Set storage_encrypted = true with a customer-managed AWS KMS key."
        });
      }

      if (rtype === "aws_ebs_volume" && after.encrypted === false) {
        addFinding({
          ruleId: "TF-EBS-UNENCRYPTED",
          category: "unencrypted_storage",
          severity: sev.storage_unencrypted || "HIGH",
          address: addr,
          resourceType: rtype,
          action: actionKind,
          title: "EBS volume encryption disabled",
          evidence: "'" + addr + "' provisions an unencrypted EBS volume (encrypted = false).",
          remediation: "Set encrypted = true and enable default EBS encryption at the AWS account region level."
        });
      }

      if (rtype === "aws_instance") {
        toArray(after.root_block_device).concat(toArray(after.ebs_block_device)).forEach(function (bd) {
          if (bd && bd.encrypted === false) {
            addFinding({
              ruleId: "TF-EC2-BLOCK-UNENCRYPTED",
              category: "unencrypted_storage",
              severity: sev.storage_unencrypted || "HIGH",
              address: addr,
              resourceType: rtype,
              action: actionKind,
              title: "EC2 block device encryption disabled",
              evidence: "Block device on '" + addr + "' sets encrypted = false.",
              remediation: "Set encrypted = true on root_block_device and ebs_block_device."
            });
          }
        });
      }

      // (f) Missing deletion_protection
      if ((rtype === "aws_db_instance" || rtype === "aws_rds_cluster") && after.deletion_protection !== true) {
        addFinding({
          ruleId: "TF-DELETION-PROTECTION",
          category: "deletion_protection",
          severity: sev.deletion_protection_missing || "MEDIUM",
          address: addr,
          resourceType: rtype,
          action: actionKind,
          title: "RDS deletion_protection is not enabled",
          evidence: "'" + addr + "' sets deletion_protection = " + String(after.deletion_protection) + ".",
          remediation: "Enable deletion_protection = true on production databases."
        });
      }

      if (rtype === "aws_dynamodb_table" && after.deletion_protection_enabled !== true) {
        addFinding({
          ruleId: "TF-DELETION-PROTECTION",
          category: "deletion_protection",
          severity: sev.deletion_protection_missing || "MEDIUM",
          address: addr,
          resourceType: rtype,
          action: actionKind,
          title: "DynamoDB deletion_protection_enabled is not enabled",
          evidence: "'" + addr + "' sets deletion_protection_enabled = " + String(after.deletion_protection_enabled) + ".",
          remediation: "Set deletion_protection_enabled = true to guard against accidental table drops."
        });
      }

      if (rtype === "aws_lb" && after.enable_deletion_protection !== true) {
        addFinding({
          ruleId: "TF-DELETION-PROTECTION",
          category: "deletion_protection",
          severity: sev.deletion_protection_missing || "MEDIUM",
          address: addr,
          resourceType: rtype,
          action: actionKind,
          title: "Load balancer enable_deletion_protection is not enabled",
          evidence: "'" + addr + "' sets enable_deletion_protection = " + String(after.enable_deletion_protection) + ".",
          remediation: "Set enable_deletion_protection = true on production load balancers."
        });
      }

      resourceSummary.push({ address: addr, type: rtype, action: actionKind, stateful: isStateful });
    });

    findings.sort(function (a, b) {
      var diff = (SEVERITY_RANK[b.severity] || 0) - (SEVERITY_RANK[a.severity] || 0);
      if (diff !== 0) return diff;
      return a.address.localeCompare(b.address);
    });

    var counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0 };
    findings.forEach(function (f) {
      if (counts[f.severity] !== undefined) counts[f.severity] += 1;
    });

    var verdict = "CLEAR";
    var verdictTitle = "CLEAR — Low Blast Radius (Ready for Peer Review)";
    var verdictDesc = "Zero CRITICAL, HIGH, or MEDIUM policy violations detected in this Terraform plan.";
    if (counts.CRITICAL > 0) {
      verdict = "BLOCK";
      verdictTitle = "BLOCK APPLY — CRITICAL Blast Radius Detected";
      verdictDesc = counts.CRITICAL + " CRITICAL finding(s) require remediation or formal break-glass exception before terraform apply.";
    } else if (counts.HIGH > 0 || counts.MEDIUM > 0) {
      verdict = "REVIEW";
      verdictTitle = "REVIEW REQUIRED — Security & Hardening Warnings";
      verdictDesc = counts.HIGH + " HIGH and " + counts.MEDIUM + " MEDIUM finding(s) detected. Review before merging.";
    }

    resourceSummary.forEach(function (r) {
      r.findingCount = findingsByAddress[r.address] || 0;
    });

    return {
      terraformVersion: String(planObj.terraform_version || "unknown"),
      formatVersion: String(planObj.format_version || "unknown"),
      verdict: verdict,
      verdictTitle: verdictTitle,
      verdictDesc: verdictDesc,
      counts: counts,
      categoryCounts: categoryCounts,
      actionCounts: actionCounts,
      totalResources: resourceSummary.length,
      findings: findings,
      resources: resourceSummary
    };
  }

  function buildSarif(auditResult) {
    var ruleMap = {};
    var rulesArr = [];
    auditResult.findings.forEach(function (f) {
      if (!ruleMap[f.ruleId]) {
        ruleMap[f.ruleId] = true;
        rulesArr.push({
          id: f.ruleId,
          shortDescription: { text: f.title },
          help: { text: f.remediation },
          properties: { securitySeverity: f.severity }
        });
      }
    });

    var levelMap = { CRITICAL: "error", HIGH: "error", MEDIUM: "warning" };
    return {
      $schema: "https://json.schemastore.org/sarif-2.1.0.json",
      version: "2.1.0",
      runs: [
        {
          tool: {
            driver: {
              name: "MAO Terraform Plan Auditor (L2D-06)",
              version: "1.0.0",
              rules: rulesArr
            }
          },
          results: auditResult.findings.map(function (f) {
            return {
              ruleId: f.ruleId,
              level: levelMap[f.severity] || "warning",
              message: { text: f.title + " — " + f.evidence + " Remediation: " + f.remediation },
              locations: [
                {
                  logicalLocations: [
                    {
                      name: f.address,
                      fullyQualifiedName: f.address,
                      kind: f.resourceType
                    }
                  ]
                }
              ],
              properties: {
                severity: f.severity,
                action: f.action,
                category: f.category
              }
            };
          })
        }
      ]
    };
  }

  function buildOwaspCsv(auditResult) {
    var headers = ["severity", "rule_id", "resource_address", "resource_type", "action", "title", "evidence", "remediation"];
    var lines = [headers.join(",")];
    auditResult.findings.forEach(function (f) {
      lines.push([
        owaspCsvCell(f.severity),
        owaspCsvCell(f.ruleId),
        owaspCsvCell(f.address),
        owaspCsvCell(f.resourceType),
        owaspCsvCell(f.action),
        owaspCsvCell(f.title),
        owaspCsvCell(f.evidence),
        owaspCsvCell(f.remediation)
      ].join(","));
    });
    return lines.join("\r\n") + "\r\n";
  }

  var engine = {
    defaultPolicyRules: defaultPolicyRules,
    dangerousProdPlanDemo: dangerousProdPlanDemo,
    hardenedProdPlanDemo: hardenedProdPlanDemo,
    auditPlan: auditPlan,
    buildSarif: buildSarif,
    buildOwaspCsv: buildOwaspCsv,
    owaspCsvCell: owaspCsvCell
  };
  root.TfAuditorEngine = engine;
  if (typeof module !== "undefined" && module.exports) module.exports = engine;

})(typeof globalThis !== "undefined" ? globalThis : this);
