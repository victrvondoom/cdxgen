import { assert, describe, it } from "poku";

import {
  buildBenchmarkReports,
  evaluateAll,
  evaluateRule,
  listBenchmarks,
  resolveBenchmark,
  scoreBenchmark,
} from "./complianceEngine.js";
import { getAllComplianceRules } from "./complianceRules.js";

function richBom() {
  return {
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    serialNumber: "urn:uuid:1b671687-395b-41f5-a30f-a58921a69b79",
    metadata: {
      timestamp: "2024-02-02T00:00:00Z",
      tools: {
        components: [
          { type: "application", name: "cdxgen", version: "12.0.0" },
        ],
      },
      component: {
        name: "demo",
        version: "1.0.0",
        type: "application",
        "bom-ref": "pkg:generic/demo@1.0.0",
      },
      supplier: {
        name: "Acme",
        contact: [{ email: "psirt@example.com" }],
      },
    },
    components: [
      {
        type: "library",
        name: "lodash",
        version: "4.17.21",
        purl: "pkg:npm/lodash@4.17.21",
        "bom-ref": "pkg:npm/lodash@4.17.21",
        licenses: [{ license: { id: "MIT" } }],
        hashes: [{ alg: "SHA-256", content: "x" }],
        copyright: "© OpenJS",
      },
    ],
    dependencies: [
      { ref: "pkg:generic/demo@1.0.0", dependsOn: ["pkg:npm/lodash@4.17.21"] },
    ],
  };
}

describe("complianceEngine.resolveBenchmark/listBenchmarks", () => {
  it("resolves known aliases case-insensitively", () => {
    for (const alias of [
      "scvs",
      "scvs-l1",
      "SCVS-L2",
      "cra",
      "CISA",
      "CISA-AI",
    ]) {
      const b = resolveBenchmark(alias);
      assert.ok(b, `expected resolution for ${alias}`);
      assert.ok(typeof b.filter === "function");
    }
  });
  it("returns null for unknown aliases", () => {
    assert.strictEqual(resolveBenchmark("ntia"), null);
    assert.strictEqual(resolveBenchmark(null), null);
    assert.strictEqual(resolveBenchmark(42), null);
  });
  it("listBenchmarks exposes all aliases", () => {
    const ids = listBenchmarks().map((b) => b.id);
    assert.ok(ids.includes("scvs"));
    assert.ok(ids.includes("scvs-l1"));
    assert.ok(ids.includes("scvs-l2"));
    assert.ok(ids.includes("scvs-l3"));
    assert.ok(ids.includes("cra"));
    assert.ok(ids.includes("cisa"));
    assert.ok(ids.includes("cisa-ai"));
  });
});

describe("complianceEngine.evaluateRule", () => {
  it("marks non-automatable rules as info severity regardless of status", () => {
    const rule = getAllComplianceRules().find((r) => r.automatable === false);
    const f = evaluateRule(rule, richBom());
    assert.strictEqual(f.severity, "info");
    assert.strictEqual(f.status, "manual");
    assert.strictEqual(f.automatable, false);
  });

  it("converts a throwing rule into a fail finding", () => {
    const broken = {
      id: "TEST-001",
      name: "broken",
      description: "",
      standard: "SCVS",
      standardRefs: ["TEST-001"],
      category: "x",
      severity: "high",
      scvsLevels: [],
      automatable: true,
      evaluate: () => {
        throw new Error("boom");
      },
    };
    const f = evaluateRule(broken, {});
    assert.strictEqual(f.status, "fail");
    assert.match(f.message, /boom/);
  });
});

describe("complianceEngine.evaluateAll", () => {
  it("returns one finding per default rule with no filters", () => {
    const findings = evaluateAll(richBom());
    assert.strictEqual(
      findings.length,
      getAllComplianceRules().filter((r) => !r.optIn).length,
    );
  });

  it("filters by category", () => {
    const cra = evaluateAll(richBom(), { categories: ["compliance-cra"] });
    assert.ok(cra.length > 0);
    for (const f of cra) {
      assert.strictEqual(f.category, "compliance-cra");
    }
  });

  it("filters by benchmark alias", () => {
    const l1 = evaluateAll(richBom(), { benchmarks: ["scvs-l1"] });
    for (const f of l1) {
      assert.ok(f.scvsLevels.includes("L1"));
    }
    assert.ok(l1.length < getAllComplianceRules().length);
  });

  it("the cisa benchmark selects exactly the CISA rule set", () => {
    const cisa = evaluateAll(richBom(), { benchmarks: ["cisa"] });
    const cisaRules = getAllComplianceRules().filter(
      (r) => r.standard === "CISA" && r.category === "compliance-cisa",
    );
    assert.strictEqual(cisa.length, cisaRules.length);
    for (const f of cisa) {
      assert.strictEqual(f.standard, "CISA");
      assert.strictEqual(f.category, "compliance-cisa");
    }
  });

  it("the cisa-ai benchmark selects only the AI element rules", () => {
    const ai = evaluateAll(richBom(), { benchmarks: ["cisa-ai"] });
    const aiRules = getAllComplianceRules().filter(
      (r) => r.category === "compliance-cisa-ai",
    );
    assert.strictEqual(ai.length, aiRules.length);
    for (const f of ai) {
      assert.strictEqual(f.category, "compliance-cisa-ai");
    }
    // The plain cisa benchmark must not pick the AI rules up.
    const plain = evaluateAll(richBom(), { benchmarks: ["cisa"] });
    assert.ok(
      plain.every((f) => f.category !== "compliance-cisa-ai"),
      "cisa and cisa-ai must stay separate scorecards",
    );
  });
});

describe("complianceEngine.scoreBenchmark", () => {
  it("computes per-benchmark pass/fail/manual totals", () => {
    const findings = evaluateAll(richBom());
    const cra = resolveBenchmark("cra");
    const report = scoreBenchmark(cra, findings);
    assert.strictEqual(report.id, "cra");
    assert.strictEqual(
      report.totalControls,
      report.pass + report.fail + report.manual,
    );
    assert.ok(report.scorePct >= 0 && report.scorePct <= 100);
    // On the rich BOM every CRA rule should pass.
    assert.strictEqual(report.fail, 0);
    assert.strictEqual(report.scorePct, 100);
  });

  it("scores the cisa benchmark with one control per rule", () => {
    const findings = evaluateAll(richBom());
    const report = scoreBenchmark(resolveBenchmark("cisa"), findings);
    assert.strictEqual(report.id, "cisa");
    assert.strictEqual(report.standard, "CISA");
    assert.strictEqual(
      report.totalControls,
      report.pass + report.fail + report.manual,
    );
    assert.ok(report.totalControls >= 15);
  });

  it("scores 0% when all automatable rules fail", () => {
    const scvs = resolveBenchmark("scvs-l1");
    const empty = { bomFormat: "CycloneDX", specVersion: "1.6" };
    const findings = evaluateAll(empty);
    const report = scoreBenchmark(scvs, findings);
    assert.ok(report.fail > 0);
    assert.ok(report.scorePct < 100);
  });
});

describe("complianceEngine.buildBenchmarkReports", () => {
  it("returns every benchmark when none requested", () => {
    const findings = evaluateAll(richBom());
    const reports = buildBenchmarkReports(findings);
    assert.strictEqual(
      reports.length,
      listBenchmarks().filter((b) => !b.optIn).length,
    );
  });
  it("returns only requested benchmarks and skips unknown aliases", () => {
    const findings = evaluateAll(richBom());
    const reports = buildBenchmarkReports(findings, ["scvs-l1", "unknown"]);
    assert.strictEqual(reports.length, 1);
    assert.strictEqual(reports[0].id, "scvs-l1");
  });
});

describe("CBOM completeness benchmark", () => {
  const asset = (ref, oid, primitive, parameterSetIdentifier) => ({
    "bom-ref": ref,
    name: ref,
    type: "cryptographic-asset",
    cryptoProperties: {
      assetType: "algorithm",
      oid,
      algorithmProperties: { primitive, parameterSetIdentifier },
    },
  });
  const kem = "2.16.840.1.101.3.4.4.2";
  const sha256 = "2.16.840.1.101.3.4.2.1";
  const options = { benchmarks: ["cbom-completeness"] };
  const findings = (bom) =>
    Object.fromEntries(
      evaluateAll(bom, options).map((finding) => [finding.ruleId, finding]),
    );

  it("does not change default reports and is selectable by category", () => {
    const bom = { components: [asset("kem", kem, "kem")] };
    const defaultFindings = evaluateAll(bom);
    assert.ok(!defaultFindings.some((f) => f.category === "compliance-cbom"));
    assert.ok(
      !buildBenchmarkReports(defaultFindings).some(
        (b) => b.id === "cbom-completeness",
      ),
    );
    assert.strictEqual(
      evaluateAll(bom, { categories: ["compliance-cbom"] }).length,
      3,
    );
  });

  it("finds missing OIDs, unknown primitives, and incomplete or conflicting PQ parameter sets", () => {
    const bom = {
      specVersion: "1.7",
      components: [
        asset("kem-missing", kem, "kem"),
        asset("missing-oid", undefined, "unknown"),
        {
          type: "application",
          name: "workspace",
          components: [
            asset("kem-wrong", kem, "kem", "512"),
            asset("kem-blank", kem, "kem", " "),
            asset("classical-hash", sha256, "hash"),
            { ...asset("ignored", undefined, undefined), scope: "excluded" },
            null,
          ],
        },
      ],
    };
    const results = findings(bom);
    assert.deepStrictEqual(results["CBOM-001"].locations, [
      { bomRef: "missing-oid" },
    ]);
    assert.deepStrictEqual(results["CBOM-002"].locations, [
      { bomRef: "missing-oid" },
    ]);
    assert.deepStrictEqual(results["CBOM-003"].locations, [
      { bomRef: "kem-missing" },
      { bomRef: "kem-wrong" },
      { bomRef: "kem-blank" },
    ]);
    assert.strictEqual(results["CBOM-003"].status, "fail");
  });

  it("checks metadata component children and normalizes whitespace before OID lookup", () => {
    const results = findings({
      metadata: {
        component: {
          type: "application",
          name: "project",
          components: [
            asset("malformed-oid", "unavailable", "kem", "768"),
            asset("padded-oid", ` ${kem} `, "kem"),
          ],
        },
      },
    });
    assert.deepStrictEqual(results["CBOM-001"].locations, [
      { bomRef: "malformed-oid" },
    ]);
    assert.deepStrictEqual(results["CBOM-003"].locations, [
      { bomRef: "padded-oid" },
    ]);
  });

  it("passes well-described algorithms and does not require a set for a composite OID without one", () => {
    const bom = {
      specVersion: "1.6",
      components: [
        asset("kem", kem, "kem", "768"),
        asset("hash", sha256, "hash"),
        asset("composite", "1.3.6.1.5.5.7.6.37", "signature"),
      ],
    };
    const selected = evaluateAll(bom, options);
    assert.strictEqual(selected.length, 3);
    assert.ok(selected.every(({ status }) => status === "pass"));
    const [scorecard] = buildBenchmarkReports(selected, options.benchmarks);
    assert.strictEqual(scorecard.scorePct, 100);
  });

  it("reports absence as manual rather than passing an unassessed inventory", () => {
    const selected = evaluateAll({ components: [] }, options);
    assert.strictEqual(selected.length, 3);
    assert.ok(selected.every(({ status }) => status === "manual"));
    assert.strictEqual(
      findings({ components: [asset("hash", sha256, "hash")] })["CBOM-003"]
        .status,
      "manual",
    );
    const [scorecard] = buildBenchmarkReports(selected, options.benchmarks);
    assert.strictEqual(scorecard.automatable, 0);
    assert.strictEqual(scorecard.manual, 3);
  });
});
