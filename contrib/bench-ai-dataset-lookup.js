#!/usr/bin/env node
// Run: node contrib/bench-ai-dataset-lookup.js [baseline-annotator.js]
// The optional module should come from a checkout with its own dependencies.
import assert from "node:assert/strict";
import { resolve } from "node:path";
import { performance } from "node:perf_hooks";
import process from "node:process";
import { pathToFileURL } from "node:url";

import { textualMetadata } from "../lib/stages/postgen/annotator.js";

const cases = [
  ["small named", 80, 4, 3, true],
  ["large single ref", 10_000, 1, 1, false],
  ["mixed refs", 1_000, 30, 12, false],
  ["large refs", 10_000, 150, 20, false],
];
const baseline = process.argv[2]
  ? (await import(pathToFileURL(resolve(process.argv[2])).href)).textualMetadata
  : undefined;
const versions = baseline
  ? [["baseline", baseline], ["current", textualMetadata]]
  : [["current", textualMetadata]];

function fixture(packages, models, refs, named) {
  const components = Array.from({ length: packages }, (_, i) => ({
    type: "library",
    name: `package-${i}`,
    "bom-ref": `pkg-${i}`,
  }));
  for (let i = 0; i < 120; i++) {
    components.push({
      type: "data",
      name: `dataset-${i}`,
      "bom-ref": `dataset-${i}`,
    });
  }
  for (let i = 0; i < models; i++) {
    components.push({
      type: "machine-learning-model",
      name: `model-${i}`,
      modelCard: {
        modelParameters: {
          datasets: Array.from({ length: refs }, (_, j) => {
            const id = (i * refs + j) % 130;
            return named ? { name: `dataset-${id}` } : { ref: `dataset-${id}` };
          }),
        },
      },
    });
  }
  return {
    bomFormat: "CycloneDX",
    specVersion: "1.7",
    metadata: {
      timestamp: "2026-01-01T00:00:00Z",
      tools: { components: [{ name: "cdxgen" }] },
      component: { type: "application", name: "dataset-benchmark" },
    },
    components,
  };
}

function percentile(sortedValues, fraction) {
  return sortedValues[Math.ceil(sortedValues.length * fraction) - 1];
}

console.log("workload,version,p50_ms,p95_ms");
for (const [label, ...args] of cases) {
  const bom = fixture(...args);
  const expected = textualMetadata(bom);
  if (baseline) assert.equal(baseline(bom), expected, label);
  const timings = versions.map(() => []);
  for (let round = -20; round < 50; round++) {
    for (let j = 0; j < versions.length; j++) {
      const i = (j + Math.abs(round % versions.length)) % versions.length;
      const start = performance.now();
      const actual = versions[i][1](bom);
      const elapsed = performance.now() - start;
      assert.equal(actual, expected, label);
      if (round >= 0) timings[i].push(elapsed);
    }
  }
  for (const [i, [version]] of versions.entries()) {
    const values = timings[i].sort((a, b) => a - b);
    const p50 = percentile(values, 0.5).toFixed(3);
    const p95 = percentile(values, 0.95).toFixed(3);
    console.log(`${label},${version},${p50},${p95}`);
  }
}
