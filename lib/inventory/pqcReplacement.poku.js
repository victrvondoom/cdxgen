import { assert, describe, it } from "poku";

import { classifyPqcCryptoAsset } from "./pqcMigration.js";
import { applyPqcReplacementHints } from "./pqcReplacement.js";

const makeAlgorithm = (name, oid, algorithmProperties, sources = []) => ({
  type: "cryptographic-asset",
  name,
  cryptoProperties: { assetType: "algorithm", oid, algorithmProperties },
  properties: sources.map((value) => ({
    name: "cdx:crypto:sourceType",
    value,
  })),
});

const index = (asset) =>
  Object.fromEntries(asset.properties.map(({ name, value }) => [name, value]));

const names = {
  replacement: "cdx:crypto:pqc:replacement",
  role: "cdx:crypto:pqc:replacementRole",
  api: "cdx:crypto:pqc:replacementApi",
  runtime: "cdx:crypto:pqc:replacementMinRuntime",
  standard: "cdx:crypto:pqc:replacementStandard",
  apiSource: "cdx:crypto:pqc:replacementApiSource",
};

describe("role-aware PQC hints", () => {
  it("does not infer a role from the same generic RSA OID, size, or keygen alone", () => {
    const oid = "1.2.840.113549.1.1.1";
    const functions = [
      ["keygen"],
      ["keygen", "sign", "verify"],
      ["encapsulate"],
      ["encrypt"],
      ["sign", "encapsulate"],
      ["sign", "decrypt"],
    ];
    const assets = functions.map((cryptoFunctions) =>
      makeAlgorithm("RSA-2048", oid, { cryptoFunctions }),
    );
    const initial = assets.map((asset) => classifyPqcCryptoAsset(asset));
    applyPqcReplacementHints({ components: assets });
    assert.deepEqual(
      assets.map((asset) => index(asset)[names.replacement]),
      [undefined, "ML-DSA-65", "ML-KEM-768", undefined, undefined, undefined],
    );
    assert.deepEqual(
      assets.map((asset) => classifyPqcCryptoAsset(asset)),
      initial,
    );
  });

  it("uses the native registry names and separate Node API introduction versions", () => {
    const ecdh = makeAlgorithm(
      "ECDH-P256",
      "1.3.132.1.12",
      {
        algorithmFamily: "ECDH",
        primitive: "key-agree",
        cryptoFunctions: ["keygen"],
      },
      ["js-ast:node:crypto.createECDH"],
    );
    const pss = makeAlgorithm(
      "RSASSA-PSS",
      "1.2.840.113549.1.1.10",
      { primitive: "signature" },
      ["js-ast:node:crypto.sign", "js-ast:node:crypto.verify"],
    );
    const bom = { components: [{ components: [ecdh, pss] }] };
    applyPqcReplacementHints(bom);
    assert.equal(index(ecdh)[names.replacement], "ML-KEM-768");
    assert.equal(index(ecdh)[names.role], "key-establishment");
    assert.equal(
      index(ecdh)[names.standard],
      "https://doi.org/10.6028/NIST.FIPS.203",
    );
    assert.equal(index(ecdh)[names.api], "generateKeyPairSync('ml-kem-768')");
    assert.equal(index(ecdh)[names.runtime], "node@24.7.0");
    assert.match(index(ecdh)[names.apiSource], /^https:\/\/nodejs\.org\//);
    assert.equal(index(pss)[names.replacement], "ML-DSA-65");
    assert.equal(index(pss)[names.role], "signature");
    assert.equal(index(pss)[names.api], "generateKeyPairSync('ml-dsa-65')");
    assert.equal(index(pss)[names.runtime], "node@24.6.0");
    const once = structuredClone(bom);
    applyPqcReplacementHints(bom);
    assert.deepEqual(bom, once);
  });

  it("leaves OAEP data encryption, contradictory evidence and quantum-safe algorithms alone", () => {
    const assets = [
      makeAlgorithm("RSAES-OAEP", "1.2.840.113549.1.1.7", {
        cryptoFunctions: ["encrypt", "decrypt"],
      }),
      makeAlgorithm("RSASSA-PSS", "1.2.840.113549.1.1.10", {
        cryptoFunctions: ["encapsulate"],
      }),
      makeAlgorithm("ML-KEM-768", "2.16.840.1.101.3.4.4.2", {
        cryptoFunctions: ["encapsulate"],
      }),
      makeAlgorithm("AES-256", undefined, {
        algorithmFamily: "AES",
        cryptoFunctions: ["encrypt"],
      }),
    ];
    const bom = { components: assets };
    const original = structuredClone(bom);
    assert.deepEqual(applyPqcReplacementHints(bom), original);
  });

  it("does not suggest a Node API on unproven or mixed provider evidence", () => {
    const assets = [
      [],
      ["js-ast:crypto-js.sign"],
      ["js-ast:node:crypto.sign", "dosai:operation"],
    ].map((sources) =>
      makeAlgorithm("ECDSA-SHA256", "1.2.840.10045.4.3.2", {}, sources),
    );
    applyPqcReplacementHints({ components: assets });
    for (const asset of assets) {
      assert.equal(index(asset)[names.replacement], "ML-DSA-65");
      assert.equal(index(asset)[names.api], undefined);
      assert.equal(index(asset)[names.runtime], undefined);
    }
  });
});
