import { assert, describe, it } from "poku";

import { postProcess } from "../stages/postgen/postgen.js";
import { applyPqcLibraryReadiness } from "./pqcLibraryReadiness.js";

const FROM = "cdx:crypto:pqc:libraryReadyFrom";
const SOURCE = "cdx:crypto:pqc:libraryReadySource";
const packageId = "pkg:maven/org.bouncycastle/bcprov-jdk18on";
const library = (name, version, purl = `${packageId}@${version}?type=jar`) => ({
  type: "library",
  name,
  version,
  purl,
  "bom-ref": name,
});

describe("PQC library API upgrade hints", () => {
  it("annotates an exact older Maven purl once, including a nested provider", () => {
    const first = library("old", "1.78.1");
    const nested = library(
      "old-jdk15",
      "1.78.1",
      "pkg:maven/org.bouncycastle/bcprov-jdk15to18@1.78.1",
    );
    first.properties = [
      { name: "unrelated", value: "retained" },
      { name: FROM, value: "stale" },
    ];
    const bom = { components: [first, { components: [nested] }] };
    applyPqcLibraryReadiness(bom);
    applyPqcLibraryReadiness(bom);
    assert.deepStrictEqual(
      first.properties.filter(({ name }) => name === FROM),
      [{ name: FROM, value: "1.79" }],
    );
    assert.ok(first.properties.some(({ name }) => name === "unrelated"));
    assert.ok(
      first.properties.some(
        ({ name, value }) =>
          name === SOURCE && value.includes("bouncy-castle-java-1-79"),
      ),
    );
    assert.ok(
      nested.properties.some(
        ({ name, value }) => name === FROM && value === "1.79",
      ),
    );
  });

  it("does not guess for unsupported packages, current releases or ambiguous versions", () => {
    const components = [
      library("ready", "1.79"),
      library("later", "1.80"),
      library("same", "1.79.0"),
      library("prerelease", "1.79-SNAPSHOT"),
      library("vendor", "1.78.1-redhat"),
      library("range", "[1.70,2.0)"),
      library("mismatch", "1.78.1", `${packageId}@1.80`),
      library(
        "unrelated",
        "1.78.1",
        "pkg:maven/org.example/bcprov-jdk18on@1.78.1",
      ),
      library(
        "legacy",
        "1.78.1",
        "pkg:maven/org.bouncycastle/bcprov-jdk15on@1.78.1",
      ),
    ];
    applyPqcLibraryReadiness({ components });
    assert.ok(components.every(({ properties }) => properties === undefined));
  });

  it("is wired into crypto inventory generation and leaves ordinary BOMs alone", async () => {
    const makeBom = () => ({
      bomJson: {
        bomFormat: "CycloneDX",
        specVersion: "1.7",
        version: 1,
        metadata: {
          component: { type: "application", name: "demo", "bom-ref": "demo" },
        },
        components: [library("older-provider", "1.78.1")],
      },
    });
    const options = { specVersion: 1.7, licenseEnhance: false };
    const ordinary = await postProcess(makeBom(), options);
    const crypto = await postProcess(makeBom(), {
      ...options,
      includeCrypto: true,
    });
    assert.ok(
      !ordinary.bomJson.components[0].properties?.some(
        ({ name }) => name === FROM,
      ),
    );
    assert.ok(
      crypto.bomJson.components[0].properties.some(
        ({ name, value }) => name === FROM && value === "1.79",
      ),
    );
  });
});
