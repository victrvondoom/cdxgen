import { assert, describe, it } from "poku";

import { postProcess } from "../stages/postgen/postgen.js";
import { applyEffectiveTlsKeyExchange } from "./effectiveTlsKeyExchange.js";
import {
  parseTlsGroupSettings,
  tlsGroupConfigComponent,
} from "./tlsGroupConfig.js";

const key = (name) => `cdx:crypto:tls:${name}`;
const properties = (entries) =>
  Object.entries(entries).map(([name, value]) => ({ name: key(name), value }));
const tlsValue = (subject, name) =>
  subject.properties?.find((property) => property.name === key(name))?.value;

describe("effective TLS key exchange", () => {
  it("resolves only same-subject evidence, with observed > configured > default", () => {
    const target = {
      name: "linked service",
      properties: properties({
        defaultKeyExchange: "hybrid-pq",
        configuredGroups: "prime256v1",
      }),
    };
    const bom = { services: [{ name: "outer", services: [target] }] };
    applyEffectiveTlsKeyExchange(bom);
    assert.equal(tlsValue(target, "effectiveKeyExchange"), "classical");
    assert.equal(tlsValue(target, "effectiveSource"), "configured");
    assert.equal(
      tlsValue(target, "effectiveConflict"),
      "configured:classical vs default:hybrid-pq",
    );
    target.properties.push(
      ...properties({ negotiatedGroup: "X25519MLKEM768" }),
    );
    applyEffectiveTlsKeyExchange(bom);
    assert.equal(tlsValue(target, "effectiveKeyExchange"), "hybrid-pq");
    assert.equal(tlsValue(target, "effectiveSource"), "observed");
    assert.match(
      tlsValue(target, "effectiveConflict"),
      /observed:hybrid-pq vs configured:classical/u,
    );
    const before = structuredClone(bom);
    applyEffectiveTlsKeyExchange(bom);
    assert.deepEqual(bom, before);
  });

  it("keeps ambiguous, mixed, experimental and KEM-only evidence distinct", () => {
    for (const [entries, extra, expected, source] of [
      [
        {
          configuredGroups: "DEFAULT,future-group",
          defaultKeyExchange: "hybrid-pq",
        },
        [],
        "unknown",
        "configured",
      ],
      [
        { configuredGroups: "x25519", defaultKeyExchange: "hybrid-pq" },
        [{ name: "cdx:crypto:runtimeConfigurable", value: "true" }],
        "unknown",
        "configured",
      ],
      [
        { negotiatedGroup: "0xfe31", configuredGroups: "x25519" },
        [],
        "unknown",
        "observed",
      ],
      [
        { configuredGroups: "X25519MLKEM768,secp256r1" },
        [],
        "mixed",
        "configured",
      ],
      [
        { negotiatedGroup: "x25519" },
        properties({ negotiatedGroup: "X25519MLKEM768" }),
        "mixed",
        "observed",
      ],
      [
        { negotiatedGroup: "X25519Kyber768Draft00" },
        [],
        "pre-standard-hybrid",
        "observed",
      ],
      [{ negotiatedGroup: "MLKEM768" }, [], "post-quantum-only", "observed"],
      [
        { pqOutcome: "not-offered", offeredGroups: "x25519" },
        [],
        undefined,
        undefined,
      ],
    ]) {
      const subject = { properties: [...properties(entries), ...extra] };
      applyEffectiveTlsKeyExchange({ components: [subject] });
      assert.equal(tlsValue(subject, "effectiveKeyExchange"), expected);
      assert.equal(tlsValue(subject, "effectiveSource"), source);
    }
  });

  it("does not treat the remainder of an edited OpenSSL default list as complete", () => {
    const path = "etc/nginx/nginx.conf";
    const parsed = parseTlsGroupSettings(
      "nginx",
      "ssl_ecdh_curve DEFAULT:-X25519MLKEM768:secp384r1;",
    );
    assert.deepEqual(parsed.groups, ["secp384r1"]);
    assert.equal(parsed.partialGroups, true);
    const component = tlsGroupConfigComponent("nginx", path, parsed);
    applyEffectiveTlsKeyExchange({ components: [component] });
    assert.equal(tlsValue(component, "effectiveKeyExchange"), "unknown");
    assert.equal(tlsValue(component, "effectiveSource"), "configured");
  });

  it("does not call an allowed classical fallback a configuration conflict", () => {
    const subject = {
      properties: properties({
        configuredGroups: "X25519MLKEM768,x25519",
        negotiatedGroup: "x25519",
      }),
    };
    applyEffectiveTlsKeyExchange({ services: [subject] });
    assert.equal(tlsValue(subject, "effectiveKeyExchange"), "classical");
    assert.equal(tlsValue(subject, "effectiveSource"), "observed");
    assert.equal(tlsValue(subject, "effectiveConflict"), undefined);
  });

  it("keeps nginx configuration, OpenSSL defaults and an outbound trace in their own scopes", async () => {
    const path = "etc/nginx/nginx.conf";
    const parsed = parseTlsGroupSettings("nginx", "ssl_ecdh_curve prime256v1;");
    const config = tlsGroupConfigComponent("nginx", path, parsed);
    const library = {
      "bom-ref": "openssl-library",
      type: "library",
      name: "openssl",
      purl: "pkg:deb/debian/openssl@3.5.3",
      version: "3.5.3",
    };
    const service = {
      "bom-ref": "outbound-peer",
      name: "outbound peer",
      properties: properties({ negotiatedGroup: "X25519MLKEM768" }),
    };
    const data = await postProcess(
      {
        bomJson: {
          bomFormat: "CycloneDX",
          specVersion: "1.7",
          version: 1,
          metadata: {
            component: {
              name: "fixture",
              type: "application",
              "bom-ref": "root",
            },
          },
          components: [config, library],
          services: [service],
        },
      },
      { specVersion: 1.7, licenseEnhance: false },
    );
    const subjects = [...data.bomJson.components, ...data.bomJson.services];
    const check = (ref, classification, source) => {
      const subject = subjects.find((item) => item["bom-ref"] === ref);
      assert.equal(tlsValue(subject, "effectiveKeyExchange"), classification);
      assert.equal(tlsValue(subject, "effectiveSource"), source);
      assert.equal(tlsValue(subject, "effectiveConflict"), undefined);
    };
    check(config["bom-ref"], "classical", "configured");
    check(library["bom-ref"], "hybrid-pq", "default");
    check(service["bom-ref"], "hybrid-pq", "observed");
  });
});
