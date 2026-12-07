import { build } from "@cdxgen/cdx-purl";
import { assert, describe, it } from "poku";

import { applySshKeyExchangeDefaults } from "./sshKeyExchange.js";

const values = (component) =>
  Object.fromEntries(
    (component.properties || []).map(({ name, value }) => [
      name.replace("cdx:crypto:ssh:", ""),
      value,
    ]),
  );

const sntrup = "sntrup761x25519-sha512";
const oldSntrup = `${sntrup}@openssh.com`;
const mlkem = "mlkem768x25519-sha256";

describe("upstream OpenSSH proposals", () => {
  it("distinguishes hybrid availability from first preference", () => {
    for (const [version, category, preferred, offers] of [
      ["1:8.9p1-3ubuntu0.12", "classical", "curve25519-sha256", [oldSntrup]],
      ["1:9.0p1-1", "sntrup761-hybrid", oldSntrup, [oldSntrup]],
      ["9.8p1-1", "sntrup761-hybrid", oldSntrup, [oldSntrup]],
      ["9.9p2-1", "sntrup761-hybrid", sntrup, [sntrup, oldSntrup, mlkem]],
      ["1:10.0p2-7+deb13u4", "mlkem-hybrid", mlkem, [mlkem, sntrup, oldSntrup]],
      ["10.6p1", "mlkem-hybrid", mlkem, [mlkem, sntrup, oldSntrup]],
    ]) {
      const component = {
        purl: build({
          type: "deb",
          namespace: "debian",
          name: "openssh-client",
          version,
        }),
      };
      applySshKeyExchangeDefaults({ components: [component] });
      const props = values(component);
      assert.equal(props.defaultPreferredClass, category, version);
      assert.equal(props.defaultPreferred, preferred);
      assert.equal(props.defaultHybridOffers, offers.join(","));
      assert.equal(props.defaultPackageRole, "client");
      assert.match(props.defaultSource, /^https:\/\/github\.com\/openssh\//u);
      assert.equal(props.negotiatedGroup, undefined);
      assert.equal(props.effectivePreferred, undefined);
    }
  });

  it("recognizes distro variants and keeps their role and existing properties", () => {
    const apk = {
      name: "openssh-server-pam",
      version: "9.9_p2-r0",
      purl: "pkg:apk/alpine/openssh-server-pam@9.9_p2-r0",
      properties: [{ name: "evidence", value: "keep" }],
    };
    const rpm = { purl: "pkg:rpm/fedora/openssh-clients@9.0p1-6.el9" };
    const packageList = { components: [{ components: [apk] }, rpm] };
    applySshKeyExchangeDefaults(packageList);
    assert.equal(values(apk).defaultPackageRole, "server");
    assert.equal(values(apk).defaultPreferred, sntrup);
    assert.equal(values(rpm).defaultPackageRole, "client");
    assert.equal(values(rpm).defaultPreferred, oldSntrup);
    assert.equal(values(apk).evidence, "keep");
    const once = structuredClone(packageList);
    applySshKeyExchangeDefaults(packageList);
    assert.deepEqual(packageList, once);
  });

  it("abstains for unofficial name matches, source packages and unsourced versions", () => {
    const components = [
      { name: "openssh-client", version: "10.0p2" },
      { purl: "pkg:npm/openssh-client@10.0" },
      { purl: "pkg:deb/debian/openssh-sftp-server@10.0p2" },
      { purl: "pkg:deb/debian/openssh-client@10.0p2?arch=source" },
      { purl: "pkg:deb/debian/openssh-client@10.0p2#bin/ssh" },
      { purl: "pkg:deb/debian/openssh-client@8.8p1" },
      { purl: "pkg:deb/debian/openssh-client@10.7p1" },
      { purl: "pkg:deb/debian/openssh-client@10.0-rc1" },
      { purl: "pkg:deb/debian/openssh-client@latest" },
      { purl: "pkg:deb/debian/openssh-client@10.0p2", version: "9.9p1" },
    ];
    applySshKeyExchangeDefaults({ components });
    assert.ok(
      components.every((component) => component.properties === undefined),
    );
  });
});
