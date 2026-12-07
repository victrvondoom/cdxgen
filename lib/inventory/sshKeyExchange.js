/** Upstream, versioned SSH defaults. Never infer runtime or peer policy. */
import { readFileSync } from "node:fs";
import { join } from "node:path";

import { Purl } from "@cdxgen/cdx-purl";

import { dirNameStr } from "../core/paths.js";
import { hasExcessiveSlashRun } from "./purl.js";

const entries = JSON.parse(
  readFileSync(
    join(dirNameStr, "data", "ssh-key-exchange-defaults.json"),
    "utf-8",
  ),
).openssh;

const DEFAULT_PREFIX = "cdx:crypto:ssh:";
const PACKAGE_ROLES = new Map([
  ["deb/openssh-client", "client"],
  ["deb/openssh-server", "server"],
  ["rpm/openssh-clients", "client"],
  ["rpm/openssh-server", "server"],
  ["apk/openssh-client-default", "client"],
  ["apk/openssh-server", "server"],
  ["apk/openssh-server-pam", "server"],
  ["alpm/openssh", "distribution"],
  ["brew/openssh", "distribution"],
]);

// Typical distro versions include a Debian epoch, a portable p suffix,
// or Alpine's _p suffix. Prereleases and versions without a minor are not
// enough to infer a released upstream default.
function parseRelease(value) {
  if (typeof value !== "string" || value.length > 160) {
    return undefined;
  }
  const text = value.trim();
  const match =
    /^(?:\d+:)?(?:OpenSSH_)?(\d{1,3})\.(\d{1,3})(?:[._]?p\d+)?(?:[-+][a-zA-Z0-9][a-zA-Z0-9.+_-]*)?$/u.exec(
      text,
    );
  if (!match || /(?:alpha|beta|preview|rc)(?:[.\d_-]|$)/iu.test(text)) {
    return undefined;
  }
  return [Number(match[1]), Number(match[2])];
}

const compare = ([am, an], [bm, bn]) => am - bm || an - bn;

function sshPackageFacts(component) {
  const purl = component?.purl;
  if (
    typeof purl !== "string" ||
    !/^(?:pkg:)(deb|rpm|apk|alpm|brew)\//u.test(purl)
  ) {
    return undefined;
  }
  if (purl.length > 2048 || hasExcessiveSlashRun(purl)) {
    return undefined;
  }
  let parsed;
  try {
    parsed = Purl.parse(purl);
  } catch {
    return undefined;
  }
  if (
    !parsed ||
    parsed.subpath ||
    ["src", "source", "nosrc"].includes(parsed.qualifiers?.arch)
  ) {
    return undefined;
  }
  const role = PACKAGE_ROLES.get(`${parsed.type}/${parsed.name}`);
  if (!role) {
    return undefined;
  }
  const version = parseRelease(parsed.version ?? component.version);
  if (!version) {
    return undefined;
  }
  if (parsed.version && component.version) {
    const claimed = parseRelease(component.version);
    if (!claimed || compare(version, claimed) !== 0) {
      return undefined;
    }
  }
  const entry = entries.find(
    ({ min, max }) => compare(version, min) >= 0 && compare(version, max) < 0,
  );
  return entry && { role, entry };
}

export function applySshKeyExchangeDefaults(bom) {
  const components = Array.isArray(bom?.components) ? [...bom.components] : [];
  if (bom?.metadata?.component) {
    components.push(bom.metadata.component);
  }
  while (components.length) {
    const component = components.pop();
    if (Array.isArray(component?.components)) {
      for (const child of component.components) {
        components.push(child);
      }
    }
    if (
      component?.properties?.some(
        (p) => p.name === `${DEFAULT_PREFIX}defaultSource`,
      )
    ) {
      continue;
    }
    const facts = sshPackageFacts(component);
    if (!facts) {
      continue;
    }
    const { role, entry } = facts;
    component.properties = [
      ...(component.properties || []),
      { name: "cdx:crypto:ssh:defaultPreferred", value: entry.preferred },
      {
        name: "cdx:crypto:ssh:defaultPreferredClass",
        value: entry.preferredClass,
      },
      {
        name: "cdx:crypto:ssh:defaultHybridOffers",
        value: entry.hybridOffers.join(","),
      },
      { name: "cdx:crypto:ssh:defaultPackageRole", value: role },
      { name: "cdx:crypto:ssh:defaultSource", value: entry.source },
    ];
  }
  return bom;
}
