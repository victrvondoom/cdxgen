import { readFileSync } from "node:fs";
import { join } from "node:path";

import { Purl } from "@cdxgen/cdx-purl";

import { dirNameStr } from "../core/paths.js";

const catalog = JSON.parse(
  readFileSync(join(dirNameStr, "data", "pqc-library-readiness.json"), "utf-8"),
);
const librariesByPurl = new Map(
  catalog.libraries.map((library) => [library.packageUrl, library]),
);
const READY_FROM = "cdx:crypto:pqc:libraryReadyFrom";
const READY_SOURCE = "cdx:crypto:pqc:libraryReadySource";

// Only compare stable numeric releases. A Maven qualifier, vendor build or
// version range doesn't tell us which upstream APIs are actually present.
function numericVersion(version) {
  return typeof version === "string" &&
    /^(?:0|[1-9][0-9]{0,5})(?:\.(?:0|[1-9][0-9]{0,5})){1,3}$/u.test(version)
    ? version.split(".").map(Number)
    : undefined;
}

function compareVersionParts(a, b) {
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    const difference = (a[i] ?? 0) - (b[i] ?? 0);
    if (difference) {
      return difference;
    }
  }
  return 0;
}

function readinessProperties(component) {
  if (typeof component?.purl !== "string") {
    return;
  }
  const library = librariesByPurl.get(component.purl.split(/[@?#]/u, 1)[0]);
  if (!library) {
    return;
  }
  let purl;
  try {
    purl = Purl.parse(component.purl);
  } catch {
    return;
  }
  const fromPurl = numericVersion(purl.version);
  const fromComponent = numericVersion(component.version);
  const version = fromPurl || fromComponent;
  const versionAgrees =
    (!purl.version || Boolean(fromPurl)) &&
    (!component.version || Boolean(fromComponent)) &&
    (!fromPurl ||
      !fromComponent ||
      compareVersionParts(fromPurl, fromComponent) === 0);
  const threshold = numericVersion(library.readyFrom);
  const existing = Array.isArray(component.properties)
    ? component.properties
    : [];
  const properties = existing.filter(
    (property) =>
      property?.name !== READY_FROM && property?.name !== READY_SOURCE,
  );
  if (
    versionAgrees &&
    version &&
    threshold &&
    compareVersionParts(version, threshold) < 0
  ) {
    properties.push(
      { name: READY_FROM, value: library.readyFrom },
      { name: READY_SOURCE, value: library.source },
    );
  }
  if (properties.length || existing.length) {
    component.properties = properties;
  }
}

/** Attach sourced API upgrade floors to recognized packages in a CBOM. */
export function applyPqcLibraryReadiness(bomJson) {
  const pending = [];
  if (bomJson?.metadata?.component) {
    pending.push([bomJson.metadata.component].values());
  }
  if (Array.isArray(bomJson?.components)) {
    pending.push(bomJson.components.values());
  }
  while (pending.length) {
    const { done, value: component } = pending.at(-1).next();
    if (done) {
      pending.pop();
      continue;
    }
    if (Array.isArray(component?.components)) {
      pending.push(component.components.values());
    }
    readinessProperties(component);
  }
  return bomJson;
}
