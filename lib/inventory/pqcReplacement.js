/** Evidence-based migration hints, not changes to the algorithm or its API. */
import { pqAlgorithmEntry, pqAlgorithmOidByName } from "./cryptoIdentity.js";
import { baseAlgorithmClass, compactAlgorithmName } from "./pqcMigration.js";

const SOURCE_TYPE = "cdx:crypto:sourceType";
const REPLACEMENT = "cdx:crypto:pqc:replacement";
function isNodeCryptoSource(value) {
  return (
    typeof value === "string" && /^js-ast:(?:node:)?crypto(?:\.|$)/u.test(value)
  );
}
const SIGNATURE_CLASSES = new Set([
  "quantum-vulnerable-signature",
  "dsa-generation-not-approved",
]);
const ROLE_KEY_ESTABLISHMENT = "key-establishment";
const ROLE_SIGNATURE = "signature";
const ESTABLISHMENT_CLASS = "quantum-vulnerable-key-establishment";
const PUBLIC_KEY_CLASS = "quantum-vulnerable-public-key";
const DATA_ENCRYPTION = "data-encryption";
const NODE_CRYPTO_API =
  "https://nodejs.org/api/crypto.html#cryptogeneratekeypairsynctype-options";

const HINTS = Object.freeze({
  [ROLE_KEY_ESTABLISHMENT]: {
    algorithm: pqAlgorithmEntry(pqAlgorithmOidByName("ML-KEM-768")),
    standard: "https://doi.org/10.6028/NIST.FIPS.203",
    nodeSince: "24.7.0",
  },
  [ROLE_SIGNATURE]: {
    algorithm: pqAlgorithmEntry(pqAlgorithmOidByName("ML-DSA-65")),
    standard: "https://doi.org/10.6028/NIST.FIPS.204",
    nodeSince: "24.6.0",
  },
});

function replacementRole(component) {
  const { algorithmProperties: algorithm, oid } = component.cryptoProperties;
  const { className } = baseAlgorithmClass(component) || {};
  const intrinsicSignature = SIGNATURE_CLASSES.has(className);
  const intrinsicEstablishment = className === ESTABLISHMENT_CLASS;
  if (
    !intrinsicSignature &&
    !intrinsicEstablishment &&
    className !== PUBLIC_KEY_CLASS
  ) {
    return undefined;
  }

  // RSAES-OAEP can wrap a key or encrypt other data. Its OID, name or
  // key-establishment *risk* class does not by itself identify the protocol.
  const rsaOaep =
    oid === "1.2.840.113549.1.1.7" ||
    algorithm?.algorithmFamily === "RSAES-OAEP" ||
    compactAlgorithmName(component.name).includes("oaep");

  const roles = new Set();
  if (intrinsicSignature) {
    roles.add(ROLE_SIGNATURE);
  } else if (intrinsicEstablishment && !rsaOaep) {
    roles.add(ROLE_KEY_ESTABLISHMENT);
  }
  for (const fn of Array.isArray(algorithm?.cryptoFunctions)
    ? algorithm.cryptoFunctions
    : []) {
    if (fn === "sign" || fn === "verify") {
      roles.add(ROLE_SIGNATURE);
    } else if (
      fn === "encapsulate" ||
      fn === "decapsulate" ||
      fn === "keyagree"
    ) {
      roles.add(ROLE_KEY_ESTABLISHMENT);
    } else if (fn === "encrypt" || fn === "decrypt") {
      roles.add(DATA_ENCRYPTION);
    }
  }
  // Key generation alone cannot determine what generic RSA/id-ecPublicKey
  // does later. Mixed roles are deliberately left for manual migration.
  if (roles.size !== 1) {
    return undefined;
  }
  const [role] = roles;
  if (
    role === DATA_ENCRYPTION ||
    (rsaOaep && role !== ROLE_KEY_ESTABLISHMENT)
  ) {
    return undefined;
  }
  return role;
}

function replacementProperties(component) {
  const role = replacementRole(component);
  const hint = HINTS[role];
  if (!hint?.algorithm) {
    return [];
  }
  const properties = [
    { name: REPLACEMENT, value: hint.algorithm.name },
    { name: "cdx:crypto:pqc:replacementRole", value: role },
    { name: "cdx:crypto:pqc:replacementStandard", value: hint.standard },
  ];
  const sourceTypes = new Set(
    (component.properties || [])
      .filter((property) => property.name === SOURCE_TYPE)
      .map((property) => property.value),
  );
  // A package's language or a JavaScript filename alone does not prove Node
  // was the provider. Mixed evidence must not leave a Node-only API hint.
  if (
    sourceTypes.size > 0 &&
    [...sourceTypes].every(isNodeCryptoSource) &&
    hint.algorithm.nodeType
  ) {
    properties.push(
      {
        name: "cdx:crypto:pqc:replacementApi",
        value: `generateKeyPairSync('${hint.algorithm.nodeType}')`,
      },
      {
        name: "cdx:crypto:pqc:replacementMinRuntime",
        value: `node@${hint.nodeSince}`,
      },
      { name: "cdx:crypto:pqc:replacementApiSource", value: NODE_CRYPTO_API },
    );
  }
  return properties;
}

export function applyPqcReplacementHints(bom) {
  const pending = Array.isArray(bom?.components) ? [...bom.components] : [];
  if (bom?.metadata?.component) {
    pending.push(bom.metadata.component);
  }
  while (pending.length) {
    const component = pending.pop();
    if (Array.isArray(component?.components)) {
      for (const child of component.components) {
        pending.push(child);
      }
    }
    if (
      component?.cryptoProperties?.assetType !== "algorithm" ||
      component.properties?.some((property) => property.name === REPLACEMENT)
    ) {
      continue;
    }
    const additional = replacementProperties(component);
    if (additional.length) {
      component.properties = [...(component.properties || []), ...additional];
    }
  }
  return bom;
}
