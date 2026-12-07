/**
 * Starter CBOM completeness checks for cdx-validate. This is an inventory
 * benchmark, not a cryptographic security rating or a CISA profile.
 */
import { pqAlgorithmEntry } from "../inventory/cryptoIdentity.js";

function* algorithmAssets(bom) {
  // Keep traversal order and use stack space proportional to nesting depth.
  const stack = [];
  if (bom?.metadata?.component) {
    stack.push([bom.metadata.component].values());
  }
  if (Array.isArray(bom?.components)) {
    stack.push(bom.components.values());
  }
  while (stack.length > 0) {
    const { done, value } = stack.at(-1).next();
    if (done) {
      stack.pop();
    } else if (value && value.scope !== "excluded") {
      if (
        value.type === "cryptographic-asset" &&
        value.cryptoProperties?.assetType === "algorithm"
      ) {
        yield value;
      }
      if (Array.isArray(value.components)) {
        stack.push(value.components.values());
      }
    }
  }
}

const isNonBlank = (value) =>
  typeof value === "string" && value.trim().length > 0;

const normalizedOid = (value) =>
  typeof value === "string" ? value.trim() : "";

const DOTTED_OID =
  /^(?:[01]\.(?:[0-9]|[1-3][0-9])|2\.(?:0|[1-9][0-9]*))(?:\.(?:0|[1-9][0-9]*))+$/u;

const algorithmRule = ({
  id,
  name,
  description,
  applicable = () => true,
  matches,
  gap,
  mitigation,
}) => ({
  id,
  name,
  description,
  standard: "CBOM",
  standardRefs: [id],
  category: "compliance-cbom",
  severity: "medium",
  scvsLevels: [],
  automatable: true,
  optIn: true,
  evaluate(bom) {
    let assessed = 0;
    let missing = 0;
    const locations = [];
    for (const asset of algorithmAssets(bom)) {
      const context = applicable(asset.cryptoProperties);
      if (!context) {
        continue;
      }
      assessed++;
      if (!matches(asset.cryptoProperties, context)) {
        missing++;
        if (isNonBlank(asset["bom-ref"])) {
          locations.push({ bomRef: asset["bom-ref"] });
        }
      }
    }
    if (!assessed) {
      return {
        status: "manual",
        message:
          "No applicable cryptographic algorithm was reported; not assessed.",
      };
    }
    return {
      status: missing ? "fail" : "pass",
      message: missing
        ? `${missing} of ${assessed} assessed algorithm assets ${gap}.`
        : `All ${assessed} assessed algorithm assets meet the ${name.toLowerCase()} check.`,
      ...(missing ? { mitigation, locations } : {}),
      evidence: { assessed, missing },
    };
  },
});

export const CBOM_COMPLETENESS_RULES = [
  algorithmRule({
    id: "CBOM-001",
    name: "Algorithm OID",
    description: "Report an algorithm identifier in dotted OID notation.",
    matches: (crypto) => DOTTED_OID.test(normalizedOid(crypto.oid)),
    gap: "lack a valid dotted OID",
    mitigation:
      "Generate the CBOM with cdxgen --include-crypto and verify the producer's algorithm mapping. Do not invent an OID.",
  }),
  algorithmRule({
    id: "CBOM-002",
    name: "Algorithm primitive",
    description:
      "Record the primitive so the inventory distinguishes different operations.",
    matches: (crypto) =>
      isNonBlank(crypto.algorithmProperties?.primitive) &&
      crypto.algorithmProperties.primitive.trim().toLowerCase() !== "unknown",
    gap: "lack a known primitive",
    mitigation:
      "Use cdxgen --include-crypto with the applicable source analyzer, or enrich imported evidence with the observed primitive.",
  }),
  algorithmRule({
    id: "CBOM-003",
    name: "Post-quantum parameter set",
    description:
      "Match the declared parameter set to the registered post-quantum OID when the registry defines a set.",
    applicable: (crypto) =>
      pqAlgorithmEntry(normalizedOid(crypto.oid))?.parameterSet,
    matches: (crypto, expected) =>
      typeof crypto.algorithmProperties?.parameterSetIdentifier === "string" &&
      crypto.algorithmProperties.parameterSetIdentifier.trim() === expected,
    gap: "lack the parameter set defined by their post-quantum OID",
    mitigation:
      "Check the source analyzer or certificate importer and report the parameter set for the observed OID; do not infer it from a generic family name.",
  }),
];
