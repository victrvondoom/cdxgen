import {
  CLASSICAL_GROUPS,
  normalizeGroupName,
  PQ_GROUPS,
} from "./tlsGroupConfig.js";

const NEGOTIATED = "cdx:crypto:tls:negotiatedGroup";
const CONFIGURED = "cdx:crypto:tls:configuredGroups";
const CONFIGURED_PQ = "cdx:crypto:tls:configuredHybridPq";
const PARTIAL_GROUPS = "cdx:crypto:tls:configuredGroupListPartial";
const DEFAULT = "cdx:crypto:tls:defaultKeyExchange";
const RUNTIME = "cdx:crypto:runtimeConfigurable";
const EFFECTIVE = "cdx:crypto:tls:effectiveKeyExchange";
const EFFECTIVE_SOURCE = "cdx:crypto:tls:effectiveSource";
const EFFECTIVE_CONFLICT = "cdx:crypto:tls:effectiveConflict";

const UNKNOWN = "unknown";
const DEFAULT_CLASSES = new Set([
  "classical",
  "hybrid-pq",
  "pre-standard-hybrid",
]);
const INPUT_FIELDS = new Set([
  NEGOTIATED,
  CONFIGURED,
  CONFIGURED_PQ,
  PARTIAL_GROUPS,
  DEFAULT,
  RUNTIME,
]);
const OUTPUT_FIELDS = new Set([
  EFFECTIVE,
  EFFECTIVE_SOURCE,
  EFFECTIVE_CONFLICT,
]);

function groupClass(value) {
  if (typeof value !== "string") {
    return UNKNOWN;
  }
  const group = normalizeGroupName(value);
  if (CLASSICAL_GROUPS.has(group)) {
    return "classical";
  }
  if (!PQ_GROUPS.has(group)) {
    return UNKNOWN;
  }
  if (group === "X25519Kyber768Draft00") {
    return "pre-standard-hybrid";
  }
  return group.startsWith("MLKEM") ? "post-quantum-only" : "hybrid-pq";
}

function summarize(classes) {
  return classes.has(UNKNOWN)
    ? UNKNOWN
    : classes.size > 1
      ? "mixed"
      : classes.values().next().value;
}

// Only recorded negotiation is observed evidence. Offered groups and the
// outcome "not-offered" do not say what a connection negotiated.
function classifyEvidence(properties) {
  let inputs;
  for (const property of properties) {
    const name = property?.name;
    if (INPUT_FIELDS.has(name)) {
      inputs ??= new Map();
      if (!inputs.has(name)) {
        inputs.set(name, []);
      }
      inputs.get(name).push(property.value);
    }
  }
  if (!inputs) {
    return [];
  }
  const evidence = [];
  if (inputs.has(NEGOTIATED)) {
    evidence.push([
      "observed",
      new Set(inputs.get(NEGOTIATED).map(groupClass)),
    ]);
  }
  if (inputs.has(CONFIGURED) || inputs.has(CONFIGURED_PQ)) {
    const groups = (inputs.get(CONFIGURED) || []).flatMap((value) =>
      typeof value === "string" ? value.split(",") : [undefined],
    );
    const runtimeConfigurable = inputs.get(RUNTIME)?.includes("true");
    const partialGroups = inputs.get(PARTIAL_GROUPS)?.includes("true");
    evidence.push([
      "configured",
      new Set(
        runtimeConfigurable || partialGroups || !groups.length
          ? [UNKNOWN]
          : groups.map(groupClass),
      ),
    ]);
  }
  if (inputs.has(DEFAULT)) {
    evidence.push([
      "default",
      new Set(
        inputs
          .get(DEFAULT)
          .map((value) => (DEFAULT_CLASSES.has(value) ? value : UNKNOWN)),
      ),
    ]);
  }
  return evidence;
}

function addEffectiveProperties(subject) {
  if (!Array.isArray(subject?.properties)) {
    return;
  }
  const evidence = classifyEvidence(subject.properties);
  if (!evidence.length) {
    return;
  }
  const [[source, classes]] = evidence;
  const conflicts = [];
  for (let i = 0; i < evidence.length; i++) {
    const [higherSource, higher] = evidence[i];
    for (const [lowerSource, lower] of evidence.slice(i + 1)) {
      // Overlap is expected: a hybrid-capable offer can negotiate one of
      // several classes. Missing or ambiguous evidence is not a conflict.
      if (
        !higher.has(UNKNOWN) &&
        !lower.has(UNKNOWN) &&
        ![...higher].some((value) => lower.has(value))
      ) {
        conflicts.push(
          `${higherSource}:${summarize(higher)} vs ${lowerSource}:${summarize(lower)}`,
        );
      }
    }
  }
  subject.properties = [
    ...subject.properties.filter(
      (property) => !OUTPUT_FIELDS.has(property?.name),
    ),
    { name: EFFECTIVE, value: summarize(classes) },
    { name: EFFECTIVE_SOURCE, value: source },
    ...(conflicts.length
      ? [{ name: EFFECTIVE_CONFLICT, value: conflicts.join("; ") }]
      : []),
  ];
}

/**
 * Project the strongest evidence on each component or service. Co-occurring
 * entities are not evidence of a relationship: a library's defaults must
 * never be attributed to an unrelated listener or traced peer.
 */
export function applyEffectiveTlsKeyExchange(bom) {
  const pending = [];
  function addSubjects(subjects) {
    if (Array.isArray(subjects) && subjects.length) {
      pending.push(subjects.values());
    }
  }
  if (bom?.metadata?.component) {
    addSubjects([bom.metadata.component]);
  }
  addSubjects(bom?.components);
  addSubjects(bom?.services);
  while (pending.length) {
    const { done, value: subject } = pending.at(-1).next();
    if (done) {
      pending.pop();
    } else if (subject) {
      addEffectiveProperties(subject);
      addSubjects(subject.components);
      addSubjects(subject.services);
    }
  }
  return bom;
}
