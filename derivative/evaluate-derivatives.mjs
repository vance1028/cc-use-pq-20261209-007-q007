import { sha256 } from '../capture/layout.mjs';
import { relateTimes } from '../reconstruction/clock.mjs';
import { evaluateConversion } from './credential-codec.mjs';
import { grantMatchesDerivation, GRANT_LEVEL_RANK } from './grant-codec.mjs';
import { WITHHOLD_GROUPS } from './capsule-codec.mjs';

const RECEIPT_ID_PREFIX = 'relay-derivative-receipt/1:';

function endpointRef(endpoint) {
  if (!endpoint) {
    return null;
  }
  return {
    stream: endpoint.stream,
    sequence: endpoint.sequence,
    offset: endpoint.offset,
    tick: endpoint.tick.toString(),
    wallNs: endpoint.wallNs?.toString() ?? null,
    handle: endpoint.handle,
    visibility: endpoint.artifact?.visibility ?? null,
    artifactDeclaredAt: endpoint.artifact?.declaredAt ?? null,
  };
}

// Group independent version records by digest. Records that disagree about
// material/version/license for the same digest make that coordinate
// unresolvable.
function indexVersionRecords(records) {
  const byDigest = new Map();
  const conflicts = [];
  for (const { digest: objectDigest, value: record } of records ?? []) {
    let entry = byDigest.get(record.digest);
    if (!entry) {
      entry = { digest: record.digest, claims: new Map(), recordDigests: [] };
      byDigest.set(record.digest, entry);
    }
    entry.recordDigests.push(objectDigest);
    entry.claims.set(JSON.stringify([record.material, record.version, record.license]), record);
  }
  for (const entry of byDigest.values()) {
    if (entry.claims.size > 1) {
      entry.consistent = null;
      conflicts.push({ digest: entry.digest, records: [...entry.recordDigests] });
    } else {
      entry.consistent = [...entry.claims.values()][0];
    }
  }
  return { byDigest, conflicts };
}

function buildObserved(offer, take, index) {
  const offerArtifact = offer.artifact;
  const takeArtifact = take.artifact;
  const offerEntry = index.byDigest.get(offerArtifact.digest);
  const takeEntry = index.byDigest.get(takeArtifact.digest);
  const observed = {
    offerDigest: offerArtifact.digest,
    takeDigest: takeArtifact.digest,
    atNs: take.wallNs ?? offer.wallNs ?? null,
  };
  if (offerEntry?.consistent) {
    observed.offerVersion = offerEntry.consistent.version;
    observed.offerLicense = offerEntry.consistent.license;
    observed.material = offerEntry.consistent.material;
  }
  if (takeEntry?.consistent) {
    observed.takeVersion = takeEntry.consistent.version;
    observed.takeLicense = takeEntry.consistent.license;
    if (observed.material === undefined) {
      observed.material = takeEntry.consistent.material;
    } else if (observed.material !== takeEntry.consistent.material) {
      observed.materialConflict = true;
    }
  }
  const versionConflicts = index.conflicts.filter(
    conflict => conflict.digest === offerArtifact.digest || conflict.digest === takeArtifact.digest,
  );
  return {
    observed,
    sourceRecords: offerEntry?.recordDigests ?? [],
    consumedRecords: takeEntry?.recordDigests ?? [],
    versionConflicts,
  };
}

function credentialView(record, evaluation) {
  return {
    digest: record.digest,
    ...record.value,
    evaluation: {
      applicable: evaluation.applicable,
      reasons: evaluation.reasons,
      notes: evaluation.notes,
      offerRole: evaluation.offerRole,
      takeRole: evaluation.takeRole,
      checks: evaluation.checks,
    },
  };
}

// Second-stage adjudication for pairs whose raw digests differ. Only pairs
// that already have exactly one offer and one take across distinct streams
// and resolved, same-kind artifacts reach this stage.
export function resolveDerivativePairs(pairs, context) {
  if (!context) {
    return;
  }
  const versionIndex = indexVersionRecords(context.versions);
  const credentials = context.credentials ?? [];

  for (const pair of pairs) {
    if (pair.status !== 'artifact-mismatch') {
      continue;
    }
    const offer = pair.offers[0];
    const take = pair.takes[0];
    if (!offer?.artifact || !take?.artifact) {
      continue;
    }
    if (offer.artifact.artifactKind !== take.artifact.artifactKind) {
      continue;
    }

    const { observed, sourceRecords, consumedRecords, versionConflicts } =
      buildObserved(offer, take, versionIndex);
    const timing = relateTimes(offer.wallNs, take.wallNs);
    const evaluations = credentials.map(record => ({
      credentialDigest: record.digest,
      ...evaluateConversion(record.value, observed),
    }));
    const applicable = evaluations.filter(evaluation => evaluation.applicable);

    const derivation = {
      ticket: pair.ticket,
      kind: offer.artifact.artifactKind,
      timing,
      sourceEndpoint: endpointRef(offer),
      consumedEndpoint: endpointRef(take),
      versionRecords: { source: sourceRecords, consumed: consumedRecords, conflicts: versionConflicts },
      evaluations,
      appliedCredentialDigest: null,
      credentialId: null,
      material: null,
      direction: null,
      source: null,
      consumed: null,
      credential: null,
      reasons: [],
      state: 'unresolved',
    };
    pair.derivation = derivation;

    if (timing.status === 'reversed') {
      derivation.state = 'time-conflict';
      derivation.reasons = ['time-reversed'];
      continue;
    }
    if (versionConflicts.length) {
      derivation.state = 'version-conflict';
      derivation.reasons = ['version-record-conflict'];
      continue;
    }
    if (applicable.length > 1) {
      derivation.state = 'conflict';
      derivation.reasons = ['conflicting-credentials'];
      derivation.conflicts = applicable.map(evaluation => ({
        credentialDigest: evaluation.credentialDigest,
        credentialId: credentials.find(record => record.digest === evaluation.credentialDigest)?.value.credentialId ?? null,
        direction: evaluation.direction,
        reasons: evaluation.reasons,
      }));
      continue;
    }
    if (applicable.length === 0) {
      derivation.reasons = [...new Set(evaluations.flatMap(evaluation => evaluation.reasons))];
      if (evaluations.length === 0) {
        derivation.reasons = ['no-conversion-credential'];
      }
      continue;
    }

    const applied = applicable[0];
    const record = credentials.find(item => item.digest === applied.credentialDigest);
    const offerCheck = applied.checks.offer;
    const takeCheck = applied.checks.take;
    derivation.state = 'confirmed';
    derivation.appliedCredentialDigest = applied.credentialDigest;
    derivation.credentialId = record.value.credentialId;
    derivation.material = record.value.material;
    derivation.direction = record.value.direction;
    derivation.source = {
      version: offerCheck.version,
      digest: observed.offerDigest,
      license: offerCheck.license,
    };
    derivation.consumed = {
      version: takeCheck.version,
      digest: observed.takeDigest,
      license: takeCheck.license,
    };
    derivation.credential = credentialView(record, applied);
    derivation.credentialManifest = record.value;

    // Promote the pair to a linked cross-stream handoff so the existing
    // cycle graph and work attribution treat the evidenced conversion as a
    // real handoff edge.
    pair.status = 'linked';
    pair.linkMode = 'derived';
    pair.offer = offer;
    pair.take = take;
    pair.timing = timing;
    pair.shareable = offer.artifact.visibility === 'shareable'
      && take.artifact.visibility === 'shareable';
  }
}

function buildReceipt(derivation, level, completed) {
  const id = sha256(RECEIPT_ID_PREFIX + derivation.ticket + ':' + derivation.credentialId);
  const elapsedNs = derivation.timing?.elapsedNs ?? null;
  if (level === 'full') {
    return {
      id,
      level: 'full',
      kind: derivation.kind,
      material: derivation.material,
      direction: derivation.direction,
      lossless: true,
      source: {
        version: derivation.source.version,
        sha256: derivation.source.digest,
        license: derivation.source.license,
      },
      consumed: {
        version: derivation.consumed.version,
        sha256: derivation.consumed.digest,
        license: derivation.consumed.license,
      },
      credentialId: derivation.credentialId,
      credential: derivation.credentialManifest,
      elapsedNs,
      completed,
      withheld: [],
    };
  }
  return {
    id,
    level: 'minimal',
    kind: derivation.kind,
    material: null,
    direction: null,
    lossless: true,
    source: null,
    consumed: { version: null, sha256: derivation.consumed.digest, license: null },
    credentialId: derivation.credentialId,
    credential: null,
    elapsedNs,
    completed,
    withheld: [...WITHHOLD_GROUPS].sort(),
  };
}

function partyGrants(grants, party, derivation) {
  const matches = [];
  for (const { digest, value } of grants) {
    if (value.party !== party) {
      continue;
    }
    if (grantMatchesDerivation(value, derivation)) {
      matches.push({ digest, grantId: value.grantId, level: value.level, scope: value.scope, issuer: value.issuer });
    }
  }
  let effectiveLevel = null;
  for (const grant of matches) {
    if (effectiveLevel === null || GRANT_LEVEL_RANK[grant.level] < GRANT_LEVEL_RANK[effectiveLevel]) {
      effectiveLevel = grant.level;
    }
  }
  return { matches, effectiveLevel };
}

function projectSeal(derivation, pair, usageRuns, grants) {
  const blockers = [];
  if (derivation.state !== 'confirmed') {
    blockers.push('derivation-' + derivation.state);
  }
  if (usageRuns.length === 0) {
    blockers.push('usage-not-proved');
  }

  const origin = partyGrants(grants, 'origin', derivation);
  const consumer = partyGrants(grants, 'consumer', derivation);
  if (origin.matches.length === 0) {
    blockers.push('missing-grant:origin');
  }
  if (consumer.matches.length === 0) {
    blockers.push('missing-grant:consumer');
  }

  const originVisible = pair.offers[0]?.artifact?.visibility === 'shareable';
  const consumerVisible = pair.takes[0]?.artifact?.visibility === 'shareable';

  const downgrades = [];
  if (origin.matches.length && origin.effectiveLevel !== 'full') {
    downgrades.push('grant-minimal:origin');
  }
  if (consumer.matches.length && consumer.effectiveLevel !== 'full') {
    downgrades.push('grant-minimal:consumer');
  }
  if (!originVisible) {
    downgrades.push('restricted-origin-visibility');
  }
  if (!consumerVisible) {
    downgrades.push('restricted-consumer-visibility');
  }

  if (blockers.length) {
    return {
      eligible: false,
      level: null,
      blockers,
      downgrades,
      grants: { origin: origin.matches, consumer: consumer.matches },
      receipt: null,
    };
  }

  const fullDisclosure = origin.effectiveLevel === 'full'
    && consumer.effectiveLevel === 'full'
    && originVisible && consumerVisible;
  const level = fullDisclosure ? 'full' : 'minimal';
  const completed = usageRuns.some(run => run.outcome === 'completed');
  return {
    eligible: true,
    level,
    blockers: [],
    downgrades: fullDisclosure ? [] : downgrades,
    grants: { origin: origin.matches, consumer: consumer.matches },
    receipt: buildReceipt(derivation, level, completed),
  };
}

export function buildDerivationsSection(pairs, work, context) {
  if (!context) {
    return [];
  }
  const grants = context.grants ?? [];
  const entries = [];
  for (const pair of pairs) {
    const derivation = pair.derivation;
    if (!derivation) {
      continue;
    }
    const usageRuns = work.filter(run => run.ticket === pair.ticket && run.assessment === 'verified-context');
    let seal = projectSeal(derivation, pair, usageRuns, grants);
    // A derivative edge that participates in a causal cycle is excluded from
    // confirmed handoffs by the core adjudicator; it can never be sealed.
    if (pair.status !== 'linked' && seal.eligible) {
      seal = {
        eligible: false,
        level: null,
        blockers: [...seal.blockers, 'causal-cycle'],
        downgrades: seal.downgrades,
        grants: seal.grants,
        receipt: null,
      };
    }
    entries.push({
      ...derivation,
      status: pair.status,
      linkMode: pair.linkMode ?? 'direct',
      usage: usageRuns.map(run => ({
        stream: run.stream,
        id: run.id,
        startedAt: run.startedAt,
        stoppedAt: run.stoppedAt,
        outcome: run.outcome,
        assessment: run.assessment,
      })),
      seal,
    });
  }
  return entries.sort((left, right) => left.ticket.localeCompare(right.ticket));
}

export function derivativeTotals(derivations) {
  const totals = { evaluated: derivations.length, confirmed: 0, conflict: 0, unresolved: 0, sealableFull: 0, sealableMinimal: 0 };
  for (const entry of derivations) {
    if (entry.state === 'confirmed') {
      totals.confirmed++;
    } else if (entry.state === 'conflict' || entry.state === 'version-conflict') {
      totals.conflict++;
    } else {
      totals.unresolved++;
    }
    if (entry.seal?.eligible && entry.seal.level === 'full') {
      totals.sealableFull++;
    } else if (entry.seal?.eligible && entry.seal.level === 'minimal') {
      totals.sealableMinimal++;
    }
  }
  return totals;
}
