import { reject } from '../capture/layout.mjs';
import { putObject, readBounded, readObject } from '../casebook/objects.mjs';
import { assertObjectId, auditCase } from '../casebook/report.mjs';
import { loadCasebook } from '../casebook/evidence.mjs';
import { evaluateCase } from '../reconstruction/evaluate.mjs';
import {
  buildDerivativeCapsule, readDerivativeCapsule, verifyReceiptAgainstCredential,
  MAX_DERIVATIVE_CAPSULE_BYTES,
} from './capsule-codec.mjs';
import { decodeCredentialFile, MAX_CREDENTIAL_BYTES } from './credential-codec.mjs';

const NAMESPACE = 'capsules';

// Seal every derivative conclusion that is locally proved and passes the
// bilateral disclosure gate. The resulting portable envelope is a new
// format; ordinary relay-capsule/1 sealing is untouched.
export async function sealDerivativeCase(casePath) {
  const report = await auditCase(casePath);
  if (report.findings.length) {
    reject('CASE_INTEGRITY', 'Resolve stored evidence findings before sealing', {
      findings: report.findings.length,
    });
  }
  if (!report.streams.length) {
    reject('EMPTY_CASE', 'There is no capture evidence to seal');
  }

  const sealed = [];
  const skipped = [];
  for (const derivation of report.derivations) {
    if (derivation.seal?.eligible) {
      sealed.push(derivation);
    } else {
      skipped.push({
        ticket: derivation.ticket,
        state: derivation.state,
        blockers: derivation.seal?.blockers ?? ['not-adjudicated'],
      });
    }
  }

  const receipts = sealed.map(derivation => derivation.seal.receipt);
  const { manifest, bytes } = buildDerivativeCapsule(receipts);
  const object = await putObject(casePath, NAMESPACE, bytes);
  return {
    ...object,
    capsuleId: manifest.capsuleId,
    receipts: manifest.receipts.length,
    sealed: sealed.map(derivation => ({
      ticket: derivation.ticket,
      id: derivation.seal.receipt.id,
      level: derivation.seal.level,
      credentialId: derivation.credentialId,
      elapsedNs: derivation.seal.receipt.elapsedNs,
      completed: derivation.seal.receipt.completed,
    })),
    skipped,
  };
}

export async function exportDerivativeCapsule(casePath, digest) {
  assertObjectId(digest);
  const bytes = await readObject(casePath, NAMESPACE, digest, MAX_DERIVATIVE_CAPSULE_BYTES);
  readDerivativeCapsule(bytes);
  return bytes;
}

export async function verifyDerivativeFile(filePath, credentialPath = null) {
  const bytes = await readBounded(filePath, MAX_DERIVATIVE_CAPSULE_BYTES);
  const capsule = readDerivativeCapsule(bytes);

  let externalCredential = null;
  if (credentialPath) {
    const credentialBytes = await readBounded(credentialPath, MAX_CREDENTIAL_BYTES);
    externalCredential = decodeCredentialFile(credentialBytes).manifest;
  }

  const receipts = capsule.receipts.map(receipt => {
    // An explicitly supplied credential wins and must bind every receipt;
    // a full capsule may instead carry the credential inside the receipt.
    const chainCredential = externalCredential ?? receipt.credential ?? null;
    if (!chainCredential) {
      return {
        id: receipt.id, level: receipt.level, credentialId: receipt.credentialId,
        verified: true, credentialLinked: false, credentialSource: null,
      };
    }
    const result = verifyReceiptAgainstCredential(receipt, chainCredential);
    return {
      id: receipt.id,
      level: receipt.level,
      credentialId: receipt.credentialId,
      verified: true,
      credentialLinked: true,
      credentialSource: externalCredential ? 'file' : 'embedded',
      checks: result.checks,
    };
  });

  return {
    format: capsule.format,
    capsuleId: capsule.capsuleId,
    ...(externalCredential
      ? { credential: { credentialId: externalCredential.credentialId, issuer: externalCredential.issuer, source: 'file' } }
      : {}),
    receipts,
  };
}

// Focused local trace for one versioned ticket: the three required links
// (发端版本 / 实际消费版本 / 适用凭据) plus the grants and usage records.
export async function inspectDerivativeTrace(casePath, ticket) {
  if (typeof ticket !== 'string' || !/^[0-9a-f]{32}$/u.test(ticket)) {
    reject('TICKET_ID', 'Expected a lowercase 16-byte ticket identifier');
  }
  const { streams, findings, context } = await loadCasebook(casePath);
  const report = evaluateCase(streams, findings, ticket, context);
  const handoff = report.handoffs.find(entry => entry.ticket === ticket);
  if (!handoff) {
    return { ticket, status: 'not-observed', derivation: null, findings };
  }
  const derivation = report.derivations.find(entry => entry.ticket === ticket) ?? null;
  const referencedGrants = [];
  if (derivation?.seal?.grants) {
    const digests = new Set([
      ...derivation.seal.grants.origin.map(grant => grant.digest),
      ...derivation.seal.grants.consumer.map(grant => grant.digest),
    ]);
    for (const { digest, value } of context.grants) {
      if (digests.has(digest)) {
        referencedGrants.push({ digest, ...value });
      }
    }
  }
  return {
    ticket,
    status: handoff.status,
    linkMode: handoff.linkMode,
    shareable: handoff.shareable,
    timing: handoff.timing,
    derivation,
    grants: referencedGrants,
    work: report.work.filter(run => run.ticket === ticket),
    findings,
  };
}
