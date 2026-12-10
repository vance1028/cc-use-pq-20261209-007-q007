import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtemp, mkdir, writeFile, readFile, readdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { test } from 'node:test';
import { sha256 } from '../capture/layout.mjs';
import { putObject } from '../casebook/objects.mjs';
import { ingestEvidenceFiles } from '../derivative/ingest.mjs';
import { auditCase } from '../casebook/report.mjs';
import { pinCase, auditPin } from '../casebook/pins.mjs';
import {
  buildCredential, readCredential, evaluateConversion, CREDENTIAL_FORMAT,
} from '../derivative/credential-codec.mjs';
import { buildVersionRecord, readVersionRecord } from '../derivative/version-codec.mjs';
import { buildGrant, readGrant, grantMatchesDerivation } from '../derivative/grant-codec.mjs';
import {
  buildDerivativeCapsule, readDerivativeCapsule, verifyReceiptAgainstCredential,
} from '../derivative/capsule-codec.mjs';
import { compareVersions, versionInRange, validateVersion } from '../derivative/version.mjs';
import {
  D1, D2, DTICKET, DERIVED_LEFT, DERIVED_RIGHT, LICENSE_NEW, LICENSE_OLD, MATERIAL, V1, V2,
  credentialBytes, credentialClaims, credentialArtifact, derivativeReceiver, derivativeSender,
  grantBytes, grantClaims, openDerivativeScenario, restrictedDerivativeScenario, versionRecordBytes,
} from '../fixtures/derivative.mjs';

const ENTRY = fileURLToPath(new URL('../cli/relay.mjs', import.meta.url));

async function scratch(t) {
  const root = await mkdtemp(join(tmpdir(), 'derivative-test-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  return {
    root,
    path: join(root, 'case'),
    async file(name, data) {
      const path = join(root, name);
      await writeFile(path, data);
      return path;
    },
  };
}

function cli(...values) {
  const result = spawnSync(process.execPath, [ENTRY, ...values], { encoding: 'utf8' });
  if (result.error) {
    throw result.error;
  }
  return result;
}

async function ingestScenario(ctx, scenario, { grants = true, records = true } = {}) {
  await mkdir(ctx.path, { recursive: true });
  const paths = {
    sender: await ctx.file('sender.bin', scenario.sender),
    receiver: await ctx.file('receiver.bin', scenario.receiver),
  };
  const files = [paths.sender, paths.receiver];
  if (records) {
    paths.originVersion = await ctx.file('origin-version.json', scenario.originVersion);
    paths.consumedVersion = await ctx.file('consumed-version.json', scenario.consumedVersion);
    files.push(paths.originVersion, paths.consumedVersion);
  }
  paths.credential = await ctx.file('credential.json', scenario.credential);
  files.push(paths.credential);
  if (grants) {
    paths.originGrant = await ctx.file('origin-grant.json', scenario.originGrant);
    paths.consumerGrant = await ctx.file('consumer-grant.json', scenario.consumerGrant);
    files.push(paths.originGrant, paths.consumerGrant);
  }
  const ingested = await ingestEvidenceFiles(ctx.path, files);
  assert.equal(ingested.rejected, 0, JSON.stringify(ingested.results.filter(r => r.status === 'rejected')));
  return paths;
}

// ---------------------------------------------------------------------------
// Version primitives and credential envelope
// ---------------------------------------------------------------------------

test('version ordering and ranges are numeric tuple comparisons', () => {
  assert.equal(compareVersions('1.0.0', '1.0'), 0);
  assert.equal(compareVersions('1.9.9', '1.10.0'), -1);
  assert.equal(compareVersions('2.0', '1.99.99'), 1);
  assert.equal(versionInRange('1.5.0', { min: '1.0.0', max: '1.9.9' }), true);
  assert.equal(versionInRange('2.0.0', { min: '1.0.0', max: '1.9.9' }), false);
  assert.equal(versionInRange('9.9.9', { min: '1.0.0', max: null }), true);
  assert.throws(() => validateVersion('v1', 'version'), { code: 'VERSION_FORMAT' });
});

test('conversion credentials are canonical content-addressed envelopes with strict scope', () => {
  const artifact = credentialArtifact();
  const reread = readCredential(artifact.bytes);
  assert.equal(reread.credentialId, artifact.credentialId);
  assert.equal(reread.format, CREDENTIAL_FORMAT);
  // Key insertion order does not matter on build; output is canonical.
  const shuffled = {
    validity: { toNs: null, fromNs: null },
    issuer: artifact.manifest.issuer, licenseScope: ['MIT', LICENSE_OLD],
    versionScope: artifact.manifest.versionScope,
    derived: artifact.manifest.derived, origin: artifact.manifest.origin,
    lossless: true, direction: 'forward', material: MATERIAL, format: CREDENTIAL_FORMAT,
  };
  assert.deepEqual(buildCredential(shuffled).bytes, artifact.bytes);

  assert.throws(() => buildCredential(credentialClaims({ direction: 'sideways' })), { code: 'CREDENTIAL_DIRECTION' });
  assert.throws(() => buildCredential(credentialClaims({ lossless: 'yes' })), { code: 'CREDENTIAL_LOSSLESS' });
  assert.throws(() => buildCredential(credentialClaims({
    versionScope: { origin: { min: '2.0.0', max: '2.9.9' }, derived: { min: '2.0.0', max: '2.9.9' } },
  })), { code: 'CREDENTIAL_SCOPE' });
  assert.throws(() => buildCredential(credentialClaims({ licenseScope: ['MIT'] })), { code: 'CREDENTIAL_LICENSE_SCOPE' });
  const tampered = Buffer.from(artifact.bytes.toString().replace(MATERIAL, 'other-material'));
  assert.throws(() => readCredential(tampered), { code: 'CREDENTIAL_CHECKSUM' });
  assert.throws(() => readCredential(Buffer.concat([Buffer.from(' '), artifact.bytes])), { code: 'CREDENTIAL_CANONICAL' });
  assert.throws(() => readCredential(Buffer.from('{not json')), { code: 'CREDENTIAL_JSON' });
});

test('credential matching enforces direction, exact digests, version range and license scope', () => {
  const credential = readCredential(credentialBytes());
  const baseObserved = {
    offerDigest: D1, takeDigest: D2, atNs: 18_014_398_509_481_997n + 24n,
    offerVersion: V1, takeVersion: V2, offerLicense: LICENSE_OLD, takeLicense: LICENSE_NEW,
    material: MATERIAL,
  };
  assert.deepEqual(evaluateConversion(credential, baseObserved).reasons, []);

  const reverse = readCredential(credentialBytes({ direction: 'reverse' }));
  assert.deepEqual(evaluateConversion(reverse, baseObserved).reasons, ['direction-mismatch']);
  // The reverse credential applies to the swapped orientation.
  const swapped = { ...baseObserved, offerDigest: D2, takeDigest: D1, offerVersion: V2, takeVersion: V1, offerLicense: LICENSE_NEW, takeLicense: LICENSE_OLD };
  assert.equal(evaluateConversion(reverse, swapped).applicable, true);

  assert.deepEqual(evaluateConversion(credential, { ...baseObserved, offerDigest: '99'.repeat(32) }).reasons, ['endpoint-mismatch']);
  assert.deepEqual(evaluateConversion(credential, { ...baseObserved, offerVersion: '2.0.0' }).reasons.sort(),
    ['version-conflict', 'version-out-of-range']);
  assert.deepEqual(evaluateConversion(credential, { ...baseObserved, offerLicense: 'Secret-License' }).reasons.sort(),
    ['license-conflict', 'license-out-of-scope']);
  const expired = readCredential(credentialBytes({ validity: { fromNs: null, toNs: '1000' } }));
  assert.deepEqual(evaluateConversion(expired, baseObserved).reasons, ['credential-expired']);
  const future = readCredential(credentialBytes({ validity: { fromNs: '9999999999999999999', toNs: null } }));
  assert.deepEqual(evaluateConversion(future, baseObserved).reasons, ['credential-not-yet-valid']);
  const nonLossless = readCredential(credentialBytes({ lossless: false }));
  assert.deepEqual(evaluateConversion(nonLossless, baseObserved).reasons, ['not-lossless']);
  // Unknown observation time with a validity window is a note, not a rejection.
  const unclocked = evaluateConversion(expired, { ...baseObserved, atNs: null });
  assert.equal(unclocked.applicable, true);
  assert.deepEqual(unclocked.notes, ['time-unverified']);
});

test('version records and sharing grants have strict canonical envelopes and scope matching', () => {
  const record = buildVersionRecord({
    format: 'relay-version-record/1', material: MATERIAL, version: V1, digest: D1, license: LICENSE_OLD,
  });
  const reread = readVersionRecord(record.bytes);
  assert.equal(reread.recordId, record.recordId);
  assert.throws(() => buildVersionRecord({ format: 'relay-version-record/1', material: MATERIAL, version: 'nope', digest: D1, license: 'MIT' }),
    { code: 'VERSION_FORMAT' });

  const grant = buildGrant(grantClaims('origin', 'full', { ticket: DTICKET }));
  const parsed = readGrant(grant.bytes);
  assert.equal(parsed.grantId, grant.grantId);
  assert.throws(() => buildGrant(grantClaims('origin', 'full', { ticket: null, credentialId: null, material: null })),
    { code: 'GRANT_SCOPE' });
  assert.throws(() => buildGrant(grantClaims('side', 'full', { ticket: DTICKET })), { code: 'GRANT_PARTY' });
  const derivation = { ticket: DTICKET, credentialId: credentialArtifact().credentialId, material: MATERIAL };
  assert.equal(grantMatchesDerivation(parsed, derivation), true);
  assert.equal(grantMatchesDerivation(parsed, { ...derivation, ticket: '00'.repeat(16) }), false);
});

// ---------------------------------------------------------------------------
// Derivative capsule envelope and independent chain verification
// ---------------------------------------------------------------------------

function fullReceipt(overrides = {}) {
  const credential = credentialArtifact();
  return {
    id: sha256('relay-derivative-receipt/1:' + DTICKET + ':' + credential.credentialId),
    level: 'full',
    kind: 'document',
    material: MATERIAL,
    direction: 'forward',
    lossless: true,
    source: {
      version: credential.manifest.origin.version,
      sha256: credential.manifest.origin.digest,
      license: credential.manifest.origin.license,
    },
    consumed: {
      version: credential.manifest.derived.version,
      sha256: credential.manifest.derived.digest,
      license: credential.manifest.derived.license,
    },
    credentialId: credential.credentialId,
    credential: credential.manifest,
    elapsedNs: '14',
    completed: true,
    withheld: [],
    ...overrides,
  };
}

test('derivative capsule enforces tier invariants, checksums and canonical encoding', () => {
  const capsule = buildDerivativeCapsule([fullReceipt()]);
  const manifest = readDerivativeCapsule(capsule.bytes);
  assert.equal(manifest.format, 'relay-derivative-capsule/1');
  assert.equal(manifest.receipts[0].level, 'full');

  const minimal = buildDerivativeCapsule([{
    ...fullReceipt(),
    id: sha256('minimal:' + DTICKET),
    level: 'minimal',
    material: null,
    direction: null,
    source: null,
    consumed: { version: null, sha256: D2, license: null },
    credential: null,
    withheld: ['material', 'source-coordinate'],
  }]);
  assert.equal(readDerivativeCapsule(minimal.bytes).receipts[0].level, 'minimal');

  assert.throws(() => buildDerivativeCapsule([fullReceipt({ level: 'minimal' })]), { code: 'DERIVATIVE_RECEIPT_LEVEL' });
  assert.throws(() => buildDerivativeCapsule([fullReceipt({ credential: null })]), { code: 'DERIVATIVE_RECEIPT_CREDENTIAL' });
  assert.throws(() => buildDerivativeCapsule([fullReceipt({ withheld: ['bogus-group'] })]), { code: 'DERIVATIVE_RECEIPT_WITHHELD' });
  assert.throws(() => buildDerivativeCapsule([fullReceipt(), fullReceipt()]), { code: 'DERIVATIVE_CAPSULE_ORDER' });

  const tampered = JSON.parse(capsule.bytes.toString());
  tampered.receipts[0].completed = false;
  assert.throws(() => readDerivativeCapsule(Buffer.from(JSON.stringify(tampered) + '\n')),
    { code: 'DERIVATIVE_CAPSULE_CHECKSUM' });
  assert.throws(() => readDerivativeCapsule(Buffer.concat([Buffer.from(' '), capsule.bytes])),
    { code: 'DERIVATIVE_CAPSULE_CANONICAL' });
});

test('receipts bind to the credential orientation for independent verification', () => {
  const credential = readCredential(credentialBytes());
  const receipt = readDerivativeCapsule(buildDerivativeCapsule([fullReceipt()]).bytes).receipts[0];
  assert.doesNotThrow(() => verifyReceiptAgainstCredential(receipt, credential));

  const minimalReceipt = readDerivativeCapsule(buildDerivativeCapsule([{
    ...fullReceipt(),
    id: sha256('minimal2:' + DTICKET),
    level: 'minimal', material: null, direction: null, source: null,
    consumed: { version: null, sha256: D2, license: null }, credential: null,
    withheld: ['material'],
  }]).bytes).receipts[0];
  assert.doesNotThrow(() => verifyReceiptAgainstCredential(minimalReceipt, credential));
  // Same credential identity but an orientation that maps the take role to
  // the origin digest must fail the binding check.
  const swappedOrientation = { ...credential, direction: 'reverse' };
  assert.throws(() => verifyReceiptAgainstCredential(minimalReceipt, swappedOrientation),
    { code: 'DERIVATIVE_CHAIN_BINDING' });
  assert.throws(() => verifyReceiptAgainstCredential(
    receipt, readCredential(credentialBytes({ issuer: 'other' })),
  ), { code: 'DERIVATIVE_CREDENTIAL_LINK' });
});

// ---------------------------------------------------------------------------
// End-to-end local recognition and traceability
// ---------------------------------------------------------------------------

test('restricted version handoff is confirmed and traces source version, consumed version and credential', async t => {
  const ctx = await scratch(t);
  const scenario = restrictedDerivativeScenario();
  await ingestScenario(ctx, scenario);

  const report = await auditCase(ctx.path);
  assert.equal(report.findings.length, 0, JSON.stringify(report.findings));
  assert.deepEqual(report.totals, {
    streams: 2, findings: 0, linked: 1, shareable: 0, unresolved: 0, verifiedWork: 1,
  });
  assert.deepEqual(report.derivativeTotals, {
    evaluated: 1, confirmed: 1, conflict: 0, unresolved: 0,
    sealableFull: 0, sealableMinimal: 1,
  });

  const handoff = report.handoffs.find(item => item.ticket === DTICKET);
  assert.equal(handoff.status, 'linked');
  assert.equal(handoff.linkMode, 'derived');
  assert.equal(handoff.shareable, false);
  assert.equal(handoff.timing.elapsedNs, '14');

  const d = handoff.derivation;
  assert.equal(d.state, 'confirmed');
  assert.equal(d.material, MATERIAL);
  assert.equal(d.direction, 'forward');
  assert.deepEqual(d.source, { version: V1, digest: D1, license: LICENSE_OLD });
  assert.deepEqual(d.consumed, { version: V2, digest: D2, license: LICENSE_NEW });
  assert.equal(d.credential.credentialId, sha256(JSON.stringify({
    format: 'relay-conversion-credential/1',
    material: MATERIAL, direction: 'forward', lossless: true,
    origin: { version: V1, digest: D1, license: LICENSE_OLD },
    derived: { version: V2, digest: D2, license: LICENSE_NEW },
    versionScope: {
      origin: { min: '1.0.0', max: '1.9.9' },
      derived: { min: '2.0.0', max: '2.9.9' },
    },
    licenseScope: [LICENSE_NEW, LICENSE_OLD].sort(),
    issuer: 'upgrade-conversion-authority',
    validity: { fromNs: null, toNs: null },
  }) + '\n'));
  assert.equal(d.evaluations.length, 1);
  assert.deepEqual(d.evaluations[0].reasons, []);
  assert.equal(d.usage[0].assessment, 'verified-context');
  assert.equal(d.usage[0].outcome, 'completed');
  assert.equal(d.seal.eligible, true);
  assert.equal(d.seal.level, 'minimal');
  assert.ok(d.seal.downgrades.includes('restricted-origin-visibility'));
  assert.deepEqual(d.seal.grants.origin.map(g => g.level), ['minimal']);
  assert.deepEqual(d.seal.grants.consumer.map(g => g.level), ['minimal']);

  // The focused CLI/library trace joins the referenced grant objects too.
  const { inspectDerivativeTrace } = await import('../derivative/dispatch.mjs');
  const trace = await inspectDerivativeTrace(ctx.path, DTICKET);
  assert.equal(trace.status, 'linked');
  assert.equal(trace.derivation.state, 'confirmed');
  assert.equal(trace.grants.length, 2);
  assert.deepEqual(trace.work.map(w => [w.id, w.assessment]), [[7, 'verified-context']]);
});

test('open upgrade with bilateral full approval projects a full disclosure receipt', async t => {
  const ctx = await scratch(t);
  await ingestScenario(ctx, openDerivativeScenario());
  const report = await auditCase(ctx.path);
  const d = report.derivations[0];
  assert.equal(d.state, 'confirmed');
  assert.equal(d.seal.level, 'full');
  assert.deepEqual(d.seal.downgrades, []);
  assert.equal(d.seal.receipt.level, 'full');
  assert.equal(d.seal.receipt.credential.credentialId, d.credentialId);

  const { sealDerivativeCase, exportDerivativeCapsule, verifyDerivativeFile } = await import('../derivative/dispatch.mjs');
  const sealed = await sealDerivativeCase(ctx.path);
  assert.equal(sealed.receipts, 1);
  assert.equal(sealed.sealed[0].level, 'full');
  const bytes = await exportDerivativeCapsule(ctx.path, sealed.digest);
  const certPath = await ctx.file('full-cert.json', bytes);
  const text = bytes.toString();
  for (const term of [D1, D2, V1, V2, LICENSE_NEW, MATERIAL, 'upgrade-conversion-authority']) {
    assert.ok(text.includes(term), 'full certificate should contain ' + term);
  }
  // Self-contained verification works without supplying the credential.
  const standalone = await verifyDerivativeFile(certPath);
  assert.equal(standalone.receipts[0].verified, true);
  assert.equal(standalone.receipts[0].credentialSource, 'embedded');
  // Supplying the offline credential independently re-binds the chain.
  const credPath = await ctx.file('cred.json', openDerivativeScenario().credential);
  const chained = await verifyDerivativeFile(certPath, credPath);
  assert.equal(chained.receipts[0].credentialLinked, true);
  assert.equal(chained.receipts[0].credentialSource, 'file');
  // Re-sealing is idempotent and content-addressed.
  const again = await sealDerivativeCase(ctx.path);
  assert.equal(again.digest, sealed.digest);
  assert.equal(again.status, 'present');
});

test('restricted ancestor yields a minimal certificate that withholds source and license facts', async t => {
  const ctx = await scratch(t);
  const scenario = restrictedDerivativeScenario();
  await ingestScenario(ctx, scenario);
  const { sealDerivativeCase, exportDerivativeCapsule, verifyDerivativeFile } = await import('../derivative/dispatch.mjs');
  const sealed = await sealDerivativeCase(ctx.path);
  assert.equal(sealed.receipts, 1);
  assert.equal(sealed.sealed[0].level, 'minimal');
  const bytes = await exportDerivativeCapsule(ctx.path, sealed.digest);
  const text = bytes.toString();
  for (const term of [D1, LICENSE_OLD, V1, MATERIAL, 'upgrade-conversion-authority', scenario.originVersion.toString().slice(0, 20)]) {
    assert.ok(!text.includes(term), 'minimal certificate must not leak ' + term);
  }
  assert.ok(text.includes(D2));
  assert.ok(text.includes('"level":"minimal"'));
  const certPath = await ctx.file('minimal-cert.json', bytes);
  const credPath = await ctx.file('credential.json', scenario.credential);
  const verified = await verifyDerivativeFile(certPath, credPath);
  assert.equal(verified.receipts[0].verified, true);
  assert.equal(verified.receipts[0].credentialLinked, true);
  // Tampering is detected on the portable envelope.
  const tampered = Buffer.from(text.replace('"completed":true', '"completed":false'));
  const tamperedPath = await ctx.file('tampered.json', tampered);
  await assert.rejects(verifyDerivativeFile(tamperedPath), { code: 'DERIVATIVE_CAPSULE_CHECKSUM' });
});

test('missing bilateral grants blocks sealing and reports each missing party', async t => {
  const ctx = await scratch(t);
  const scenario = restrictedDerivativeScenario();
  await ingestScenario(ctx, scenario, { grants: false });
  const report = await auditCase(ctx.path);
  const d = report.derivations[0];
  assert.equal(d.state, 'confirmed');
  assert.equal(d.seal.eligible, false);
  assert.ok(d.seal.blockers.includes('missing-grant:origin'));
  assert.ok(d.seal.blockers.includes('missing-grant:consumer'));

  const { sealDerivativeCase } = await import('../derivative/dispatch.mjs');
  const sealed = await sealDerivativeCase(ctx.path);
  assert.equal(sealed.receipts, 0);
  assert.equal(sealed.skipped.length, 1);
  const blockers = sealed.skipped[0].blockers;
  assert.ok(blockers.includes('missing-grant:origin'));
  assert.ok(blockers.includes('missing-grant:consumer'));
  // The original v1 seal never mislabels a derived handoff.
  const { sealCase } = await import('../capsule/dispatch.mjs');
  const original = await sealCase(ctx.path);
  assert.equal(original.handoffs, 0);
});

// ---------------------------------------------------------------------------
// Credential scope failures and conflicts
// ---------------------------------------------------------------------------

async function failureCase(t, credentialBytes, { extraCredentials = [], records = true } = {}) {
  const ctx = await scratch(t);
  const scenario = openDerivativeScenario();
  await mkdir(ctx.path, { recursive: true });
  const files = [
    await ctx.file('sender.bin', scenario.sender),
    await ctx.file('receiver.bin', scenario.receiver),
  ];
  if (records) {
    files.push(await ctx.file('ov.json', scenario.originVersion));
    files.push(await ctx.file('cv.json', scenario.consumedVersion));
  }
  files.push(await ctx.file('cred.json', credentialBytes));
  for (const [index, extra] of extraCredentials.entries()) {
    files.push(await ctx.file('cred-' + index + '.json', extra));
  }
  const ingested = await ingestEvidenceFiles(ctx.path, files);
  assert.equal(ingested.rejected, 0, JSON.stringify(ingested.results.filter(r => r.status === 'rejected')));
  const report = await auditCase(ctx.path);
  return { ctx, report, derivation: report.derivations[0] };
}

test('opposite direction, expired range, license scope and name-only credentials do not legitimize', async t => {
  const reverse = credentialBytes({ direction: 'reverse' });
  let { derivation } = await failureCase(t, reverse);
  assert.equal(derivation.state, 'unresolved');
  assert.equal(derivation.status, 'artifact-mismatch');
  assert.deepEqual(derivation.reasons, ['direction-mismatch']);

  const outOfRange = credentialBytes({
    origin: { version: '0.9.5', digest: D1, license: LICENSE_NEW },
    versionScope: {
      origin: { min: '0.9.0', max: '0.9.9' },
      derived: { min: '2.0.0', max: '2.9.9' },
    },
  });
  ({ derivation } = await failureCase(t, outOfRange));
  assert.equal(derivation.state, 'unresolved');
  assert.ok(derivation.reasons.includes('version-out-of-range'));

  const badLicense = credentialBytes({
    origin: { version: V1, digest: D1, license: 'Apache-2.0' },
    derived: { version: V2, digest: D2, license: 'Apache-2.0' },
    licenseScope: ['Apache-2.0'],
  });
  ({ derivation } = await failureCase(t, badLicense));
  assert.ok(derivation.reasons.includes('license-out-of-scope'));

  const expired = credentialBytes({ validity: { fromNs: null, toNs: '100' } });
  ({ derivation } = await failureCase(t, expired));
  assert.ok(derivation.reasons.includes('credential-expired'));

  const nameOnly = credentialBytes({
    origin: { version: V1, digest: '99'.repeat(32), license: LICENSE_NEW },
  });
  ({ derivation } = await failureCase(t, nameOnly));
  assert.deepEqual(derivation.reasons, ['endpoint-mismatch']);
});

test('two applicable but distinct credentials create a conflict that blocks the handoff', async t => {
  const ctx = await scratch(t);
  // The restricted scenario's version records are consistent with the base
  // credential claims, so both credentials below pass every scope check.
  await ingestScenario(ctx, restrictedDerivativeScenario());
  const second = credentialBytes({ issuer: 'second-authority' });
  const secondPath = await ctx.file('second-credential.json', second);
  const ingested = await ingestEvidenceFiles(ctx.path, [secondPath]);
  assert.equal(ingested.rejected, 0);

  const report = await auditCase(ctx.path);
  const derivation = report.derivations[0];
  assert.equal(derivation.state, 'conflict');
  assert.equal(derivation.status, 'artifact-mismatch');
  assert.deepEqual(derivation.reasons, ['conflicting-credentials']);
  assert.equal(derivation.conflicts.length, 2);
  assert.equal(report.totals.linked, 0);
  assert.equal(report.work[0].assessment, 'unproved-context');
  const { sealDerivativeCase } = await import('../derivative/dispatch.mjs');
  const sealed = await sealDerivativeCase(ctx.path);
  assert.equal(sealed.receipts, 0);
});

test('one applicable credential alongside rejected candidates still confirms and records them', async t => {
  const good = credentialBytes();
  const wrongDirection = credentialBytes({ direction: 'reverse' });
  const ctx = await scratch(t);
  const scenario = restrictedDerivativeScenario();
  await ingestScenario(ctx, scenario);
  await ingestEvidenceFiles(ctx.path, [await ctx.file('wrong-direction.json', wrongDirection)]);
  const report = await auditCase(ctx.path);
  const d = report.derivations[0];
  assert.equal(d.state, 'confirmed');
  assert.equal(d.evaluations.length, 2);
  const rejected = d.evaluations.find(e => e.applicable === false);
  assert.deepEqual(rejected.reasons, ['direction-mismatch']);
  assert.equal(d.appliedCredentialDigest, d.evaluations.find(e => e.applicable).credentialDigest);
});

// ---------------------------------------------------------------------------
// Pin immutability against later credentials
// ---------------------------------------------------------------------------

test('a fixed pin keeps its credential snapshot when a later conflicting credential arrives', async t => {
  const ctx = await scratch(t);
  const scenario = restrictedDerivativeScenario();
  const paths = await ingestScenario(ctx, scenario);
  const pin = await pinCase(ctx.path);
  assert.equal(pin.captures, 2);
  assert.equal(pin.credentials, 1);
  assert.equal(pin.versions, 2);
  assert.equal(pin.grants, 2);

  const pinnedBefore = await auditPin(ctx.path, pin.digest);
  assert.equal(pinnedBefore.derivations[0].state, 'confirmed');
  const firstCredentialDigest = pinnedBefore.derivations[0].appliedCredentialDigest;
  assert.equal(pinnedBefore.derivations[0].evaluations.length, 1);

  // Later delivery of a second, distinct applicable credential must not
  // rewrite the fixed evidence set.
  const second = credentialBytes({ issuer: 'late-conflicting-authority' });
  await ingestEvidenceFiles(ctx.path, [await ctx.file('late-credential.json', second)]);

  const live = await auditCase(ctx.path);
  assert.equal(live.derivations[0].state, 'conflict');
  assert.equal(live.derivations[0].evaluations.length, 2);

  const pinnedAfter = await auditPin(ctx.path, pin.digest);
  assert.equal(pinnedAfter.derivations[0].state, 'confirmed');
  assert.equal(pinnedAfter.derivations[0].appliedCredentialDigest, firstCredentialDigest);
  assert.equal(pinnedAfter.derivations[0].evaluations.length, 1);
  assert.equal(pinnedAfter.totals.linked, 1);
  assert.equal(pinnedAfter.work[0].assessment, 'verified-context');

  // The pin object itself names only the original sidecar digests.
  const pinBytes = await readFile(join(ctx.path, 'pins', pin.digest));
  const pinJson = JSON.parse(pinBytes.toString());
  assert.equal(pinJson.format, 'relay-evidence-pin/2');
  assert.deepEqual(pinJson.credentials, [firstCredentialDigest]);
});

test('a pin taken before credentials exist is not rewritten by credentials delivered later', async t => {
  const ctx = await scratch(t);
  await mkdir(ctx.path, { recursive: true });
  const senderPath = await ctx.file('sender.bin', derivativeSender());
  const receiverPath = await ctx.file('receiver.bin', derivativeReceiver());
  await ingestEvidenceFiles(ctx.path, [senderPath, receiverPath]);

  const pin = await pinCase(ctx.path);
  assert.deepEqual([pin.credentials, pin.versions, pin.grants], [0, 0, 0]);
  const pinnedEarly = await auditPin(ctx.path, pin.digest);
  assert.equal(pinnedEarly.handoffs[0].status, 'artifact-mismatch');
  assert.equal(pinnedEarly.derivations[0].state, 'unresolved');
  assert.deepEqual(pinnedEarly.derivations[0].reasons, ['no-conversion-credential']);
  assert.equal(pinnedEarly.work[0].assessment, 'unproved-context');

  await ingestEvidenceFiles(ctx.path, [
    await ctx.file('ov.json', versionRecordBytes(D1, V1, LICENSE_OLD)),
    await ctx.file('cv.json', versionRecordBytes(D2, V2, LICENSE_NEW)),
    await ctx.file('cred.json', credentialBytes()),
    await ctx.file('og.json', grantBytes('origin', 'minimal')),
    await ctx.file('cg.json', grantBytes('consumer', 'minimal')),
  ]);

  const live = await auditCase(ctx.path);
  assert.equal(live.derivations[0].state, 'confirmed');
  const pinnedLate = await auditPin(ctx.path, pin.digest);
  assert.equal(pinnedLate.handoffs[0].status, 'artifact-mismatch');
  assert.equal(pinnedLate.derivations[0].state, 'unresolved');
  assert.deepEqual(pinnedLate.derivations[0].reasons, ['no-conversion-credential']);
  assert.equal(pinnedLate.work[0].assessment, 'unproved-context');
});

test('the legacy relay-evidence-pin/1 contract still reopens capture-only fixed sets', async t => {
  const ctx = await scratch(t);
  const scenario = restrictedDerivativeScenario();
  await ingestScenario(ctx, scenario);
  const report = await auditCase(ctx.path);
  const captures = report.streams.map(stream => stream.evidence).sort();
  const pinBytes = Buffer.from(JSON.stringify({ format: 'relay-evidence-pin/1', captures }) + '\n');
  const stored = await putObject(ctx.path, 'pins', pinBytes);
  const pinned = await auditPin(ctx.path, stored.digest);
  assert.equal(pinned.pin, stored.digest);
  // A v1 pin deliberately excludes every sidecar, so the version difference
  // stays an unresolved artifact mismatch inside that fixed review.
  assert.equal(pinned.handoffs[0].status, 'artifact-mismatch');
  assert.equal(pinned.derivations[0].reasons[0], 'no-conversion-credential');
});

// ---------------------------------------------------------------------------
// Storage anomalies and CLI surface
// ---------------------------------------------------------------------------

test('corrupt sidecar objects become findings and block pinning and derivative sealing', async t => {
  const ctx = await scratch(t);
  const scenario = restrictedDerivativeScenario();
  const paths = await ingestScenario(ctx, scenario);
  const credentialDigest = sha256(scenario.credential);
  await writeFile(join(ctx.path, 'credentials', credentialDigest), Buffer.from('{"broken":true}'));

  const report = await auditCase(ctx.path);
  assert.equal(report.findings.length, 1);
  assert.equal(report.findings[0].code, 'invalid-credential');
  assert.equal(report.findings[0].evidence, credentialDigest);
  assert.equal(report.findings[0].error.code, 'OBJECT_DIGEST');
  await assert.rejects(pinCase(ctx.path), { code: 'PIN_INTEGRITY' });
  const { sealDerivativeCase } = await import('../derivative/dispatch.mjs');
  await assert.rejects(sealDerivativeCase(ctx.path), { code: 'CASE_INTEGRITY' });
});

test('the CLI exposes the derivative workflow and enforces usage and exit codes', async t => {
  const ctx = await scratch(t);
  const scenario = restrictedDerivativeScenario();
  const sender = await ctx.file('sender.bin', scenario.sender);
  const receiver = await ctx.file('receiver.bin', scenario.receiver);
  const ov = await ctx.file('ov.json', scenario.originVersion);
  const cv = await ctx.file('cv.json', scenario.consumedVersion);
  const cred = await ctx.file('cred.json', scenario.credential);
  const og = await ctx.file('og.json', scenario.originGrant);
  const cg = await ctx.file('cg.json', scenario.consumerGrant);

  const ingest = cli('ingest', ctx.path, sender, receiver, ov, cv, cred, og, cg);
  assert.equal(ingest.status, 0, ingest.stderr);
  const intake = JSON.parse(ingest.stdout);
  assert.deepEqual(intake.results.map(r => r.status), ['stored', 'stored', 'stored', 'stored', 'stored', 'stored', 'stored']);
  assert.equal(intake.results[4].format, 'relay-conversion-credential/1');

  const audit = cli('audit', ctx.path);
  assert.equal(audit.status, 0);
  const auditJson = JSON.parse(audit.stdout);
  assert.equal(auditJson.derivations[0].state, 'confirmed');

  const trace = cli('derivative', ctx.path, DTICKET);
  assert.equal(trace.status, 0, trace.stderr);
  assert.equal(JSON.parse(trace.stdout).derivation.consumed.digest, D2);

  const sealed = cli('seal-derivative', ctx.path);
  assert.equal(sealed.status, 0, sealed.stderr);
  const sealJson = JSON.parse(sealed.stdout);
  assert.equal(sealJson.receipts, 1);
  const certPath = await ctx.file('cli-cert.json', '');
  const exported = cli('export-derivative', ctx.path, sealJson.digest);
  assert.equal(exported.status, 0);
  await writeFile(certPath, exported.stdout);

  const verified = cli('verify-derivative', certPath, cred);
  assert.equal(verified.status, 0, verified.stderr);
  const verifyJson = JSON.parse(verified.stdout);
  assert.equal(verifyJson.receipts[0].credentialLinked, true);

  const badCredential = await ctx.file('bad-cred.json', Buffer.from('nope'));
  const badIngest = cli('ingest-credential', ctx.path, badCredential);
  assert.equal(badIngest.status, 1);
  const badJson = JSON.parse(badIngest.stdout);
  assert.equal(badJson.results[0].status, 'rejected');
  assert.equal(badJson.results[0].error.code, 'CREDENTIAL_JSON');

  const usage = cli('derivative', ctx.path);
  assert.equal(usage.status, 2);
  assert.equal(JSON.parse(usage.stderr).error, 'USAGE');
  const unknown = cli('frobnicate', ctx.path);
  assert.equal(unknown.status, 2);
  assert.equal(JSON.parse(unknown.stderr).error, 'USAGE');

  // The ordinary verify command still speaks relay-capsule/1 and rejects the
  // derivative envelope rather than silently misreading it.
  const ordinaryVerify = cli('verify', certPath);
  assert.equal(ordinaryVerify.status, 1);
  assert.equal(JSON.parse(ordinaryVerify.stderr).error, 'CAPSULE_FIELDS');
});

test('re-ingesting identical evidence returns present and the case directory holds the four object stores', async t => {
  const ctx = await scratch(t);
  const scenario = openDerivativeScenario();
  const paths = await ingestScenario(ctx, scenario);
  const again = await ingestEvidenceFiles(ctx.path, [
    paths.sender, paths.receiver, paths.originVersion, paths.consumedVersion,
    paths.credential, paths.originGrant, paths.consumerGrant,
  ]);
  assert.deepEqual(again.results.map(r => r.status), Array(7).fill('present'));
  const stores = await readdir(ctx.path);
  assert.ok(stores.includes('captures'));
  assert.ok(stores.includes('credentials'));
  assert.ok(stores.includes('versions'));
  assert.ok(stores.includes('grants'));
});
