import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { mixedExample, T1, T2, LOCAL_DIGEST } from '../fixtures/synthetic.mjs';
import {
  restrictedDerivativeScenario, DTICKET, D1, D2, LICENSE_OLD, MATERIAL,
} from '../fixtures/derivative.mjs';

const entry = fileURLToPath(new URL('../cli/relay.mjs', import.meta.url));
const root = await mkdtemp(join(tmpdir(), 'relay-demo-'));
const caseDir = join(root, 'case');
const execute = (...args) => execFileSync(process.execPath, [entry, ...args]);
const call = (...args) => JSON.parse(execute(...args));

try {
  const { left, right } = mixedExample();
  const senderPath = join(root, 'sender.bin');
  const receiverPath = join(root, 'receiver.bin');
  await writeFile(senderPath, left);
  await writeFile(receiverPath, right);

  call('ingest', caseDir, receiverPath);
  const checkpoint = call('pin', caseDir);
  const pending = call('inspect', caseDir, T1);
  assert.equal(pending.status, 'missing-offer');
  assert.equal(pending.work[0].assessment, 'unproved-context');

  const early = call('seal', caseDir);
  const earlyPath = join(root, 'early.json');
  await writeFile(earlyPath, execute('export', caseDir, early.digest));
  const received = call('ingest', caseDir, senderPath, receiverPath);
  assert.deepEqual(received.results.map(row => row.status), ['stored', 'present']);

  const live = call('audit', caseDir);
  const pinned = call('audit-pin', caseDir, checkpoint.digest);
  assert.equal(pinned.handoffs[0].status, 'missing-offer');
  assert.equal(live.totals.linked, 2);
  assert.equal(live.totals.verifiedWork, 2);
  assert.equal(call('inspect', caseDir, T2).shareable, false);

  const sealed = call('seal', caseDir);
  const bytes = execute('export', caseDir, sealed.digest);
  const capsulePath = join(root, 'portable.json');
  await writeFile(capsulePath, bytes);
  const inspected = call('verify', capsulePath);
  const difference = call('compare', earlyPath, capsulePath);
  assert.equal(inspected.handoffs.length, 1);
  assert.equal(inspected.handoffs[0].elapsedNs, '14');
  assert.equal(inspected.handoffs[0].completed, true);
  assert.deepEqual(difference.onlyAfter, [inspected.handoffs[0].id]);
  assert.equal(bytes.includes(LOCAL_DIGEST), false);

  // ---- Versioned handoff: different digests explained by a scoped, --------
  // ---- offline lossless conversion credential and bilateral grants. ------
  const derivCase = join(root, 'derivative-case');
  const deriv = restrictedDerivativeScenario();
  const derivFiles = {};
  for (const [name, data] of Object.entries(deriv)) {
    const path = join(root, 'deriv-' + name + '.json');
    await writeFile(path, data);
    derivFiles[name] = path;
  }
  const derivIngest = call('ingest', derivCase,
    derivFiles.sender, derivFiles.receiver, derivFiles.originVersion,
    derivFiles.consumedVersion, derivFiles.credential, derivFiles.originGrant,
    derivFiles.consumerGrant);
  assert.deepEqual(derivIngest.results.map(row => row.status), Array(7).fill('stored'));

  const derivAudit = call('audit', derivCase);
  assert.equal(derivAudit.findings.length, 0);
  assert.equal(derivAudit.derivativeTotals.confirmed, 1);
  const trace = call('derivative', derivCase, DTICKET);
  assert.equal(trace.derivation.state, 'confirmed');
  assert.deepEqual(trace.derivation.source, { version: '1.0.0', digest: D1, license: LICENSE_OLD });
  assert.equal(trace.derivation.consumed.version, '2.0.0');
  assert.equal(trace.derivation.consumed.digest, D2);
  assert.equal(trace.work[0].assessment, 'verified-context');

  const derivSeal = call('seal-derivative', derivCase);
  assert.equal(derivSeal.receipts, 1);
  assert.equal(derivSeal.sealed[0].level, 'minimal');
  const derivCertPath = join(root, 'derivative-cert.json');
  const derivCertBytes = execute('export-derivative', derivCase, derivSeal.digest);
  await writeFile(derivCertPath, derivCertBytes);
  for (const secret of [D1, LICENSE_OLD, '1.0.0', MATERIAL, 'upgrade-conversion-authority']) {
    assert.equal(derivCertBytes.includes(secret), false, 'minimal derivative certificate leaks ' + secret);
  }
  assert.ok(derivCertBytes.includes(D2));
  const derivVerified = call('verify-derivative', derivCertPath, derivFiles.credential);
  assert.equal(derivVerified.receipts[0].credentialLinked, true);

  console.log(JSON.stringify({
    pinnedPending: pinned.handoffs[0].status,
    localAudit: live.totals,
    recipientCapsule: inspected.capsuleId,
    published: inspected.handoffs,
    derivative: {
      state: trace.derivation.state,
      sourceVersion: trace.derivation.source.version,
      consumedVersion: trace.derivation.consumed.version,
      certificateLevel: derivSeal.sealed[0].level,
      derivativeCapsule: derivSeal.capsuleId,
      independentlyVerified: derivVerified.receipts[0].credentialLinked,
    },
  }, null, 2));
} finally {
  await rm(root, { recursive: true, force: true });
}
