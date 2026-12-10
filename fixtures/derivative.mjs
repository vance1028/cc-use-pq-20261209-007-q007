import { buildCredential, CREDENTIAL_FORMAT } from '../derivative/credential-codec.mjs';
import { buildVersionRecord, VERSION_RECORD_FORMAT } from '../derivative/version-codec.mjs';
import { buildGrant, GRANT_FORMAT } from '../derivative/grant-codec.mjs';
import { packet, sync, declare, offer, take, start, stop } from './synthetic.mjs';

export const DERIVED_LEFT = 'c1'.repeat(16);
export const DERIVED_RIGHT = 'c2'.repeat(16);
export const DTICKET = 'd7'.repeat(16);

export const MATERIAL = 'context-pack';
export const V1 = '1.0.0';
export const V2 = '2.0.0';
export const D1 = 'a1'.repeat(32);
export const D2 = 'b2'.repeat(32);
export const LICENSE_OLD = 'Proprietary-Restricted';
export const LICENSE_NEW = 'MIT';
export const ISSUER = 'upgrade-conversion-authority';

// Sender side: the handoff starts from the restricted origin version v1.
export function derivativeSender({
  digest = D1, visibility = 0, ticket = DTICKET,
  label = 'sender origin v1 private ancestor', order = 'little',
} = {}) {
  return packet(DERIVED_LEFT, [
    sync(0),
    declare(4, { handle: 1, digest, visibility, label }),
    offer(10, ticket, 1),
    sync(100),
  ], { order });
}

// Receiver side: it actually consumed the derived v2 bytes and its work
// run starts from the local TAKE record (sequence 3).
export function derivativeReceiver({
  digest = D2, visibility = 1, ticket = DTICKET, outcome = 0, order = 'big',
} = {}) {
  return packet(DERIVED_RIGHT, [
    sync(0),
    declare(5, { handle: 1, digest, visibility, label: 'receiver consumed derivative v2' }),
    take(24, ticket, 1),
    start(26, 7, 3),
    stop(40, 7, outcome),
    sync(100),
  ], { order });
}

export function credentialClaims(overrides = {}) {
  return {
    format: CREDENTIAL_FORMAT,
    material: MATERIAL,
    direction: 'forward',
    lossless: true,
    origin: { version: V1, digest: D1, license: LICENSE_OLD },
    derived: { version: V2, digest: D2, license: LICENSE_NEW },
    versionScope: {
      origin: { min: '1.0.0', max: '1.9.9' },
      derived: { min: '2.0.0', max: '2.9.9' },
    },
    licenseScope: [LICENSE_NEW, LICENSE_OLD],
    issuer: ISSUER,
    validity: { fromNs: null, toNs: null },
    ...overrides,
  };
}

export function credentialArtifact(overrides = {}) {
  return buildCredential(credentialClaims(overrides));
}

export function credentialBytes(overrides = {}) {
  return credentialArtifact(overrides).bytes;
}

export function versionRecordClaims(digest = D1, version = V1, license = LICENSE_OLD, overrides = {}) {
  return {
    format: VERSION_RECORD_FORMAT,
    material: MATERIAL,
    version,
    digest,
    license,
    ...overrides,
  };
}

export function versionRecordBytes(...args) {
  return buildVersionRecord(versionRecordClaims(...args)).bytes;
}

export function grantClaims(party, level = 'minimal', scope = {}, overrides = {}) {
  return {
    format: GRANT_FORMAT,
    party,
    level,
    scope: { ticket: DTICKET, credentialId: null, material: null, ...scope },
    issuer: 'sharing-approval-authority',
    issuedAtNs: null,
    ...overrides,
  };
}

export function grantBytes(party, level = 'minimal', scope = {}, overrides = {}) {
  return buildGrant(grantClaims(party, level, scope, overrides)).bytes;
}

// A complete restricted-ancestor scenario: both captures, the two version
// records, one applicable credential and bilateral minimal grants.
export function restrictedDerivativeScenario() {
  return {
    sender: derivativeSender(),
    receiver: derivativeReceiver(),
    originVersion: versionRecordBytes(D1, V1, LICENSE_OLD),
    consumedVersion: versionRecordBytes(D2, V2, LICENSE_NEW),
    credential: credentialBytes(),
    originGrant: grantBytes('origin', 'minimal'),
    consumerGrant: grantBytes('consumer', 'minimal'),
  };
}

// A fully shareable upgrade scenario: both declarations shareable, permissive
// licenses, bilateral full grants -> a full disclosure derivative capsule.
export function openDerivativeScenario() {
  return {
    sender: derivativeSender({ visibility: 1, label: 'sender origin v1 public' }),
    receiver: derivativeReceiver({ visibility: 1 }),
    originVersion: versionRecordBytes(D1, V1, LICENSE_NEW),
    consumedVersion: versionRecordBytes(D2, V2, LICENSE_NEW),
    credential: credentialBytes({
      origin: { version: V1, digest: D1, license: LICENSE_NEW },
      derived: { version: V2, digest: D2, license: LICENSE_NEW },
      licenseScope: [LICENSE_NEW],
    }),
    originGrant: grantBytes('origin', 'full'),
    consumerGrant: grantBytes('consumer', 'full'),
  };
}
