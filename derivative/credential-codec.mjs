import { reject } from '../capture/layout.mjs';
import {
  canonicalJson, contentId, digestValue, enumValue, expectExactFields, parseJsonBytes,
  sortedUniqueStrings,
} from './codec-util.mjs';
import {
  compareVersions, validateLicense, validateText, validateU64Decimal, validateVersion,
  versionInRange,
} from './version.mjs';

export const CREDENTIAL_FORMAT = 'relay-conversion-credential/1';
export const MAX_CREDENTIAL_BYTES = 1024 * 1024;
export const CREDENTIAL_DIRECTIONS = Object.freeze(['forward', 'reverse']);

// A credential attests an offline, lossless conversion between two exact
// versioned content coordinates. Its direction states which handoff
// orientation it is scoped to:
//   forward: offer (发端) carries `origin`, take (接收/消费) carries `derived`
//   reverse: offer carries `derived`, take carries `origin`
// The version/license ranges constrain the versions and licenses the
// credential may be applied to; the exact digests pin the actual bytes.
const CLAIM_FIELDS = [
  'format', 'material', 'direction', 'lossless', 'origin', 'derived',
  'versionScope', 'licenseScope', 'issuer', 'validity',
];
const MANIFEST_FIELDS = ['format', 'credentialId', ...CLAIM_FIELDS.slice(1)];

function normalizeCoordinate(value, where) {
  expectExactFields(value, ['version', 'digest', 'license'], where, 'CREDENTIAL_COORDINATE');
  return {
    version: validateVersion(value.version, where + '.version'),
    digest: digestValue(value.digest, where + '.digest', 'CREDENTIAL_DIGEST'),
    license: validateLicense(value.license, where + '.license'),
  };
}

function normalizeBound(value, where) {
  expectExactFields(value, ['min', 'max'], where, 'CREDENTIAL_RANGE');
  return {
    min: value.min === null ? null : validateVersion(value.min, where + '.min'),
    max: value.max === null ? null : validateVersion(value.max, where + '.max'),
  };
}

function normalizeScope(value) {
  expectExactFields(value, ['origin', 'derived'], 'versionScope', 'CREDENTIAL_VERSION_SCOPE');
  return {
    origin: normalizeBound(value.origin, 'versionScope.origin'),
    derived: normalizeBound(value.derived, 'versionScope.derived'),
  };
}

function normalizeValidity(value) {
  expectExactFields(value, ['fromNs', 'toNs'], 'validity', 'CREDENTIAL_VALIDITY');
  return {
    fromNs: validateU64Decimal(value.fromNs, 'validity.fromNs', { nullable: true }),
    toNs: validateU64Decimal(value.toNs, 'validity.toNs', { nullable: true }),
  };
}

export function normalizeCredentialClaims(input) {
  expectExactFields(input, CLAIM_FIELDS, 'conversion credential', 'CREDENTIAL_FIELDS');
  if (input.format !== CREDENTIAL_FORMAT) {
    reject('CREDENTIAL_FORMAT', 'Unsupported conversion credential format', { format: input.format });
  }
  const material = validateText(input.material, 'material');
  const direction = enumValue(input.direction, CREDENTIAL_DIRECTIONS, 'direction', 'CREDENTIAL_DIRECTION');
  if (typeof input.lossless !== 'boolean') {
    reject('CREDENTIAL_LOSSLESS', 'lossless must be a boolean');
  }
  const origin = normalizeCoordinate(input.origin, 'origin');
  const derived = normalizeCoordinate(input.derived, 'derived');
  const versionScope = normalizeScope(input.versionScope);
  const licenseScope = sortedUniqueStrings(input.licenseScope, 'licenseScope', 'CREDENTIAL_LICENSE_SCOPE')
    .map(license => validateLicense(license, 'licenseScope[]'));
  if (licenseScope.length === 0) {
    reject('CREDENTIAL_LICENSE_SCOPE', 'A conversion credential must name at least one licensed scope');
  }
  const issuer = validateText(input.issuer, 'issuer');
  const validity = normalizeValidity(input.validity);

  if (!versionInRange(origin.version, versionScope.origin)) {
    reject('CREDENTIAL_SCOPE', 'Origin coordinate version is outside its declared range', {
      version: origin.version, range: versionScope.origin,
    });
  }
  if (!versionInRange(derived.version, versionScope.derived)) {
    reject('CREDENTIAL_SCOPE', 'Derived coordinate version is outside its declared range', {
      version: derived.version, range: versionScope.derived,
    });
  }
  if (!licenseScope.includes(origin.license) || !licenseScope.includes(derived.license)) {
    reject('CREDENTIAL_LICENSE_SCOPE', 'Coordinate licenses must be covered by the license scope');
  }
  return {
    format: CREDENTIAL_FORMAT,
    material,
    direction,
    lossless: input.lossless,
    origin,
    derived,
    versionScope,
    licenseScope,
    issuer,
    validity,
  };
}

function orderedManifest(claims, credentialId) {
  return {
    format: claims.format,
    credentialId,
    material: claims.material,
    direction: claims.direction,
    lossless: claims.lossless,
    origin: claims.origin,
    derived: claims.derived,
    versionScope: claims.versionScope,
    licenseScope: claims.licenseScope,
    issuer: claims.issuer,
    validity: claims.validity,
  };
}

// Accepts either a claim object or a full canonical-ish manifest (for files
// that already carry a credentialId). Always returns canonical bytes.
export function buildCredential(input) {
  let claimsInput = input;
  if (input && typeof input === 'object' && !Array.isArray(input) && Object.hasOwn(input, 'credentialId')) {
    digestValue(input.credentialId, 'credentialId', 'CREDENTIAL_ID');
    const { credentialId: _id, ...claims } = input;
    claimsInput = claims;
  }
  const claims = normalizeCredentialClaims(claimsInput);
  const credentialId = contentId(claims);
  const manifest = orderedManifest(claims, credentialId);
  const bytes = canonicalJson(manifest);
  if (bytes.length > MAX_CREDENTIAL_BYTES) {
    reject('CREDENTIAL_SIZE', 'Conversion credential exceeds the byte limit');
  }
  return { manifest, bytes, credentialId };
}

export function readCredential(bytes) {
  if (!Buffer.isBuffer(bytes) || bytes.length > MAX_CREDENTIAL_BYTES) {
    reject('CREDENTIAL_SIZE', 'Invalid credential bytes or size');
  }
  const value = parseJsonBytes(bytes, 'CREDENTIAL_JSON', 'Conversion credential');
  expectExactFields(value, MANIFEST_FIELDS, 'conversion credential', 'CREDENTIAL_FIELDS');
  if (value.format !== CREDENTIAL_FORMAT) {
    reject('CREDENTIAL_FORMAT', 'Unsupported conversion credential format');
  }
  const providedId = digestValue(value.credentialId, 'credentialId', 'CREDENTIAL_ID');
  const rebuilt = buildCredential(value);
  if (providedId !== rebuilt.credentialId) {
    reject('CREDENTIAL_CHECKSUM', 'Credential identifier does not match its claims');
  }
  if (!bytes.equals(rebuilt.bytes)) {
    reject('CREDENTIAL_CANONICAL', 'Credential JSON is not in canonical form');
  }
  return rebuilt.manifest;
}

// Tolerant decode for credential files supplied outside the case store.
export function decodeCredentialFile(bytes) {
  const value = parseJsonBytes(bytes, 'CREDENTIAL_JSON', 'Conversion credential');
  return buildCredential(value);
}

function sameDigestPair(offerDigest, takeDigest, credential) {
  if (offerDigest === takeDigest) {
    return false;
  }
  const coordinateDigests = [credential.origin.digest, credential.derived.digest];
  return coordinateDigests.every(digest => digest === offerDigest || digest === takeDigest);
}

// Evaluate one credential against an observed cross-stream handoff.
// `observed` carries the ordered offer/take digests plus independently
// recorded versions/licenses when version records exist, and the handoff
// wall time as a bigint or null.
export function evaluateConversion(credential, observed) {
  const reasons = [];
  const notes = [];
  if (credential.lossless !== true) {
    reasons.push('not-lossless');
  }

  const offerRole = credential.direction === 'forward' ? 'origin' : 'derived';
  const takeRole = credential.direction === 'forward' ? 'derived' : 'origin';
  const offerCoordinate = credential[offerRole];
  const takeCoordinate = credential[takeRole];

  const orderedMatch = observed.offerDigest === offerCoordinate.digest
    && observed.takeDigest === takeCoordinate.digest;

  if (!orderedMatch) {
    if (sameDigestPair(observed.offerDigest, observed.takeDigest, credential)) {
      reasons.push('direction-mismatch');
    } else {
      reasons.push('endpoint-mismatch');
    }
    return {
      applicable: false,
      reasons: [...new Set(reasons)],
      notes,
      direction: credential.direction,
      matchedOrientation: null,
      offerRole,
      takeRole,
      checks: null,
    };
  }

  const offerVersion = observed.offerVersion ?? offerCoordinate.version;
  const takeVersion = observed.takeVersion ?? takeCoordinate.version;
  if (observed.offerVersion !== undefined && observed.offerVersion !== null
      && observed.offerVersion !== offerCoordinate.version
      && compareVersions(observed.offerVersion, offerCoordinate.version) !== 0) {
    reasons.push('version-conflict');
  }
  if (observed.takeVersion !== undefined && observed.takeVersion !== null
      && observed.takeVersion !== takeCoordinate.version
      && compareVersions(observed.takeVersion, takeCoordinate.version) !== 0) {
    reasons.push('version-conflict');
  }

  const offerRange = credential.versionScope[offerRole];
  const takeRange = credential.versionScope[takeRole];
  if (!versionInRange(offerVersion, offerRange)) {
    reasons.push('version-out-of-range');
  }
  if (!versionInRange(takeVersion, takeRange)) {
    reasons.push('version-out-of-range');
  }

  const offerLicense = observed.offerLicense ?? offerCoordinate.license;
  const takeLicense = observed.takeLicense ?? takeCoordinate.license;
  if (observed.offerLicense !== undefined && observed.offerLicense !== null
      && observed.offerLicense !== offerCoordinate.license) {
    reasons.push('license-conflict');
  }
  if (observed.takeLicense !== undefined && observed.takeLicense !== null
      && observed.takeLicense !== takeCoordinate.license) {
    reasons.push('license-conflict');
  }
  if (!credential.licenseScope.includes(offerLicense)) {
    reasons.push('license-out-of-scope');
  }
  if (!credential.licenseScope.includes(takeLicense)) {
    reasons.push('license-out-of-scope');
  }

  if (observed.material !== undefined && observed.material !== null
      && observed.material !== credential.material) {
    reasons.push('material-mismatch');
  }
  if (observed.materialConflict) {
    reasons.push('material-conflict');
  }

  const atNs = observed.atNs ?? null;
  if (atNs === null || atNs === undefined) {
    if (credential.validity.fromNs !== null || credential.validity.toNs !== null) {
      notes.push('time-unverified');
    }
  } else {
    if (credential.validity.fromNs !== null && atNs < BigInt(credential.validity.fromNs)) {
      reasons.push('credential-not-yet-valid');
    }
    if (credential.validity.toNs !== null && atNs > BigInt(credential.validity.toNs)) {
      reasons.push('credential-expired');
    }
  }

  const uniqueReasons = [...new Set(reasons)];
  return {
    applicable: uniqueReasons.length === 0,
    reasons: uniqueReasons,
    notes,
    direction: credential.direction,
    matchedOrientation: credential.direction,
    offerRole,
    takeRole,
    checks: {
      offer: {
        role: offerRole,
        version: offerVersion,
        digest: observed.offerDigest,
        license: offerLicense,
        range: offerRange,
        inRange: versionInRange(offerVersion, offerRange),
        licenseCovered: credential.licenseScope.includes(offerLicense),
      },
      take: {
        role: takeRole,
        version: takeVersion,
        digest: observed.takeDigest,
        license: takeLicense,
        range: takeRange,
        inRange: versionInRange(takeVersion, takeRange),
        licenseCovered: credential.licenseScope.includes(takeLicense),
      },
    },
  };
}
