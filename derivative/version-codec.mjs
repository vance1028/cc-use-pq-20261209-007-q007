import { reject } from '../capture/layout.mjs';
import {
  canonicalJson, contentId, digestValue, expectExactFields, parseJsonBytes,
} from './codec-util.mjs';
import { validateLicense, validateText, validateVersion } from './version.mjs';

// An independent, sidecar assertion that a stored artifact digest is a
// particular version of a named material under a license. The capture
// declares the digest the endpoint actually referenced; this record supplies
// the version/license coordinates that the conversion credential scopes.
export const VERSION_RECORD_FORMAT = 'relay-version-record/1';
export const MAX_VERSION_RECORD_BYTES = 1024 * 1024;

const CLAIM_FIELDS = ['format', 'material', 'version', 'digest', 'license'];
const MANIFEST_FIELDS = ['format', 'recordId', ...CLAIM_FIELDS.slice(1)];

export function normalizeVersionRecordClaims(input) {
  expectExactFields(input, CLAIM_FIELDS, 'version record', 'VERSION_RECORD_FIELDS');
  if (input.format !== VERSION_RECORD_FORMAT) {
    reject('VERSION_RECORD_FORMAT', 'Unsupported version record format', { format: input.format });
  }
  return {
    format: VERSION_RECORD_FORMAT,
    material: validateText(input.material, 'material'),
    version: validateVersion(input.version, 'version'),
    digest: digestValue(input.digest, 'digest', 'VERSION_RECORD_DIGEST'),
    license: validateLicense(input.license, 'license'),
  };
}

export function buildVersionRecord(input) {
  let claimsInput = input;
  if (input && typeof input === 'object' && !Array.isArray(input) && Object.hasOwn(input, 'recordId')) {
    digestValue(input.recordId, 'recordId', 'VERSION_RECORD_ID');
    const { recordId: _id, ...claims } = input;
    claimsInput = claims;
  }
  const claims = normalizeVersionRecordClaims(claimsInput);
  const recordId = contentId(claims);
  const manifest = {
    format: claims.format,
    recordId,
    material: claims.material,
    version: claims.version,
    digest: claims.digest,
    license: claims.license,
  };
  const bytes = canonicalJson(manifest);
  if (bytes.length > MAX_VERSION_RECORD_BYTES) {
    reject('VERSION_RECORD_SIZE', 'Version record exceeds the byte limit');
  }
  return { manifest, bytes, recordId };
}

export function readVersionRecord(bytes) {
  if (!Buffer.isBuffer(bytes) || bytes.length > MAX_VERSION_RECORD_BYTES) {
    reject('VERSION_RECORD_SIZE', 'Invalid version record bytes or size');
  }
  const value = parseJsonBytes(bytes, 'VERSION_RECORD_JSON', 'Version record');
  expectExactFields(value, MANIFEST_FIELDS, 'version record', 'VERSION_RECORD_FIELDS');
  if (value.format !== VERSION_RECORD_FORMAT) {
    reject('VERSION_RECORD_FORMAT', 'Unsupported version record format');
  }
  const providedId = digestValue(value.recordId, 'recordId', 'VERSION_RECORD_ID');
  const rebuilt = buildVersionRecord(value);
  if (providedId !== rebuilt.recordId) {
    reject('VERSION_RECORD_CHECKSUM', 'Version record identifier does not match its claims');
  }
  if (!bytes.equals(rebuilt.bytes)) {
    reject('VERSION_RECORD_CANONICAL', 'Version record JSON is not in canonical form');
  }
  return rebuilt.manifest;
}

export function decodeVersionRecordFile(bytes) {
  const value = parseJsonBytes(bytes, 'VERSION_RECORD_JSON', 'Version record');
  return buildVersionRecord(value);
}
