import { reject, sha256 } from '../capture/layout.mjs';
import {
  canonicalJson, digestValue, enumValue, expectExactFields, parseJsonBytes,
} from './codec-util.mjs';
import { GRANT_LEVELS } from './grant-codec.mjs';
import { buildCredential } from './credential-codec.mjs';

export const DERIVATIVE_CAPSULE_FORMAT = 'relay-derivative-capsule/1';
export const MAX_DERIVATIVE_CAPSULE_BYTES = 32 * 1024 * 1024;
export const MAX_DERIVATIVE_RECEIPTS = 125_000;

// Fact groups that a minimal receipt withholds. The portable envelope can
// only carry conclusions the receiver can independently check and that the
// bilateral grants actually disclose.
export const WITHHOLD_GROUPS = Object.freeze([
  'material',
  'direction',
  'source-coordinate',
  'consumed-version',
  'consumed-license',
  'credential-scope',
  'version-ranges',
  'license-scope',
  'issuer',
]);

const RECEIPT_FIELDS = [
  'id', 'level', 'kind', 'material', 'direction', 'lossless',
  'source', 'consumed', 'credentialId', 'credential', 'elapsedNs', 'completed', 'withheld',
];
const CAPSULE_FIELDS = ['format', 'capsuleId', 'receipts'];
const NANOSECONDS = /^(?:0|[1-9][0-9]{0,19})$/u;
const KINDS = Object.freeze(['document', 'knowledge', 'skill']);
const DIRECTIONS = Object.freeze(['forward', 'reverse']);

function nullableCoordinate(value, where) {
  if (value === null) {
    return null;
  }
  expectExactFields(value, ['version', 'sha256', 'license'], where, 'DERIVATIVE_RECEIPT_COORDINATE');
  return {
    version: value.version === null ? null : String(value.version),
    sha256: digestValue(value.sha256, where + '.sha256', 'DERIVATIVE_RECEIPT_DIGEST'),
    license: value.license === null ? null : String(value.license),
  };
}

function normalizeReceipt(value, index) {
  const where = 'derivative receipt ' + index;
  expectExactFields(value, RECEIPT_FIELDS, where, 'DERIVATIVE_RECEIPT_FIELDS');
  const id = digestValue(value.id, where + '.id', 'DERIVATIVE_RECEIPT_ID');
  const level = enumValue(value.level, GRANT_LEVELS, where + '.level', 'DERIVATIVE_RECEIPT_LEVEL');
  const kind = enumValue(value.kind, KINDS, where + '.kind', 'DERIVATIVE_RECEIPT_KIND');
  const material = value.material === null ? null : String(value.material);
  const direction = value.direction === null
    ? null
    : enumValue(value.direction, DIRECTIONS, where + '.direction', 'DERIVATIVE_RECEIPT_DIRECTION');
  if (typeof value.lossless !== 'boolean' || value.lossless !== true) {
    reject('DERIVATIVE_RECEIPT_LOSSLESS', 'A derivative receipt must attest a lossless conversion');
  }
  const source = nullableCoordinate(value.source, where + '.source');
  const consumed = nullableCoordinate(value.consumed, where + '.consumed');
  const credentialId = digestValue(value.credentialId, where + '.credentialId', 'DERIVATIVE_RECEIPT_CREDENTIAL');
  let embeddedCredential = null;
  const elapsedNs = value.elapsedNs;
  if (elapsedNs !== null && (typeof elapsedNs !== 'string' || !NANOSECONDS.test(elapsedNs))) {
    reject('DERIVATIVE_RECEIPT_TIME', 'Invalid elapsed time in ' + where);
  }
  const completed = value.completed;
  if (typeof completed !== 'boolean') {
    reject('DERIVATIVE_RECEIPT_COMPLETION', 'Invalid completion flag in ' + where);
  }
  if (!Array.isArray(value.withheld) || value.withheld.some(group => !WITHHOLD_GROUPS.includes(group))) {
    reject('DERIVATIVE_RECEIPT_WITHHELD', 'Unknown withheld fact group in ' + where);
  }
  const withheld = [...new Set(value.withheld)].sort();
  if (withheld.length !== value.withheld.length) {
    reject('DERIVATIVE_RECEIPT_WITHHELD', 'Withheld groups must be unique in ' + where);
  }

  if (level === 'full') {
    if (material === null || direction === null || source === null || consumed === null) {
      reject('DERIVATIVE_RECEIPT_LEVEL', 'A full receipt must disclose every derivative coordinate');
    }
    if (source.version === null || source.license === null
        || consumed.version === null || consumed.license === null) {
      reject('DERIVATIVE_RECEIPT_LEVEL', 'A full receipt must disclose versions and licenses');
    }
    if (withheld.length !== 0) {
      reject('DERIVATIVE_RECEIPT_LEVEL', 'A full receipt must not withhold fact groups');
    }
    if (value.credential === null || typeof value.credential !== 'object' || Array.isArray(value.credential)) {
      reject('DERIVATIVE_RECEIPT_CREDENTIAL', 'A full receipt must embed the applied credential');
    }
    const embedded = buildCredential(value.credential);
    if (embedded.credentialId !== credentialId) {
      reject('DERIVATIVE_RECEIPT_CREDENTIAL', 'Embedded credential identifier does not match the receipt');
    }
    embeddedCredential = embedded.manifest;
  } else {
    if (material !== null || direction !== null || source !== null) {
      reject('DERIVATIVE_RECEIPT_LEVEL', 'A minimal receipt must not disclose the restricted ancestor proof');
    }
    if (consumed === null || consumed.version !== null || consumed.license !== null) {
      reject('DERIVATIVE_RECEIPT_LEVEL', 'A minimal receipt may disclose only the consumed digest');
    }
    if (withheld.length === 0) {
      reject('DERIVATIVE_RECEIPT_LEVEL', 'A minimal receipt must list its withheld fact groups');
    }
    if (value.credential !== null) {
      reject('DERIVATIVE_RECEIPT_LEVEL', 'A minimal receipt must not embed the credential scope');
    }
  }

  return {
    id, level, kind, material, direction, lossless: true,
    source, consumed, credentialId, credential: embeddedCredential,
    elapsedNs, completed, withheld,
  };
}

function normalizeReceipts(values) {
  if (!Array.isArray(values) || values.length > MAX_DERIVATIVE_RECEIPTS) {
    reject('DERIVATIVE_CAPSULE_COUNT', 'Invalid derivative receipt count', { maximum: MAX_DERIVATIVE_RECEIPTS });
  }
  let previous = '';
  return values.map((value, index) => {
    const receipt = normalizeReceipt(value, index);
    if (receipt.id <= previous) {
      reject('DERIVATIVE_CAPSULE_ORDER', 'Receipt identifiers must be distinct and sorted', { index });
    }
    previous = receipt.id;
    return receipt;
  });
}

export function buildDerivativeCapsule(values) {
  const receipts = normalizeReceipts(values);
  const body = { format: DERIVATIVE_CAPSULE_FORMAT, receipts };
  const capsuleId = sha256(canonicalJson(body));
  const manifest = { format: DERIVATIVE_CAPSULE_FORMAT, capsuleId, receipts };
  const bytes = canonicalJson(manifest);
  if (bytes.length > MAX_DERIVATIVE_CAPSULE_BYTES) {
    reject('DERIVATIVE_CAPSULE_SIZE', 'Portable derivative evidence exceeds the byte limit');
  }
  return { manifest, bytes, capsuleId };
}

export function readDerivativeCapsule(bytes) {
  if (!Buffer.isBuffer(bytes) || bytes.length > MAX_DERIVATIVE_CAPSULE_BYTES) {
    reject('DERIVATIVE_CAPSULE_SIZE', 'Invalid derivative capsule bytes or size');
  }
  const value = parseJsonBytes(bytes, 'DERIVATIVE_CAPSULE_JSON', 'Derivative capsule');
  expectExactFields(value, CAPSULE_FIELDS, 'derivative capsule', 'DERIVATIVE_CAPSULE_FIELDS');
  if (value.format !== DERIVATIVE_CAPSULE_FORMAT) {
    reject('DERIVATIVE_CAPSULE_FORMAT', 'Unsupported derivative capsule format');
  }
  const providedId = digestValue(value.capsuleId, 'capsuleId', 'DERIVATIVE_CAPSULE_ID');
  const rebuilt = buildDerivativeCapsule(value.receipts);
  if (providedId !== rebuilt.capsuleId) {
    reject('DERIVATIVE_CAPSULE_CHECKSUM', 'Derivative capsule checksum does not match the receipt list');
  }
  if (!bytes.equals(rebuilt.bytes)) {
    reject('DERIVATIVE_CAPSULE_CANONICAL', 'Derivative capsule JSON is not in canonical form');
  }
  return rebuilt.manifest;
}

// Independently bind a verified receipt to the offline credential the
// receiver holds. Returns a per-receipt check result; throws on mismatch.
export function verifyReceiptAgainstCredential(receipt, credential) {
  const checks = [];
  const fail = (code, message, details = {}) => {
    reject(code, message, { receipt: receipt.id, ...details });
  };
  if (receipt.credentialId !== credential.credentialId) {
    fail('DERIVATIVE_CREDENTIAL_LINK', 'Receipt references a different credential', {
      receiptCredentialId: receipt.credentialId, credentialId: credential.credentialId,
    });
  }
  const takeCoordinate = credential.direction === 'forward' ? credential.derived : credential.origin;
  if (receipt.level === 'minimal') {
    if (receipt.consumed?.sha256 !== takeCoordinate.digest) {
      fail('DERIVATIVE_CHAIN_BINDING', 'Minimal receipt consumed digest does not match the credential orientation');
    }
    checks.push({ field: 'consumedSha256', ok: true });
    return { ok: true, checks };
  }

  if (receipt.direction !== credential.direction) {
    fail('DERIVATIVE_CHAIN_DIRECTION', 'Receipt direction disagrees with the credential');
  }
  const offerCoordinate = credential.direction === 'forward' ? credential.origin : credential.derived;
  const pairs = [
    ['source', receipt.source, offerCoordinate],
    ['consumed', receipt.consumed, takeCoordinate],
  ];
  for (const [role, receiptCoordinate, credentialCoordinate] of pairs) {
    if (receiptCoordinate.sha256 !== credentialCoordinate.digest) {
      fail('DERIVATIVE_CHAIN_BINDING', 'Receipt ' + role + ' digest does not match the credential');
    }
    if (receiptCoordinate.version !== credentialCoordinate.version) {
      fail('DERIVATIVE_CHAIN_VERSION', 'Receipt ' + role + ' version does not match the credential');
    }
    if (receiptCoordinate.license !== credentialCoordinate.license) {
      fail('DERIVATIVE_CHAIN_LICENSE', 'Receipt ' + role + ' license does not match the credential');
    }
    checks.push({ field: role, ok: true });
  }
  return { ok: true, checks };
}
