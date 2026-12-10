import { reject } from '../capture/layout.mjs';
import {
  canonicalJson, contentId, digestValue, enumValue, expectExactFields, parseJsonBytes,
} from './codec-util.mjs';
import { validateText, validateU64Decimal } from './version.mjs';

// A bilateral sharing approval for one derivative conclusion. Each party
// (origin = 发端/offer side, consumer = 接收/take side) hands over an
// offline grant whose scope selects the ticket, credential and/or material
// it approves. `full` approves the complete derivative proof; `minimal`
// approves only the independently checkable portable conclusion.
export const GRANT_FORMAT = 'relay-sharing-grant/1';
export const MAX_GRANT_BYTES = 1024 * 1024;
export const GRANT_PARTIES = Object.freeze(['origin', 'consumer']);
export const GRANT_LEVELS = Object.freeze(['full', 'minimal']);
export const GRANT_LEVEL_RANK = Object.freeze({ minimal: 0, full: 1 });

const TICKET_PATTERN = /^[0-9a-f]{32}$/u;

const SCOPE_FIELDS = ['ticket', 'credentialId', 'material'];
const CLAIM_FIELDS = ['format', 'party', 'level', 'scope', 'issuer', 'issuedAtNs'];
const MANIFEST_FIELDS = ['format', 'grantId', ...CLAIM_FIELDS.slice(1)];

function normalizeScope(value) {
  expectExactFields(value, SCOPE_FIELDS, 'scope', 'GRANT_SCOPE_FIELDS');
  const ticket = value.ticket === null
    ? null
    : (typeof value.ticket === 'string' && TICKET_PATTERN.test(value.ticket)
      ? value.ticket
      : reject('GRANT_SCOPE', 'Scope ticket must be a lowercase 16-byte identifier'));
  const credentialId = value.credentialId === null
    ? null
    : digestValue(value.credentialId, 'scope.credentialId', 'GRANT_SCOPE');
  const material = value.material === null
    ? null
    : validateText(value.material, 'scope.material');
  if (ticket === null && credentialId === null && material === null) {
    reject('GRANT_SCOPE', 'A grant must bind at least one of ticket, credentialId or material');
  }
  return { ticket, credentialId, material };
}

export function normalizeGrantClaims(input) {
  expectExactFields(input, CLAIM_FIELDS, 'sharing grant', 'GRANT_FIELDS');
  if (input.format !== GRANT_FORMAT) {
    reject('GRANT_FORMAT', 'Unsupported sharing grant format', { format: input.format });
  }
  return {
    format: GRANT_FORMAT,
    party: enumValue(input.party, GRANT_PARTIES, 'party', 'GRANT_PARTY'),
    level: enumValue(input.level, GRANT_LEVELS, 'level', 'GRANT_LEVEL'),
    scope: normalizeScope(input.scope),
    issuer: validateText(input.issuer, 'issuer'),
    issuedAtNs: validateU64Decimal(input.issuedAtNs, 'issuedAtNs', { nullable: true }),
  };
}

export function buildGrant(input) {
  let claimsInput = input;
  if (input && typeof input === 'object' && !Array.isArray(input) && Object.hasOwn(input, 'grantId')) {
    digestValue(input.grantId, 'grantId', 'GRANT_ID');
    const { grantId: _id, ...claims } = input;
    claimsInput = claims;
  }
  const claims = normalizeGrantClaims(claimsInput);
  const grantId = contentId(claims);
  const manifest = {
    format: claims.format,
    grantId,
    party: claims.party,
    level: claims.level,
    scope: claims.scope,
    issuer: claims.issuer,
    issuedAtNs: claims.issuedAtNs,
  };
  const bytes = canonicalJson(manifest);
  if (bytes.length > MAX_GRANT_BYTES) {
    reject('GRANT_SIZE', 'Sharing grant exceeds the byte limit');
  }
  return { manifest, bytes, grantId };
}

export function readGrant(bytes) {
  if (!Buffer.isBuffer(bytes) || bytes.length > MAX_GRANT_BYTES) {
    reject('GRANT_SIZE', 'Invalid grant bytes or size');
  }
  const value = parseJsonBytes(bytes, 'GRANT_JSON', 'Sharing grant');
  expectExactFields(value, MANIFEST_FIELDS, 'sharing grant', 'GRANT_FIELDS');
  if (value.format !== GRANT_FORMAT) {
    reject('GRANT_FORMAT', 'Unsupported sharing grant format');
  }
  const providedId = digestValue(value.grantId, 'grantId', 'GRANT_ID');
  const rebuilt = buildGrant(value);
  if (providedId !== rebuilt.grantId) {
    reject('GRANT_CHECKSUM', 'Grant identifier does not match its claims');
  }
  if (!bytes.equals(rebuilt.bytes)) {
    reject('GRANT_CANONICAL', 'Grant JSON is not in canonical form');
  }
  return rebuilt.manifest;
}

export function decodeGrantFile(bytes) {
  const value = parseJsonBytes(bytes, 'GRANT_JSON', 'Sharing grant');
  return buildGrant(value);
}

// Every non-null scope predicate must match the derivation; at least one
// predicate is guaranteed by codec validation.
export function grantMatchesDerivation(grant, derivation) {
  const scope = grant.scope;
  if (scope.ticket !== null && scope.ticket !== derivation.ticket) {
    return false;
  }
  if (scope.credentialId !== null && scope.credentialId !== derivation.credentialId) {
    return false;
  }
  if (scope.material !== null && scope.material !== derivation.material) {
    return false;
  }
  return true;
}
