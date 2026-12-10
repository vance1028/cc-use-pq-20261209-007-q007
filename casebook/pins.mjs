import { DIGEST_PATTERN, reject } from '../capture/layout.mjs';
import { evaluateCase } from '../reconstruction/evaluate.mjs';
import { listCaptureDigests, MAX_CAPTURE_OBJECTS } from './intake.mjs';
import { listObjects, putObject, readObject } from './objects.mjs';
import { loadCasebook } from './evidence.mjs';
import { MAX_SIDECAR_OBJECTS } from '../derivative/store.mjs';

const FORMAT_V1 = 'relay-evidence-pin/1';
const FORMAT_V2 = 'relay-evidence-pin/2';
const MAX_PIN_BYTES = 1024 * 1024;

function serializePin(pin) {
  return Buffer.from(JSON.stringify(pin) + '\n');
}

function readDigestList(value, field, where, limit) {
  if (!Array.isArray(value) || value.length > limit) {
    reject('PIN_FORMAT', 'Unsupported or oversized evidence pin', { field: where, maximum: limit });
  }
  let previous = '';
  for (const digest of value) {
    if (typeof digest !== 'string' || !DIGEST_PATTERN.test(digest) || digest <= previous) {
      reject('PIN_DIGESTS', 'Evidence pin must reference sorted, unique digests', { field: where });
    }
    previous = digest;
  }
  return value;
}

function readPin(bytes) {
  let value;
  try {
    value = JSON.parse(bytes.toString('utf8'));
  } catch {
    reject('PIN_JSON', 'Evidence pin must be valid JSON');
  }
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    reject('PIN_FORMAT', 'Unsupported evidence pin');
  }

  if (value.format === FORMAT_V1) {
    const keys = Object.keys(value);
    if (keys.length !== 2 || !keys.includes('captures')) {
      reject('PIN_FORMAT', 'Unsupported or oversized evidence pin');
    }
    const captures = readDigestList(value.captures, 'captures', 'captures', MAX_CAPTURE_OBJECTS);
    if (!bytes.equals(serializePin({ format: FORMAT_V1, captures }))) {
      reject('PIN_CANONICAL', 'Evidence pin has unexpected fields or encoding');
    }
    // A v1 pin fixes only captures; no later sidecar may enter its review.
    return { format: FORMAT_V1, captures, credentials: [], versions: [], grants: [] };
  }

  if (value.format !== FORMAT_V2) {
    reject('PIN_FORMAT', 'Unsupported evidence pin format', { format: value.format });
  }
  const keys = Object.keys(value).sort();
  const expected = ['captures', 'credentials', 'format', 'grants', 'versions'].sort();
  if (keys.length !== expected.length || !expected.every(key => keys.includes(key))) {
    reject('PIN_FORMAT', 'Evidence pin has unexpected fields');
  }
  const captures = readDigestList(value.captures, 'captures', 'captures', MAX_CAPTURE_OBJECTS);
  const credentials = readDigestList(value.credentials, 'credentials', 'credentials', MAX_SIDECAR_OBJECTS);
  const versions = readDigestList(value.versions, 'versions', 'versions', MAX_SIDECAR_OBJECTS);
  const grants = readDigestList(value.grants, 'grants', 'grants', MAX_SIDECAR_OBJECTS);
  const pin = { format: FORMAT_V2, captures, credentials, versions, grants };
  if (!bytes.equals(serializePin(pin))) {
    reject('PIN_CANONICAL', 'Evidence pin has unexpected fields or encoding');
  }
  return pin;
}

export async function pinCase(casePath) {
  const captures = await listCaptureDigests(casePath);
  if (!captures.length) {
    reject('EMPTY_PIN', 'There is no capture evidence to pin');
  }
  const [credentials, versions, grants] = await Promise.all([
    listObjects(casePath, 'credentials', MAX_SIDECAR_OBJECTS),
    listObjects(casePath, 'versions', MAX_SIDECAR_OBJECTS),
    listObjects(casePath, 'grants', MAX_SIDECAR_OBJECTS),
  ]);
  const selection = { captures, credentials, versions, grants };
  const { findings } = await loadCasebook(casePath, selection);
  if (findings.length) {
    reject('PIN_INTEGRITY', 'Evidence pin requires an intact, unambiguous evidence set', {
      findings: findings.length,
    });
  }
  const pin = { format: FORMAT_V2, ...selection };
  const result = await putObject(casePath, 'pins', serializePin(pin));
  return {
    ...result,
    captures: captures.length,
    credentials: credentials.length,
    versions: versions.length,
    grants: grants.length,
  };
}

export async function auditPin(casePath, digest) {
  const bytes = await readObject(casePath, 'pins', digest, MAX_PIN_BYTES);
  const pin = readPin(bytes);
  const { streams, findings, context } = await loadCasebook(casePath, pin);
  return { pin: digest, ...evaluateCase(streams, findings, undefined, context) };
}
