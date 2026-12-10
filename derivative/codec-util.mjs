import { TextDecoder } from 'node:util';
import { DIGEST_PATTERN, reject, sha256 } from '../capture/layout.mjs';

const utf8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

export function canonicalJson(value) {
  return Buffer.from(JSON.stringify(value) + '\n');
}

export function contentId(body) {
  return sha256(canonicalJson(body));
}

export function parseJsonBytes(bytes, code = 'EVIDENCE_JSON', label = 'evidence') {
  if (!Buffer.isBuffer(bytes)) {
    reject(code, label + ' must be a JSON byte buffer');
  }
  let value;
  try {
    value = JSON.parse(utf8.decode(bytes));
  } catch {
    reject(code, label + ' is not valid UTF-8 JSON');
  }
  return value;
}

export function expectObject(value, where, code = 'EVIDENCE_TYPE') {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    reject(code, 'Expected an object in ' + where);
  }
}

export function expectExactFields(value, fields, where, code = 'EVIDENCE_FIELDS') {
  expectObject(value, where, code);
  const keys = Object.keys(value);
  if (keys.length !== fields.length || !fields.every(key => Object.hasOwn(value, key))) {
    reject(code, 'Unexpected fields in ' + where, { expected: fields, actual: keys });
  }
}

export function digestValue(value, where, code = 'EVIDENCE_DIGEST', { allowZero = false } = {}) {
  if (typeof value !== 'string' || !DIGEST_PATTERN.test(value)) {
    reject(code, 'Expected a lowercase SHA-256 identifier in ' + where);
  }
  if (!allowZero && /^0{64}$/u.test(value)) {
    reject(code, 'Digest identifier must not be all zero in ' + where);
  }
  return value;
}

export function enumValue(value, values, where, code = 'EVIDENCE_ENUM') {
  if (!values.includes(value)) {
    reject(code, 'Unsupported value in ' + where, { values, value });
  }
  return value;
}

export function sortedUniqueStrings(values, where, code = 'EVIDENCE_LIST') {
  if (!Array.isArray(values) || values.some(item => typeof item !== 'string')) {
    reject(code, 'Expected a string array in ' + where);
  }
  const sorted = [...values].sort();
  for (let index = 1; index < sorted.length; index++) {
    if (sorted[index] === sorted[index - 1]) {
      reject(code, 'Entries must be unique in ' + where, { value: sorted[index] });
    }
  }
  return sorted;
}
