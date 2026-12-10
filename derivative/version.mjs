import { U64_MAX, reject } from '../capture/layout.mjs';

// Canonical versions are dotted decimal tuples (1, 1.2, 2.0.0). The forensic
// join needs a total ordering for version ranges; opaque labels cannot be
// range-checked and must instead be carried as exact claim text.
const VERSION_PART = /^(?:0|[1-9][0-9]{0,9})$/u;
export const VERSION_PATTERN = /^(?:0|[1-9][0-9]{0,9})(?:\.(?:0|[1-9][0-9]{0,9})){0,4}$/u;
const LICENSE_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$/u;
const U64_DECIMAL = /^(?:0|[1-9][0-9]{0,19})$/u;
export const TEXT_MAX_UTF8_BYTES = 120;

export function validateVersion(value, where) {
  if (typeof value !== 'string' || !VERSION_PATTERN.test(value)) {
    reject('VERSION_FORMAT', 'Expected a canonical dotted decimal version in ' + where, { value });
  }
  return value;
}

export function compareVersions(left, right) {
  const a = left.split('.').map(part => BigInt(part));
  const b = right.split('.').map(part => BigInt(part));
  const length = Math.max(a.length, b.length);
  for (let index = 0; index < length; index++) {
    const x = a[index] ?? 0n;
    const y = b[index] ?? 0n;
    if (x !== y) {
      return x < y ? -1 : 1;
    }
  }
  return 0;
}

// A range bound of null means open-ended on that side.
export function versionInRange(version, range) {
  if (!range) {
    return true;
  }
  if (range.min !== null && compareVersions(version, range.min) < 0) {
    return false;
  }
  if (range.max !== null && compareVersions(version, range.max) > 0) {
    return false;
  }
  return true;
}

export function validateLicense(value, where) {
  if (typeof value !== 'string' || !LICENSE_PATTERN.test(value)) {
    reject('LICENSE_FORMAT', 'Expected a short license identifier in ' + where, { value });
  }
  return value;
}

// Free-form material/issuer text follows the capture label hygiene rules:
// one to 120 UTF-8 bytes, no outer whitespace or control/format characters.
export function validateText(value, where) {
  if (typeof value !== 'string' || value.length === 0) {
    reject('TEXT_FORMAT', 'Expected non-empty text in ' + where);
  }
  if (Buffer.byteLength(value, 'utf8') > TEXT_MAX_UTF8_BYTES) {
    reject('TEXT_LENGTH', 'Text exceeds ' + TEXT_MAX_UTF8_BYTES + ' UTF-8 bytes in ' + where);
  }
  if (value.trim() !== value || /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u.test(value)) {
    reject('TEXT_TEXT', 'Text contains formatting characters or outer whitespace in ' + where);
  }
  return value;
}

export function validateU64Decimal(value, where, { nullable = false } = {}) {
  if (value === null && nullable) {
    return null;
  }
  if (typeof value !== 'string' || !U64_DECIMAL.test(value) || BigInt(value) > U64_MAX) {
    reject('U64_FORMAT', 'Expected an exact unsigned 64-bit decimal value in ' + where, { value });
  }
  return value;
}

export function isCanonicalVersion(value) {
  return typeof value === 'string' && VERSION_PATTERN.test(value)
    && value.split('.').every(part => VERSION_PART.test(part));
}
