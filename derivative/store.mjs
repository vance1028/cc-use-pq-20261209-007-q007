import { TraceError } from '../capture/layout.mjs';
import { listObjects, putObject, readBounded, readObject } from '../casebook/objects.mjs';
import {
  CREDENTIAL_FORMAT, MAX_CREDENTIAL_BYTES, decodeCredentialFile, readCredential,
} from './credential-codec.mjs';
import {
  GRANT_FORMAT, MAX_GRANT_BYTES, decodeGrantFile, readGrant,
} from './grant-codec.mjs';
import {
  VERSION_RECORD_FORMAT, MAX_VERSION_RECORD_BYTES, decodeVersionRecordFile, readVersionRecord,
} from './version-codec.mjs';

export const MAX_SIDECAR_OBJECTS = 1024;

export const SIDECAR_SPECS = Object.freeze({
  credentials: {
    format: CREDENTIAL_FORMAT,
    maxBytes: MAX_CREDENTIAL_BYTES,
    idField: 'credentialId',
    decode: decodeCredentialFile,
    read: readCredential,
    label: 'conversion credential',
    findingCode: 'invalid-credential',
  },
  versions: {
    format: VERSION_RECORD_FORMAT,
    maxBytes: MAX_VERSION_RECORD_BYTES,
    idField: 'recordId',
    decode: decodeVersionRecordFile,
    read: readVersionRecord,
    label: 'version record',
    findingCode: 'invalid-version-record',
  },
  grants: {
    format: GRANT_FORMAT,
    maxBytes: MAX_GRANT_BYTES,
    idField: 'grantId',
    decode: decodeGrantFile,
    read: readGrant,
    label: 'sharing grant',
    findingCode: 'invalid-sharing-grant',
  },
});

export function sidecarFailure(error) {
  if (error instanceof TraceError) {
    return { code: error.code, message: error.message, details: error.details };
  }
  if (typeof error.code === 'string') {
    return { code: error.code, message: 'Could not read or store sidecar evidence' };
  }
  throw error;
}

// Validate, canonicalize and content-address one sidecar object from raw
// file bytes. The stored bytes are always the canonical encoding, so the
// object digest is stable and later audits can re-verify the envelope.
export async function ingestSidecarBuffer(casePath, namespace, buffer) {
  const spec = SIDECAR_SPECS[namespace];
  if (!spec) {
    throw new TraceError('OBJECT_NAMESPACE', 'Unknown sidecar namespace: ' + namespace);
  }
  const { manifest, bytes } = spec.decode(buffer);
  const stored = await putObject(casePath, namespace, bytes);
  return { ...stored, [spec.idField]: manifest[spec.idField], format: spec.format };
}

export async function ingestSidecarFile(casePath, namespace, path) {
  const spec = SIDECAR_SPECS[namespace];
  if (!spec) {
    throw new TraceError('OBJECT_NAMESPACE', 'Unknown sidecar namespace: ' + namespace);
  }
  const buffer = await readBounded(path, spec.maxBytes);
  return ingestSidecarBuffer(casePath, namespace, buffer);
}

export async function ingestSidecarFiles(casePath, namespace, paths) {
  const results = [];
  for (const path of paths) {
    try {
      results.push({ path, ...await ingestSidecarFile(casePath, namespace, path) });
    } catch (error) {
      results.push({ path, status: 'rejected', error: sidecarFailure(error) });
    }
  }
  return { results, rejected: results.filter(result => result.status === 'rejected').length };
}

async function loadNamespace(casePath, namespace, selection, findings) {
  const spec = SIDECAR_SPECS[namespace];
  const digests = selection === null
    ? await listObjects(casePath, namespace, MAX_SIDECAR_OBJECTS)
    : selection;
  const records = [];
  for (const digest of digests) {
    try {
      const bytes = await readObject(casePath, namespace, digest, spec.maxBytes);
      const value = spec.read(bytes);
      records.push({ digest, value });
    } catch (error) {
      findings.push({ code: spec.findingCode, evidence: digest, error: sidecarFailure(error) });
    }
  }
  return records;
}

// selection: null enumerates every stored sidecar; otherwise an explicit
// {credentials, versions, grants} digest selection (used by fixed pins).
export async function loadSidecarContext(casePath, selection = null) {
  const findings = [];
  const context = { credentials: [], versions: [], grants: [] };
  for (const namespace of Object.keys(SIDECAR_SPECS)) {
    const chosen = selection === null ? null : (selection[namespace] ?? []);
    context[namespace] = await loadNamespace(casePath, namespace, chosen, findings);
  }
  return { context, findings };
}

// Identify a sidecar namespace from the `format` field of JSON bytes without
// fully validating it (validation happens during ingestion). The format is
// the first member of every canonical envelope, but the prefix scan also
// tolerates pretty-printed input.
export function detectSidecarNamespace(buffer) {
  const prefix = buffer.toString('utf8', 0, Math.min(buffer.length, 4096));
  const match = /^\s*\{\s*"format"\s*:\s*"([^"]+)"/u.exec(prefix);
  if (!match) {
    return null;
  }
  for (const [namespace, spec] of Object.entries(SIDECAR_SPECS)) {
    if (match[1] === spec.format) {
      return namespace;
    }
  }
  return null;
}
