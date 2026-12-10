// Public programmatic surface for the versioned derivative handoff extension.
// The CLI (cli/relay.mjs) and tests import the concrete modules directly;
// this barrel is provided for embedders and additional verification tools.
export {
  CREDENTIAL_FORMAT, MAX_CREDENTIAL_BYTES, CREDENTIAL_DIRECTIONS,
  buildCredential, readCredential, decodeCredentialFile,
  normalizeCredentialClaims, evaluateConversion,
} from './credential-codec.mjs';
export {
  VERSION_RECORD_FORMAT, MAX_VERSION_RECORD_BYTES,
  buildVersionRecord, readVersionRecord, decodeVersionRecordFile,
} from './version-codec.mjs';
export {
  GRANT_FORMAT, MAX_GRANT_BYTES, GRANT_PARTIES, GRANT_LEVELS, GRANT_LEVEL_RANK,
  buildGrant, readGrant, decodeGrantFile, grantMatchesDerivation,
} from './grant-codec.mjs';
export {
  DERIVATIVE_CAPSULE_FORMAT, MAX_DERIVATIVE_CAPSULE_BYTES, WITHHOLD_GROUPS,
  buildDerivativeCapsule, readDerivativeCapsule, verifyReceiptAgainstCredential,
} from './capsule-codec.mjs';
export {
  compareVersions, versionInRange, validateVersion, validateLicense, validateText,
} from './version.mjs';
export {
  resolveDerivativePairs, buildDerivationsSection, derivativeTotals,
} from './evaluate-derivatives.mjs';
export {
  SIDECAR_SPECS, MAX_SIDECAR_OBJECTS, ingestSidecarFile, ingestSidecarFiles,
  ingestSidecarBuffer, loadSidecarContext, detectSidecarNamespace, sidecarFailure,
} from './store.mjs';
export { ingestEvidenceFiles } from './ingest.mjs';
export {
  sealDerivativeCase, exportDerivativeCapsule, verifyDerivativeFile,
  inspectDerivativeTrace,
} from './dispatch.mjs';
