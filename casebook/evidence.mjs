import { loadEvidence } from './intake.mjs';
import { loadSidecarContext } from '../derivative/store.mjs';

// Loads the capture evidence set and the version/conversion/grant sidecars
// that versioned handoff adjudication depends on. A selection explicitly
// names the objects a fixed pin keeps; null enumerates the live case.
export async function loadCasebook(casePath, selection = null) {
  const captureSelection = selection === null ? null : (selection.captures ?? null);
  const { streams, findings } = await loadEvidence(casePath, captureSelection);
  const sidecarSelection = selection === null
    ? null
    : {
      credentials: selection.credentials ?? [],
      versions: selection.versions ?? [],
      grants: selection.grants ?? [],
    };
  const { context, findings: sidecarFindings } = await loadSidecarContext(casePath, sidecarSelection);
  return {
    streams,
    findings: [...findings, ...sidecarFindings],
    context,
  };
}
