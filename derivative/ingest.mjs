import { MAX_CAPTURE_BYTES, TraceError } from '../capture/layout.mjs';
import { readBounded } from '../casebook/objects.mjs';
import { ingestCapture } from '../casebook/intake.mjs';
import {
  detectSidecarNamespace, ingestSidecarBuffer, ingestSidecarFiles, sidecarFailure,
} from './store.mjs';

export { ingestSidecarFiles };

const CRLY_MAGIC = Buffer.from('CRLY');

// One ingestion entry point for every offline evidence kind: CRLY captures
// are stored unchanged in `captures`; recognized JSON envelopes are
// canonicalized and stored in their versioned sidecar namespace.
export async function ingestEvidenceFiles(casePath, paths) {
  const results = [];
  for (const path of paths) {
    try {
      const probe = await readBounded(path, MAX_CAPTURE_BYTES);
      if (probe.subarray(0, 4).equals(CRLY_MAGIC)) {
        results.push({ path, ...await ingestCapture(casePath, path) });
        continue;
      }
      const namespace = detectSidecarNamespace(probe);
      if (!namespace) {
        throw new TraceError(
          'EVIDENCE_FORMAT',
          'File is neither a CRLY capture nor a recognized conversion credential, version record or sharing grant',
        );
      }
      results.push({ path, ...await ingestSidecarBuffer(casePath, namespace, probe) });
    } catch (error) {
      results.push({ path, status: 'rejected', error: sidecarFailure(error) });
    }
  }
  return { results, rejected: results.filter(result => result.status === 'rejected').length };
}
