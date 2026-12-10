#!/usr/bin/env node
import { TraceError } from '../capture/layout.mjs';
import { ingestFiles } from '../casebook/intake.mjs';
import { auditCase, inspectTicket } from '../casebook/report.mjs';
import { auditPin, pinCase } from '../casebook/pins.mjs';
import { inspectRecords } from '../casebook/records.mjs';
import { exportCapsule, sealCase, verifyFile } from '../capsule/dispatch.mjs';
import { compareFiles } from '../capsule/compare.mjs';
import { ingestEvidenceFiles, ingestSidecarFiles } from '../derivative/ingest.mjs';
import {
  exportDerivativeCapsule, inspectDerivativeTrace, sealDerivativeCase, verifyDerivativeFile,
} from '../derivative/dispatch.mjs';

const HELP = [
  'relay-inspect ingest <case-directory> <capture-or-evidence> [<capture-or-evidence> ...]',
  'relay-inspect audit <case-directory>',
  'relay-inspect inspect <case-directory> <ticket>',
  'relay-inspect records <case-directory> <capture-digest> <start> [<end>]',
  'relay-inspect pin <case-directory>',
  'relay-inspect audit-pin <case-directory> <pin-object-digest>',
  'relay-inspect seal <case-directory>',
  'relay-inspect export <case-directory> <capsule-object-digest>',
  'relay-inspect verify <capsule-file>',
  'relay-inspect compare <before-capsule> <after-capsule>',
  'relay-inspect ingest-credential <case-directory> <credential> [<credential> ...]',
  'relay-inspect ingest-version <case-directory> <version-record> [<version-record> ...]',
  'relay-inspect ingest-grant <case-directory> <sharing-grant> [<sharing-grant> ...]',
  'relay-inspect derivative <case-directory> <ticket>',
  'relay-inspect seal-derivative <case-directory>',
  'relay-inspect export-derivative <case-directory> <derivative-capsule-digest>',
  'relay-inspect verify-derivative <derivative-capsule-file> [<credential-file>]',
].join('\n');

function expectArgs(action, values, minimum, maximum = minimum) {
  if (values.length < minimum || values.length > maximum || values.some(value => value.length === 0)) {
    throw new TraceError('USAGE', 'Invalid argument count for ' + action, { usage: HELP });
  }
}

function json(value) {
  process.stdout.write(JSON.stringify(value, null, 2) + '\n');
}

async function main([action, ...args]) {
  switch (action) {
    case undefined:
    case 'help':
    case '--help':
      expectArgs('help', args, 0);
      process.stdout.write(HELP + '\n');
      return 0;
    case 'ingest': {
      expectArgs(action, args, 2, 257);
      // The router accepts CRLY captures and the versioned sidecar envelopes
      // in one batch; capture-only callers keep the original receipts.
      const result = await ingestEvidenceFiles(args[0], args.slice(1));
      json(result);
      return result.rejected ? 1 : 0;
    }
    case 'ingest-capture': {
      expectArgs(action, args, 2, 257);
      const result = await ingestFiles(args[0], args.slice(1));
      json(result);
      return result.rejected ? 1 : 0;
    }
    case 'ingest-credential':
    case 'credential-ingest': {
      expectArgs(action, args, 2, 257);
      const result = await ingestSidecarFiles(args[0], 'credentials', args.slice(1));
      json(result);
      return result.rejected ? 1 : 0;
    }
    case 'ingest-version':
    case 'version-ingest': {
      expectArgs(action, args, 2, 257);
      const result = await ingestSidecarFiles(args[0], 'versions', args.slice(1));
      json(result);
      return result.rejected ? 1 : 0;
    }
    case 'ingest-grant':
    case 'grant-ingest': {
      expectArgs(action, args, 2, 257);
      const result = await ingestSidecarFiles(args[0], 'grants', args.slice(1));
      json(result);
      return result.rejected ? 1 : 0;
    }
    case 'audit': {
      expectArgs(action, args, 1);
      const report = await auditCase(args[0]);
      json(report);
      return report.findings.length ? 1 : 0;
    }
    case 'inspect': {
      expectArgs(action, args, 2);
      const report = await inspectTicket(args[0], args[1]);
      json(report);
      return report.findings.length ? 1 : 0;
    }
    case 'derivative':
    case 'derivation':
    case 'trace-derivative': {
      expectArgs(action, args, 2);
      const trace = await inspectDerivativeTrace(args[0], args[1]);
      json(trace);
      return trace.findings.length ? 1 : 0;
    }
    case 'records':
      expectArgs(action, args, 3, 4);
      json(await inspectRecords(...args));
      return 0;
    case 'pin':
      expectArgs(action, args, 1);
      json(await pinCase(args[0]));
      return 0;
    case 'audit-pin': {
      expectArgs(action, args, 2);
      const report = await auditPin(...args);
      json(report);
      return report.findings.length ? 1 : 0;
    }
    case 'seal':
      expectArgs(action, args, 1);
      json(await sealCase(args[0]));
      return 0;
    case 'seal-derivative':
    case 'seal-derivatives': {
      expectArgs(action, args, 1);
      json(await sealDerivativeCase(args[0]));
      return 0;
    }
    case 'export':
      expectArgs(action, args, 2);
      process.stdout.write(await exportCapsule(args[0], args[1]));
      return 0;
    case 'export-derivative':
    case 'export-derivatives':
      expectArgs(action, args, 2);
      process.stdout.write(await exportDerivativeCapsule(args[0], args[1]));
      return 0;
    case 'verify':
      expectArgs(action, args, 1);
      json(await verifyFile(args[0]));
      return 0;
    case 'verify-derivative':
    case 'verify-derivatives': {
      expectArgs(action, args, 1, 2);
      json(await verifyDerivativeFile(args[0], args[1] ?? null));
      return 0;
    }
    case 'compare':
      expectArgs(action, args, 2);
      json(await compareFiles(...args));
      return 0;
    default:
      throw new TraceError('USAGE', 'Unknown command: ' + action, { usage: HELP });
  }
}

try {
  process.exitCode = await main(process.argv.slice(2));
} catch (error) {
  if (error instanceof TraceError) {
    process.stderr.write(JSON.stringify({ error: error.code, message: error.message, ...error.details }) + '\n');
  } else if (typeof error.code === 'string') {
    process.stderr.write(JSON.stringify({ error: error.code, message: 'Could not access evidence files' }) + '\n');
  } else {
    process.stderr.write('Unexpected failure: ' + error.message + '\n');
  }
  process.exitCode = error.code === 'USAGE' ? 2 : 1;
}
