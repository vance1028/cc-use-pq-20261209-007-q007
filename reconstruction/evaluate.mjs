import { relateTimes } from './clock.mjs';
import { cyclicHandoffs, explainCycle } from './causal-graph.mjs';
import {
  buildDerivationsSection, derivativeTotals, resolveDerivativePairs,
} from '../derivative/evaluate-derivatives.mjs';

function groupEndpoints(streams) {
  const byTicket = new Map();
  for (const { endpoints } of streams) {
    for (const endpoint of endpoints) {
      if (!byTicket.has(endpoint.ticket)) {
        byTicket.set(endpoint.ticket, { ticket: endpoint.ticket, offer: [], take: [] });
      }
      byTicket.get(endpoint.ticket)[endpoint.side].push(endpoint);
    }
  }
  return byTicket;
}

function inspectPair(group) {
  const offers = group.offer;
  const takes = group.take;
  if (offers.length > 1 || takes.length > 1) {
    return { status: 'ambiguous-ticket' };
  }
  if (!offers.length || !takes.length) {
    return { status: offers.length ? 'missing-take' : 'missing-offer' };
  }
  const [offer] = offers;
  const [take] = takes;
  if (offer.stream === take.stream) {
    return { status: 'same-stream' };
  }
  if (!offer.artifact || !take.artifact) {
    return { status: 'unresolved-artifact' };
  }
  if (offer.artifact.digest !== take.artifact.digest
      || offer.artifact.artifactKind !== take.artifact.artifactKind) {
    return { status: 'artifact-mismatch' };
  }

  const timing = relateTimes(offer.wallNs, take.wallNs);
  if (timing.status === 'reversed') {
    return { status: 'time-conflict' };
  }
  return {
    status: 'linked',
    offer,
    take,
    timing,
    shareable: offer.artifact.visibility === 'shareable' && take.artifact.visibility === 'shareable',
  };
}

function adjudicate(streams, ticket, derivativeContext = null) {
  const groups = groupEndpoints(streams);
  const pairs = [];
  const candidates = [];
  for (const group of groups.values()) {
    const decision = inspectPair(group);
    const pair = { ...decision, ticket: group.ticket, offers: group.offer, takes: group.take };
    pairs.push(pair);
  }
  // Version-different pairs may be promoted to linked handoffs by scoped
  // offline conversion credentials. Without a derivative context the
  // original digest-equality contract is untouched.
  resolveDerivativePairs(pairs, derivativeContext);
  for (const pair of pairs) {
    if (pair.status === 'linked') {
      candidates.push(pair);
    }
  }
  const cyclic = cyclicHandoffs(streams, candidates);
  for (const pair of candidates) {
    if (cyclic.has(pair.ticket)) {
      pair.status = 'causal-cycle';
      pair.shareable = false;
    }
  }
  const closing = cyclic.has(ticket) ? candidates.find(pair => pair.ticket === ticket) : null;
  return {
    pairs: pairs.sort((left, right) => left.ticket.localeCompare(right.ticket)),
    cycle: closing ? explainCycle(streams, candidates, closing) : null,
  };
}

function collectWork(streams, pairs) {
  const byTicket = new Map(pairs.map(pair => [pair.ticket, pair]));
  const jobs = [];
  for (const { runs } of streams) {
    for (const run of runs) {
      const pair = run.take ? byTicket.get(run.take.ticket) : null;
      let assessment;
      if (run.ambiguous || run.sharedTake) {
        assessment = 'ambiguous-work';
      } else if (run.takeSequence === 0) {
        assessment = 'local-work';
      } else if (pair?.status !== 'linked' || pair.take !== run.take) {
        assessment = 'unproved-context';
      } else {
        assessment = 'verified-context';
      }
      jobs.push({
        stream: run.stream,
        id: run.id,
        startedAt: run.sequence,
        stoppedAt: run.stoppedAt,
        durationTicks: run.durationTicks,
        outcome: run.outcome ?? 'open',
        assessment,
        takeSequence: run.takeSequence || null,
        ticket: run.take?.ticket ?? null,
      });
    }
  }
  return jobs;
}

function endpointSummary(endpoint) {
  return {
    stream: endpoint.stream,
    sequence: endpoint.sequence,
    offset: endpoint.offset,
    tick: endpoint.tick.toString(),
    wallNs: endpoint.wallNs?.toString() ?? null,
    handle: endpoint.handle,
    artifact: endpoint.artifact,
  };
}

function pairSummary(pair, derivation = null) {
  return {
    ticket: pair.ticket,
    status: pair.status,
    linkMode: pair.linkMode ?? 'direct',
    timing: pair.status === 'linked' ? pair.timing : null,
    shareable: pair.status === 'linked' && pair.shareable,
    offers: pair.offers.map(endpointSummary),
    takes: pair.takes.map(endpointSummary),
    derivation,
  };
}

function streamSummary(stream) {
  return {
    stream: stream.stream,
    evidence: stream.evidence,
    order: stream.order,
    frequency: stream.frequency,
    recordCount: stream.recordCount,
    clock: stream.clock,
    diagnostics: stream.diagnostics,
  };
}

export function evaluateCase(streams, findings, ticket, derivativeContext = null) {
  const { pairs, cycle } = adjudicate(streams, ticket, derivativeContext);
  const work = collectWork(streams, pairs);
  const derivations = buildDerivationsSection(pairs, work, derivativeContext);
  const derivationByTicket = new Map(derivations.map(entry => [entry.ticket, entry]));
  const handoffs = pairs.map(pair => pairSummary(pair, derivationByTicket.get(pair.ticket) ?? null));
  const totals = {
    streams: streams.length,
    findings: findings.length,
    linked: 0,
    shareable: 0,
    unresolved: 0,
    verifiedWork: 0,
  };
  for (const handoff of handoffs) {
    if (handoff.status === 'linked') {
      totals.linked++;
      if (handoff.shareable) {
        totals.shareable++;
      }
    } else {
      totals.unresolved++;
    }
  }
  for (const run of work) {
    if (run.assessment === 'verified-context' && run.outcome === 'completed') {
      totals.verifiedWork++;
    }
  }

  return {
    schema: 'relay-audit/1',
    ...(cycle ? { cycle } : {}),
    totals,
    derivativeTotals: derivativeTotals(derivations),
    findings,
    streams: streams.map(streamSummary),
    handoffs,
    work,
    derivations,
  };
}
