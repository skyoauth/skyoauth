// Self-test of what the k3s gateway legs of .github/workflows/ci.yml print:
//   node --test scripts/ci/gateway-log-tails.test.mjs
// Those legs send a credential through the gateway and then check that the
// gateway's logs do not hold it (tests/harness/gateway_logs.rs), naming only
// what was found. A step that prints a tail of the same logs, such as one
// that runs after a failure, would print the line that check refused.

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { parse } from 'yaml';

const WORKFLOW = new URL('../../.github/workflows/ci.yml', import.meta.url);
const { jobs } = parse(readFileSync(WORKFLOW, 'utf8'));

// The backend stand-in of the external-auth tests: not a log that
// gateway_logs.rs scans.
const PRINTABLE = 'docker exec skyoauth-k3s kubectl logs deployment/check-standin ';

for (const job of ['scenarios-envoy-k3s', 'gateway-minkgw']) {
  test(`${job} prints no log that the gateway log check scans`, () => {
    const lines = jobs[job].steps.flatMap((step) => (step.run ?? '').split('\n'));
    assert.ok(lines.some((line) => line.includes('kubectl get pods,')), 'no cluster status step');
    const printed = lines.filter((line) => /\bkubectl\b.*\blogs\b/.test(line) && !line.startsWith(PRINTABLE));
    assert.deepEqual(printed, []);
  });
}
