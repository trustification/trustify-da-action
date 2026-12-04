import { copyFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, it, expect, vi, beforeAll } from 'vitest';
import * as core from '@actions/core';
import { runRemediateMode } from '../../src/modes/remediate.js';
import type { ActionConfig } from '../../src/config.js';

// Exercises remediate mode against the REAL JS client and the shared stage
// backend (no mocks). It needs a Maven toolchain and network, so it is skipped
// unless TRUSTIFY_DA_BACKEND_URL is set (see vitest.e2e.config.ts).
const here = dirname(fileURLToPath(import.meta.url));

describe('remediate mode (e2e)', () => {
  beforeAll(async () => {
    // Copy the vulnerable fixture into the shared workspace so remediation
    // never edits the repo's own fixture.
    await copyFile(join(here, '../fixtures/maven/pom.xml'), join(process.env.E2E_WORKSPACE!, 'pom.xml'));
    process.env.GITHUB_WORKSPACE = process.env.E2E_WORKSPACE!;
  });

  function makeConfig(overrides: Partial<ActionConfig> = {}): ActionConfig {
    return {
      mode: 'remediate',
      backendUrl: null,
      providers: [],
      sources: [],
      groupBy: 'bundle',
      dryRun: true,
      labels: ['trustify-da'],
      branchPrefix: 'trustify-da',
      remediation: {},
      failOn: {},
      ...overrides,
    };
  }

  it('finds remediations for a vulnerable Maven project', async () => {
    const outputs = new Map<string, unknown>();
    vi.spyOn(core, 'setOutput').mockImplementation((name, value) => {
      outputs.set(name, value);
    });

    await runRemediateMode(makeConfig());

    expect(Number(outputs.get('remediation-count'))).toBeGreaterThan(0);
  });

  async function collectRemediateOutputs(config: ActionConfig): Promise<Map<string, unknown>> {
    const outputs = new Map<string, unknown>();
    vi.spyOn(core, 'setOutput').mockImplementation((name, value) => {
      outputs.set(name, value);
    });
    await runRemediateMode(config);
    return outputs;
  }

  it('provider filtering (rhtpa only) returns no more remediations than unfiltered', async () => {
    const unfiltered = await collectRemediateOutputs(makeConfig());
    const filtered = await collectRemediateOutputs(makeConfig({ providers: ['rhtpa'] }));

    expect(Number(filtered.get('remediation-count'))).toBeLessThanOrEqual(
      Number(unfiltered.get('remediation-count'))
    );
  });

  it('source filtering (osv-github only) returns no more remediations than unfiltered', async () => {
    const unfiltered = await collectRemediateOutputs(makeConfig());
    const filtered = await collectRemediateOutputs(makeConfig({ sources: ['osv-github'] }));

    expect(Number(filtered.get('remediation-count'))).toBeLessThanOrEqual(
      Number(unfiltered.get('remediation-count'))
    );
  });

  it('remediation.exclude reduces remediation count when a vulnerable package is excluded', async () => {
    const baseline = await collectRemediateOutputs(makeConfig());
    const baselineCount = Number(baseline.get('remediation-count'));

    if (baselineCount === 0) {
      // No remediations available from backend — cannot verify exclude effect.
      throw Error("No remediations available from backend.")
    }

    // jackson-databind 2.15.0 is the known-vulnerable dep in the fixture with available fixes.
    const withExclude = await collectRemediateOutputs(
      makeConfig({ remediation: { exclude: ['pkg:maven/com.fasterxml.jackson.core/jackson-databind'] } }),
    );

    expect(Number(withExclude.get('remediation-count'))).toBeLessThan(baselineCount);
  });
});
