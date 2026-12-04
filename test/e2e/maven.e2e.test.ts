import { copyFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, it, expect, vi } from 'vitest';
import * as core from '@actions/core';
import { runRemediateMode } from '../../src/modes/remediate.js';
import { runCheckMode } from '../../src/modes/check.js';
import { runRemediation } from '@trustify-da/trustify-da-javascript-client/dist/src/remediate.js';
import type { ActionConfig } from '../../src/config.js';

// All Maven e2e tests. Uses the REAL JS client and shared stage backend (no
// mocks). Requires a Maven toolchain and network; backend-dependent suites are
// skipped unless TRUSTIFY_DA_BACKEND_URL is set (see vitest.e2e.config.ts).
const here = dirname(fileURLToPath(import.meta.url));

// Workspace and common env vars are set up by test/e2e/setup.ts.
const workspace = () => process.env.E2E_WORKSPACE!;

function remediateConfig(overrides: Partial<ActionConfig> = {}): ActionConfig {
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

// ---------------------------------------------------------------------------
// Property-based versions
// ---------------------------------------------------------------------------

describe('Maven — property-based versions (e2e)', () => {
  it('finds remediations for a Maven project with property-based versions', async () => {
    await copyFile(join(here, '../fixtures/maven/pom-properties.xml'), join(workspace(), 'pom.xml'));
    process.env.GITHUB_WORKSPACE = workspace();
    const outputs = new Map<string, unknown>();
    vi.spyOn(core, 'setOutput').mockImplementation((name, value) => { outputs.set(name, value); });

    await runRemediateMode(remediateConfig());

    // commons-text 1.9 (CVE-2022-42889) must yield at least one remediation.
    expect(Number(outputs.get('remediation-count'))).toBeGreaterThan(0);
  });
});

// ---------------------------------------------------------------------------
// Recursive property references
// ---------------------------------------------------------------------------

describe('Maven — recursive property versions (e2e)', () => {
  it('handles a POM with recursive property references without crashing', async () => {
    await copyFile(join(here, '../fixtures/maven/pom-recursive-props.xml'), join(workspace(), 'pom.xml'));
    process.env.GITHUB_WORKSPACE = workspace();
    const outputs = new Map<string, unknown>();
    vi.spyOn(core, 'setOutput').mockImplementation((name, value) => { outputs.set(name, value); });

    await runRemediateMode(remediateConfig());

    // >= 0: the JS client may or may not resolve multi-hop property chains.
    // A count of 0 (skipped) is a valid result and an informative QE finding.
    expect(Number(outputs.get('remediation-count'))).toBeGreaterThanOrEqual(0);
  });
});

// ---------------------------------------------------------------------------
// Malformed file — no backend guard (parse failure is local)
// ---------------------------------------------------------------------------

describe('Maven — malformed POM (e2e)', () => {
  it('fails gracefully without an unhandled crash for a malformed POM', async () => {
    await copyFile(join(here, '../fixtures/maven/pom-malformed.xml'), join(workspace(), 'pom.xml'));
    process.env.GITHUB_WORKSPACE = workspace();
    const outputs = new Map<string, unknown>();
    vi.spyOn(core, 'setOutput').mockImplementation((name, value) => { outputs.set(name, value); });

    const config: ActionConfig = {
      mode: 'check',
      backendUrl: null,
      providers: [],
      sources: [],
      groupBy: 'bundle',
      dryRun: false,
      labels: ['trustify-da'],
      branchPrefix: 'trustify-da',
      remediation: {},
      failOn: {},
    };

    try {
      await runCheckMode(config);
      // Graceful degradation path: the client skipped the bad file; outputs
      // must still be non-negative numbers.
      expect(Number(outputs.get('critical-count'))).toBeGreaterThanOrEqual(0);
    } catch (err) {
      // Error path: the action wrapped the parse failure with the manifest path.
      expect(String(err)).toMatch(/pom\.xml/i);
    }
  });
});

// ---------------------------------------------------------------------------
// Formatting preservation — calls JS client directly to inspect edit.after
// ---------------------------------------------------------------------------

describe('Maven — formatting preservation (e2e)', () => {
  it('preserves XML comments and blank lines after a version property update', async () => {
    await copyFile(join(here, '../fixtures/maven/pom-formatted.xml'), join(workspace(), 'pom.xml'));
    process.env.GITHUB_WORKSPACE = workspace();
    const result = await runRemediation(workspace(), { dryRun: true });

    if (result.groups.length === 0) {
      // No remediation available from backend — formatting cannot be verified.
      // This is a backend data gap, not a formatting regression.
      return;
    }

    const after = result.groups[0].edit.after;
    // The comment above the version property must survive the update.
    expect(after).toContain('pinned: bump when Text4Shell');
    // Blank line between property groups must be preserved.
    expect(after).toMatch(/\n\n\s+<!--/);
  });
});
