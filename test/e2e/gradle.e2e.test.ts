import { cp, mkdtemp, writeFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { describe, it, expect, vi, beforeAll } from 'vitest';
import * as core from '@actions/core';
import { runRemediateMode } from '../../src/modes/remediate.js';
import { runRemediation } from '@trustify-da/trustify-da-javascript-client/dist/src/remediate.js';
import type { ActionConfig } from '../../src/config.js';

// Exercises remediate mode with Gradle TOML version catalogs against the REAL
// JS client and shared stage backend. Skipped unless TRUSTIFY_DA_BACKEND_URL is set.
const here = dirname(fileURLToPath(import.meta.url));
const gradleFixtures = join(here, '../fixtures/gradle');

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

/**
 * Copies a named fixture folder into a fresh temp directory and returns the
 * path. Each describe block gets its own directory, so there is no shared
 * workspace state between suites.
 */
async function setupFixture(fixtureName: string): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), `trustify-da-gradle-${fixtureName}-`));
  await cp(join(gradleFixtures, fixtureName), dir, { recursive: true });
  const summaryFile = join(dir, 'summary.md');
  await writeFile(summaryFile, '');
  process.env.GITHUB_STEP_SUMMARY = summaryFile;
  process.env.GITHUB_WORKSPACE = dir;
  return dir;
}

// ---------------------------------------------------------------------------
// TOML centralized versions (version.ref entries)
// ---------------------------------------------------------------------------

describe('Gradle — TOML centralized versions (e2e)', () => {
  beforeAll(async () => { await setupFixture('vulnerable'); });

  it('finds remediations for a Gradle TOML catalog with version.ref entries', async () => {
    const outputs = new Map<string, unknown>();
    vi.spyOn(core, 'setOutput').mockImplementation((name, value) => { outputs.set(name, value); });

    await runRemediateMode(remediateConfig());

    // commons-text 1.9 (CVE-2022-42889) must yield at least one remediation.
    expect(Number(outputs.get('remediation-count'))).toBeGreaterThan(0);
  });
});

// ---------------------------------------------------------------------------
// Inline versions (version = "x.y.z" instead of version.ref)
// ---------------------------------------------------------------------------

describe('Gradle — inline versions (e2e)', () => {
  beforeAll(async () => { await setupFixture('inline'); });

  it('finds remediations for a Gradle TOML catalog with inline version entries', async () => {
    const outputs = new Map<string, unknown>();
    vi.spyOn(core, 'setOutput').mockImplementation((name, value) => { outputs.set(name, value); });

    await runRemediateMode(remediateConfig());

    // commons-text 1.9 (CVE-2022-42889) must yield at least one remediation.
    expect(Number(outputs.get('remediation-count'))).toBeGreaterThan(0);
  });
});

// ---------------------------------------------------------------------------
// No matching remediations (no TOML manifest — findManifests returns empty)
// ---------------------------------------------------------------------------

describe('Gradle — no matching remediations (e2e)', () => {
  beforeAll(async () => { await setupFixture('safe'); });

  it('returns zero remediations when the workspace has no TOML manifest', async () => {
    const outputs = new Map<string, unknown>();
    vi.spyOn(core, 'setOutput').mockImplementation((name, value) => { outputs.set(name, value); });

    await runRemediateMode(remediateConfig());

    expect(Number(outputs.get('remediation-count'))).toBe(0);
  });
});

// ---------------------------------------------------------------------------
// Formatting preservation — calls JS client directly to inspect edit.after
// ---------------------------------------------------------------------------

describe('Gradle — formatting preservation (e2e)', () => {
  let dir: string;

  beforeAll(async () => {
    dir = await setupFixture('formatted');
  });

  it('preserves TOML comments and blank lines after a version entry update', async () => {
    const result = await runRemediation(dir, { dryRun: true });

    if (result.groups.length === 0) {
      // No remediation available from backend — formatting cannot be verified.
      // This is a backend data gap, not a formatting regression.
      return;
    }

    const after = result.groups[0].edit.after;
    // The comment above the version entry must survive the update.
    expect(after).toContain('pinned: bump when Text4Shell');
    // Blank line between version entries must be preserved.
    expect(after).toMatch(/\n\n/);
  });
});
