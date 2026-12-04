import { mkdtemp, copyFile, readdir } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, it, expect, vi, beforeAll } from 'vitest';
import * as core from '@actions/core';
import { runSbomMode } from '../../src/modes/sbom.js';
import type { ActionConfig } from '../../src/config.js';

// Exercises SBOM mode with the REAL JS client. No backend URL is required —
// SBOM generation resolves dependency metadata via the local package manager.
const here = dirname(fileURLToPath(import.meta.url));

describe('sbom mode (e2e)', () => {
  beforeAll(async () => {
    await copyFile(join(here, '../fixtures/maven/pom.xml'), join(process.env.E2E_WORKSPACE!, 'pom.xml'));
    process.env.GITHUB_WORKSPACE = process.env.E2E_WORKSPACE!;
    // RUNNER_TEMP is sbom-specific: the mode writes .cdx.json files there.
    process.env.RUNNER_TEMP = await mkdtemp(join(tmpdir(), 'trustify-da-action-e2e-sbom-tmp-'));
  });

  it('generates a CycloneDX SBOM file for a Maven project', async () => {
    const outputs = new Map<string, unknown>();
    vi.spyOn(core, 'setOutput').mockImplementation((name, value) => {
      outputs.set(name, value);
    });

    const config: ActionConfig = {
      mode: 'sbom',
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

    await runSbomMode(config);

    const sbomPath = String(outputs.get('sbom-path'));
    expect(sbomPath).toBeTruthy();

    // At least one .cdx.json file must have been written to the output dir.
    const files = await readdir(sbomPath);
    const cdxFiles = files.filter((f) => f.endsWith('.cdx.json'));
    expect(cdxFiles.length).toBeGreaterThan(0);
  });
});
