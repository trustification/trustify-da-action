import { copyFile, mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, it, expect, vi, beforeAll, afterEach } from 'vitest';
import * as core from '@actions/core';
import { runCheckMode } from '../../src/modes/check.js';
import { loadConfig } from '../../src/config.js';
import type { ActionConfig } from '../../src/config.js';

// Exercises check mode against the REAL JS client and shared stage backend.
// Skipped unless TRUSTIFY_DA_BACKEND_URL is set (see vitest.e2e.config.ts).
const here = dirname(fileURLToPath(import.meta.url));

describe('check mode (e2e)', () => {
  beforeAll(async () => {
    await copyFile(join(here, '../fixtures/maven/pom.xml'), join(process.env.E2E_WORKSPACE!, 'pom.xml'));
    process.env.GITHUB_WORKSPACE = process.env.E2E_WORKSPACE!;
  });

  function makeConfig(overrides: Partial<ActionConfig> = {}): ActionConfig {
    return {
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
      ...overrides,
    };
  }

  it('reports vulnerability counts for a vulnerable Maven project', async () => {
    const outputs = new Map<string, unknown>();
    vi.spyOn(core, 'setOutput').mockImplementation((name, value) => {
      outputs.set(name, value);
    });

    await runCheckMode(makeConfig());

    // Every severity output must be a non-negative integer.
    for (const key of ['critical-count', 'high-count', 'medium-count', 'low-count']) {
      expect(Number(outputs.get(key))).toBeGreaterThanOrEqual(0);
    }
    // The fixture has known-vulnerable deps — expect at least one finding.
    const total =
      Number(outputs.get('critical-count')) +
      Number(outputs.get('high-count')) +
      Number(outputs.get('medium-count')) +
      Number(outputs.get('low-count'));
    expect(total).toBeGreaterThan(0);

    // jackson-databind 2.15.0 has known fixes — remediation-count must be > 0.
    expect(Number(outputs.get('remediation-count'))).toBeGreaterThan(0);

    // license-conflicts is always set (may be 0 — this fixture is conflict-free;
    // the pom-license-conflict.xml suite below covers the non-zero case).
    expect(outputs.has('license-conflicts')).toBe(true);
    expect(Number(outputs.get('license-conflicts'))).toBeGreaterThanOrEqual(0);
  });

  async function collectCheckOutputs(config: ActionConfig): Promise<Map<string, unknown>> {
    const outputs = new Map<string, unknown>();
    vi.spyOn(core, 'setOutput').mockImplementation((name, value) => {
      outputs.set(name, value);
    });
    await runCheckMode(config);
    return outputs;
  }

  it('provider filtering (rhtpa only) returns no more findings than unfiltered', async () => {
    const unfiltered = await collectCheckOutputs(makeConfig());
    const filtered = await collectCheckOutputs(makeConfig({ providers: ['rhtpa'] }));

    for (const key of ['critical-count', 'high-count', 'medium-count', 'low-count']) {
      expect(Number(filtered.get(key))).toBeLessThanOrEqual(Number(unfiltered.get(key)));
    }
  });

  it('source filtering (osv-github only) returns no more findings than unfiltered', async () => {
    const unfiltered = await collectCheckOutputs(makeConfig());
    const filtered = await collectCheckOutputs(makeConfig({ sources: ['osv-github'] }));

    for (const key of ['critical-count', 'high-count', 'medium-count', 'low-count']) {
      expect(Number(filtered.get(key))).toBeLessThanOrEqual(Number(unfiltered.get(key)));
    }
  });
});

describe('check mode — filter config from .trustify-da.yml (e2e)', () => {
  const workspace = () => process.env.E2E_WORKSPACE!;

  beforeAll(async () => {
    await copyFile(join(here, '../fixtures/maven/pom.xml'), join(workspace(), 'pom.xml'));
    process.env.GITHUB_WORKSPACE = workspace();
  });

  afterEach(async () => {
    await rm(join(workspace(), '.trustify-da.yml'), { force: true });
  });

  it('applies provider filter read from .trustify-da.yml', async () => {
    await writeFile(join(workspace(), '.trustify-da.yml'), 'providers:\n  - rhtpa\n');
    vi.spyOn(core, 'getInput').mockImplementation((name: string) =>
      name === 'mode' ? 'check' : ''
    );
    const outputs = new Map<string, unknown>();
    vi.spyOn(core, 'setOutput').mockImplementation((name, value) => {
      outputs.set(name, value);
    });

    const config = await loadConfig(workspace());
    await runCheckMode(config);

    expect(config.providers).toEqual(['rhtpa']);
    // The fixture has no critical findings — only highs.
    expect(Number(outputs.get('critical-count'))).toBeGreaterThanOrEqual(0);
    expect(Number(outputs.get('high-count'))).toBeGreaterThan(0);
  });

  it('applies source filter read from .trustify-da.yml', async () => {
    await writeFile(join(workspace(), '.trustify-da.yml'), 'sources:\n  - osv-github\n');
    vi.spyOn(core, 'getInput').mockImplementation((name: string) =>
      name === 'mode' ? 'check' : ''
    );
    const outputs = new Map<string, unknown>();
    vi.spyOn(core, 'setOutput').mockImplementation((name, value) => {
      outputs.set(name, value);
    });

    const config = await loadConfig(workspace());
    await runCheckMode(config);

    expect(config.sources).toEqual(['osv-github']);
    // The fixture has no critical findings — only highs.
    expect(Number(outputs.get('critical-count'))).toBeGreaterThanOrEqual(0);
    expect(Number(outputs.get('high-count'))).toBeGreaterThan(0);
  });
});

describe('check mode — filter config from env vars (e2e)', () => {
  const workspace = () => process.env.E2E_WORKSPACE!;

  beforeAll(async () => {
    await copyFile(join(here, '../fixtures/maven/pom.xml'), join(workspace(), 'pom.xml'));
    process.env.GITHUB_WORKSPACE = workspace();
  });

  afterEach(() => {
    delete process.env.TRUSTIFY_DA_PROVIDERS;
    delete process.env.TRUSTIFY_DA_SOURCES;
  });

  it('applies provider filter from TRUSTIFY_DA_PROVIDERS env var', async () => {
    process.env.TRUSTIFY_DA_PROVIDERS = 'rhtpa';
    vi.spyOn(core, 'getInput').mockImplementation((name: string) =>
      name === 'mode' ? 'check' : ''
    );
    const outputs = new Map<string, unknown>();
    vi.spyOn(core, 'setOutput').mockImplementation((name, value) => {
      outputs.set(name, value);
    });

    const config = await loadConfig(workspace());
    await runCheckMode(config);

    expect(config.providers).toEqual(['rhtpa']);
    // The fixture has no critical findings — only highs.
    expect(Number(outputs.get('critical-count'))).toBeGreaterThanOrEqual(0);
    expect(Number(outputs.get('high-count'))).toBeGreaterThan(0);
  });

  it('applies source filter from TRUSTIFY_DA_SOURCES env var', async () => {
    process.env.TRUSTIFY_DA_SOURCES = 'osv-github';
    vi.spyOn(core, 'getInput').mockImplementation((name: string) =>
      name === 'mode' ? 'check' : ''
    );
    const outputs = new Map<string, unknown>();
    vi.spyOn(core, 'setOutput').mockImplementation((name, value) => {
      outputs.set(name, value);
    });

    const config = await loadConfig(workspace());
    await runCheckMode(config);

    expect(config.sources).toEqual(['osv-github']);
    expect(Number(outputs.get('critical-count'))).toBeGreaterThanOrEqual(0);
    expect(Number(outputs.get('high-count'))).toBeGreaterThanOrEqual(0);
  });
});

describe('check mode — fail-on thresholds (e2e)', () => {
  beforeAll(async () => {
    await copyFile(join(here, '../fixtures/maven/pom.xml'), join(process.env.E2E_WORKSPACE!, 'pom.xml'));
    process.env.GITHUB_WORKSPACE = process.env.E2E_WORKSPACE!;
  });

  function makeConfig(overrides: Partial<ActionConfig> = {}): ActionConfig {
    return {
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
      ...overrides,
    };
  }

  it('does not call setFailed when thresholds are not breached', async () => {
    const setFailed = vi.spyOn(core, 'setFailed').mockImplementation(() => {});
    vi.spyOn(core, 'setOutput').mockImplementation(() => {});

    await runCheckMode(makeConfig({ failOn: { critical: 999999, high: 999999, licenseConflicts: 999999 } }));

    expect(setFailed).not.toHaveBeenCalled();
  });

  it('calls setFailed and high-count exceeds threshold when fail-on-high is set', async () => {
    const FAIL_ON_HIGH = 0;
    const outputs = new Map<string, unknown>();
    vi.spyOn(core, 'setOutput').mockImplementation((name, value) => {
      outputs.set(name, value);
    });
    const setFailed = vi.spyOn(core, 'setFailed').mockImplementation(() => {});

    await runCheckMode(makeConfig({ failOn: { high: FAIL_ON_HIGH } }));

    expect(Number(outputs.get('high-count'))).toBeGreaterThan(FAIL_ON_HIGH);
    expect(setFailed).toHaveBeenCalledWith(expect.stringMatching(/Policy gate failed/));
  });
});

describe('check mode — license conflicts (e2e)', () => {
  let workspace: string;

  beforeAll(async () => {
    workspace = await mkdtemp(join(tmpdir(), 'trustify-da-license-e2e-'));
    await copyFile(
      join(here, '../fixtures/maven/pom-license-conflict.xml'),
      join(workspace, 'pom.xml'),
    );
    process.env.GITHUB_WORKSPACE = workspace;
  });

  function makeConfig(overrides: Partial<ActionConfig> = {}): ActionConfig {
    return {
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
      ...overrides,
    };
  }

  it('detects license conflicts when a GPL dep is used in an Apache-2.0 project', async () => {
    const outputs = new Map<string, unknown>();
    vi.spyOn(core, 'setOutput').mockImplementation((name, value) => {
      outputs.set(name, value);
    });

    await runCheckMode(makeConfig());

    expect(Number(outputs.get('license-conflicts'))).toBeGreaterThan(0);
  });

  it('calls setFailed and license-conflicts exceeds threshold when fail-on-license-conflicts is set', async () => {
    const FAIL_ON_LICENSE_CONFLICTS = 0;
    const outputs = new Map<string, unknown>();
    vi.spyOn(core, 'setOutput').mockImplementation((name, value) => {
      outputs.set(name, value);
    });
    const setFailed = vi.spyOn(core, 'setFailed').mockImplementation(() => {});

    await runCheckMode(makeConfig({ failOn: { licenseConflicts: FAIL_ON_LICENSE_CONFLICTS } }));

    expect(Number(outputs.get('license-conflicts'))).toBeGreaterThan(FAIL_ON_LICENSE_CONFLICTS);
    expect(setFailed).toHaveBeenCalledWith(expect.stringMatching(/Policy gate failed/));
  });
});
