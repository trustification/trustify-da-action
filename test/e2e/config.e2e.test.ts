import { mkdtemp, mkdir, writeFile, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import * as core from '@actions/core';
import { loadConfig } from '../../src/config.js';

// Tests the real resolveConfig pipeline — resolveConfig is intentionally NOT
// mocked so the actual file-discovery and env-var merge logic runs. No backend
// is required; these tests only exercise the filesystem and config layers.
vi.mock('@actions/core');

function mockInputs(inputs: Record<string, string> = {}) {
  vi.mocked(core.getInput).mockImplementation((name: string) => inputs[name] ?? '');
}

describe('config loading integration (sources and providers filtering)', () => {
  let dir: string;

  beforeEach(async () => {
    vi.clearAllMocks();
    dir = await mkdtemp(join(tmpdir(), 'trustify-da-cfg-'));
    mockInputs({ mode: 'check' });
  });

  afterEach(async () => {
    await rm(dir, { recursive: true, force: true });
    delete process.env.TRUSTIFY_DA_SOURCES;
    delete process.env.TRUSTIFY_DA_PROVIDERS;
  });

  describe('.trustify-da.yml', () => {
    it('picks up sources from config file', async () => {
      await writeFile(join(dir, '.trustify-da.yml'), 'sources:\n  - osv\n  - snyk\n');

      const config = await loadConfig(dir);

      expect(config.sources).toEqual(['osv', 'snyk']);
    });

    it('picks up providers from config file', async () => {
      await writeFile(join(dir, '.trustify-da.yml'), 'providers:\n  - osv\n  - snyk\n');

      const config = await loadConfig(dir);

      expect(config.providers).toEqual(['osv', 'snyk']);
    });

    it('leaves sources and providers empty when the file has neither', async () => {
      await writeFile(join(dir, '.trustify-da.yml'), 'backend-url: https://example.com\n');

      const config = await loadConfig(dir);

      expect(config.sources).toEqual([]);
      expect(config.providers).toEqual([]);
    });
  });

  describe('environment variables', () => {
    it('TRUSTIFY_DA_SOURCES sets sources', async () => {
      process.env.TRUSTIFY_DA_SOURCES = 'osv';

      const config = await loadConfig(dir);

      expect(config.sources).toEqual(['osv']);
    });

    it('TRUSTIFY_DA_PROVIDERS sets providers', async () => {
      process.env.TRUSTIFY_DA_PROVIDERS = 'osv';

      const config = await loadConfig(dir);

      expect(config.providers).toEqual(['osv']);
    });

    it('TRUSTIFY_DA_SOURCES overrides sources in .trustify-da.yml', async () => {
      await writeFile(join(dir, '.trustify-da.yml'), 'sources:\n  - file-source\n');
      process.env.TRUSTIFY_DA_SOURCES = 'env-source';

      const config = await loadConfig(dir);

      expect(config.sources).toEqual(['env-source']);
    });

    it('TRUSTIFY_DA_PROVIDERS overrides providers in .trustify-da.yml', async () => {
      await writeFile(join(dir, '.trustify-da.yml'), 'providers:\n  - file-provider\n');
      process.env.TRUSTIFY_DA_PROVIDERS = 'env-provider';

      const config = await loadConfig(dir);

      expect(config.providers).toEqual(['env-provider']);
    });
  });

  describe('precedence: action input > env var > .trustify-da.yml', () => {
    it('action input sources override TRUSTIFY_DA_SOURCES', async () => {
      process.env.TRUSTIFY_DA_SOURCES = 'env-source';
      mockInputs({ mode: 'check', sources: 'input-source' });

      const config = await loadConfig(dir);

      expect(config.sources).toEqual(['input-source']);
    });

    it('action input sources override .trustify-da.yml sources', async () => {
      await writeFile(join(dir, '.trustify-da.yml'), 'sources:\n  - file-source\n');
      mockInputs({ mode: 'check', sources: 'input-source' });

      const config = await loadConfig(dir);

      expect(config.sources).toEqual(['input-source']);
    });

    it('action input providers override TRUSTIFY_DA_PROVIDERS', async () => {
      process.env.TRUSTIFY_DA_PROVIDERS = 'env-provider';
      mockInputs({ mode: 'check', providers: 'input-provider' });

      const config = await loadConfig(dir);

      expect(config.providers).toEqual(['input-provider']);
    });

    it('action input providers override .trustify-da.yml providers', async () => {
      await writeFile(join(dir, '.trustify-da.yml'), 'providers:\n  - file-provider\n');
      mockInputs({ mode: 'check', providers: 'input-provider' });

      const config = await loadConfig(dir);

      expect(config.providers).toEqual(['input-provider']);
    });
  });
});

describe('config loading — group-by', () => {
  let dir: string;
  let origGroupBy: string | undefined;

  beforeEach(async () => {
    vi.clearAllMocks();
    dir = await mkdtemp(join(tmpdir(), 'trustify-da-cfg-'));
    mockInputs({ mode: 'check' });
    origGroupBy = process.env.TRUSTIFY_DA_GROUP_BY;
    delete process.env.TRUSTIFY_DA_GROUP_BY;
  });

  afterEach(async () => {
    await rm(dir, { recursive: true, force: true });
    if (origGroupBy !== undefined) {
      process.env.TRUSTIFY_DA_GROUP_BY = origGroupBy;
    } else {
      delete process.env.TRUSTIFY_DA_GROUP_BY;
    }
  });

  it('TRUSTIFY_DA_GROUP_BY=dependency sets config.groupBy', async () => {
    process.env.TRUSTIFY_DA_GROUP_BY = 'dependency';

    const config = await loadConfig(dir);

    expect(config.groupBy).toBe('dependency');
  });

  it('TRUSTIFY_DA_GROUP_BY=bundle sets config.groupBy', async () => {
    process.env.TRUSTIFY_DA_GROUP_BY = 'bundle';

    const config = await loadConfig(dir);

    expect(config.groupBy).toBe('bundle');
  });

  it('.trustify-da.yml group-by: dependency sets config.groupBy', async () => {
    await writeFile(join(dir, '.trustify-da.yml'), 'group-by: dependency\n');

    const config = await loadConfig(dir);

    expect(config.groupBy).toBe('dependency');
  });

  it('action input group-by overrides TRUSTIFY_DA_GROUP_BY', async () => {
    process.env.TRUSTIFY_DA_GROUP_BY = 'bundle';
    mockInputs({ mode: 'check', 'group-by': 'dependency' });

    const config = await loadConfig(dir);

    expect(config.groupBy).toBe('dependency');
  });
});

describe('config loading — backend-url', () => {
  let dir: string;
  let origBackendUrl: string | undefined;

  beforeEach(async () => {
    vi.clearAllMocks();
    dir = await mkdtemp(join(tmpdir(), 'trustify-da-cfg-'));
    mockInputs({ mode: 'check' });
    origBackendUrl = process.env.TRUSTIFY_DA_BACKEND_URL;
    delete process.env.TRUSTIFY_DA_BACKEND_URL;
  });

  afterEach(async () => {
    await rm(dir, { recursive: true, force: true });
    if (origBackendUrl !== undefined) {
      process.env.TRUSTIFY_DA_BACKEND_URL = origBackendUrl;
    } else {
      delete process.env.TRUSTIFY_DA_BACKEND_URL;
    }
  });

  it('TRUSTIFY_DA_BACKEND_URL sets config.backendUrl', async () => {
    process.env.TRUSTIFY_DA_BACKEND_URL = 'https://trustify.example.com';

    const config = await loadConfig(dir);

    expect(config.backendUrl).toBe('https://trustify.example.com');
  });

  it('action input backend-url overrides TRUSTIFY_DA_BACKEND_URL', async () => {
    process.env.TRUSTIFY_DA_BACKEND_URL = 'https://env.example.com';
    mockInputs({ mode: 'check', 'backend-url': 'https://input.example.com' });

    const config = await loadConfig(dir);

    expect(config.backendUrl).toBe('https://input.example.com');
  });
});

describe('config loading — check.fail-on thresholds', () => {
  let dir: string;

  beforeEach(async () => {
    vi.clearAllMocks();
    dir = await mkdtemp(join(tmpdir(), 'trustify-da-cfg-'));
    mockInputs({ mode: 'check' });
  });

  afterEach(async () => {
    await rm(dir, { recursive: true, force: true });
  });

  it('loads critical threshold from .trustify-da.yml', async () => {
    await writeFile(join(dir, '.trustify-da.yml'), 'check:\n  fail-on:\n    critical: 0\n');

    const config = await loadConfig(dir);

    expect(config.failOn.critical).toBe(0);
  });

  it('loads high threshold from .trustify-da.yml', async () => {
    await writeFile(join(dir, '.trustify-da.yml'), 'check:\n  fail-on:\n    high: 5\n');

    const config = await loadConfig(dir);

    expect(config.failOn.high).toBe(5);
  });

  it('loads license-conflicts threshold from .trustify-da.yml', async () => {
    await writeFile(join(dir, '.trustify-da.yml'), 'check:\n  fail-on:\n    license-conflicts: 0\n');

    const config = await loadConfig(dir);

    expect(config.failOn.licenseConflicts).toBe(0);
  });

  it('action input fail-on-critical overrides config file threshold', async () => {
    await writeFile(join(dir, '.trustify-da.yml'), 'check:\n  fail-on:\n    critical: 10\n');
    mockInputs({ mode: 'check', 'fail-on-critical': '3' });

    const config = await loadConfig(dir);

    expect(config.failOn.critical).toBe(3);
  });

  it('action input fail-on-critical=false disables config file threshold', async () => {
    await writeFile(join(dir, '.trustify-da.yml'), 'check:\n  fail-on:\n    critical: 0\n');
    mockInputs({ mode: 'check', 'fail-on-critical': 'false' });

    const config = await loadConfig(dir);

    expect(config.failOn.critical).toBeUndefined();
  });
});

describe('config loading — remediation keys', () => {
  let dir: string;

  beforeEach(async () => {
    vi.clearAllMocks();
    dir = await mkdtemp(join(tmpdir(), 'trustify-da-cfg-'));
    mockInputs({ mode: 'check' });
  });

  afterEach(async () => {
    await rm(dir, { recursive: true, force: true });
  });

  it('loads remediation.labels from .trustify-da.yml', async () => {
    await writeFile(join(dir, '.trustify-da.yml'), 'remediation:\n  labels:\n    - security\n    - bot\n');

    const config = await loadConfig(dir);

    expect(config.labels).toEqual(['security', 'bot']);
  });

  it('loads remediation.branch-prefix from .trustify-da.yml', async () => {
    await writeFile(join(dir, '.trustify-da.yml'), 'remediation:\n  branch-prefix: my-prefix\n');

    const config = await loadConfig(dir);

    expect(config.branchPrefix).toBe('my-prefix');
  });

  it('action input labels merge with config file labels', async () => {
    await writeFile(join(dir, '.trustify-da.yml'), 'remediation:\n  labels:\n    - config-label\n');
    mockInputs({ mode: 'check', labels: 'input-label' });

    const config = await loadConfig(dir);

    expect(config.labels).toContain('input-label');
    expect(config.labels).toContain('config-label');
  });

  it('action input branch-prefix overrides config file value', async () => {
    await writeFile(join(dir, '.trustify-da.yml'), 'remediation:\n  branch-prefix: config-prefix\n');
    mockInputs({ mode: 'check', 'branch-prefix': 'input-prefix' });

    const config = await loadConfig(dir);

    expect(config.branchPrefix).toBe('input-prefix');
  });

  it('loads remediation.exclude from .trustify-da.yml', async () => {
    await writeFile(
      join(dir, '.trustify-da.yml'),
      'remediation:\n  exclude:\n    - "pkg:maven/com.example/legacy"\n    - "pkg:maven/com.example/*"\n',
    );

    const config = await loadConfig(dir);

    expect(config.remediation.exclude).toEqual(['pkg:maven/com.example/legacy', 'pkg:maven/com.example/*']);
  });
});

describe('config loading — config file discovered by walking up directories', () => {
  let parent: string;
  let child: string;

  beforeEach(async () => {
    vi.clearAllMocks();
    parent = await mkdtemp(join(tmpdir(), 'trustify-da-cfg-walk-'));
    child = join(parent, 'subproject');
    await mkdir(child, { recursive: true });
    mockInputs({ mode: 'check' });
  });

  afterEach(async () => {
    await rm(parent, { recursive: true, force: true });
  });

  it('finds .trustify-da.yml in a parent directory when workspace is a subdirectory', async () => {
    await writeFile(join(parent, '.trustify-da.yml'), 'providers:\n  - osv\n');

    const config = await loadConfig(child);

    expect(config.providers).toEqual(['osv']);
  });

  it('does not load a config placed only in a sibling directory', async () => {
    const sibling = join(parent, 'sibling');
    await mkdir(sibling, { recursive: true });
    await writeFile(join(sibling, '.trustify-da.yml'), 'providers:\n  - osv\n');

    const config = await loadConfig(child);

    expect(config.providers).toEqual([]);
  });

  it('child directory config takes precedence over parent directory config', async () => {
    await writeFile(join(parent, '.trustify-da.yml'), 'providers:\n  - snyk\n');
    await writeFile(join(child, '.trustify-da.yml'), 'providers:\n  - osv\n');

    const config = await loadConfig(child);

    expect(config.providers).toEqual(['osv']);
  });
});
