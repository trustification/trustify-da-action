import { mkdtemp, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { beforeAll, afterEach, vi } from 'vitest';

beforeAll(async () => {
  const workspace = await mkdtemp(join(tmpdir(), 'trustify-da-action-e2e-'));
  process.env.E2E_WORKSPACE = workspace;
  const summaryFile = join(workspace, 'summary.md');
  await writeFile(summaryFile, '');
  process.env.GITHUB_STEP_SUMMARY = summaryFile;
  // Placeholder URL for tests that exercise local parse failure — the file is
  // rejected before any network call. Real URL takes precedence when set.
  process.env.TRUSTIFY_DA_BACKEND_URL ||= 'http://localhost:8081';
});

afterEach(() => {
  vi.restoreAllMocks();
});
