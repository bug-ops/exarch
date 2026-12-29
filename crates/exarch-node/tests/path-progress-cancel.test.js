/**
 * Stopping a path-based list or verify (#1553): a throwing callback and a
 * signal aborted while the run is under way.
 */
const { describe, it, before, after } = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { listArchiveWithProgress, verifyArchiveWithProgress } = require('../index.js');
const { tarEntry, tarArchive } = require('./helpers/archives.js');

describe('stopping a path-based list or verify', () => {
  let tempDir;
  let archive;

  before(() => {
    tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'exarch-path-cancel-'));
    archive = path.join(tempDir, 'a.tar');
    const entries = ['a', 'b', 'c'].map((name) => tarEntry({ name, data: Buffer.from(name) }));
    fs.writeFileSync(archive, tarArchive(entries));
  });

  after(() => {
    fs.rmSync(tempDir, { recursive: true, force: true });
  });

  for (const call of [listArchiveWithProgress, verifyArchiveWithProgress]) {
    it(`${call.name} stops at the entry after a throwing callback`, async () => {
      const thrown = new Error('stop');
      let calls = 0;
      await assert.rejects(
        call(archive, null, null, {
          progress: () => {
            calls += 1;
            throw thrown;
          },
        }),
        (err) => err.code === 'PROGRESS_CALLBACK_ERROR' && err.cause === thrown
      );
      assert.strictEqual(calls, 1);
    });

    it(`${call.name} stops once the signal aborts between entries`, async () => {
      const controller = new AbortController();
      let calls = 0;
      await assert.rejects(
        call(archive, null, null, {
          signal: controller.signal,
          progress: () => {
            calls += 1;
            controller.abort();
          },
        }),
        { code: 'ABORT_ERR' }
      );
      assert.strictEqual(calls, 1);
    });
  }
});
