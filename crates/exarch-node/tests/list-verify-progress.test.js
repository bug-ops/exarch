/**
 * Progress and cancellation for the path-based listArchive and verifyArchive (#1553).
 */
const { describe, it, before, after } = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const exarch = require('../index.js');

const FUNCTIONS = [
  ['listArchiveWithProgress', 'listArchive'],
  ['verifyArchiveWithProgress', 'verifyArchive'],
];

describe('path-based list and verify with progress', () => {
  let tempDir;
  let archive;

  before(() => {
    tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'exarch-path-progress-'));
    const source = path.join(tempDir, 'source');
    fs.mkdirSync(source);
    for (const name of ['a.txt', 'b.txt', 'c.txt']) {
      fs.writeFileSync(path.join(source, name), name);
    }
    archive = path.join(tempDir, 'a.tar');
    exarch.createArchiveSync(archive, [source]);
  });

  after(() => {
    fs.rmSync(tempDir, { recursive: true, force: true });
  });

  for (const [name, plain] of FUNCTIONS) {
    it(`${name} reports each entry and returns the plain result`, async () => {
      const seen = [];
      const result = await exarch[name](archive, null, null, {
        progress: (_err, [, , current]) => seen.push(current),
      });
      await new Promise((resolve) => setImmediate(resolve));

      const expected = await exarch[plain](archive);
      assert.strictEqual(result.totalEntries, expected.totalEntries);
      assert.deepStrictEqual(seen, [1, 2, 3]);
    });

    it(`${name} works without a callback`, async () => {
      const result = await exarch[name](archive);
      assert.strictEqual(result.totalEntries, 3);
    });

    it(`${name} rejects an aborted signal without a callback`, async () => {
      const controller = new AbortController();
      controller.abort();

      await assert.rejects(exarch[name](archive, null, null, { signal: controller.signal }), {
        code: 'ABORT_ERR',
      });
    });
  }
});
