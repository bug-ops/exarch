/**
 * An extraction asked to check its destination first refuses before writing
 * (#1654).
 */
const { describe, it, beforeEach, afterEach } = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { extractArchiveSync, SecurityConfig, ExtractionOptions } = require('../index.js');
const { tarEntry, tarArchive } = require('./helpers/archives.js');

describe('destination preflight', { skip: process.platform === 'win32' }, () => {
  let tempDir;

  beforeEach(() => {
    tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'exarch-preflight-'));
  });

  afterEach(() => {
    fs.rmSync(tempDir, { recursive: true, force: true });
  });

  it('is off by default', () => {
    assert.strictEqual(new ExtractionOptions().preflight, 'off');
  });

  it('leaves the destination of a doomed run unchanged', () => {
    const archive = path.join(tempDir, 'a.tar');
    const out = path.join(tempDir, 'out');
    fs.mkdirSync(out);
    fs.writeFileSync(path.join(out, 'notes.txt'), 'old');
    // A hardlink whose target is never written.
    fs.writeFileSync(
      archive,
      tarArchive(
        [
          { name: 'notes.txt', data: Buffer.from('new') },
          { name: 'h', type: '1', link: 'gone' },
        ].map(tarEntry)
      )
    );
    const config = new SecurityConfig().withAllowHardlinks(true);
    const options = new ExtractionOptions().withExistingFiles('overwrite').withPreflight('check');

    assert.throws(
      () => extractArchiveSync(archive, out, config, options),
      (err) => err.code !== 'PARTIAL_EXTRACTION' && err.code !== undefined
    );
    assert.deepStrictEqual(fs.readdirSync(out), ['notes.txt']);
    assert.strictEqual(fs.readFileSync(path.join(out, 'notes.txt'), 'utf8'), 'old');
  });
});
