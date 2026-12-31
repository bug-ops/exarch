/**
 * A link target over `maxPathDepth` is refused and names that setting.
 */
const { describe, it, beforeEach, afterEach } = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { extractArchiveSync, SecurityConfig } = require('../index.js');
const { tarEntry, tarArchive } = require('./helpers/archives.js');

describe('depth limit', { skip: process.platform === 'win32' }, () => {
  let tempDir;

  beforeEach(() => {
    tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'exarch-depth-'));
  });

  afterEach(() => {
    fs.rmSync(tempDir, { recursive: true, force: true });
  });

  it('refuses a link target over the limit and names maxPathDepth', () => {
    const archive = path.join(tempDir, 'a.tar');
    fs.writeFileSync(archive, tarArchive([tarEntry({ name: 'l', type: '2', link: 'a/b/c/d' })]));
    const config = new SecurityConfig().withAllowSymlinks(true).withMaxPathDepth(3);
    const out = path.join(tempDir, 'out');

    assert.throws(
      () => extractArchiveSync(archive, out, config),
      (err) => {
        assert.strictEqual(err.code, 'SECURITY_VIOLATION');
        assert.strictEqual(err.subCode, 'PATH_DEPTH');
        assert.strictEqual(err.relaxableBy, 'max_path_depth');
        return true;
      }
    );
    assert.strictEqual(fs.existsSync(path.join(out, 'l')), false);

    const raised = path.join(tempDir, 'raised');
    extractArchiveSync(archive, raised, config.withMaxPathDepth(4));
    assert.strictEqual(fs.readlinkSync(path.join(raised, 'l')), 'a/b/c/d');
  });
});
