/** Each `conflicts` element names whether it is a landing or a blocking parent (#1463). */
const { describe, it, beforeEach, afterEach } = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { extractArchiveSync, ExtractionOptions } = require('../index.js');
const { tarEntry, tarArchive } = require('./helpers/archives.js');

describe('conflict role', () => {
  let tempDir;

  beforeEach(() => {
    tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'exarch-role-'));
  });

  afterEach(() => {
    fs.rmSync(tempDir, { recursive: true, force: true });
  });

  for (const [name, occupied, role] of [
    ['f/x', 'f', 'parent'],
    ['g', 'g', 'landing'],
  ]) {
    it(`a conflict at ${occupied} has the role ${role}`, () => {
      const archive = path.join(tempDir, 'a.tar');
      const out = path.join(tempDir, 'out');
      fs.mkdirSync(out);
      fs.writeFileSync(path.join(out, occupied), 'old');
      fs.writeFileSync(archive, tarArchive([tarEntry({ name, data: Buffer.from('x') })]));
      const options = new ExtractionOptions().withExistingFiles('refuse');

      assert.throws(
        () => extractArchiveSync(archive, out, null, options),
        (err) => {
          const roles = err.conflicts.map((c) => [c.path, c.role]);
          assert.deepStrictEqual(roles, [[occupied, role]]);
          return true;
        }
      );
    });
  }
});
