/**
 * The sync in-memory functions convert `data` after `args` (#1397), so the
 * buffer is read in the state it has once the `args` conversion finished.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert');
const {
  extractArchiveToCallbackSync,
  extractArchiveToMemoryWithProgressSync,
  extractArchiveToMemorySync,
} = require('../index.js');
const { tarArchive, tarEntry } = require('./helpers/archives.js');

const ARCHIVE = tarArchive([tarEntry({ name: 'a.txt', data: Buffer.from('alpha') })]);

/** Detaches `buffer` (`ArrayBuffer.prototype.transfer` needs a newer Node than 20). */
const detach = (buffer) => {
  structuredClone(buffer, { transfer: [buffer] });
};

const TRIGGERS = [
  [
    'a getter',
    (buffer) => ({
      get password() {
        detach(buffer);
        return undefined;
      },
    }),
  ],
  [
    'a Proxy trap',
    (buffer) =>
      new Proxy(
        {},
        {
          ownKeys() {
            detach(buffer);
            return [];
          },
        }
      ),
  ],
];

const CALLS = [
  [
    'extractArchiveToMemorySync',
    (data, args) => extractArchiveToMemorySync(data, null, null, args),
  ],
  [
    'extractArchiveToMemoryWithProgressSync',
    (data, args) => extractArchiveToMemoryWithProgressSync(data, null, null, args),
  ],
  [
    'extractArchiveToCallbackSync',
    (data, args) => extractArchiveToCallbackSync(data, () => {}, null, null, args),
  ],
];

describe('data is read after args is converted', () => {
  for (const [name, call] of CALLS) {
    for (const [label, makeArgs] of TRIGGERS) {
      it(`${name} reads the buffer as left by ${label}`, () => {
        const buffer = new ArrayBuffer(ARCHIVE.length);
        const view = new Uint8Array(buffer);
        view.set(ARCHIVE);

        assert.throws(
          () => call(view, makeArgs(buffer)),
          (error) => typeof error.code === 'string'
        );
        assert.strictEqual(buffer.byteLength, 0);
        assert.strictEqual(view.length, 0);
      });
    }
  }

  for (const [name, call] of CALLS) {
    it(`${name} reads an intact buffer`, () => {
      const view = new Uint8Array(ARCHIVE);
      assert.doesNotThrow(() => call(view, {}));
    });
  }
});
