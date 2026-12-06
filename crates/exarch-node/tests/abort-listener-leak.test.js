/**
 * A refused call leaves the `AbortSignal` without an added listener (#1400).
 */
const { describe, it } = require('node:test');
const assert = require('node:assert');
const { getEventListeners } = require('node:events');
const {
  extractArchiveToCallback,
  extractArchiveToMemory,
  extractArchiveToMemoryWithProgress,
  listArchiveBytes,
  listArchiveBytesWithProgress,
  verifyArchiveBytes,
  verifyArchiveBytesWithProgress,
} = require('../index.js');
const { tarEntry, tarArchive } = require('./helpers/archives.js');

const ARCHIVE = tarArchive([tarEntry({ name: 'a.txt', data: Buffer.from('alpha') })]);

const positional =
  (fn) =>
  ({ signal, password, format }) =>
    fn(ARCHIVE, null, null, format, signal, password);
const trailing = (fn) => (args) => fn(ARCHIVE, null, null, args);

const CALLS = {
  listArchiveBytes: positional(listArchiveBytes),
  verifyArchiveBytes: positional(verifyArchiveBytes),
  listArchiveBytesWithProgress: trailing(listArchiveBytesWithProgress),
  verifyArchiveBytesWithProgress: trailing(verifyArchiveBytesWithProgress),
  extractArchiveToMemory: trailing(extractArchiveToMemory),
  extractArchiveToMemoryWithProgress: trailing(extractArchiveToMemoryWithProgress),
  extractArchiveToCallback: (args) => extractArchiveToCallback(ARCHIVE, () => {}, null, null, args),
};

const REFUSALS = {
  'an empty password': { password: new Uint8Array(0) },
  'a string password': { password: 'secret' },
  'an unknown format': { format: 'Rar' },
};

const TAKES_ARGS_OBJECT = new Set(
  Object.keys(CALLS).filter((name) => !['listArchiveBytes', 'verifyArchiveBytes'].includes(name))
);

const SIGNALS = {
  live: () => new AbortController().signal,
  aborted: () => AbortSignal.abort(),
};

const listeners = (signal) => getEventListeners(signal, 'abort').length;

describe('abort listeners of refused calls', () => {
  for (const [name, call] of Object.entries(CALLS)) {
    for (const [refusal, args] of Object.entries(REFUSALS)) {
      it(`${name} refused for ${refusal} adds no listener`, async () => {
        const { signal } = new AbortController();
        await assert.rejects(async () => call({ ...args, signal }));
        assert.strictEqual(listeners(signal), 0);
      });
    }

    for (const [state, makeSignal] of Object.entries(TAKES_ARGS_OBJECT.has(name) ? SIGNALS : {})) {
      it(`${name} passes on the error of a throwing password getter (${state} signal)`, async () => {
        const signal = makeSignal();
        const thrown = new Error('from the getter');
        const args = {
          signal,
          get password() {
            throw thrown;
          },
        };
        await assert.rejects(
          async () => call(args),
          (err) => err === thrown
        );
        assert.strictEqual(listeners(signal), 0);
      });
    }

    it(`${name} removes its listener once it resolved`, async () => {
      const { signal } = new AbortController();
      await call({ signal });
      assert.strictEqual(listeners(signal), 0);
    });
  }
});
