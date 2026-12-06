/**
 * The trailing `args` object of the eight in-memory functions is checked
 * strictly (#1397): an `args` that is not a plain object, an own enumerable
 * string key the type does not declare, and any value in one of the five
 * positions after `args` all throw `InvalidArg` synchronously, before a field
 * is converted, so a refused call never attaches an abort listener.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert');
const { getEventListeners } = require('node:events');
const {
  SecurityConfig,
  extractArchiveToCallback,
  extractArchiveToCallbackSync,
  extractArchiveToMemory,
  extractArchiveToMemorySync,
  extractArchiveToMemoryWithProgress,
  extractArchiveToMemoryWithProgressSync,
  listArchiveBytes,
  listArchiveBytesWithProgress,
  verifyArchiveBytes,
  verifyArchiveBytesWithProgress,
} = require('../index.js');
const { tarArchive, tarEntry } = require('./helpers/archives.js');

const DATA = tarArchive([tarEntry({ name: 'a.txt', data: Buffer.from('alpha') })]);

/**
 * One row per function: how to call it with `tail` after the `options` slot
 * (`args` first), whether it is async, and whether its args type has `signal`.
 */
const FUNCTIONS = [
  {
    name: 'extractArchiveToCallback',
    async: true,
    signal: true,
    call: (...tail) => extractArchiveToCallback(DATA, () => {}, null, null, ...tail),
  },
  {
    name: 'extractArchiveToCallbackSync',
    async: false,
    signal: false,
    call: (...tail) => extractArchiveToCallbackSync(DATA, () => {}, null, null, ...tail),
  },
  {
    name: 'extractArchiveToMemory',
    async: true,
    signal: true,
    call: (...tail) => extractArchiveToMemory(DATA, null, null, ...tail),
  },
  {
    name: 'extractArchiveToMemorySync',
    async: false,
    signal: false,
    call: (...tail) => extractArchiveToMemorySync(DATA, null, null, ...tail),
  },
  {
    name: 'extractArchiveToMemoryWithProgress',
    async: true,
    signal: true,
    call: (...tail) => extractArchiveToMemoryWithProgress(DATA, null, null, ...tail),
  },
  {
    name: 'extractArchiveToMemoryWithProgressSync',
    async: false,
    signal: false,
    call: (...tail) => extractArchiveToMemoryWithProgressSync(DATA, null, null, ...tail),
  },
  {
    name: 'listArchiveBytesWithProgress',
    async: true,
    signal: true,
    call: (...tail) => listArchiveBytesWithProgress(DATA, null, null, ...tail),
  },
  {
    name: 'verifyArchiveBytesWithProgress',
    async: true,
    signal: true,
    call: (...tail) => verifyArchiveBytesWithProgress(DATA, null, null, ...tail),
  },
];

const invalidArg = (pattern) => (error) => {
  assert.strictEqual(error.code, 'InvalidArg', String(error));
  if (pattern) {
    assert.match(error.message, pattern);
  }
  return true;
};

/** Runs a call that is accepted and waits for an async one. */
async function settle(fn, ...tail) {
  const result = fn.call(...tail);
  if (fn.async) {
    await result;
  }
}

describe('a plain-object args gate', () => {
  const refused = [
    ['a number', () => 1],
    ['a string', () => 'Zip'],
    ['a boolean', () => true],
    ['a bigint', () => 1n],
    ['a symbol', () => Symbol('args')],
    ['a function', () => () => {}],
    ['an array', () => []],
    ['a boxed number', () => new Number(1)],
    ['a Map', () => new Map()],
    ['a Date', () => new Date()],
    ['a SecurityConfig instance', () => new SecurityConfig()],
  ];

  for (const fn of FUNCTIONS) {
    for (const [label, make] of refused) {
      it(`${fn.name} refuses ${label}`, () => {
        assert.throws(() => fn.call(make()), invalidArg(/plain object/));
      });
    }
  }

  const accepted = [
    ['undefined', () => undefined],
    ['null', () => null],
    ['{}', () => ({})],
    ['Object.create(null)', () => Object.create(null)],
    [
      '{} with an inherited unknown key',
      () => Object.create(Object.assign(Object.create(null), { foo: 1 })),
    ],
    ['{} with a symbol key', () => ({ [Symbol('extra')]: 1 })],
  ];

  for (const fn of FUNCTIONS) {
    for (const [label, make] of accepted) {
      it(`${fn.name} accepts ${label}`, async () => {
        await settle(fn, make());
      });
    }
  }
});

describe('unknown keys of args', () => {
  for (const fn of FUNCTIONS) {
    it(`${fn.name} refuses an unknown key and names it and the allowed keys`, () => {
      assert.throws(
        () => fn.call({ bogus: 1 }),
        invalidArg(/bogus[\s\S]*format|format[\s\S]*bogus/)
      );
    });

    it(`${fn.name} refuses an unknown key whose value is undefined`, () => {
      assert.throws(() => fn.call({ bogus: undefined }), invalidArg(/bogus/));
    });

    it(`${fn.name} refuses a key of another case`, () => {
      assert.throws(() => fn.call({ Format: 'Zip' }), invalidArg(/Format/));
    });

    it(`${fn.name} refuses an unknown key next to valid ones`, () => {
      assert.throws(() => fn.call({ format: 'Tar', bogus: 1 }), invalidArg(/bogus/));
    });
  }

  it('extractArchiveToMemory refuses the snake_case and lower-case spellings of maxBytes', () => {
    assert.throws(
      () => extractArchiveToMemory(DATA, null, null, { maxbytes: 1 }),
      invalidArg(/maxbytes/)
    );
    assert.throws(
      () => extractArchiveToMemory(DATA, null, null, { max_bytes: 1 }),
      invalidArg(/max_bytes/)
    );
  });

  it('a key of another function type is unknown (maxBytes on the callback functions)', () => {
    assert.throws(
      () => extractArchiveToCallbackSync(DATA, () => {}, null, null, { maxBytes: 1 }),
      invalidArg(/maxBytes/)
    );
  });

  it('signal is unknown on the sync functions', () => {
    const { signal } = new AbortController();
    for (const fn of FUNCTIONS.filter((candidate) => !candidate.signal)) {
      assert.throws(() => fn.call({ signal }), invalidArg(/signal/));
    }
  });

  it('every documented key of extractArchiveToMemory is accepted together', async () => {
    const controller = new AbortController();
    const extraction = await extractArchiveToMemory(DATA, null, null, {
      maxBytes: 1 << 20,
      pathModel: 'portable',
      format: 'Tar',
      signal: controller.signal,
    });
    assert.strictEqual(extraction.report.filesExtracted, 1);
  });
});

describe('extra positional arguments after args', () => {
  for (const fn of FUNCTIONS) {
    for (let slot = 1; slot <= 5; slot++) {
      it(`${fn.name} refuses a value in slot ${slot} after args`, () => {
        const tail = [undefined, undefined, undefined, undefined, undefined];
        tail[slot - 1] = 'portable';
        assert.throws(() => fn.call(null, ...tail), invalidArg());
      });
    }

    it(`${fn.name} refuses null in a slot after args`, () => {
      assert.throws(() => fn.call({}, null), invalidArg());
    });

    it(`${fn.name} accepts explicit undefined in every slot after args`, async () => {
      await settle(fn, {}, undefined, undefined, undefined, undefined, undefined);
    });
  }

  it('the call written for the old positional signature is refused', () => {
    const { signal } = new AbortController();
    assert.throws(
      () => extractArchiveToMemory(DATA, null, null, null, 'portable', undefined, signal),
      invalidArg()
    );
  });

  it('an aborted signal in an old positional slot cannot be silently ignored', () => {
    const controller = new AbortController();
    controller.abort();
    assert.throws(
      () =>
        extractArchiveToMemorySync(
          DATA,
          null,
          null,
          null,
          'portable',
          undefined,
          controller.signal
        ),
      invalidArg()
    );
  });
});

describe('the order of the errors', () => {
  it('the shape of args comes before the slots', () => {
    assert.throws(
      () => extractArchiveToMemorySync(DATA, null, null, 1, 'portable'),
      invalidArg(/plain object/)
    );
  });

  it('an unknown key comes before a field conversion error', () => {
    assert.throws(
      () => extractArchiveToMemorySync(DATA, null, null, { bogus: 1, maxBytes: null }),
      invalidArg(/bogus/)
    );
  });

  it('a slot error comes before a field conversion error', () => {
    assert.throws(
      () => extractArchiveToMemorySync(DATA, null, null, { maxBytes: null }, 'x'),
      invalidArg()
    );
  });

  it('a known field keeps its own conversion error', () => {
    assert.throws(
      () => extractArchiveToMemorySync(DATA, null, null, { maxBytes: null }),
      (error) => error.code === 'NumberExpected'
    );
  });
});

describe('a refused call attaches no abort listener', () => {
  const asyncFunctions = FUNCTIONS.filter((fn) => fn.signal);

  for (const fn of asyncFunctions) {
    it(`${fn.name}: a bad slot after a valid signal`, () => {
      const controller = new AbortController();
      const before = getEventListeners(controller.signal, 'abort').length;

      assert.throws(() => fn.call({ signal: controller.signal }, 'portable'), invalidArg());

      assert.strictEqual(getEventListeners(controller.signal, 'abort').length, before);
      controller.abort();
    });

    it(`${fn.name}: an unknown key next to a valid signal`, () => {
      const controller = new AbortController();
      const before = getEventListeners(controller.signal, 'abort').length;

      assert.throws(() => fn.call({ signal: controller.signal, bogus: 1 }), invalidArg());

      assert.strictEqual(getEventListeners(controller.signal, 'abort').length, before);
      controller.abort();
    });
  }
});

describe('exotic args objects', () => {
  for (const fn of FUNCTIONS) {
    it(`${fn.name}: a throwing getter of a known key propagates its error`, () => {
      const args = {
        get format() {
          throw new RangeError('getter boom');
        },
      };
      assert.throws(() => fn.call(args), /getter boom/);
    });

    it(`${fn.name}: an unknown accessor key is refused without running the getter`, () => {
      let ran = false;
      const args = {
        get bogus() {
          ran = true;
          return 1;
        },
      };
      assert.throws(() => fn.call(args), invalidArg(/bogus/));
      assert.strictEqual(ran, false);
    });

    it(`${fn.name}: a Proxy with an unknown own key is refused`, () => {
      assert.throws(() => fn.call(new Proxy({ bogus: 1 }, {})), invalidArg(/bogus/));
    });

    it(`${fn.name}: a Proxy whose ownKeys trap throws propagates its error`, () => {
      const args = new Proxy(
        {},
        {
          ownKeys() {
            throw new RangeError('trap boom');
          },
        }
      );
      assert.throws(() => fn.call(args), /trap boom/);
    });

    it(`${fn.name}: a Proxy over a plain object with known keys is accepted or refused cleanly`, async () => {
      try {
        await settle(fn, new Proxy({ format: 'Tar' }, {}));
      } catch (error) {
        assert.strictEqual(error.code, 'InvalidArg', String(error));
      }
    });
  }
});

describe('the positional tail of listArchiveBytes and verifyArchiveBytes', () => {
  const functions = [
    ['listArchiveBytes', listArchiveBytes],
    ['verifyArchiveBytes', verifyArchiveBytes],
  ];

  for (const [name, fn] of functions) {
    it(`${name} takes format, signal and password positionally`, async () => {
      const controller = new AbortController();
      const result = await fn(DATA, null, null, 'Tar', controller.signal, undefined);
      assert.ok(result);
    });

    it(`${name} rejects with ABORT_ERR for an aborted positional signal`, async () => {
      const controller = new AbortController();
      controller.abort();
      await assert.rejects(
        async () => fn(DATA, null, null, 'Tar', controller.signal),
        (error) => error.code === 'ABORT_ERR'
      );
    });

    it(`${name} refuses a signal that is not an AbortSignal`, async () => {
      await assert.rejects(
        async () => fn(DATA, null, null, 'Tar', { aborted: false }),
        (error) => error instanceof Error
      );
    });

    it(`${name} attaches no abort listener that outlives a finished call`, async () => {
      const controller = new AbortController();
      const before = getEventListeners(controller.signal, 'abort').length;
      await fn(DATA, null, null, 'Tar', controller.signal);
      assert.strictEqual(getEventListeners(controller.signal, 'abort').length, before);
    });
  }
});
