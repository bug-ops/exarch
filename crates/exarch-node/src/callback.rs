//! Extraction of an archive into an `onEntry` callback.

use exarch_core::CallbackError;
use exarch_core::MemoryExtractRequest;
use exarch_core::NoopProgress;
use exarch_core::PathModel as CorePathModel;
use exarch_core::extract_reader_to_callback;
use napi::Env;
use napi::JsValue;
use napi::Status;
use napi::bindgen_prelude::FromNapiValue;
use napi::bindgen_prelude::Function;
use napi::bindgen_prelude::Promise;
use napi::bindgen_prelude::PromiseRaw;
use napi::bindgen_prelude::Result;
use napi::bindgen_prelude::TypeName;
use napi::bindgen_prelude::Uint8Array;
use napi::bindgen_prelude::Unknown;
use napi::bindgen_prelude::ValidateNapiValue;
use napi::sys;
use napi::threadsafe_function::ThreadsafeFunction;
use napi_derive::napi;
use std::sync::Arc;

use tokio::runtime::Handle;

use crate::CoreResult;
use crate::abort::AbortBinding;
use crate::abort::Aborted;
use crate::call_args::Deferred;
use crate::call_args::NoArg;
use crate::call_args::StrictArgs;
use crate::config::SecurityConfig;
use crate::config::SinkOptions;
use crate::error::Failure;
use crate::error::ProgressCallbackError;
use crate::error::run_sync;
use crate::error::spawn_blocking_promise_with;
use crate::memory::MemoryEntry;
use crate::memory::PathModel;
use crate::memory::callback_entry;
use crate::password_of;
use crate::report::ArchiveType;
use crate::report::ExtractionReport;
use crate::stream::AbortableSource;
use crate::stream::ArchiveSource;
use crate::stream::IntoSource;

/// `onEntry` for the async function: awaits the callback, so a slow consumer
/// holds the extraction back, and rejects with a normalized `Error`.
///
/// A thrown or rejected non-object is wrapped in an `Error` whose `cause` is
/// the primitive (a Symbol stringified, see `stream.rs`).
const WRAP_ENTRY_CALLBACK_JS: &str = js_with_normalizer!(
    r#"(callback) => async function entryCallback(entry) {
  try {
    await callback(entry);
  } catch (thrown) {
    throw normalizeThrown("onEntry", thrown);
  }
}"#
);

/// `onEntry` for the sync function: returns what went wrong instead of
/// throwing, so no exception is left pending in the JS environment. A callback
/// that returns a thenable is refused: the extraction cannot wait for it, and
/// its rejection is silenced so it cannot become an unhandled rejection.
const WRAP_ENTRY_CALLBACK_SYNC_JS: &str = js_with_normalizer!(
    r#"(callback) => function entryCallbackSync(entry) {
  let result;
  try {
    result = callback(entry);
  } catch (thrown) {
    return normalizeThrown("onEntry", thrown);
  }
  try {
    if (result !== null && result !== undefined && typeof result.then === "function") {
      try {
        result.then(undefined, () => {});
      } catch (_) {}
      return new TypeError("onEntry returned a promise; use extractArchiveToCallback");
    }
  } catch (thrown) {
    return normalizeThrown("onEntry", thrown);
  }
  return undefined;
}"#
);

type EntryFn = ThreadsafeFunction<MemoryEntry, Promise<()>, MemoryEntry, Status, false>;

/// The `onEntry` argument of `extractArchiveToCallback`.
pub struct EntryCallback(EntryFn);

impl TypeName for EntryCallback {
    fn type_name() -> &'static str {
        "Function"
    }

    fn value_type() -> napi::ValueType {
        napi::ValueType::Function
    }
}

impl ValidateNapiValue for EntryCallback {}

impl FromNapiValue for EntryCallback {
    // SAFETY: napi-rs calls this only from the generated argument-extraction
    // code, on the JS thread, with a live `env` and `napi_val`.
    #[expect(unsafe_code, reason = "napi's FromNapiValue is an unsafe trait method")]
    unsafe fn from_napi_value(env: sys::napi_env, napi_val: sys::napi_value) -> Result<Self> {
        napi::assert_type_of!(env, napi_val, napi::ValueType::Function)?;
        // SAFETY: same guarantee as above.
        let callback = unsafe { Function::<Unknown, Unknown>::from_napi_value(env, napi_val)? };
        let factory: Function<'_, Unknown<'_>, Function<'_, MemoryEntry, Promise<()>>> =
            Env::from_raw(env).run_script(WRAP_ENTRY_CALLBACK_JS)?;
        let wrapped = factory.call(callback.to_unknown())?;
        let tsfn = wrapped
            .build_threadsafe_function::<MemoryEntry>()
            .callee_handled::<false>()
            .build_callback(|ctx| Ok(ctx.value))?;
        Ok(Self(tsfn))
    }
}

/// The inputs of an extraction into a callback, owned so they can cross
/// threads.
struct CallbackJob {
    config: exarch_core::SecurityConfig,
    options: exarch_core::SinkOptions,
    path_model: CorePathModel,
    format: Option<ArchiveType>,
    password: Option<Arc<exarch_core::Password>>,
}

impl CallbackJob {
    fn new(
        config: Option<&SecurityConfig>,
        options: Option<&SinkOptions>,
        path_model: Option<PathModel>,
        format: Option<ArchiveType>,
        password: Option<Arc<exarch_core::Password>>,
    ) -> Self {
        Self {
            config: config.map_or_default(|c| c.as_core().clone()),
            options: options.map_or_default(SinkOptions::to_core),
            path_model: path_model.map_or(CorePathModel::Host, Into::into),
            format,
            password,
        }
    }

    /// Extracts `source`, handing every entry to `deliver`. The first failure
    /// `deliver` reports ends the extraction and is the primary error.
    fn run(
        self,
        source: impl IntoSource,
        mut deliver: impl FnMut(MemoryEntry) -> std::result::Result<(), Failure>,
    ) -> CoreResult<exarch_core::ExtractionReport> {
        let request = MemoryExtractRequest::default()
            .with_config(self.config)
            .with_options(self.options)
            .with_path_model(self.path_model)
            .with_password(self.password);
        source.run(self.format, |reader| {
            extract_reader_to_callback(
                reader,
                &request,
                |path, entry| callback_entry(path.as_path(), entry).and_then(&mut deliver),
                &mut NoopProgress,
            )
            .map_err(|err| match err {
                CallbackError::Callback(failure) => failure,
                CallbackError::Archive(err) => err.into(),
            })
        })
    }
}

/// The trailing arguments of `extractArchiveToCallback`.
#[napi(object, object_to_js = false)]
#[derive(Default)]
pub struct CallbackCallArgs {
    /// `'host'` (default) or `'portable'`.
    pub path_model: Option<PathModel>,
    /// The archive format; detected from the leading bytes if omitted.
    pub format: Option<ArchiveType>,
    /// The password of an encrypted ZIP or 7z archive, as a `Uint8Array`.
    pub password: Option<Uint8Array>,
    // Keep last: a later conversion that throws would lose its exception.
    /// An `AbortSignal` that rejects the call with `ABORT_ERR`.
    #[napi(ts_type = "AbortSignalLike")]
    pub signal: Option<AbortBinding>,
}

/// The trailing arguments of `extractArchiveToCallbackSync`.
#[napi(object, object_to_js = false)]
#[derive(Default)]
pub struct CallbackSyncCallArgs {
    /// `'host'` (default) or `'portable'`.
    pub path_model: Option<PathModel>,
    /// The archive format; detected from the leading bytes if omitted.
    pub format: Option<ArchiveType>,
    /// The password of an encrypted ZIP or 7z archive, as a `Uint8Array`.
    pub password: Option<Uint8Array>,
}

/// Extract an archive held in memory, handing every verified entry to a
/// callback (async).
///
/// Nothing is written to disk and nothing is kept. `onEntry` receives a
/// `MemoryEntry` per entry in extraction order, after the entry was verified;
/// a file arrives whole, so memory use is one file, bounded by the config's
/// `maxFileSize`. The extraction waits for each call, and for the promise it
/// returns, before it reads on, so a slow consumer holds it back.
///
/// Entries are provisional: each is delivered as soon as it is verified, so a
/// later failure refuses the archive after earlier entries were already
/// delivered. Treat the results as final only once the promise resolved. The
/// gzip trailer (CRC and length) of a `.tar.gz` is checked once the archive has
/// been read to its end, so a corrupt compressed stream is refused, but only
/// after the entries before it were delivered.
///
/// A `'symlink'` entry's `target` is spelled as the archive stores it,
/// relative to the link. A `'hardlink'` entry is delivered by reference after
/// every other entry: its `target` is the root-relative resolved path of an
/// entry already delivered, a file or an earlier hardlink (a chain is
/// delivered link by link). With `existingFiles` set to `'overwrite'` one path
/// can be delivered more than once and a hardlink refers to the latest
/// delivery. Implicit parent directories are not delivered.
///
/// # Arguments
///
/// * `data` - The archive bytes (copied before the call returns), or an
///   `AsyncIterable<Uint8Array>` (TAR family only), read from a worker thread
///   and closed (`return()`) however the call ends
/// * `onEntry` - Called with each entry; may return a promise
/// * `config` - Optional `SecurityConfig` (uses secure defaults if omitted)
/// * `options` - Optional `SinkOptions`
/// * `args` - Optional object with the remaining arguments, all optional:
///   * `pathModel` - `'host'` (default) or `'portable'`
///   * `format` - The archive format; detected from the leading bytes if
///     omitted
///   * `signal` - `AbortSignal`. Aborting rejects with `ABORT_ERR` (an
///     `AbortError`, `cause` is `signal.reason`) and frees the worker, even if
///     `onEntry` returned a promise that never settles or the iterable stalls.
///     The abort is noticed when the job starts and while it waits for
///     JavaScript (an `AsyncIterable` chunk or its close, the promise `onEntry`
///     returned) and at every read of a `Uint8Array` archive. A pending
///     `onEntry` call is abandoned, not cancelled
///   * `password` - `Uint8Array` (a `Buffer` works) with the password of an
///     encrypted ZIP (`WinZip` AES) or 7z (AES-256) archive, as in
///     `extractArchive`: a string is refused, an empty or over-long password is
///     `InvalidArg`, exarch wipes its own copy and you wipe yours with
///     `buf.fill(0)`
///
/// # Returns
///
/// Promise resolving to the `ExtractionReport`
///
/// # Errors
///
/// Rejects with `ENTRY_CALLBACK_ERROR` and the thrown value as `cause` when
/// `onEntry` throws or rejects (a non-object is wrapped in an `Error` whose
/// `cause` is the primitive), with `STREAM_ERROR` when the iterable throws,
/// with `ABORT_ERR` if `signal` fired, and with the errors of `extractArchive`
/// otherwise. When several apply, the one that happened first wins; an abort
/// the worker observed always wins. A `signal` that is not an `AbortSignal`
/// throws a `TypeError` synchronously.
///
/// # Examples
///
/// ```javascript
/// const sizes = new Map();
/// await extractArchiveToCallback(fs.readFileSync('a.tar.gz'), (entry) => {
///   if (entry.kind === 'file') sizes.set(entry.path, entry.data.length);
/// });
/// ```
#[napi(
    ts_args_type = "data: Uint8Array | AsyncIterable<Uint8Array>, onEntry: (entry: MemoryEntry) => void | Promise<void>, config?: SecurityConfig | undefined | null, options?: SinkOptions | undefined | null, args?: CallbackCallArgs | undefined | null"
)]
pub fn extract_archive_to_callback<'env>(
    env: &'env Env,
    data: ArchiveSource,
    on_entry: EntryCallback,
    config: Option<&SecurityConfig>,
    options: Option<&SinkOptions>,
    args: StrictArgs<'env, CallbackCallArgs>,
    _extra1: NoArg,
    _extra2: NoArg,
    _extra3: NoArg,
    _extra4: NoArg,
    _extra5: NoArg,
) -> Result<PromiseRaw<'env, ExtractionReport>> {
    let CallbackCallArgs {
        path_model,
        format,
        signal,
        password,
    } = args.convert()?.unwrap_or_default();
    let password = password_of(password)?;
    let job = CallbackJob::new(config, options, path_model, format, password);
    let EntryCallback(tsfn) = on_entry;
    let (data, detach) = AbortableSource::bind(data, signal);
    let abort = data.abort();

    spawn_blocking_promise_with(
        env,
        "archive extraction to a callback",
        move || {
            job.run(data, |entry| {
                let delivered = Handle::current()
                    .block_on(abort.race(async { tsfn.call_async_catch(entry).await?.await }));
                match delivered {
                    Ok(Ok(())) => Ok(()),
                    Ok(Err(source)) => Err(ProgressCallbackError::EntryCallback { source }.into()),
                    Err(Aborted) => Err(abort.failure()),
                }
            })
        },
        |report| Ok(ExtractionReport::from(report)),
        move |env| detach.run(env),
    )
}

/// Extract an archive held in memory, handing every verified entry to a
/// callback (sync).
///
/// Blocks the event loop until extraction completes. `onEntry` runs on the
/// JavaScript thread and must be synchronous: a callback that returns a
/// promise is refused, because the extraction cannot wait for it. Its
/// rejection is silenced and the call fails with `ENTRY_CALLBACK_ERROR` and a
/// `TypeError` as `cause`. Prefer `extractArchiveToCallback`.
///
/// # Arguments
///
/// The arguments of `extractArchiveToCallback`, except that `data` must be a
/// `Uint8Array`, which is copied before `onEntry` first runs, and `args`
/// has no `signal`.
///
/// # Returns
///
/// The `ExtractionReport`
///
/// # Errors
///
/// The errors of `extractArchiveToCallback`.
///
/// # Examples
///
/// ```javascript
/// const names = [];
/// extractArchiveToCallbackSync(fs.readFileSync('a.zip'), (entry) => names.push(entry.path));
/// ```
#[napi(
    ts_args_type = "data: Uint8Array, onEntry: (entry: MemoryEntry) => void, config?: SecurityConfig | undefined | null, options?: SinkOptions | undefined | null, args?: CallbackSyncCallArgs | undefined | null"
)]
pub fn extract_archive_to_callback_sync<'env>(
    env: Env,
    data: Deferred<'env, Uint8Array>,
    on_entry: Function<'env, MemoryEntry, Unknown<'env>>,
    config: Option<&SecurityConfig>,
    options: Option<&SinkOptions>,
    args: StrictArgs<'env, CallbackSyncCallArgs>,
    _extra1: NoArg,
    _extra2: NoArg,
    _extra3: NoArg,
    _extra4: NoArg,
    _extra5: NoArg,
) -> Result<ExtractionReport> {
    let CallbackSyncCallArgs {
        path_model,
        format,
        password,
    } = args.convert()?.unwrap_or_default();
    let password = password_of(password)?;
    let job = CallbackJob::new(config, options, path_model, format, password);
    let factory: Function<'_, Unknown<'_>, Function<'_, MemoryEntry, Unknown<'_>>> =
        env.run_script(WRAP_ENTRY_CALLBACK_SYNC_JS)?;
    let wrapped = factory.call(on_entry.to_unknown())?;

    // Copied: `onEntry` runs JS while the archive is parsed. Converted after
    // `args`, so the copy reflects the buffer once that conversion finished.
    let data = data.resolve()?.to_vec();

    run_sync(env, "archive extraction to a callback", || {
        job.run(data, |entry| {
            let outcome = wrapped
                .call(entry)
                .map_err(|source| ProgressCallbackError::EntryCallback { source })?;
            if outcome.get_type().map_err(Failure::Native)? == napi::ValueType::Undefined {
                return Ok(());
            }
            Err(ProgressCallbackError::EntryCallback {
                source: napi::Error::from_unknown_without_coercion(outcome),
            }
            .into())
        })
    })
    .map(ExtractionReport::from)
}
