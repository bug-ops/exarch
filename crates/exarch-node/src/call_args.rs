//! Strict trailing `args` of the in-memory functions (#1397).
//!
//! napi-rs drops the argument count, so a call written for an older
//! positional signature would have its extra values ignored. [`StrictArgs`]
//! refuses an `args` that is not a plain object or names a key the type does
//! not declare, and [`NoArg`] refuses a value in each of the positions after
//! `args`. Both throw `InvalidArg` synchronously, before any field is
//! converted: converting `signal` subscribes to the `AbortSignal`, so a
//! refused call must never get that far.

use std::marker::PhantomData;

use napi::Error;
use napi::Result;
use napi::Status;
use napi::ValueType;
use napi::bindgen_prelude::FromNapiValue;
use napi::bindgen_prelude::JsObjectValue;
use napi::bindgen_prelude::JsValue;
use napi::bindgen_prelude::Object;
use napi::bindgen_prelude::TypeName;
use napi::bindgen_prelude::Unknown;
use napi::bindgen_prelude::ValidateNapiValue;
use napi::sys;

/// A trailing `args` type whose keys are checked by [`StrictArgs`].
pub trait CallArgsFields: FromNapiValue {
    /// The camelCase keys of the type, as `index.d.ts` declares them.
    const FIELDS: &'static [&'static str];
}

fn invalid_arg(message: String) -> Error {
    Error::new(Status::InvalidArg, message)
}

/// The trailing `args` object of a call, shape-checked and not yet converted.
///
/// Holds the raw object after the plain-object and key checks. The conversion
/// to `T` runs in [`StrictArgs::convert`], in the function body, so it comes
/// after napi has converted every [`NoArg`] slot.
pub struct StrictArgs<'a, T> {
    raw: Option<(sys::napi_env, Object<'a>)>,
    fields: PhantomData<fn() -> T>,
}

impl<T: CallArgsFields> StrictArgs<'_, T> {
    /// Converts the validated object to `T`; `None` when `args` was omitted
    /// or `null`.
    ///
    /// # Errors
    ///
    /// The conversion error of a field, for example a `signal` that is not an
    /// `AbortSignal`.
    #[expect(unsafe_code, reason = "napi's FromNapiValue is an unsafe trait method")]
    pub fn convert(self) -> Result<Option<T>> {
        self.raw
            .map(|(env, object)| {
                // SAFETY: `env` and the object come from the argument
                // extraction of this call, on the JS thread, which is the
                // thread of the function body that calls `convert`.
                unsafe { T::from_napi_value(env, object.raw()) }
            })
            .transpose()
    }
}

/// `true` for an object whose prototype chain is `null` or a single
/// prototype-less object, so a plain literal of any realm and
/// `Object.create(null)` qualify and a class instance does not.
fn is_plain(object: &Object<'_>) -> Result<bool> {
    if object.is_array()? {
        return Ok(false);
    }
    Ok(
        match object.get_prototype_unchecked::<Option<Object<'_>>>()? {
            None => true,
            Some(prototype) => prototype
                .get_prototype_unchecked::<Option<Object<'_>>>()?
                .is_none(),
        },
    )
}

/// Refuses an own enumerable string key that `T` does not declare.
///
/// `Object::keys` also lists inherited enumerable keys, which a plain object
/// can only get from its one prototype-less prototype; those are skipped.
fn check_keys<T: CallArgsFields>(object: &Object<'_>) -> Result<()> {
    for key in Object::keys(object)? {
        if object.has_own_property(&key)? && !T::FIELDS.contains(&key.as_str()) {
            return Err(invalid_arg(format!(
                "args has the unknown key '{key}'; allowed keys: {}",
                T::FIELDS.join(", ")
            )));
        }
    }
    Ok(())
}

impl<T: CallArgsFields> TypeName for StrictArgs<'_, T> {
    fn type_name() -> &'static str {
        "args"
    }

    fn value_type() -> ValueType {
        ValueType::Object
    }
}

impl<T: CallArgsFields> ValidateNapiValue for StrictArgs<'_, T> {}

impl<T: CallArgsFields> FromNapiValue for StrictArgs<'_, T> {
    // SAFETY: napi-rs calls this only from the generated argument-extraction
    // code, on the JS thread, with a live `env` and `napi_val`.
    #[expect(unsafe_code, reason = "napi's FromNapiValue is an unsafe trait method")]
    unsafe fn from_napi_value(env: sys::napi_env, napi_val: sys::napi_value) -> Result<Self> {
        // SAFETY: same guarantee as above.
        let value = unsafe { Unknown::from_napi_value(env, napi_val)? };
        match value.get_type()? {
            ValueType::Undefined | ValueType::Null => Ok(Self {
                raw: None,
                fields: PhantomData,
            }),
            ValueType::Object => {
                // SAFETY: same guarantee as above; the type is an object.
                let object = unsafe { Object::from_napi_value(env, napi_val)? };
                if !is_plain(&object)? {
                    return Err(invalid_arg("args must be a plain object".to_owned()));
                }
                check_keys::<T>(&object)?;
                Ok(Self {
                    raw: Some((env, object)),
                    fields: PhantomData,
                })
            }
            _ => Err(invalid_arg("args must be a plain object".to_owned())),
        }
    }
}

/// A value whose conversion waits for [`Deferred::resolve`].
///
/// The buffer is converted after `args`, so it is read in the state the call
/// has once the `args` conversion has finished. The type is checked when the
/// call is made, so a wrong type still fails first.
pub struct Deferred<'a, T> {
    env: sys::napi_env,
    value: sys::napi_value,
    call: PhantomData<&'a ()>,
    converts_to: PhantomData<fn() -> T>,
}

impl<T: FromNapiValue> Deferred<'_, T> {
    /// Converts the value now; call this right before the data is used.
    ///
    /// # Errors
    ///
    /// The conversion error of `T`.
    #[expect(unsafe_code, reason = "napi's FromNapiValue is an unsafe trait method")]
    pub fn resolve(self) -> Result<T> {
        // SAFETY: `env` and `value` come from the argument extraction of this
        // call and are used on the same JS thread, inside the same call.
        unsafe { T::from_napi_value(self.env, self.value) }
    }
}

impl<T: TypeName> TypeName for Deferred<'_, T> {
    fn type_name() -> &'static str {
        T::type_name()
    }

    fn value_type() -> ValueType {
        T::value_type()
    }
}

impl<T: ValidateNapiValue> ValidateNapiValue for Deferred<'_, T> {}

impl<T: ValidateNapiValue> FromNapiValue for Deferred<'_, T> {
    // SAFETY: napi-rs calls this only from the generated argument-extraction
    // code, on the JS thread, with a live `env` and `napi_val`.
    #[expect(unsafe_code, reason = "napi's FromNapiValue is an unsafe trait method")]
    unsafe fn from_napi_value(env: sys::napi_env, napi_val: sys::napi_value) -> Result<Self> {
        // SAFETY: same guarantee as above.
        unsafe { T::validate(env, napi_val)? };
        Ok(Self {
            env,
            value: napi_val,
            call: PhantomData,
            converts_to: PhantomData,
        })
    }
}

/// A positional slot after `args` that must stay `undefined`.
///
/// Catches the values a call written for a longer, older signature would pass.
#[derive(Clone, Copy, Debug)]
pub struct NoArg;

impl TypeName for NoArg {
    fn type_name() -> &'static str {
        "undefined"
    }

    fn value_type() -> ValueType {
        ValueType::Undefined
    }
}

impl ValidateNapiValue for NoArg {}

impl FromNapiValue for NoArg {
    // SAFETY: napi-rs calls this only from the generated argument-extraction
    // code, on the JS thread, with a live `env` and `napi_val`.
    #[expect(unsafe_code, reason = "napi's FromNapiValue is an unsafe trait method")]
    unsafe fn from_napi_value(env: sys::napi_env, napi_val: sys::napi_value) -> Result<Self> {
        // SAFETY: same guarantee as above.
        let value = unsafe { Unknown::from_napi_value(env, napi_val)? };
        if value.get_type()? == ValueType::Undefined {
            Ok(Self)
        } else {
            Err(invalid_arg(
                "unexpected argument after args: the arguments after config and options are \
                 passed in the args object"
                    .to_owned(),
            ))
        }
    }
}

macro_rules! call_args_fields {
    ($($ty:ty => [$($field:literal),+ $(,)?]),+ $(,)?) => {
        $(impl CallArgsFields for $ty {
            const FIELDS: &'static [&'static str] = &[$($field),+];
        })+
    };
}

call_args_fields! {
    crate::callback::CallbackCallArgs => ["pathModel", "format", "password", "signal"],
    crate::callback::CallbackSyncCallArgs => ["pathModel", "format", "password"],
    crate::memory::MemoryCallArgs => ["maxBytes", "pathModel", "format", "password", "signal"],
    crate::memory::MemorySyncCallArgs => ["maxBytes", "pathModel", "format", "password"],
    crate::memory::MemoryProgressCallArgs =>
        ["maxBytes", "pathModel", "format", "progress", "password", "signal"],
    crate::memory::MemoryProgressSyncCallArgs =>
        ["maxBytes", "pathModel", "format", "progress", "password"],
    crate::buffer::ProgressCallArgs => ["format", "progress", "password", "signal"],
    crate::ListProgressCallArgs => ["destination", "progress", "password", "signal"],
    crate::VerifyProgressCallArgs => ["progress", "password", "signal"],
}

#[cfg(test)]
mod tests {
    use super::*;

    fn interface_fields(name: &str) -> Vec<String> {
        let dts = include_str!("../index.d.ts");
        let header = format!("export interface {name} {{");
        dts.lines()
            .skip_while(|line| *line != header)
            .skip(1)
            .take_while(|line| *line != "}")
            .filter(|line| line.starts_with("  ") && !line.trim_start().starts_with('/'))
            .filter(|line| !line.starts_with("   "))
            .filter_map(|line| line.trim().split_once('?').map(|(key, _)| key.to_owned()))
            .collect()
    }

    fn assert_fields<T: CallArgsFields>(name: &str) {
        assert_eq!(
            interface_fields(name),
            T::FIELDS,
            "{name}: FIELDS out of sync with index.d.ts"
        );
    }

    #[test]
    fn fields_match_the_declared_interfaces() {
        assert_fields::<crate::callback::CallbackCallArgs>("CallbackCallArgs");
        assert_fields::<crate::callback::CallbackSyncCallArgs>("CallbackSyncCallArgs");
        assert_fields::<crate::memory::MemoryCallArgs>("MemoryCallArgs");
        assert_fields::<crate::memory::MemorySyncCallArgs>("MemorySyncCallArgs");
        assert_fields::<crate::memory::MemoryProgressCallArgs>("MemoryProgressCallArgs");
        assert_fields::<crate::memory::MemoryProgressSyncCallArgs>("MemoryProgressSyncCallArgs");
        assert_fields::<crate::buffer::ProgressCallArgs>("ProgressCallArgs");
        assert_fields::<crate::ListProgressCallArgs>("ListProgressCallArgs");
        assert_fields::<crate::VerifyProgressCallArgs>("VerifyProgressCallArgs");
    }
}
