//! Optimized file copy implementation with reusable buffers.
//!
//! OPT-C002: Provides a stack-allocated copy buffer for efficient file
//! extraction without heap allocations on every copy operation. This reduces
//! memory pressure and improves throughput by 5-10% compared to
//! `std::io::copy`.
//!
//! # Security Guarantees
//!
//! - Preserves quota overflow detection via checked arithmetic
//! - No unsafe code
//! - Buffer size is constant and stack-allocated
//! - When called with a declared `expected_size` (GHSA-5j8q-wxg5-hj4r),
//!   enforces it as a hard streaming ceiling rather than trusting it: the copy
//!   aborts the instant more bytes have been decompressed than the archive
//!   declared, and a short read (fewer bytes than declared) is rejected once
//!   the source reaches EOF. This closes the gap where a forged
//!   `uncompressed_size` header let compression-ratio and quota checks (which
//!   only see the declared size) pass while the real decompressed stream was
//!   unbounded.

use std::io::Read;
use std::io::Write;
use std::io::{self};

use crate::formats::bounded_read::read_prefix;
use crate::formats::tar_metadata_limit::budget_violation;

use crate::ArchiveError;
use crate::ProgressCallback;
use crate::Violation;
use crate::security::quota::AdmittedSize;

/// Bytes an entry copy moves between two cancellation polls.
pub(crate) const CANCEL_POLL_INTERVAL: u64 = 8 * 1024 * 1024;

/// Decides when a byte-counting loop polls
/// [`ProgressCallback::is_cancelled`] again.
///
/// Shared by every loop that moves one entry's bytes, so extraction and
/// creation poll at the same granularity.
#[derive(Debug, Clone, Copy)]
pub(crate) struct CancelClock {
    next: u64,
    interval: u64,
}

impl CancelClock {
    /// A clock that first fires once `interval` bytes have been moved.
    pub(crate) const fn new(interval: u64) -> Self {
        Self {
            next: interval,
            interval,
        }
    }

    /// A clock firing every [`CANCEL_POLL_INTERVAL`] bytes.
    pub(crate) const fn standard() -> Self {
        Self::new(CANCEL_POLL_INTERVAL)
    }

    /// Whether `moved` bytes reach the next poll point; if so, the point
    /// advances one interval past `moved`.
    pub(crate) const fn due(&mut self, moved: u64) -> bool {
        if moved < self.next {
            return false;
        }
        self.next = moved.saturating_add(self.interval);
        true
    }
}

/// Optimal buffer size for I/O operations (64KB).
///
/// This matches typical filesystem block sizes and provides good balance
/// between memory usage and I/O performance.
const COPY_BUFFER_SIZE: usize = 64 * 1024;

/// Stack-allocated reusable buffer used internally by [`copy_bounded`].
#[derive(Debug)]
pub(crate) struct CopyBuffer {
    // Stack allocation is intentional for performance (avoids heap overhead)
    buf: [u8; COPY_BUFFER_SIZE],
}

impl CopyBuffer {
    /// Creates a new copy buffer.
    ///
    /// The buffer is allocated on the stack and zero-initialized.
    #[inline]
    #[must_use]
    #[expect(
        clippy::large_stack_arrays,
        reason = "the copy buffer is deliberately a fixed-size array"
    )]
    pub(crate) fn new() -> Self {
        Self {
            buf: [0u8; COPY_BUFFER_SIZE],
        }
    }

    /// The buffer's bytes, for a copy loop that fills it itself.
    pub(crate) fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.buf
    }

    /// Returns the buffer size in bytes.
    #[inline]
    #[must_use]
    #[cfg(test)]
    pub(crate) fn size(&self) -> usize {
        self.buf.len()
    }
}

impl Default for CopyBuffer {
    fn default() -> Self {
        Self::new()
    }
}

/// Error for a stream that decompressed past the archive's own declared size.
///
/// Shared by the streaming ceiling in [`copy_bounded`] and the ZIP
/// reader's declared-size classification so the message stays identical.
#[must_use]
pub(crate) fn declared_size_exceeded(declared: u64) -> ArchiveError {
    ArchiveError::from(Violation::DeclaredSizeExceeded { declared })
}

/// Failure of [`copy_bounded`], kept typed so callers can tell a corrupt
/// stream from a forged size or a failing sink.
#[derive(Debug)]
pub enum CopyError {
    /// Reading from the source failed.
    Read(io::Error),
    /// Writing to the destination failed.
    Write(io::Error),
    /// The stream produced more than the declared number of bytes.
    Overrun { declared: u64 },
    /// The stream ended before the declared number of bytes.
    Short { declared: u64, actual: u64 },
    /// The byte counter overflowed `u64`.
    Overflow,
    /// The progress callback asked to stop in the middle of the copy.
    Cancelled,
}

impl From<CopyError> for ArchiveError {
    fn from(err: CopyError) -> Self {
        match err {
            CopyError::Read(e) => budget_violation(&e).unwrap_or(Self::Io(e)),
            CopyError::Write(e) => Self::Io(e),
            // SecurityViolation, not QuotaExceeded: `declared` is the archive's
            // own (possibly forged) size, so a "raise --max-file-size" hint
            // would be wrong advice (GHSA-5j8q-wxg5-hj4r).
            CopyError::Overrun { declared } => declared_size_exceeded(declared),
            CopyError::Short { declared, actual } => {
                Self::from(Violation::DeclaredSizeMismatch { declared, actual })
            }
            CopyError::Overflow => Self::QuotaExceeded {
                resource: crate::QuotaResource::IntegerOverflow,
            },
            CopyError::Cancelled => Self::Cancelled,
        }
    }
}

/// [`copy_bounded`] with its error mapped to [`ArchiveError`]; see there for
/// the size-ceiling rules (GHSA-5j8q-wxg5-hj4r).
#[cfg(test)]
#[inline]
pub(crate) fn copy_with_buffer<R: Read + ?Sized, W: Write + ?Sized>(
    reader: &mut R,
    writer: &mut W,
    buffer: &mut CopyBuffer,
    expected_size: Option<u64>,
) -> Result<u64, ArchiveError> {
    copy_bounded(reader, writer, buffer, expected_size).map_err(ArchiveError::from)
}

/// Copies data from reader to writer using the provided reusable buffer.
///
/// This is an optimized version of `std::io::copy` that:
/// - Uses a caller-provided buffer (avoiding heap allocation)
/// - Uses checked arithmetic to detect quota overflows
/// - Enforces `expected_size`, if given, as a hard ceiling on the stream rather
///   than trusting it as pre-validated metadata
/// - Returns the total number of bytes copied
///
/// # Security - Streaming Size Ceiling (GHSA-5j8q-wxg5-hj4r)
///
/// `expected_size` is the declared uncompressed size a caller already used
/// to pass compression-ratio and quota checks (both of which only see
/// archive-supplied metadata, never actual decompressed bytes). Trusting
/// that declared size for those checks but not for the copy itself let a
/// forged small `uncompressed_size` sail through validation while the
/// decompressing `reader` produced an unbounded number of real bytes on
/// disk. When `expected_size` is `Some`, this function closes that gap in
/// two ways:
///
/// - **Streaming ceiling**: `total` is checked against `expected_size` after
///   every buffer-sized read, so the copy aborts with [`CopyError::Overrun`]
///   the moment more bytes have been decompressed than declared, not after the
///   fact.
/// - **Post-copy exact match**: once the reader reaches EOF, `total` must equal
///   `expected_size` exactly. A legitimate encoder never lies about this; any
///   mismatch (necessarily `total < expected_size`, since a larger `total`
///   already aborted above) is rejected with [`CopyError::Short`].
///
/// Both directions convert (see [`ArchiveError`]'s `From<CopyError>`) to a
/// `SecurityViolation` rather than [`ArchiveError::QuotaExceeded`]:
/// `expected_size` here is the archive's own (possibly forged) declared size,
/// not the configured `max_file_size`/`max_total_size` limit, so a
/// `QuotaExceeded`-shaped error would surface a "raise the configured limit"
/// remedy hint that makes no sense for a metadata mismatch the caller cannot
/// fix by reconfiguring anything.
///
/// Callers that do not yet know a size (`expected_size: None`) get no
/// additional enforcement beyond the pre-existing overflow guard.
///
/// # Errors
///
/// Returns a [`CopyError`] if:
/// - Reading from the source fails ([`CopyError::Read`])
/// - Writing to the destination fails ([`CopyError::Write`])
/// - Total bytes written would overflow u64 ([`CopyError::Overflow`], quota
///   protection)
/// - `expected_size` is `Some` and the actual byte count exceeds or falls short
///   of it
#[inline]
pub(crate) fn copy_bounded<R: Read + ?Sized, W: Write + ?Sized>(
    reader: &mut R,
    writer: &mut W,
    buffer: &mut CopyBuffer,
    expected_size: Option<u64>,
) -> Result<u64, CopyError> {
    copy_polled(reader, writer, buffer, expected_size, None)
}

/// [`copy_bounded`] that also polls `progress` every
/// [`CANCEL_POLL_INTERVAL`] bytes, capped by `ceiling`.
///
/// The ceiling is an [`AdmittedSize`], so an extraction copy can only be
/// capped by a size a spent permit reserved: it cannot run uncapped or with a
/// number that did not come from the quota tracker.
///
/// # Errors
///
/// As [`copy_bounded`], plus [`CopyError::Cancelled`] when
/// [`ProgressCallback::is_cancelled`] answers yes between two chunks; the
/// caller's guard removes the partial output.
#[inline]
pub(crate) fn copy_cancellable<R: Read + ?Sized, W: Write + ?Sized>(
    reader: &mut R,
    writer: &mut W,
    buffer: &mut CopyBuffer,
    ceiling: AdmittedSize,
    progress: &mut dyn ProgressCallback,
) -> Result<u64, CopyError> {
    copy_polled(
        reader,
        writer,
        buffer,
        Some(ceiling.get()),
        Some((progress, CancelClock::standard())),
    )
}

fn copy_polled<R: Read + ?Sized, W: Write + ?Sized>(
    reader: &mut R,
    writer: &mut W,
    buffer: &mut CopyBuffer,
    expected_size: Option<u64>,
    mut poll: Option<(&mut dyn ProgressCallback, CancelClock)>,
) -> Result<u64, CopyError> {
    let mut total: u64 = 0;

    loop {
        if let Some((progress, clock)) = poll.as_mut()
            && clock.due(total)
            && progress.is_cancelled()
        {
            return Err(CopyError::Cancelled);
        }

        let chunk = match read_prefix(reader, &mut buffer.buf) {
            Ok([]) => break,
            Ok(chunk) => &*chunk,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(CopyError::Read(e)),
        };

        // SECURITY: Detect overflow to prevent quota bypass
        total = total
            .checked_add(chunk.len() as u64)
            .ok_or(CopyError::Overflow)?;

        // SECURITY: Enforce the declared size as a hard streaming ceiling
        // (GHSA-5j8q-wxg5-hj4r) instead of only checking it once at the end.
        // Checked before the write, so the chunk that would push `total` over
        // the ceiling is never written at all.
        if let Some(expected) = expected_size
            && total > expected
        {
            return Err(CopyError::Overrun { declared: expected });
        }

        writer.write_all(chunk).map_err(CopyError::Write)?;
    }

    // SECURITY: A short stream (fewer bytes than declared) is just as much a
    // forged-metadata signal as an overlong one; the streaming ceiling above
    // only catches the "too many bytes" direction.
    if let Some(expected) = expected_size
        && total != expected
    {
        return Err(CopyError::Short {
            declared: expected,
            actual: total,
        });
    }

    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use std::assert_matches;
    use std::io::Cursor;

    use crate::test_utils::OverReporting;

    #[test]
    fn test_copy_buffer_new() {
        let buffer = CopyBuffer::new();
        assert_eq!(buffer.size(), 64 * 1024);
    }

    struct Cancelling;

    impl ProgressCallback for Cancelling {
        fn on_entry_start(&mut self, _: &std::path::Path, _: crate::EntryPosition) {}

        fn on_bytes_written(&mut self, _: u64) {}

        fn on_entry_complete(&mut self, _: &std::path::Path) {}

        fn on_complete(&mut self) {}

        fn is_cancelled(&mut self) -> bool {
            true
        }
    }

    #[test]
    fn cancel_clock_fires_once_per_interval() {
        let mut clock = CancelClock::new(10);
        assert!(!clock.due(9));
        assert!(clock.due(10));
        assert!(!clock.due(19));
        assert!(clock.due(25));
        assert!(!clock.due(34));
        assert!(clock.due(35));
    }

    #[test]
    fn copy_polled_stops_between_chunks_once_an_interval_has_passed() {
        let len = usize::try_from(CANCEL_POLL_INTERVAL).unwrap() + 4096;
        let mut input = Cursor::new(vec![0u8; len]);
        let mut output = Vec::new();
        let mut buffer = CopyBuffer::new();

        let result = copy_polled(
            &mut input,
            &mut output,
            &mut buffer,
            None,
            Some((&mut Cancelling, CancelClock::standard())),
        );

        assert_matches!(result, Err(CopyError::Cancelled));
        assert_eq!(output.len() as u64, CANCEL_POLL_INTERVAL);
    }

    #[test]
    fn copy_polled_does_not_poll_a_short_copy() {
        let mut input = Cursor::new(vec![7u8; 1000]);
        let mut output = Vec::new();
        let mut buffer = CopyBuffer::new();

        let copied = copy_polled(
            &mut input,
            &mut output,
            &mut buffer,
            Some(1000),
            Some((&mut Cancelling, CancelClock::standard())),
        )
        .unwrap();

        assert_eq!(copied, 1000);
    }

    #[test]
    fn a_reader_reporting_more_than_the_buffer_is_refused() {
        let mut output = Vec::new();
        let mut buffer = CopyBuffer::new();

        let result = copy_bounded(&mut OverReporting, &mut output, &mut buffer, None);

        assert_matches!(
            result,
            Err(CopyError::Read(e)) if e.kind() == io::ErrorKind::InvalidData
        );
        assert!(output.is_empty());
    }

    #[test]
    fn an_over_reporting_reader_fails_as_a_read_error_whatever_the_declared_size() {
        let mut buffer = CopyBuffer::new();
        let below = u64::try_from(buffer.size()).unwrap() - 1;
        let above = u64::try_from(buffer.size()).unwrap() + 1;
        for expected in [Some(below), Some(above), None] {
            let mut output = Vec::new();

            let result = copy_bounded(&mut OverReporting, &mut output, &mut buffer, expected);

            assert_matches!(
                result,
                Err(CopyError::Read(e)) if e.kind() == io::ErrorKind::InvalidData
            );
            assert!(output.is_empty());
        }
    }

    #[test]
    fn a_cancelled_copy_maps_to_the_cancelled_archive_error() {
        assert_matches!(
            ArchiveError::from(CopyError::Cancelled),
            ArchiveError::Cancelled
        );
    }

    #[test]
    fn test_copy_buffer_default() {
        let buffer = CopyBuffer::default();
        assert_eq!(buffer.size(), 64 * 1024);
    }

    #[test]
    fn test_copy_empty_source() {
        let mut buffer = CopyBuffer::new();
        let mut input = Cursor::new(Vec::<u8>::new());
        let mut output = Vec::new();

        let result = copy_with_buffer(&mut input, &mut output, &mut buffer, None);
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), 0);
        assert_eq!(output.len(), 0);
    }

    #[test]
    fn test_copy_small_data() {
        let mut buffer = CopyBuffer::new();
        let input_data = b"Hello, World!";
        let mut input = Cursor::new(input_data);
        let mut output = Vec::new();

        let result = copy_with_buffer(&mut input, &mut output, &mut buffer, None);
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), input_data.len() as u64);
        assert_eq!(output, input_data);
    }

    #[test]
    fn test_copy_large_data() {
        let mut buffer = CopyBuffer::new();
        // Create 1MB of data
        let input_data = vec![0x42u8; 1024 * 1024];
        let mut input = Cursor::new(&input_data);
        let mut output = Vec::new();

        let result = copy_with_buffer(&mut input, &mut output, &mut buffer, None);
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), input_data.len() as u64);
        assert_eq!(output, input_data);
    }

    #[test]
    fn test_copy_exact_buffer_size() {
        let mut buffer = CopyBuffer::new();
        let input_data = vec![0xAAu8; COPY_BUFFER_SIZE];
        let mut input = Cursor::new(&input_data);
        let mut output = Vec::new();

        let result = copy_with_buffer(&mut input, &mut output, &mut buffer, None);
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), COPY_BUFFER_SIZE as u64);
        assert_eq!(output, input_data);
    }

    #[test]
    fn test_copy_multiple_chunks() {
        let mut buffer = CopyBuffer::new();
        // Create data larger than buffer size
        let input_data = vec![0x55u8; COPY_BUFFER_SIZE * 3 + 1000];
        let mut input = Cursor::new(&input_data);
        let mut output = Vec::new();

        let result = copy_with_buffer(&mut input, &mut output, &mut buffer, None);
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), input_data.len() as u64);
        assert_eq!(output, input_data);
    }

    #[test]
    fn test_copy_reusable_buffer() {
        let mut buffer = CopyBuffer::new();

        // First copy
        let data1 = b"First copy";
        let mut input1 = Cursor::new(data1);
        let mut output1 = Vec::new();
        let result1 = copy_with_buffer(&mut input1, &mut output1, &mut buffer, None);
        assert!(result1.is_ok());
        assert_eq!(output1, data1);

        // Second copy with same buffer
        let data2 = b"Second copy with different data";
        let mut input2 = Cursor::new(data2);
        let mut output2 = Vec::new();
        let result2 = copy_with_buffer(&mut input2, &mut output2, &mut buffer, None);
        assert!(result2.is_ok());
        assert_eq!(output2, data2);
    }

    #[test]
    fn test_copy_byte_for_byte_correctness() {
        let mut buffer = CopyBuffer::new();
        // Test with diverse byte patterns
        let mut input_data = Vec::new();
        for i in 0..=255u8 {
            input_data.extend_from_slice(&[i; 256]);
        }

        let mut input = Cursor::new(&input_data);
        let mut output = Vec::new();

        let result = copy_with_buffer(&mut input, &mut output, &mut buffer, None);
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), input_data.len() as u64);
        assert_eq!(output, input_data);
    }

    // Edge case: Test interrupted reads handling
    #[test]
    fn test_copy_with_interrupted_reads() {
        use std::io::Error;
        use std::io::ErrorKind;

        // Mock reader that simulates interrupted reads
        struct InterruptedReader {
            data: Vec<u8>,
            position: usize,
            interrupt_count: usize,
        }

        impl Read for InterruptedReader {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if self.interrupt_count.is_multiple_of(3) && self.position < self.data.len() {
                    self.interrupt_count += 1;
                    return Err(Error::new(ErrorKind::Interrupted, "interrupted"));
                }

                self.interrupt_count += 1;

                if self.position >= self.data.len() {
                    return Ok(0); // EOF
                }

                let remaining = self.data.len() - self.position;
                let to_read = remaining.min(buf.len());
                buf[..to_read].copy_from_slice(&self.data[self.position..self.position + to_read]);
                self.position += to_read;
                Ok(to_read)
            }
        }

        let test_data = vec![0x42u8; 1000];
        let mut reader = InterruptedReader {
            data: test_data.clone(),
            position: 0,
            interrupt_count: 0,
        };

        let mut buffer = CopyBuffer::new();
        let mut output = Vec::new();

        let result = copy_with_buffer(&mut reader, &mut output, &mut buffer, None);
        assert!(result.is_ok(), "copy should handle interrupted reads");
        assert_eq!(
            output, test_data,
            "data should be copied correctly despite interruptions"
        );
    }

    // Edge case: Test write failure propagation
    #[test]
    fn test_copy_with_write_failure() {
        use std::io::Error;
        use std::io::ErrorKind;

        // Mock writer that fails after a certain number of bytes
        struct FailingWriter {
            written: usize,
            fail_after: usize,
        }

        impl Write for FailingWriter {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                if self.written >= self.fail_after {
                    return Err(Error::other("write failed"));
                }
                let to_write = (self.fail_after - self.written).min(buf.len());
                self.written += to_write;
                Ok(to_write)
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let test_data = vec![0x42u8; 1000];
        let mut input = Cursor::new(test_data);
        let mut writer = FailingWriter {
            written: 0,
            fail_after: 500,
        };

        let mut buffer = CopyBuffer::new();
        let result = copy_with_buffer(&mut input, &mut writer, &mut buffer, None);

        assert!(result.is_err(), "copy should propagate write errors");
        match result {
            Err(ArchiveError::Io(e)) => {
                assert_eq!(e.kind(), ErrorKind::Other);
            }
            _ => panic!("expected IO error"),
        }
    }

    // Regression test for GHSA-5j8q-wxg5-hj4r: a forged small
    // `expected_size` must not let the real decompressed stream grow
    // unbounded. Reproduces the PoC shape (declared size far smaller than
    // actual content) directly against `copy_with_buffer`, independent of
    // any specific archive format's decompressor.
    #[test]
    fn test_copy_forged_expected_size_aborts_streaming() {
        let mut buffer = CopyBuffer::new();
        // Declares 50 bytes but the source actually produces ~1MB, mirroring
        // a ZIP entry with a forged uncompressed_size header.
        let real_data = vec![0x42u8; 1024 * 1024];
        let mut input = Cursor::new(&real_data);
        let mut output = Vec::new();

        let result = copy_with_buffer(&mut input, &mut output, &mut buffer, Some(50));

        assert!(
            result.is_err(),
            "streaming past the declared size must abort, got: {result:?}"
        );
        match result {
            Err(ArchiveError::SecurityViolation { kind }) => {
                let reason = kind.to_string();
                assert!(
                    reason.contains("50 bytes"),
                    "error must name the declared ceiling (50), got: {reason:?}"
                );
            }
            other => {
                panic!("expected SecurityViolation naming the 50-byte ceiling, got: {other:?}")
            }
        }
        // The excess must never fully land in the destination.
        assert!(
            output.len() < real_data.len(),
            "aborted copy must not have written the full oversized payload"
        );
    }

    /// A stream that ends short of its declared size (undersized) is just as
    /// much a forged-metadata signal as an oversized one and must be
    /// rejected once EOF is reached, even though it never trips the
    /// streaming ceiling.
    #[test]
    fn test_copy_undersized_stream_rejected_after_eof() {
        let mut buffer = CopyBuffer::new();
        let data = b"short";
        let mut input = Cursor::new(data);
        let mut output = Vec::new();

        let result = copy_with_buffer(&mut input, &mut output, &mut buffer, Some(1000));

        assert!(
            result.is_err(),
            "actual size short of declared size must be rejected, got: {result:?}"
        );
        assert_matches!(result, Err(ArchiveError::SecurityViolation { .. }));
    }

    /// A stream matching its declared size exactly must succeed, exercising
    /// the boundary between the streaming ceiling and the post-copy check.
    #[test]
    fn test_copy_exact_expected_size_succeeds() {
        let mut buffer = CopyBuffer::new();
        let data = vec![0x99u8; 4096];
        let mut input = Cursor::new(&data);
        let mut output = Vec::new();

        let result = copy_with_buffer(&mut input, &mut output, &mut buffer, Some(4096));

        assert_eq!(result.unwrap(), 4096);
        assert_eq!(output, data);
    }

    /// One byte over the declared size must abort even though the excess is
    /// well within a single buffer read, pinning the "checked every
    /// iteration, not just at the end" requirement at the smallest possible
    /// margin.
    #[test]
    fn test_copy_one_byte_over_expected_size_aborts() {
        let mut buffer = CopyBuffer::new();
        let data = vec![0x77u8; 101];
        let mut input = Cursor::new(&data);
        let mut output = Vec::new();

        let result = copy_with_buffer(&mut input, &mut output, &mut buffer, Some(100));

        match result {
            Err(ArchiveError::SecurityViolation { kind }) => {
                let reason = kind.to_string();
                assert!(
                    reason.contains("100 bytes"),
                    "error must name the declared ceiling (100), got: {reason:?}"
                );
            }
            other => {
                panic!("expected SecurityViolation naming the 100-byte ceiling, got: {other:?}")
            }
        }
    }

    proptest! {
        #[test]
        fn prop_copy_preserves_data(
            data in prop::collection::vec(any::<u8>(), 0..100_000)
        ) {
            let mut buffer = CopyBuffer::new();
            let mut input = Cursor::new(&data);
            let mut output = Vec::new();
            let result = copy_with_buffer(&mut input, &mut output, &mut buffer, None);
            prop_assert!(result.is_ok(), "copy should succeed");
            prop_assert_eq!(result.unwrap(), data.len() as u64, "should report correct size");
            prop_assert_eq!(output, data, "output must match input exactly");
        }

        #[test]
        fn prop_copy_handles_various_sizes(
            size in 0usize..500_000
        ) {
            let mut buffer = CopyBuffer::new();
            let data = vec![0x42u8; size];
            let mut input = Cursor::new(&data);
            let mut output = Vec::new();
            let result = copy_with_buffer(&mut input, &mut output, &mut buffer, None);
            prop_assert!(result.is_ok(), "copy should succeed for size {}", size);
            prop_assert_eq!(output.len(), size, "output size must match input");
            prop_assert!(output.iter().all(|&b| b == 0x42), "all bytes must be preserved");
        }

        #[test]
        fn prop_copy_buffer_reusable(
            data1 in prop::collection::vec(any::<u8>(), 0..10_000),
            data2 in prop::collection::vec(any::<u8>(), 0..10_000)
        ) {
            let mut buffer = CopyBuffer::new();
            let mut input1 = Cursor::new(&data1);
            let mut output1 = Vec::new();
            let result1 = copy_with_buffer(&mut input1, &mut output1, &mut buffer, None);
            prop_assert!(result1.is_ok());
            prop_assert_eq!(output1, data1);
            let mut input2 = Cursor::new(&data2);
            let mut output2 = Vec::new();
            let result2 = copy_with_buffer(&mut input2, &mut output2, &mut buffer, None);
            prop_assert!(result2.is_ok());
            prop_assert_eq!(output2, data2);
        }
    }

    /// Pins how `copy_with_buffer` reports each failure, so the typed
    /// `copy_bounded` refactor cannot change what extraction surfaces.
    #[test]
    fn test_copy_with_buffer_error_mapping_is_unchanged() {
        let mut buffer = CopyBuffer::new();

        let overrun = copy_with_buffer(
            &mut Cursor::new(vec![0u8; 5]),
            &mut io::sink(),
            &mut buffer,
            Some(3),
        )
        .unwrap_err();
        assert_matches!(
            overrun,
            ArchiveError::SecurityViolation { ref kind }
                if kind.to_string() == declared_size_exceeded_reason(3)
        );

        let short = copy_with_buffer(
            &mut Cursor::new(vec![0u8; 2]),
            &mut io::sink(),
            &mut buffer,
            Some(3),
        )
        .unwrap_err();
        assert_matches!(
            short,
            ArchiveError::SecurityViolation { ref kind }
                if kind.to_string().contains("does not match the declared uncompressed size (3 bytes)")
        );

        assert_matches!(
            ArchiveError::from(CopyError::Overflow),
            ArchiveError::QuotaExceeded {
                resource: crate::QuotaResource::IntegerOverflow
            }
        );
        assert_matches!(
            ArchiveError::from(CopyError::Write(io::Error::other("disk full"))),
            ArchiveError::Io(_)
        );
        assert_matches!(
            ArchiveError::from(CopyError::Read(io::Error::other("read failed"))),
            ArchiveError::Io(_)
        );
    }

    fn declared_size_exceeded_reason(declared: u64) -> String {
        match declared_size_exceeded(declared) {
            ArchiveError::SecurityViolation { kind } => kind.to_string(),
            other => panic!("unexpected error {other:?}"),
        }
    }
}
