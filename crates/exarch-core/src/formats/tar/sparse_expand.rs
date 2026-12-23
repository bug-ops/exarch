//! The read side of an accepted GNU sparse entry.
//!
//! Reading a sparse `tar::Entry` yields its holes as zeros that no archive
//! byte backs, and costs time quadratic in the number of map slots (#1482).
//! A [`SparsePayload`] instead walks the entry's [`SparseMap`] itself and
//! takes the archived bytes from the input under `tar`, so no byte of the
//! entry is read through `tar`. It yields the holes as zeros for a target that
//! materializes them, and [`SparseExpand`] leaves them unwritten: each data
//! segment is written at its offset, so a file system that keeps holes stores
//! only the archived bytes.
//!
//! The expanded bytes, the length and the quota charge are the same either
//! way. Cancellation is polled at the same interval as any other entry copy,
//! counted in expanded bytes, holes included.

use std::fs::File;
use std::io;
use std::io::Read;
use std::io::Seek;
use std::io::SeekFrom;
use std::io::Write;

use crate::ArchiveError;
use crate::Malformation;
use crate::ProgressCallback;
use crate::Result;
use crate::copy::CANCEL_POLL_INTERVAL;
use crate::copy::CancelClock;
use crate::copy::CopyError;
use crate::formats::bounded_read::invalid_data;
use crate::formats::bounded_read::read_up_to;
use crate::formats::source_fault::ReadFaults;
use crate::formats::tar_extension_headers::SparseMap;
use crate::formats::tar_metadata_limit::DirectInput;

/// Whether a host extraction writes a sparse entry's segments at their offsets
/// instead of streaming its zeros.
///
/// Measured for #1381 on a 40 MiB file with 2 MiB of archived data in 32
/// segments: on Linux ext4 the write takes 0.21-0.23 of the streaming time and
/// allocates 2 MiB instead of 40 MiB. On macOS APFS a seek-write past the end
/// of the file zero-fills every gap but the first, so the allocation stays at
/// 40 MiB and the time gain is marginal; there the entry streams as before.
pub(crate) const WRITES_SPARSE: bool = cfg!(target_os = "linux");

/// What a [`SparsePayload`] yields next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Run {
    /// This many zeros that no archive byte backs.
    Hole(u64),
    /// This many archived bytes, the rest of one segment.
    Data(u64),
    /// The expanded size is reached.
    End,
}

/// The expanded content of one accepted sparse entry, as a reader.
///
/// Reads each archived byte once from the input under `tar` and produces every
/// hole as zeros, in time linear in the bytes read.
pub(crate) struct SparsePayload<R> {
    input: DirectInput<R>,
    map: SparseMap,
    /// Index of the first segment not yet read to its end.
    segment: usize,
    /// Offset in the expanded file of the next byte.
    at: u64,
}

impl<R: Read> SparsePayload<R> {
    /// Lays out the data that `input` is positioned at by `map`, the map the
    /// header check built for it.
    pub(crate) const fn new(input: DirectInput<R>, map: SparseMap) -> Self {
        Self {
            input,
            map,
            segment: 0,
            at: 0,
        }
    }

    fn run(&self) -> Run {
        match self.map.segments().get(self.segment) {
            Some(segment) if self.at < segment.offset() => {
                Run::Hole(segment.offset().saturating_sub(self.at))
            }
            Some(segment) => Run::Data(
                segment
                    .offset()
                    .saturating_add(segment.len().get())
                    .saturating_sub(self.at),
            ),
            None => match self.map.real_size().saturating_sub(self.at) {
                0 => Run::End,
                rest => Run::Hole(rest),
            },
        }
    }

    /// Passes up to `max` bytes of the hole at the current position without
    /// producing them. Does nothing outside a hole.
    fn skip_hole(&mut self, max: u64) {
        if let Run::Hole(len) = self.run() {
            self.at = self.at.saturating_add(len.min(max));
        }
    }
}

impl<R: Read> Read for SparsePayload<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let capped = |len: u64| usize::try_from(len).map_or(buf.len(), |len| len.min(buf.len()));
        match self.run() {
            Run::End => Ok(0),
            Run::Hole(len) => {
                let n = capped(len);
                buf.get_mut(..n).ok_or_else(invalid_data)?.fill(0);
                self.at = self.at.saturating_add(n as u64);
                Ok(n)
            }
            Run::Data(left) => {
                let n = capped(left);
                let n = self
                    .input
                    .read(buf.get_mut(..n).ok_or_else(invalid_data)?)?;
                self.at = self.at.saturating_add(n as u64);
                if n as u64 == left {
                    self.segment = self.segment.saturating_add(1);
                }
                Ok(n)
            }
        }
    }
}

/// An accepted sparse entry that has not been read yet.
///
/// A target takes it either as a plain reader ([`into_dense`](Self::into_dense))
/// or writes it around its holes ([`expand_into`](Self::expand_into)).
pub(crate) struct SparseExpand<'e, R: Read> {
    payload: &'e mut SparsePayload<R>,
}

impl<'e, R: Read> SparseExpand<'e, R> {
    /// Wraps `payload`, of which no byte has been read.
    pub(crate) const fn new(payload: &'e mut SparsePayload<R>) -> Self {
        Self { payload }
    }

    /// Size of the expanded file.
    pub(crate) const fn real_size(&self) -> u64 {
        self.payload.map.real_size()
    }

    /// The entry as a plain reader that yields every hole as zeros, for a
    /// target that has to materialize them.
    pub(crate) const fn into_dense(self) -> &'e mut SparsePayload<R> {
        self.payload
    }
}

impl<R: Read> SparseExpand<'_, R> {
    /// Writes the expanded entry into the empty `file` and returns its size.
    ///
    /// Each segment is written at its offset, so a hole between two segments,
    /// before the first or after the last is never written: a seek skips it,
    /// and `set_len` extends the file over a trailing one. `scratch` carries
    /// the bytes of the segments, and `progress` is polled every time the
    /// expanded bytes reach the next poll interval.
    ///
    /// # Errors
    ///
    /// A read fault classified by `faults`, a truncated entry, a write, seek
    /// or `set_len` failure, or a cancellation by `progress`.
    pub(crate) fn expand_into(
        self,
        file: &mut File,
        scratch: &mut [u8],
        progress: &mut dyn ProgressCallback,
        faults: ReadFaults<'_>,
    ) -> Result<u64> {
        let real = self.real_size();
        let mut walk = Walk {
            payload: self.payload,
            scratch,
            progress,
            clock: CancelClock::standard(),
            faults,
        };
        loop {
            match walk.payload.run() {
                Run::End => return Ok(real),
                Run::Hole(_) => walk.hole(file)?,
                Run::Data(len) => walk.segment(file, len)?,
            }
        }
    }
}

fn scratch_unusable() -> ArchiveError {
    ArchiveError::InvalidArchive(Malformation::TarEntriesUnreadable {
        detail: "no buffer to read a sparse entry into".into(),
    })
}

/// The state of one [`SparseExpand::expand_into`] pass.
struct Walk<'a, R: Read> {
    payload: &'a mut SparsePayload<R>,
    scratch: &'a mut [u8],
    progress: &'a mut dyn ProgressCallback,
    clock: CancelClock,
    faults: ReadFaults<'a>,
}

impl<R: Read> Walk<'_, R> {
    /// Passes the hole at the current position and moves `file` past it.
    fn hole(&mut self, file: &mut File) -> Result<()> {
        while matches!(self.payload.run(), Run::Hole(_)) {
            self.poll()?;
            self.payload.skip_hole(CANCEL_POLL_INTERVAL);
        }
        let at = self.payload.at;
        let moved = match self.payload.run() {
            Run::End => file.set_len(at),
            Run::Hole(_) | Run::Data(_) => file.seek(SeekFrom::Start(at)).map(drop),
        };
        moved.map_err(|e| self.faults.classify(CopyError::Write(e)))
    }

    /// Writes the `left` archived bytes of a segment at the position of `file`.
    fn segment(&mut self, file: &mut File, mut left: u64) -> Result<()> {
        while left > 0 {
            let n = self.fill(left)?;
            let chunk = self.scratch.get(..n).ok_or_else(scratch_unusable)?;
            file.write_all(chunk)
                .map_err(|e| self.faults.classify(CopyError::Write(e)))?;
            left = left.saturating_sub(n as u64);
        }
        Ok(())
    }

    /// Reads the next `min(left, scratch)` bytes of the entry into the scratch
    /// buffer, and returns how many.
    fn fill(&mut self, left: u64) -> Result<usize> {
        self.poll()?;
        let n =
            usize::try_from(left).map_or(self.scratch.len(), |left| left.min(self.scratch.len()));
        let buf = self
            .scratch
            .get_mut(..n)
            .filter(|buf| !buf.is_empty())
            .ok_or_else(scratch_unusable)?;
        let at = self.payload.at;
        let filled =
            read_up_to(self.payload, buf).map_err(|e| self.faults.classify(CopyError::Read(e)))?;
        if filled < n {
            return Err(self.faults.classify(CopyError::Short {
                declared: self.payload.map.real_size(),
                actual: at.saturating_add(filled as u64),
            }));
        }
        Ok(n)
    }

    fn poll(&mut self) -> Result<()> {
        if self.clock.due(self.payload.at) && self.progress.is_cancelled() {
            return Err(self.faults.classify(CopyError::Cancelled));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::assert_matches;
    use std::io::Cursor;
    use std::num::NonZeroU64;
    use std::path::Path;

    use tempfile::TempDir;

    use super::*;
    use crate::EntryPosition;
    use crate::TarSparsePolicy;
    use crate::copy::CANCEL_POLL_INTERVAL;
    use crate::formats::source_fault::ReadFamily;
    use crate::formats::source_fault::TapSource;
    use crate::formats::tar_metadata_limit::budgeted_tar_entries;
    use crate::formats::tar_metadata_limit::shared_budgeted_reader;
    use crate::testkit::sparse::sparse_archive;

    const SCRATCH: usize = 1024;

    type Region = (u64, Vec<u8>);

    /// Cancels from the `cancel_at`-th poll on, counting every poll.
    struct Polls {
        polls: usize,
        cancel_at: Option<usize>,
    }

    impl crate::ProgressCallback for Polls {
        fn on_entry_start(&mut self, _path: &Path, _position: EntryPosition) {}

        fn on_bytes_written(&mut self, _bytes: u64) {}

        fn on_entry_complete(&mut self, _path: &Path) {}

        fn on_complete(&mut self) {}

        fn is_cancelled(&mut self) -> bool {
            self.polls += 1;
            self.cancel_at.is_some_and(|at| self.polls >= at)
        }
    }

    fn filled(fill: u8, len: usize) -> Vec<u8> {
        vec![fill; len]
    }

    /// The bytes of the file the regions are placed in.
    fn expanded(regions: &[Region], realsize: u64) -> Vec<u8> {
        let mut file = vec![0u8; usize::try_from(realsize).unwrap()];
        for (offset, bytes) in regions {
            let at = usize::try_from(*offset).unwrap();
            file[at..at + bytes.len()].copy_from_slice(bytes);
        }
        file
    }

    fn archive_of(regions: &[Region], realsize: u64) -> Vec<u8> {
        sparse_archive("sparse.bin", regions, realsize)
    }

    /// Opens the first entry of `archive` and hands its unread payload to
    /// `with`, then lets `tar` read on and returns the names it finds there.
    fn with_payload<T>(
        archive: Vec<u8>,
        with: impl FnOnce(&mut SparsePayload<Cursor<Vec<u8>>>) -> T,
    ) -> (T, crate::Result<Vec<String>>) {
        let limit = NonZeroU64::new(1 << 20).unwrap();
        let (reader, budget, input) =
            shared_budgeted_reader(Cursor::new(archive), limit, TapSource::Opaque);
        let mut tar = tar::Archive::new(reader);
        let mut entries = budgeted_tar_entries(&mut tar, budget).unwrap();
        let out = {
            let mut entry = entries
                .next_entry()
                .unwrap()
                .unwrap()
                .check(limit.get(), TarSparsePolicy::Expand)
                .unwrap();
            let map = entry.take_sparse().unwrap();
            with(&mut SparsePayload::new(input, map))
        };
        let mut names = Vec::new();
        let rest = loop {
            let checked = entries
                .next_entry()
                .map(|guard| guard?.check(limit.get(), TarSparsePolicy::Expand));
            match checked {
                None => break Ok(names),
                Some(Err(e)) => break Err(e),
                Some(Ok(entry)) => {
                    let name = entry.path_bytes().into_owned();
                    names.push(String::from_utf8_lossy_owned(name));
                }
            }
        };
        (out, rest)
    }

    /// Expands the first entry of `archive` with a `SCRATCH`-byte buffer and
    /// returns the file it wrote, or the error of the pass.
    fn expand(archive: Vec<u8>, progress: &mut Polls) -> crate::Result<(Vec<u8>, u64)> {
        let (out, _) = with_payload(archive, |payload| {
            let dir = TempDir::new().unwrap();
            let path = dir.path().join("out");
            let mut file = File::create(&path).unwrap();
            let written = SparseExpand::new(payload).expand_into(
                &mut file,
                &mut [0u8; SCRATCH],
                progress,
                ReadFaults::new(ReadFamily::Tar, None),
            )?;
            drop(file);
            Ok((std::fs::read(path).unwrap(), written))
        });
        out
    }

    fn polls() -> Polls {
        Polls {
            polls: 0,
            cancel_at: None,
        }
    }

    #[test]
    fn the_expanded_file_equals_the_dense_bytes_across_buffer_boundaries() {
        let cases: [(&str, Vec<Region>, u64); 6] = [
            (
                "a segment spanning several buffers, then a hole",
                vec![(0, filled(b'A', 3 * SCRATCH + 512))],
                (6 * SCRATCH) as u64,
            ),
            (
                "a leading hole of several buffers and a one byte final segment",
                vec![((5 * SCRATCH + 7) as u64, vec![b'Z'])],
                (5 * SCRATCH + 8) as u64,
            ),
            (
                "an interior hole that is not a buffer multiple",
                vec![
                    (0, filled(b'A', 512)),
                    ((512 + 2 * SCRATCH + 1) as u64, filled(b'B', 7)),
                ],
                (512 + 2 * SCRATCH + 1 + 7) as u64,
            ),
            (
                "a segment ending on a buffer boundary, then a long hole",
                vec![(0, filled(b'C', SCRATCH))],
                (5 * SCRATCH) as u64,
            ),
            (
                "adjacent segments with no hole between them",
                vec![(0, filled(b'D', 512)), (512, filled(b'E', 100))],
                612,
            ),
            ("no segment at all", vec![], (3 * SCRATCH) as u64),
        ];

        for (label, regions, realsize) in cases {
            let (bytes, written) = expand(archive_of(&regions, realsize), &mut polls()).unwrap();
            assert_eq!(bytes, expanded(&regions, realsize), "{label}");
            assert_eq!(written, realsize, "{label}");
        }
    }

    #[test]
    fn cancellation_is_polled_once_per_interval_of_expanded_bytes() {
        let regions = vec![(0, filled(b'H', 512))];
        let realsize = 3 * CANCEL_POLL_INTERVAL;
        let mut progress = polls();

        expand(archive_of(&regions, realsize), &mut progress).unwrap();

        // Due at the first and the second interval boundary, holes included.
        assert_eq!(progress.polls, 2);
    }

    #[test]
    fn a_cancellation_inside_a_hole_stops_the_pass() {
        let regions = vec![(0, filled(b'H', 512))];
        let mut progress = Polls {
            polls: 0,
            cancel_at: Some(2),
        };

        let error = expand(
            archive_of(&regions, 8 * CANCEL_POLL_INTERVAL),
            &mut progress,
        )
        .unwrap_err();

        assert!(error.is_cancelled(), "{error:?}");
        assert_eq!(progress.polls, 2);
    }

    #[test]
    fn an_archive_cut_inside_a_segment_is_refused() {
        let regions = vec![(SCRATCH as u64, filled(b'S', 4 * SCRATCH))];
        let full = archive_of(&regions, (6 * SCRATCH) as u64);
        let cut = full[..512 + 2 * SCRATCH].to_vec();

        let error = expand(cut, &mut polls()).unwrap_err();

        assert_matches!(
            error,
            crate::ArchiveError::InvalidArchive(Malformation::TarEntryTruncated { .. }),
            "{error:?}"
        );
    }

    /// Appends a regular member `name` in place of the end blocks of `archive`.
    fn followed_by(mut archive: Vec<u8>, name: &str) -> Vec<u8> {
        archive.truncate(archive.len() - 1024);
        let mut builder = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_gnu();
        header.set_size(4);
        header.set_mode(0o644);
        builder
            .append_data(&mut header, name, &b"tail"[..])
            .unwrap();
        archive.extend(builder.into_inner().unwrap());
        archive
    }

    /// `tar` reads the next header at its own offset, however much of the
    /// entry was taken under it, its archived size a multiple of a block or
    /// not.
    #[test]
    fn tar_reads_on_after_a_payload_read_in_part_or_in_whole() {
        for len in [SCRATCH, SCRATCH + 7] {
            let regions = vec![((2 * SCRATCH) as u64, filled(b'T', len))];
            let archive = followed_by(archive_of(&regions, (6 * SCRATCH) as u64), "after.txt");
            for take in [0, 1, 2 * SCRATCH, 2 * SCRATCH + 3, 6 * SCRATCH] {
                let (read, rest) = with_payload(archive.clone(), |payload| {
                    let mut buf = vec![0xAA; take];
                    let read = read_up_to(payload, &mut buf).unwrap();
                    assert_eq!(
                        buf[..read],
                        expanded(&regions, (6 * SCRATCH) as u64)[..read]
                    );
                    read
                });
                assert_eq!(read, take, "{len} {take}");
                assert_eq!(rest.unwrap(), ["after.txt"], "{len} {take}");
            }
        }
    }
}
