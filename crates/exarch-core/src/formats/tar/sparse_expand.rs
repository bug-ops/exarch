//! The read side of a map-guided write of an accepted GNU sparse entry.
//!
//! Reading a sparse `tar::Entry` yields its holes as zeros that no archive
//! byte backs, so streaming it into a file writes every zero. A
//! [`SparseExpand`] instead walks the entry in the order of its
//! [`SparseMap`]: a hole is read into a scratch buffer and discarded, and each
//! data segment is written at its offset. A file system that keeps holes then
//! stores only the archived bytes.
//!
//! The expanded bytes, the length and the quota charge are the same as when
//! the entry is streamed. Cancellation is polled at the same interval as any
//! other entry copy, counted in expanded bytes, holes included.

use std::io::Read;

use crate::formats::tar_extension_headers::SparseMap;
use crate::formats::tar_metadata_limit::ReadMeter;

use std::fs::File;
use std::io::Seek;
use std::io::SeekFrom;
use std::io::Write;

use crate::ArchiveError;
use crate::Malformation;
use crate::ProgressCallback;
use crate::Result;
use crate::copy::CancelClock;
use crate::copy::CopyError;
use crate::formats::bounded_read::read_up_to;
use crate::formats::source_fault::ReadFaults;
use crate::formats::tar_extension_headers::Segment;

/// Whether a host extraction writes a sparse entry's segments at their offsets
/// instead of streaming its zeros.
///
/// Measured for #1381 on a 40 MiB file with 2 MiB of archived data in 32
/// segments: on Linux ext4 the write takes 0.21-0.23 of the streaming time
/// (the holes are still read and discarded, so the CPU cost stays
/// proportional to the real size) and allocates 2 MiB instead of 40 MiB. On
/// macOS APFS a seek-write past the end of the file zero-fills every gap but
/// the first, so the allocation stays at 40 MiB and the time gain is marginal;
/// there the entry streams as before.
pub(crate) const WRITES_SPARSE: bool = cfg!(target_os = "linux");

/// An accepted sparse entry, read in the order of its map.
///
/// Holds the entry's reader, the map the header check built, and a meter of
/// the archive bytes the reader consumes, which checks the entry against its
/// map as it is read.
pub(crate) struct SparseExpand<'e, R: Read> {
    entry: &'e mut R,
    map: SparseMap,
    meter: ReadMeter,
}

impl<'e, R: Read> SparseExpand<'e, R> {
    /// Wraps `entry`, a sparse entry whose map was accepted, with its `map`
    /// and the `meter` of the archive reader it is read from.
    pub(crate) const fn new(entry: &'e mut R, map: SparseMap, meter: ReadMeter) -> Self {
        Self { entry, map, meter }
    }

    /// Size of the expanded file.
    pub(crate) const fn real_size(&self) -> u64 {
        self.map.real_size()
    }

    /// The entry as a plain reader that yields every hole as zeros, for a
    /// target that has to materialize them.
    pub(crate) fn into_dense(self) -> &'e mut R {
        self.entry
    }
}

impl<R: Read> SparseExpand<'_, R> {
    /// Writes the expanded entry into the empty `file` and returns its size.
    ///
    /// Each segment is written at its offset, so a hole between two segments,
    /// before the first or after the last is never written: a seek skips it,
    /// and `set_len` extends the file over a trailing one. `scratch` carries
    /// the bytes of both holes and segments, and `progress` is polled every
    /// time the expanded bytes reach the next poll interval.
    ///
    /// # Errors
    ///
    /// A read fault classified by `faults`, a truncated entry, a write, seek
    /// or `set_len` failure, a cancellation by `progress`, or
    /// [`Malformation::TarEntriesUnreadable`] when the reader consumed other
    /// archive bytes than the map says.
    pub(crate) fn expand_into(
        self,
        file: &mut File,
        scratch: &mut [u8],
        progress: &mut dyn ProgressCallback,
        faults: ReadFaults<'_>,
    ) -> Result<u64> {
        let real = self.map.real_size();
        let mut walk = Walk {
            entry: self.entry,
            meter: &self.meter,
            scratch,
            progress,
            clock: CancelClock::standard(),
            faults,
            real,
            at: 0,
        };
        for segment in self.map.segments() {
            let gap = segment
                .offset()
                .checked_sub(walk.at)
                .ok_or_else(map_mismatch)?;
            if gap > 0 {
                walk.hole(gap)?;
                file.seek(SeekFrom::Start(segment.offset()))
                    .map_err(|e| walk.faults.classify(CopyError::Write(e)))?;
            }
            walk.segment(file, *segment)?;
        }
        let rest = real.checked_sub(walk.at).ok_or_else(map_mismatch)?;
        if rest > 0 {
            walk.hole(rest)?;
            file.set_len(real)
                .map_err(|e| walk.faults.classify(CopyError::Write(e)))?;
        }
        Ok(real)
    }
}

fn map_mismatch() -> ArchiveError {
    ArchiveError::InvalidArchive(Malformation::TarEntriesUnreadable {
        detail: "the data of a sparse entry does not follow its map".into(),
    })
}

/// The state of one [`SparseExpand::expand_into`] pass.
struct Walk<'a, R: Read> {
    entry: &'a mut R,
    meter: &'a ReadMeter,
    scratch: &'a mut [u8],
    progress: &'a mut dyn ProgressCallback,
    clock: CancelClock,
    faults: ReadFaults<'a>,
    real: u64,
    /// Offset in the expanded file of the next byte the entry yields.
    at: u64,
}

impl<R: Read> Walk<'_, R> {
    /// Reads and discards `len` bytes of hole, which must not consume any
    /// archive byte.
    fn hole(&mut self, mut len: u64) -> Result<()> {
        while len > 0 {
            let before = self.meter.total();
            let n = self.fill(len)?;
            if self.meter.total() != before {
                return Err(map_mismatch());
            }
            len = len.saturating_sub(n as u64);
        }
        Ok(())
    }

    /// Reads `segment` and writes it at the position of `file`, which must
    /// consume exactly its archived bytes.
    fn segment(&mut self, file: &mut File, segment: Segment) -> Result<()> {
        let before = self.meter.total();
        let mut left = segment.len().get();
        while left > 0 {
            let n = self.fill(left)?;
            let chunk = self.scratch.get(..n).ok_or_else(map_mismatch)?;
            file.write_all(chunk)
                .map_err(|e| self.faults.classify(CopyError::Write(e)))?;
            left = left.saturating_sub(n as u64);
        }
        if self.meter.total().checked_sub(before) != Some(segment.len().get()) {
            return Err(map_mismatch());
        }
        Ok(())
    }

    /// Polls for cancellation when due, then reads the next `min(left,
    /// scratch)` bytes of the entry into the scratch buffer, and returns how
    /// many.
    fn fill(&mut self, left: u64) -> Result<usize> {
        if self.clock.due(self.at) && self.progress.is_cancelled() {
            return Err(self.faults.classify(CopyError::Cancelled));
        }
        let n =
            usize::try_from(left).map_or(self.scratch.len(), |left| left.min(self.scratch.len()));
        if n == 0 {
            return Err(map_mismatch());
        }
        let buf = self.scratch.get_mut(..n).ok_or_else(map_mismatch)?;
        let filled =
            read_up_to(self.entry, buf).map_err(|e| self.faults.classify(CopyError::Read(e)))?;
        if filled < n {
            return Err(self.faults.classify(CopyError::Short {
                declared: self.real,
                actual: self.at.saturating_add(filled as u64),
            }));
        }
        self.at = self.at.saturating_add(n as u64);
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use std::assert_matches;
    use std::io::Cursor;
    use std::path::Path;

    use tempfile::TempDir;

    use super::*;
    use crate::EntryPosition;
    use crate::TarSparsePolicy;
    use crate::copy::CANCEL_POLL_INTERVAL;
    use crate::formats::source_fault::ReadFamily;
    use crate::formats::tar_metadata_limit::CheckedTarEntry;
    use crate::formats::tar_metadata_limit::budgeted_reader;
    use crate::formats::tar_metadata_limit::budgeted_tar_entries;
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

    /// Opens the first entry of `archive` and hands its checked sparse entry
    /// to `with`, together with the map and meter it was checked under.
    fn with_first_entry<T>(
        archive: Vec<u8>,
        with: impl FnOnce(&mut CheckedTarEntry<'_, '_, Cursor<Vec<u8>>>, SparseMap, ReadMeter) -> T,
    ) -> T {
        let (reader, budget) = budgeted_reader(Cursor::new(archive), 1 << 20);
        let mut tar = tar::Archive::new(reader);
        let mut entries = budgeted_tar_entries(&mut tar, budget).unwrap();
        let mut entry = entries
            .next_entry()
            .unwrap()
            .unwrap()
            .check(1 << 20, TarSparsePolicy::Expand)
            .unwrap();
        let (map, meter) = entry.take_sparse().unwrap();
        with(&mut entry, map, meter)
    }

    /// Expands the first entry of `archive` under `layout` (the map and meter
    /// of the entry itself when `None`) with a `SCRATCH`-byte buffer and
    /// returns the file it wrote, or the error of the pass.
    fn expand_under(
        archive: Vec<u8>,
        layout: Option<(SparseMap, ReadMeter)>,
        progress: &mut Polls,
    ) -> crate::Result<(Vec<u8>, u64)> {
        with_first_entry(archive, |entry, map, meter| {
            let (map, meter) = layout.unwrap_or((map, meter));
            let dir = TempDir::new().unwrap();
            let path = dir.path().join("out");
            let mut file = File::create(&path).unwrap();
            let written = SparseExpand::new(&mut **entry, map, meter).expand_into(
                &mut file,
                &mut [0u8; SCRATCH],
                progress,
                ReadFaults::new(ReadFamily::Tar, None),
            )?;
            drop(file);
            Ok((std::fs::read(path).unwrap(), written))
        })
    }

    fn expand(archive: Vec<u8>, progress: &mut Polls) -> crate::Result<(Vec<u8>, u64)> {
        expand_under(archive, None, progress)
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

    /// Two archives of the same real and archived size whose segments sit at
    /// different offsets: A holds its bytes at the start, B at 1024.
    fn mismatched_layouts() -> (Vec<u8>, Vec<u8>) {
        let a = archive_of(&[(0, filled(b'A', 512))], 2048);
        let b = archive_of(&[(1024, filled(b'B', 512))], 2048);
        (a, b)
    }

    #[test]
    fn a_hole_that_consumes_archive_bytes_is_refused() {
        let (a, b) = mismatched_layouts();
        let layout = with_first_entry(b, |_, map, _| map);

        // The map of B puts a hole where entry A has its segment, and the
        // meter is the entry's own, so the hole is seen to consume bytes.
        let error = with_first_entry(a, |entry, _, meter| {
            let dir = TempDir::new().unwrap();
            let mut file = File::create(dir.path().join("out")).unwrap();
            SparseExpand::new(&mut **entry, layout, meter).expand_into(
                &mut file,
                &mut [0u8; SCRATCH],
                &mut polls(),
                ReadFaults::new(ReadFamily::Tar, None),
            )
        })
        .unwrap_err();

        assert_matches!(
            error,
            crate::ArchiveError::InvalidArchive(Malformation::TarEntriesUnreadable { .. }),
            "{error:?}"
        );
    }

    #[test]
    fn a_segment_that_consumes_other_archive_bytes_than_its_length_is_refused() {
        let (a, b) = mismatched_layouts();
        let foreign = with_first_entry(b, |_, map, meter| (map, meter));

        // The meter of B never moves while entry A is read.
        let error = expand_under(a, Some(foreign), &mut polls()).unwrap_err();

        assert_matches!(
            error,
            crate::ArchiveError::InvalidArchive(Malformation::TarEntriesUnreadable { .. }),
            "{error:?}"
        );
    }
}
