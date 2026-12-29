//! Benchmarks for progress callback overhead.
//!
//! Compares TAR and ZIP creation performance with and without progress
//! callbacks to measure overhead.
#![expect(clippy::disallowed_methods, reason = "benchmark fixture setup")]
#![expect(clippy::unwrap_used, reason = "benchmark setup")]

use criterion::Criterion;
use criterion::criterion_group;
use criterion::criterion_main;
use exarch_core::CreateRequest;
use exarch_core::CreationConfig;
use exarch_core::Durability;
use exarch_core::OutputFile;
use exarch_core::ProgressCallback;
use std::fs;
use std::hint::black_box;
use std::path::Path;
use tempfile::TempDir;

/// No-op progress callback for benchmarking.
struct NoOpProgress;

impl ProgressCallback for NoOpProgress {
    fn on_entry_start(&mut self, _path: &Path, _position: exarch_core::EntryPosition) {}

    fn on_bytes_written(&mut self, _bytes: u64) {}

    fn on_entry_complete(&mut self, _path: &Path) {}

    fn on_complete(&mut self) {}
}

/// Progress callback that actually does work (logging to a counter).
struct CountingProgress {
    entries: usize,
    bytes: u64,
}

impl ProgressCallback for CountingProgress {
    fn on_entry_start(&mut self, _path: &Path, _position: exarch_core::EntryPosition) {
        self.entries += 1;
    }

    fn on_bytes_written(&mut self, bytes: u64) {
        self.bytes += bytes;
    }

    fn on_entry_complete(&mut self, _path: &Path) {}

    fn on_complete(&mut self) {}
}

/// Creates a test directory with specified number of files.
fn create_test_directory(temp: &TempDir, file_count: usize, file_size: usize) {
    let root = temp.path();

    for i in 0..file_count {
        let content = "x".repeat(file_size);
        fs::write(root.join(format!("file_{i}.txt")), content).unwrap();
    }
}

/// The callback a benchmark leg attaches; nothing else differs between legs.
#[derive(Clone, Copy)]
enum Callback {
    None,
    Noop,
    Counting,
}

fn benchmark_creation_progress(c: &mut Criterion) {
    let source = TempDir::new().unwrap();
    create_test_directory(&source, 100, 1024); // 100 files, 1 KB each

    let config = CreationConfig::default();

    for extension in ["tar", "zip"] {
        for (label, callback) in [
            ("no_progress", Callback::None),
            ("noop_progress", Callback::Noop),
            ("counting_progress", Callback::Counting),
        ] {
            let file_name = format!("test.{extension}");
            c.bench_function(&format!("{extension}_creation_{label}"), |b| {
                b.iter(|| {
                    let output = TempDir::new().unwrap();
                    let archive = output.path().join(&file_name);
                    let mut noop = NoOpProgress;
                    let mut counting = CountingProgress {
                        entries: 0,
                        bytes: 0,
                    };
                    let request = CreateRequest::new(&config);
                    let request = match callback {
                        Callback::None => request,
                        Callback::Noop => request.with_progress(&mut noop),
                        Callback::Counting => request.with_progress(&mut counting),
                    };
                    // Unsynced: an fsync per iteration would hide the callback
                    // cost.
                    black_box(
                        request
                            .create(
                                &OutputFile::create_new(&archive)
                                    .with_durability(Durability::Unsynced),
                                &[source.path()],
                            )
                            .unwrap(),
                    );
                });
            });
        }
    }
}

criterion_group!(benches, benchmark_creation_progress);
criterion_main!(benches);
