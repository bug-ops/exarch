//! A file where a directory belongs is one typed refusal in 7z, TAR and ZIP
//! (#1558), and 7z raises it before it writes any entry.

use std::io::Cursor;
use std::path::Path;

use sevenz_rust2::ArchiveEntry;
use sevenz_rust2::ArchiveWriter;
use tempfile::TempDir;

use crate::ArchiveError;
use crate::ExistingFiles;
use crate::ExtractRequest;
use crate::ExtractionOptions;
use crate::SecurityConfig;

const POLICIES: [ExistingFiles; 3] = [
    ExistingFiles::Skip,
    ExistingFiles::Refuse,
    ExistingFiles::Overwrite,
];

#[derive(Clone, Copy, Debug)]
enum Member {
    File(&'static str),
    Dir(&'static str),
    #[cfg(unix)]
    Link(&'static str, &'static str),
}

#[derive(Clone, Copy, Debug)]
enum Format {
    Tar,
    Zip,
    SevenZ,
}

fn tar_bytes(members: &[Member]) -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    for member in members {
        let mut header = tar::Header::new_gnu();
        header.set_mode(0o755);
        header.set_size(0);
        match member {
            Member::File(name) => {
                header.set_size(1);
                builder.append_data(&mut header, name, &b"x"[..]).unwrap();
            }
            Member::Dir(name) => {
                header.set_entry_type(tar::EntryType::Directory);
                builder
                    .append_data(&mut header, name, std::io::empty())
                    .unwrap();
            }
            #[cfg(unix)]
            Member::Link(name, target) => {
                header.set_entry_type(tar::EntryType::Symlink);
                builder.append_link(&mut header, name, target).unwrap();
            }
        }
    }
    builder.into_inner().unwrap()
}

fn zip_bytes(members: &[Member]) -> Vec<u8> {
    use std::io::Write;

    let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let options = zip::write::SimpleFileOptions::default();
    for member in members {
        match member {
            Member::File(name) => {
                zip.start_file(*name, options).unwrap();
                zip.write_all(b"x").unwrap();
            }
            Member::Dir(name) => zip.add_directory(*name, options).unwrap(),
            #[cfg(unix)]
            Member::Link(name, target) => zip.add_symlink(*name, *target, options).unwrap(),
        }
    }
    zip.finish().unwrap().into_inner()
}

fn sevenz_bytes(members: &[Member]) -> Vec<u8> {
    let mut writer = ArchiveWriter::new(Cursor::new(Vec::new())).unwrap();
    for member in members {
        match member {
            Member::File(name) => {
                let mut entry = ArchiveEntry::new_file(name);
                entry.has_stream = true;
                entry.size = 1;
                writer.push_archive_entry(entry, Some(&b"x"[..])).unwrap();
            }
            Member::Dir(name) => {
                let entry = ArchiveEntry::new_directory(name);
                writer.push_archive_entry::<&[u8]>(entry, None).unwrap();
            }
            #[cfg(unix)]
            Member::Link(name, target) => {
                let mut entry = ArchiveEntry::new_file(name);
                entry.has_stream = true;
                entry.size = target.len() as u64;
                entry.has_windows_attributes = true;
                entry.windows_attributes = 0x8000 | (0o120_777 << 16);
                writer
                    .push_archive_entry(entry, Some(target.as_bytes()))
                    .unwrap();
            }
        }
    }
    writer.finish().unwrap().into_inner()
}

/// Extracts into a destination `prepare` filled, and returns the scratch
/// directory with the outcome.
fn extract_into(
    format: Format,
    members: &[Member],
    prepare: impl FnOnce(&Path),
    existing_files: ExistingFiles,
    config: &SecurityConfig,
) -> (TempDir, Result<(), ArchiveError>) {
    let work = TempDir::new().unwrap();
    let (name, bytes) = match format {
        Format::Tar => ("a.tar", tar_bytes(members)),
        Format::Zip => ("a.zip", zip_bytes(members)),
        Format::SevenZ => ("a.7z", sevenz_bytes(members)),
    };
    let path = work.path().join(name);
    std::fs::write(&path, bytes).unwrap();
    let out = work.path().join("out");
    std::fs::create_dir(&out).unwrap();
    prepare(&out);

    let outcome = ExtractRequest::new(config)
        .with_options(ExtractionOptions::default().with_existing_files(existing_files))
        .extract(&path, &out)
        .map(drop);
    (work, outcome)
}

fn extract_over_file(
    format: Format,
    members: &[Member],
    blocker: &str,
    existing_files: ExistingFiles,
    config: &SecurityConfig,
) -> (TempDir, Result<(), ArchiveError>) {
    let prepare = |out: &Path| {
        std::fs::create_dir_all(out.join(Path::new(blocker).parent().unwrap())).unwrap();
        std::fs::write(out.join(blocker), b"blocker").unwrap();
    };
    extract_into(format, members, prepare, existing_files, config)
}

fn occupied(error: &ArchiveError) -> String {
    let cause = match error {
        ArchiveError::PartialExtraction(partial) => partial.cause(),
        other => other,
    };
    let ArchiveError::DestinationOccupied { conflicts, by, .. } = cause else {
        panic!("{error:?}");
    };
    format!("{by:?} {:?}", conflicts.iter().collect::<Vec<_>>())
}

#[test]
fn a_file_in_the_way_of_a_directory_is_the_tar_and_zip_refusal_before_any_write() {
    use Member::Dir;
    use Member::File;

    let before = File("before.txt");
    let cases: [(&[Member], &str); 7] = [
        (&[before, Dir("d"), File("d/f")], "d"),
        (&[before, File("d/f")], "d"),
        (&[before, Dir("d"), Dir("d/sub"), File("d/sub/f")], "d"),
        (&[before, File("d/f"), Dir("d")], "d"),
        (&[before, File("d/sub/f")], "d/sub"),
        (&[before, Dir("d/sub"), File("d/sub/f")], "d/sub"),
        (&[before, Dir("d/sub")], "d"),
    ];
    let config = SecurityConfig::default();
    for (index, (members, blocker)) in cases.into_iter().enumerate() {
        for existing_files in POLICIES {
            let run = |format| extract_over_file(format, members, blocker, existing_files, &config);
            let (work, sevenz) = run(Format::SevenZ);
            let sevenz = occupied(&sevenz.unwrap_err());

            assert!(
                !work.path().join("out/before.txt").exists(),
                "case {index}, {existing_files:?}"
            );
            for format in [Format::Tar, Format::Zip] {
                assert_eq!(
                    sevenz,
                    occupied(&run(format).1.unwrap_err()),
                    "case {index}, {format:?}, {existing_files:?}"
                );
            }
        }
    }
}

/// Overwrite with symlinks: an earlier symlink of the archive replaces the
/// file, so the pre-pass must not judge a directory entry over it.
#[cfg(unix)]
#[test]
fn a_directory_over_a_file_an_earlier_symlink_replaces_extracts() {
    let config = SecurityConfig::default().with_allow_symlinks(true);
    let members = [Member::Dir("y"), Member::Link("x", "y"), Member::Dir("x")];
    for format in [Format::SevenZ, Format::Tar, Format::Zip] {
        let (work, outcome) =
            extract_over_file(format, &members, "x", ExistingFiles::Overwrite, &config);

        outcome.unwrap_or_else(|error| panic!("{format:?}: {error:?}"));
        assert!(work.path().join("out/x").is_symlink(), "{format:?}");
    }
}

/// The pre-pass leaves an entry below an earlier symlink to the write, which
/// finds the link there instead of the file it replaced.
#[cfg(unix)]
#[test]
fn an_entry_below_a_file_a_symlink_replaces_extracts() {
    let config = SecurityConfig::default().with_allow_symlinks(true);
    for below in [Member::Dir("x/sub"), Member::File("x/f")] {
        let members = [Member::Dir("y"), Member::Link("x", "y"), below];
        for format in [Format::SevenZ, Format::Tar, Format::Zip] {
            let (work, outcome) =
                extract_over_file(format, &members, "x", ExistingFiles::Overwrite, &config);

            outcome.unwrap_or_else(|error| panic!("{format:?}, {below:?}: {error:?}"));
            assert!(work.path().join("out/x").is_symlink(), "{format:?}");
        }
    }
}

/// A link over a directory that holds something is refused at the link, before
/// any entry is written and before the entry below it is looked at.
#[cfg(unix)]
#[test]
fn a_link_over_a_directory_is_the_tar_and_zip_refusal_before_any_write() {
    use Member::Dir;
    use Member::File;
    use Member::Link;

    let members = [File("before.txt"), Dir("y"), Link("x", "y"), Dir("x/sub")];
    let config = SecurityConfig::default().with_allow_symlinks(true);
    for existing_files in [ExistingFiles::Refuse, ExistingFiles::Overwrite] {
        let run = |format| extract_over_file(format, &members, "x/sub", existing_files, &config);
        let (work, sevenz) = run(Format::SevenZ);
        let sevenz = occupied(&sevenz.unwrap_err());

        assert!(
            !work.path().join("out/before.txt").exists(),
            "{existing_files:?}"
        );
        for format in [Format::Tar, Format::Zip] {
            assert_eq!(
                sevenz,
                occupied(&run(format).1.unwrap_err()),
                "{format:?}, {existing_files:?}"
            );
        }
    }
}

#[cfg(unix)]
#[test]
fn a_file_no_earlier_symlink_replaces_is_refused_alike_under_overwrite_with_symlinks() {
    use Member::Dir;
    use Member::File;
    use Member::Link;

    let before = File("before.txt");
    let config = SecurityConfig::default().with_allow_symlinks(true);
    let cases: [(&[Member], &str); 4] = [
        (&[before, Dir("d"), File("d/f")], "d"),
        (&[before, File("d/f")], "d"),
        (&[before, Dir("d/sub")], "d"),
        (&[before, Dir("d"), Dir("y"), Link("d", "y")], "d"),
    ];
    for (members, blocker) in cases {
        let run =
            |format| extract_over_file(format, members, blocker, ExistingFiles::Overwrite, &config);
        let (work, sevenz) = run(Format::SevenZ);
        let sevenz = occupied(&sevenz.unwrap_err());

        assert!(!work.path().join("out/before.txt").exists(), "{members:?}");
        for format in [Format::Tar, Format::Zip] {
            assert_eq!(sevenz, occupied(&run(format).1.unwrap_err()), "{members:?}");
        }
    }
}

/// The destination's `x` -> `y` dangles until the archive's `y/` is written, so
/// the pre-pass must not judge the link.
#[cfg(unix)]
#[test]
fn an_entry_below_a_link_the_archive_completes_extracts() {
    use Member::Dir;
    use Member::File;
    use Member::Link;

    let config = SecurityConfig::default().with_allow_symlinks(true);
    let link_to_y = |out: &Path| std::os::unix::fs::symlink("y", out.join("x")).unwrap();
    for below in [Dir("x/sub"), File("x/f")] {
        let with_link: &[Member] = &[Dir("y"), Link("x", "y"), below];
        let without_link: &[Member] = &[Dir("y"), below];
        for members in [with_link, without_link] {
            for existing_files in POLICIES {
                for format in [Format::SevenZ, Format::Tar, Format::Zip] {
                    let (work, outcome) =
                        extract_into(format, members, link_to_y, existing_files, &config);
                    let case = format!("{format:?}, {existing_files:?}, {members:?}");
                    // The link entry itself is refused over the existing link.
                    if existing_files == ExistingFiles::Refuse && members.len() == with_link.len() {
                        let refusal = occupied(&outcome.unwrap_err());
                        assert!(refusal.contains("Symlink"), "{case}: {refusal}");
                        continue;
                    }

                    outcome.unwrap_or_else(|error| panic!("{case}: {error:?}"));
                    let out = work.path().join("out");
                    match below {
                        Dir(name) => assert!(out.join(name).is_dir(), "{case}"),
                        _ => assert!(out.join("y/f").is_file(), "{case}"),
                    }
                }
            }
        }
    }
}

#[cfg(unix)]
#[test]
fn a_link_to_a_file_as_parent_is_the_tar_and_zip_refusal_before_any_write() {
    let members = [Member::File("before.txt"), Member::File("d/f")];
    let link_to_file = |out: &Path| {
        std::fs::write(out.join("other"), b"old").unwrap();
        std::os::unix::fs::symlink("other", out.join("d")).unwrap();
    };
    let config = SecurityConfig::default();
    for existing_files in POLICIES {
        let run = |format| {
            let (work, outcome) =
                extract_into(format, &members, link_to_file, existing_files, &config);
            let error = outcome.unwrap_err();
            let cause = match &error {
                ArchiveError::PartialExtraction(partial) => partial.cause(),
                other => other,
            };
            (
                format!("{:?}: {cause}", cause.error_code()),
                work.path().join("out/before.txt").exists(),
            )
        };
        let (sevenz, written) = run(Format::SevenZ);

        assert!(!written, "{existing_files:?}");
        assert_eq!(sevenz, run(Format::Tar).0, "{existing_files:?}");
        assert_eq!(sevenz, run(Format::Zip).0, "{existing_files:?}");
    }
}

/// A symlink entry that does not replace the file leaves a later directory
/// entry over it refused.
#[cfg(unix)]
#[test]
fn a_file_a_kept_symlink_leaves_is_refused_alike_before_any_write() {
    use Member::Dir;
    use Member::File;
    use Member::Link;

    let members = [File("before.txt"), Dir("y"), Link("d", "y"), Dir("d")];
    let config = SecurityConfig::default().with_allow_symlinks(true);
    for existing_files in [ExistingFiles::Skip, ExistingFiles::Refuse] {
        let run = |format| extract_over_file(format, &members, "d", existing_files, &config);
        let (work, sevenz) = run(Format::SevenZ);
        let sevenz = occupied(&sevenz.unwrap_err());

        assert!(
            !work.path().join("out/before.txt").exists(),
            "{existing_files:?}"
        );
        for format in [Format::Tar, Format::Zip] {
            assert_eq!(
                sevenz,
                occupied(&run(format).1.unwrap_err()),
                "{format:?}, {existing_files:?}"
            );
        }
    }
}
