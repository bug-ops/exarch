//! Holdout case of `acceptance_link_walk_limit.rs`.

#![cfg(unix)]
#![expect(clippy::unwrap_used, reason = "integration test helpers")]

#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod link_views;
#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod sink_support;

use std::num::NonZeroUsize;
use std::path::PathBuf;

use link_views::Format;
use link_views::cause;
use link_views::refusal;
use tar::EntryType;

const COMPONENTS: usize = 16;

fn member(builder: &mut tar::Builder<Vec<u8>>, kind: EntryType, name: &str, link: Option<&str>) {
    let mut header = tar::Header::new_gnu();
    header.set_entry_type(kind);
    header.set_mode(0o755);
    header.set_size(0);
    match link {
        Some(target) => builder.append_link(&mut header, name, target).unwrap(),
        None => builder
            .append_data(&mut header, name, std::io::empty())
            .unwrap(),
    }
}

fn nested(index: usize) -> String {
    let mut path = PathBuf::from(format!("part{index}"));
    path.extend((1..COMPONENTS).map(|level| format!("n{level}")));
    path.to_str().unwrap().to_owned()
}

/// A hardlink whose target names `links` symlinks between sibling directories.
fn archive(links: usize) -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    for index in 1..=links {
        let dir = format!("{}/", nested(index));
        member(&mut builder, EntryType::Directory, &dir, None);
    }
    let file = format!("{}/f", nested(links));
    member(&mut builder, EntryType::Regular, &file, None);
    member(&mut builder, EntryType::Symlink, "hop0", Some(&nested(1)));
    for index in 1..links {
        let target = format!("{}{}", "../".repeat(COMPONENTS), nested(index + 1));
        let at = format!("{}/hop{index}", nested(index));
        member(&mut builder, EntryType::Symlink, &at, Some(&target));
    }
    let names: Vec<String> = (0..links).map(|index| format!("hop{index}")).collect();
    let target = format!("{}/f", names.join("/"));
    member(&mut builder, EntryType::Link, "probe", Some(&target));
    builder.into_inner().unwrap()
}

#[test]
fn resolution_of_a_hardlink_target_through_symbolic_links_is_limited() {
    let config = link_views::config().with_max_path_depth(NonZeroUsize::new(200).unwrap());
    link_views::run(Format::Tar, &archive(16), &config).assert_accepted("within the limit");

    let views = link_views::run(Format::Tar, &archive(17), &config);
    let extracted = views
        .extract
        .as_ref()
        .expect_err("extraction refuses past the limit");
    let expected = refusal(cause(extracted));
    views.assert_refused("past the limit", &expected);
}
