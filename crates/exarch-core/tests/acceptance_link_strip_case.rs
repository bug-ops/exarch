//! A hardlink target spelled in another case than the other links does not make
//! `verify` call a stripped hardlink ambiguous (#1661).

#![cfg(unix)]

#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod link_views;
#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod sink_support;
#[path = "../src/testkit/volume.rs"]
mod volume;

use std::num::NonZeroU64;

use exarch_core::PathRewrite;
use exarch_core::StripComponents;
use link_views::Format;
use sink_support::tar_archive;
use sink_support::tar_file;
use sink_support::tar_hardlink;
use tempfile::TempDir;

/// Every order of four entries, as the digits of a number in base four.
fn orders() -> impl Iterator<Item = [usize; 4]> {
    (0..256_usize)
        .map(|code| [code / 64, code / 16 % 4, code / 4 % 4, code % 4])
        .filter(|order| (0..4).all(|index| order.contains(&index)))
}

#[test]
fn verify_agrees_with_extraction_on_a_stripped_target_in_another_case_in_every_order() {
    if TempDir::new().is_ok_and(|dir| !volume::follows_platform_case(dir.path())) {
        return;
    }
    let entries = [
        tar_hardlink("x/a", "y/A"),
        tar_hardlink("x/a", "x/g"),
        tar_hardlink("x/a", "x/a"),
        tar_file("x/g", b"data"),
    ];
    let config = link_views::config();
    let strip =
        StripComponents::new(NonZeroU64::MIN, config.max_path_depth).map(PathRewrite::Strip);
    let Ok(strip) = strip else {
        panic!("one component can be stripped");
    };
    let config = config.with_path_rewrite(strip);

    for order in orders() {
        let bytes = tar_archive(&order.map(|index| entries[index].clone()));

        let views = link_views::run(Format::Tar, &bytes, &config);

        assert_eq!(
            views.extract.is_ok(),
            views.verify.is_empty(),
            "{order:?}: extract {:?}, verify {:?}",
            views.extract,
            views.verify
        );
    }
}
