//! Gate proving all five published standalone identity crates
//! (`x0k-user-credential`, `x0k-identity-types`, `x0k-crypto`, `x0k-fido2`,
//! `x0k-identity`) depend on ZERO private `x0k-*` crates and ZERO `willow25`
//! when built with standalone features.

use std::collections::BTreeSet;
use std::process::Command;

const ALLOWED_PUBLISHED_X0K_CRATES: &[&str] = &[
    "x0k-user-credential",
    "x0k-identity-types",
    "x0k-crypto",
    "x0k-fido2",
    "x0k-identity",
];

fn cargo_tree(pkg: &str, extra: &[&str]) -> String {
    let mut args = vec!["tree", "-p", pkg, "--edges", "normal"];
    args.extend_from_slice(extra);
    let out = Command::new(env!("CARGO"))
        .args(&args)
        .env_remove("CARGO_RESOLVER_FEATURE_UNIFICATION")
        .env_remove("CARGO_UNSTABLE_FEATURE_UNIFICATION")
        .output()
        .expect("cargo tree available");
    if !out.status.success() {
        panic!(
            "`cargo tree {}` failed (exit {:?}):\n{}",
            args.join(" "),
            out.status.code(),
            String::from_utf8_lossy(&out.stderr),
        );
    }
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn forbidden_crates_in_closure(tree: &str) -> Vec<String> {
    let mut found = BTreeSet::new();
    for line in tree.lines() {
        let trimmed = line.trim_start_matches(|c: char| {
            c.is_whitespace() || matches!(c, '│' | '├' | '└' | '─')
        });
        if let Some(name) = trimmed.split_whitespace().next() {
            let is_forbidden_x0k =
                name.starts_with("x0k-") && !ALLOWED_PUBLISHED_X0K_CRATES.contains(&name);
            let is_forbidden_other = matches!(
                name,
                "willow25" | "postcard-serializable" | "postcard-serializable-types"
            );
            if is_forbidden_x0k || is_forbidden_other {
                found.insert(name.to_string());
            }
        }
    }
    found.into_iter().collect()
}

#[test]
fn standalone_identity_bundle_has_zero_private_or_willow_dependencies() {
    let cases: &[(&str, &[&str])] = &[
        ("x0k-user-credential", &["--no-default-features"]),
        (
            "x0k-identity-types",
            &["--no-default-features", "--features", "credentials,tokio-fs"],
        ),
        (
            "x0k-crypto",
            &["--no-default-features", "--features", "fido2"],
        ),
        ("x0k-fido2", &["--no-default-features"]),
        (
            "x0k-identity",
            &["--no-default-features", "--features", "cli,fido2"],
        ),
    ];

    for (pkg, flags) in cases {
        let tree = cargo_tree(pkg, flags);
        let forbidden = forbidden_crates_in_closure(&tree);
        assert!(
            forbidden.is_empty(),
            "standalone `{pkg}` ({flags:?}) must have zero private x0k-* or willow25 deps, found: {forbidden:?}",
        );
    }
}

/// Non-vacuity probe: verifies the gate detector
/// actually flags private/Willow crates when workspace `x0k-integration` is on.
#[cfg(feature = "x0k-integration")]
#[test]
fn gate_catches_workspace_integration_dependencies() {
    let tree = cargo_tree("x0k-identity", &["--features", "x0k-integration"]);
    let forbidden = forbidden_crates_in_closure(&tree);
    assert!(
        !forbidden.is_empty(),
        "expected gate to detect private/willow deps when x0k-integration is enabled",
    );
}

#[test]
fn pure_identity_and_crypto_without_tokio_fs_pull_no_tokio_or_mio() {
    for pkg in ["x0k-user-credential", "x0k-identity-types", "x0k-crypto", "x0k-identity"] {
        let tree = cargo_tree(pkg, &["--no-default-features", "--target", "wasm32-unknown-unknown"]);
        for line in tree.lines() {
            let trimmed = line.trim_start_matches(|c: char| {
                c.is_whitespace() || matches!(c, '│' | '├' | '└' | '─')
            });
            if let Some(name) = trimmed.split_whitespace().next() {
                assert!(
                    name != "tokio" && name != "mio",
                    "`{pkg}` with `--no-default-features` must stay wasm32-clean (no tokio/mio), found `{name}`",
                );
            }
        }
    }
}
