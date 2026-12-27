//! `skyoauth-operator keygen` (docs/proposals/recovery-hybrid-key.md,
//! sections 1, 5 and 7): the two files and their modes, the identity it
//! prints, that neither file is ever overwritten, that a failed run leaves
//! neither, and that no secret is printed. Unix only, as the command is.

use std::{
    fs,
    os::unix::fs::{PermissionsExt as _, symlink},
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};

use skyoauth_operator::recovery::{
    KEY_FILE_LENGTH, PUBLIC_KEY_FILE_LENGTH, generate_key, parse_key_file, parse_public_key_file,
};

use super::{BINARY, HINT, Run, TempDir, run};

/// `keygen` with its two outputs.
fn keygen(out: &Path, public_out: &Path) -> Run {
    run(&[
        "keygen".as_ref(),
        "--out".as_ref(),
        out.as_os_str(),
        "--public-out".as_ref(),
        public_out.as_os_str(),
    ])
}

fn outputs(dir: &TempDir) -> (PathBuf, PathBuf) {
    (dir.0.join("key"), dir.0.join("key.pub"))
}

fn mode(path: &Path) -> u32 {
    fs::symlink_metadata(path).unwrap().permissions().mode() & 0o7777
}

/// `keygen` under `sh` after `setup` (a umask or a limit), or `None`
/// without `sh`.
fn keygen_after(setup: &str, out: &Path, public_out: &Path) -> Option<Output> {
    Command::new("sh")
        .arg("-c")
        .arg(format!(r#"{setup} || exit 99; exec "$0" "$@""#))
        .arg(BINARY)
        .arg("keygen")
        .arg("--out")
        .arg(out)
        .arg("--public-out")
        .arg(public_out)
        .stdin(Stdio::null())
        // A coverage build writes its profile at exit, which a file size
        // limit would fail and report on standard error.
        .env("LLVM_PROFILE_FILE", "/dev/null")
        .output()
        .ok()
}

/// The two files are a pair: the key file's public key is the public key
/// file's, its identity is the one printed, and nothing else is printed (no
/// seed and no scalar).
#[test]
fn keygen_writes_a_pair_and_prints_its_identity() {
    let dir = TempDir::new();
    let (out, public_out) = outputs(&dir);
    let run = keygen(&out, &public_out);
    assert_eq!((run.code, run.stderr.as_str()), (0, ""), "{run:?}");

    let key = fs::read(&out).unwrap();
    let public = fs::read(&public_out).unwrap();
    assert_eq!(key.len(), KEY_FILE_LENGTH);
    assert_eq!(public.len(), PUBLIC_KEY_FILE_LENGTH);
    let signer = parse_key_file(&key).unwrap();
    let public_key = parse_public_key_file(&public).unwrap();
    assert_eq!(signer.public_key().as_bytes(), public_key.as_bytes());
    assert_eq!(
        run.stdout,
        format!(
            "recovery_key_algorithm: mldsa87+p384\nrecovery_key_identity: {}\n",
            public_key.identity()
        )
    );
    assert_eq!((mode(&out), mode(&public_out)), (0o600, 0o644));
}

/// The modes are set on the files, whatever the umask removes at their
/// creation.
#[test]
fn keygen_sets_the_modes_whatever_the_umask() {
    for umask in ["umask 0277", "umask 0000"] {
        let dir = TempDir::new();
        let (out, public_out) = outputs(&dir);
        let Some(output) = keygen_after(umask, &out, &public_out) else {
            eprintln!("NOTICE: no sh: keygen under a umask was NOT tried");
            return;
        };
        assert_eq!(output.status.code(), Some(0), "{umask}: {output:?}");
        assert_eq!((mode(&out), mode(&public_out)), (0o600, 0o644), "{umask}");
    }
}

/// Two runs make two keys.
#[test]
fn each_generated_key_is_new() {
    let first = generate_key().unwrap();
    let second = generate_key().unwrap();
    assert_ne!(first.key_file(), second.key_file());
    assert_ne!(first.public_file(), second.public_file());
    assert_ne!(first.identity(), second.identity());
    assert_eq!(format!("{first:?}"), "GeneratedKey(..)");
}

/// An existing output, either one, a dangling symbolic link included, is
/// exit 3 and is left as it is; the other file is not created.
#[test]
fn keygen_never_overwrites() {
    for (flag, existing) in [("--out", "key"), ("--public-out", "key.pub")] {
        let dir = TempDir::new();
        let (out, public_out) = outputs(&dir);
        let path = dir.file(existing, b"kept");
        let run = keygen(&out, &public_out);
        assert_eq!(run.code, 3, "{run:?}");
        assert_eq!(run.stdout, "");
        assert_eq!(
            run.stderr,
            format!(
                "skyoauth-operator: {flag}: the file already exists; it is never overwritten\n"
            )
        );
        assert_eq!(fs::read(&path).unwrap(), b"kept");
        assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 1, "{flag}");

        let dir = TempDir::new();
        let (out, public_out) = outputs(&dir);
        let target = dir.0.join("target");
        symlink(&target, dir.0.join(existing)).unwrap();
        let run = keygen(&out, &public_out);
        assert_eq!(run.code, 3, "{run:?}");
        assert!(!target.exists(), "{flag}: the link is not followed");
        assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 1, "{flag}");
    }
}

/// One path for both files: the second creation refuses it, and the key
/// file the run created is removed.
#[test]
fn keygen_with_one_path_for_both_leaves_no_file() {
    let dir = TempDir::new();
    let (out, _) = outputs(&dir);
    let run = keygen(&out, &out);
    assert_eq!(run.code, 3, "{run:?}");
    assert!(run.stderr.contains("--public-out: the file already exists"));
    assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 0);
}

/// A file that cannot be created leaves neither file.
#[test]
fn keygen_that_cannot_create_a_file_leaves_none() {
    for (flag, out_name, public_name) in [
        ("--out", "missing/key", "key.pub"),
        ("--public-out", "key", "missing/key.pub"),
    ] {
        let dir = TempDir::new();
        let run = keygen(&dir.0.join(out_name), &dir.0.join(public_name));
        assert_eq!(run.code, 3, "{run:?}");
        assert_eq!(run.stdout, "");
        assert_eq!(
            run.stderr,
            format!(
                "skyoauth-operator: {flag}: the file cannot be created ({})\n",
                std::io::ErrorKind::NotFound
            )
        );
        assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 0, "{flag}");
    }
}

/// A write that fails removes what the run created: under `ulimit -f 0` the
/// key file cannot be written; under `ulimit -f 1` (512-byte blocks, and
/// more in some shells, but less than the public key file) the key file is
/// written and the public key file is not, and neither is left.
#[test]
fn keygen_whose_write_fails_leaves_neither_file() {
    for (blocks, flag) in [(0, "--out"), (1, "--public-out")] {
        let dir = TempDir::new();
        let (out, public_out) = outputs(&dir);
        let setup = format!(r#"trap "" XFSZ; ulimit -f {blocks}"#);
        let Some(output) = keygen_after(&setup, &out, &public_out) else {
            eprintln!("NOTICE: no sh: the failing keygen write was NOT tried");
            return;
        };
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert_eq!(output.status.code(), Some(3), "{blocks}: {stderr}");
        assert_eq!(String::from_utf8(output.stdout).unwrap(), "");
        assert_eq!(
            stderr,
            format!(
                "skyoauth-operator: {flag}: the file cannot be written ({})\n",
                std::io::ErrorKind::FileTooLarge
            )
        );
        assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 0, "{blocks}");
    }
}

/// Both outputs are required.
#[test]
fn keygen_needs_both_outputs() {
    for (arguments, missing) in [
        (vec!["keygen", "--out", "key"], "--public-out"),
        (vec!["keygen", "--public-out", "key.pub"], "--out"),
    ] {
        let run = run(&arguments);
        assert_eq!(run.code, 2, "{run:?}");
        assert_eq!(
            run.stderr,
            format!("skyoauth-operator: {missing} is required\n{HINT}")
        );
    }
}
