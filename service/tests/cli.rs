//! Command-line behavior that needs no database.

use std::process::{Command, Output};

mod database_env;

/// Runs the binary with `args` and `env`, and with none of the test
/// process's database settings (`database_env::DATABASE_SETTINGS`).
fn run(args: &[&str], env: &[(&str, &str)]) -> Output {
    run_from(
        Command::new(env!("CARGO_BIN_EXE_skyoauth-service")),
        args,
        env,
    )
}

/// [`run`] with `command` as the starting point, so a test can set what an
/// inherited environment would hold: every database setting is removed
/// from it first, and `env` is applied after.
fn run_from(mut command: Command, args: &[&str], env: &[(&str, &str)]) -> Output {
    database_env::remove_database_settings(&mut command)
        .args(args)
        .env("NO_COLOR", "1")
        .env("RUST_LOG", "info");
    for (key, value) in env {
        command.env(key, value);
    }
    command.output().unwrap()
}

fn all_output(output: &Output) -> String {
    let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&output.stderr));
    text
}

/// [`all_output`] without each log line's leading timestamp, whose
/// microsecond digits could contain a numeric secret by chance.
fn output_without_timestamps(output: &Output) -> String {
    strip_timestamps(&all_output(output))
}

fn strip_timestamps(text: &str) -> String {
    text.lines()
        .map(|line| match line.split_once(' ') {
            Some((first, rest)) if is_timestamp(first) => rest,
            _ => line,
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Whether `word` looks like the RFC 3339 UTC timestamp `tracing` prints,
/// such as `2026-11-20T06:08:05.572788Z`.
fn is_timestamp(word: &str) -> bool {
    word.ends_with('Z')
        && word.contains('T')
        && word
            .chars()
            .all(|c| c.is_ascii_digit() || matches!(c, '-' | ':' | '.' | 'T' | 'Z'))
}

#[test]
fn timestamps_are_stripped_before_searching_the_output() {
    let text = "2026-11-20T06:08:05.404170Z ERROR x: 40417 gone\nplain 2026 40417Z\n";
    assert_eq!(
        strip_timestamps(text),
        "ERROR x: 40417 gone\nplain 2026 40417Z"
    );
}

#[test]
fn unknown_command_prints_usage_and_exits_2() {
    for args in [&["serve-now"][..], &["migrate", "extra"][..]] {
        let output = run(args, &[]);
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert!(String::from_utf8_lossy(&output.stderr).contains("usage:"));
    }
}

#[test]
fn help_prints_usage() {
    let output = run(&["--help"], &[]);
    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).contains("migrate"));
}

#[test]
fn migrate_without_database_url_fails_clearly() {
    let output = run(&["migrate"], &[]);
    assert_eq!(output.status.code(), Some(1));
    assert!(all_output(&output).contains("SKYOAUTH_DATABASE_URL is not set"));
}

/// The database settings of the test process never reach the child: both
/// URLs (which here name a listener of this test), a runtime role and a
/// `PGHOSTADDR` are set on the command before [`run_from`] runs, as an
/// inherited environment would hold them, and `migrate` still finds no URL
/// and connects nowhere.
#[test]
fn migrate_ignores_inherited_database_settings() {
    use std::{io::ErrorKind, net::TcpListener};

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let url = format!("postgres://skyoauth:s3cr3t-pw@127.0.0.1:{port}/skyoauth");
    let mut inherited = Command::new(env!("CARGO_BIN_EXE_skyoauth-service"));
    inherited
        .env("SKYOAUTH_DATABASE_URL", &url)
        .env("SKYOAUTH_DATABASE_MIGRATE_URL", &url)
        .env("SKYOAUTH_DATABASE_RUNTIME_ROLE", "skyoauth_runtime")
        .env("SKYOAUTH_DATABASE_ACQUIRE_TIMEOUT_SECS", "1")
        .env("PGHOSTADDR", "127.0.0.1");
    let output = run_from(inherited, &["migrate"], &[]);
    let text = all_output(&output);
    assert_eq!(output.status.code(), Some(1), "{text}");
    assert!(text.contains("SKYOAUTH_DATABASE_URL is not set"), "{text}");
    assert!(
        listener
            .accept()
            .is_err_and(|error| error.kind() == ErrorKind::WouldBlock),
        "the child connected to an inherited URL: {text}"
    );
    assert!(!text.contains("s3cr3t-pw"), "{text}");
}

#[test]
fn migrate_connection_failure_does_not_log_the_password() {
    // Port 1 on loopback refuses connections, so this fails fast.
    let output = run(
        &["migrate"],
        &[
            (
                "SKYOAUTH_DATABASE_URL",
                "postgres://skyoauth:s3cr3t-pw@127.0.0.1:1/skyoauth",
            ),
            ("SKYOAUTH_DATABASE_ACQUIRE_TIMEOUT_SECS", "1"),
        ],
    );
    assert_eq!(output.status.code(), Some(1));
    let text = all_output(&output);
    assert!(text.contains("cannot connect to the database"), "{text}");
    assert!(text.contains("127.0.0.1"), "{text}");
    assert!(!text.contains("s3cr3t-pw"), "{text}");
}

/// A password with an unencoded `?`, `/` or `#` ends the URL authority
/// early, so the rest of it would reach sqlx's "unrecognized connect
/// parameter" WARN or the database name in the `connecting` log line. Such a
/// URL is rejected before sqlx parses it, and nothing of the password is
/// printed, even at trace level.
#[test]
fn migrate_rejects_an_unencoded_password_character_without_printing_the_password() {
    // The head is numeric so that, unchecked, it would parse as a port and
    // the URL would be accepted.
    const HEAD: &str = "40417";
    const TAIL: &str = "t4il-k9zq";
    for url in [
        format!("postgres://skyoauth:{HEAD}?{TAIL}@127.0.0.1:1/skyoauth"),
        format!("postgres://skyoauth:{HEAD}/{TAIL}@127.0.0.1:1/skyoauth"),
        format!("postgres://skyoauth:/{TAIL}@127.0.0.1:1/skyoauth"),
        format!("postgres://skyoauth:{HEAD}#{TAIL}@127.0.0.1:1/skyoauth"),
        format!("postgres://skyoauth:{HEAD}@{TAIL}@127.0.0.1:1/skyoauth"),
    ] {
        let output = run(
            &["migrate"],
            &[
                ("SKYOAUTH_DATABASE_URL", &url),
                ("SKYOAUTH_DATABASE_ACQUIRE_TIMEOUT_SECS", "1"),
                ("RUST_LOG", "trace"),
            ],
        );
        assert_eq!(output.status.code(), Some(1), "{url}");
        let text = output_without_timestamps(&output);
        assert!(text.contains("must be percent-encoded"), "{url}: {text}");
        for fragment in [HEAD, TAIL] {
            assert!(!text.contains(fragment), "{url}: {fragment} in {text}");
        }
    }
}

/// Runs `migrate` on `url` at trace level and asserts that it is rejected
/// with `message`, before any connection attempt, and that none of
/// `secrets` is printed.
fn assert_rejected_at_trace(url: &str, message: &str, secrets: &[&str]) {
    let output = run(
        &["migrate"],
        &[
            ("SKYOAUTH_DATABASE_URL", url),
            ("SKYOAUTH_DATABASE_ACQUIRE_TIMEOUT_SECS", "1"),
            ("RUST_LOG", "trace"),
        ],
    );
    assert_eq!(output.status.code(), Some(1), "{url}");
    let text = output_without_timestamps(&output);
    assert!(text.contains(message), "{url}: {text}");
    assert!(!text.contains("connecting"), "{url}: {text}");
    assert!(!text.contains("unrecognized"), "{url}: {text}");
    for secret in secrets {
        assert!(!text.contains(secret), "{url}: {secret} in {text}");
    }
}

const UNSUPPORTED: &str = "has a query parameter that is not supported";

/// sqlx logs a query key it does not act on, with its value, at WARN. Such
/// a key is rejected before sqlx sees the URL, and the error names neither
/// the key nor the value.
#[test]
fn migrate_rejects_an_unsupported_query_key_without_printing_it() {
    // Letters keep these from matching timestamp digits or a port.
    const KEY: &str = "Kx-qvzt";
    const VALUE: &str = "Vy-wpjr";
    for (url, secrets) in [
        (
            format!("postgres://skyoauth@127.0.0.1:1/skyoauth?sslpassword={VALUE}"),
            &[VALUE][..],
        ),
        // A query password with an unencoded `&`: the tail becomes a key.
        (
            format!("postgres://skyoauth@127.0.0.1:1/skyoauth?password={KEY}&{VALUE}"),
            &[KEY, VALUE][..],
        ),
        (
            format!("postgres://skyoauth@127.0.0.1:1/skyoauth?password={KEY}&{VALUE}=x"),
            &[KEY, VALUE][..],
        ),
        // An unknown key carrying a secret, including a libpq parameter.
        (
            format!("postgres://skyoauth@127.0.0.1:1/skyoauth?sslmode=disable&{KEY}={VALUE}"),
            &[KEY, VALUE][..],
        ),
        (
            format!("postgres://skyoauth@127.0.0.1:1/skyoauth?connect_timeout=5&x={VALUE}"),
            &[VALUE][..],
        ),
        // An unencoded `?` in the database name starts the query.
        (
            format!("postgres://skyoauth@127.0.0.1:1/sky{KEY}?{VALUE}"),
            &[VALUE][..],
        ),
    ] {
        assert_rejected_at_trace(&url, UNSUPPORTED, secrets);
    }
}

/// A `?` typed for `&` would make the rest of the query part of the user or
/// database name, which the `connecting` line prints.
#[test]
fn migrate_rejects_a_second_question_mark_without_printing_the_query() {
    const SECRET: &str = "Sz-hqkwm";
    for url in [
        format!("postgres://127.0.0.1:1/skyoauth?user=bob?password={SECRET}"),
        format!("postgres://skyoauth@127.0.0.1:1/?dbname=x?password={SECRET}"),
    ] {
        assert_rejected_at_trace(&url, "must be percent-encoded", &[SECRET, "bob?"]);
    }
    let url = format!("postgres://127.0.0.1:1/skyoauth?user=bob%3Fpassword%3D{SECRET}");
    assert_rejected_at_trace(&url, "user or database name containing '?'", &[SECRET]);
}

/// A fragment silently drops the query parameters after it, `sslmode`
/// included.
#[test]
fn migrate_rejects_a_fragment_without_printing_it() {
    const HEAD: &str = "Hw-rmcx";
    const TAIL: &str = "Tq-zvbn";
    let url = format!(
        "postgres://skyoauth@127.0.0.1:1/skyoauth?password={HEAD}#{TAIL}&sslmode=verify-full"
    );
    assert_rejected_at_trace(&url, "has a '#' fragment", &[HEAD, TAIL]);
}

// ---------------------------------------------------------------------------
// Runtime-role split, PR 1 (`docs/proposals/runtime-role-split.md`, R3, R4,
// R4a and R7). Added by the coding session; everything below this line
// belongs to that change. None of these tests needs a database: the
// connections go to port 1 or 2 on loopback, which refuse them.
// ---------------------------------------------------------------------------

/// Letters, so they cannot match timestamp digits or a port.
const MIGRATE_SECRET: &str = "Mg-pxqzw";
const RUNTIME_SECRET: &str = "Rt-kvjnh";

/// [`run`] with a 1-second acquire timeout.
fn run_split(args: &[&str], env: &[(&str, &str)]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_skyoauth-service"));
    database_env::remove_database_settings(&mut command)
        .args(args)
        .env("SKYOAUTH_DATABASE_ACQUIRE_TIMEOUT_SECS", "1")
        .env("NO_COLOR", "1")
        .env("RUST_LOG", "info");
    for (key, value) in env {
        command.env(key, value);
    }
    command.output().unwrap()
}

fn split_migrate_url() -> String {
    format!("postgres://migrator:{MIGRATE_SECRET}@127.0.0.1:1/skyoauth")
}

fn split_runtime_url() -> String {
    format!("postgres://runtime:{RUNTIME_SECRET}@127.0.0.1:2/skyoauth")
}

fn assert_no_split_secret(text: &str) {
    for secret in [MIGRATE_SECRET, RUNTIME_SECRET, "postgres://"] {
        assert!(!text.contains(secret), "{secret} in {text}");
    }
}

const ONE_ROLE_WARNING: &str = "the guard triggers are a tripwire only";

#[test]
fn migrate_with_two_urls_connects_with_the_migrate_url() {
    let (migrate, runtime) = (split_migrate_url(), split_runtime_url());
    let output = run_split(
        &["migrate"],
        &[
            ("SKYOAUTH_DATABASE_MIGRATE_URL", &migrate),
            ("SKYOAUTH_DATABASE_URL", &runtime),
            ("SKYOAUTH_DATABASE_RUNTIME_ROLE", "skyoauth_runtime"),
        ],
    );
    assert_eq!(output.status.code(), Some(1));
    let text = output_without_timestamps(&output);
    assert!(text.contains("cannot connect to the database"), "{text}");
    assert!(text.contains("purpose: migrate,"), "{text}");
    assert!(text.contains("username: \"migrator\""), "{text}");
    assert!(text.contains("port: 1,"), "{text}");
    assert!(!text.contains("\"runtime\""), "{text}");
    assert!(!text.contains(ONE_ROLE_WARNING), "{text}");
    assert_no_split_secret(&text);
}

#[test]
fn migrate_without_the_migrate_url_falls_back_to_the_runtime_url_and_warns() {
    let runtime = split_runtime_url();
    for env in [
        &[("SKYOAUTH_DATABASE_URL", runtime.as_str())][..],
        &[
            ("SKYOAUTH_DATABASE_URL", runtime.as_str()),
            ("SKYOAUTH_DATABASE_MIGRATE_URL", ""),
            // Not read without the migrate URL.
            ("SKYOAUTH_DATABASE_RUNTIME_ROLE", "skyoauth_runtime"),
        ][..],
    ] {
        let output = run_split(&["migrate"], env);
        assert_eq!(output.status.code(), Some(1), "{env:?}");
        let text = output_without_timestamps(&output);
        let warning = text
            .lines()
            .find(|line| line.contains(ONE_ROLE_WARNING))
            .unwrap_or_else(|| panic!("no one-role WARN: {text}"));
        assert!(warning.contains("WARN"), "{warning}");
        assert!(
            warning.contains("SKYOAUTH_DATABASE_MIGRATE_URL is not set"),
            "{warning}"
        );
        assert!(text.contains("purpose: migrate,"), "{text}");
        assert!(text.contains("username: \"runtime\""), "{text}");
        assert!(text.contains("cannot connect to the database"), "{text}");
        assert_no_split_secret(&text);
    }
}

#[test]
fn migrate_with_the_migrate_url_and_no_runtime_role_is_refused_before_connecting() {
    let (migrate, runtime) = (split_migrate_url(), split_runtime_url());
    for env in [
        &[("SKYOAUTH_DATABASE_MIGRATE_URL", migrate.as_str())][..],
        &[
            ("SKYOAUTH_DATABASE_MIGRATE_URL", migrate.as_str()),
            ("SKYOAUTH_DATABASE_URL", &runtime),
            ("SKYOAUTH_DATABASE_RUNTIME_ROLE", ""),
        ][..],
    ] {
        let output = run_split(&["migrate"], env);
        assert_eq!(output.status.code(), Some(1), "{env:?}");
        let text = output_without_timestamps(&output);
        assert!(
            text.contains("SKYOAUTH_DATABASE_RUNTIME_ROLE is not set"),
            "{text}"
        );
        assert!(!text.contains("connecting"), "{text}");
        assert!(!text.contains(ONE_ROLE_WARNING), "{text}");
        assert_no_split_secret(&text);
    }
}

#[test]
fn migrate_refuses_pghostaddr_when_both_urls_are_set() {
    let (migrate, runtime) = (split_migrate_url(), split_runtime_url());
    let output = run_split(
        &["migrate"],
        &[
            ("SKYOAUTH_DATABASE_MIGRATE_URL", &migrate),
            ("SKYOAUTH_DATABASE_URL", &runtime),
            ("SKYOAUTH_DATABASE_RUNTIME_ROLE", "skyoauth_runtime"),
            ("PGHOSTADDR", "127.0.0.1"),
            ("RUST_LOG", "trace"),
        ],
    );
    assert_eq!(output.status.code(), Some(1));
    let text = output_without_timestamps(&output);
    assert!(text.contains("PGHOSTADDR is set while both"), "{text}");
    assert!(!text.contains("connecting"), "{text}");
    assert_no_split_secret(&text);
    // With the fallback alone, PGHOSTADDR keeps working as documented.
    let output = run_split(
        &["migrate"],
        &[
            ("SKYOAUTH_DATABASE_URL", &runtime),
            ("PGHOSTADDR", "127.0.0.1"),
        ],
    );
    let text = output_without_timestamps(&output);
    assert!(text.contains("cannot connect to the database"), "{text}");
    assert!(!text.contains("PGHOSTADDR is set"), "{text}");
}

#[test]
fn migrate_url_errors_name_the_migrate_variable_and_print_none_of_the_url() {
    let runtime = split_runtime_url();
    for (url, message) in [
        (
            format!("postgres://migrator:40417?{MIGRATE_SECRET}@127.0.0.1:1/skyoauth"),
            "SKYOAUTH_DATABASE_MIGRATE_URL has a character that must be percent-encoded",
        ),
        (
            format!("postgres://migrator@127.0.0.1:1/skyoauth?sslpassword={MIGRATE_SECRET}"),
            "SKYOAUTH_DATABASE_MIGRATE_URL has a query parameter that is not supported",
        ),
        (
            format!("mysql://migrator:{MIGRATE_SECRET}@127.0.0.1:1/skyoauth"),
            "SKYOAUTH_DATABASE_MIGRATE_URL is not a valid postgres://",
        ),
    ] {
        let output = run_split(
            &["migrate"],
            &[
                ("SKYOAUTH_DATABASE_MIGRATE_URL", &url),
                ("SKYOAUTH_DATABASE_URL", &runtime),
                ("SKYOAUTH_DATABASE_RUNTIME_ROLE", "skyoauth_runtime"),
                ("RUST_LOG", "trace"),
            ],
        );
        assert_eq!(output.status.code(), Some(1), "{url}");
        let text = output_without_timestamps(&output);
        assert!(text.contains(message), "{url}: {text}");
        assert!(!text.contains("connecting"), "{url}: {text}");
        for secret in [MIGRATE_SECRET, RUNTIME_SECRET, "migrator", "40417"] {
            assert!(!text.contains(secret), "{url}: {secret} in {text}");
        }
    }
}

/// Starts the server on an ephemeral port with `env` and no
/// `SKYOAUTH_DATABASE_URL`, and collects its log lines. The R7 WARN comes
/// before the server reads its database configuration, so the server logs
/// it and then exits 1 on the missing runtime URL (T10.1 PR 5); starting
/// it with a database is `serve_start.rs`'s. A server still running after
/// 60 seconds (one that started serving after all) is killed and the test
/// fails, rather than hanging.
fn server_start_lines(env: &[(&str, &str)]) -> String {
    use std::{
        process::Stdio,
        time::{Duration, Instant},
    };

    const DEADLINE: Duration = Duration::from_secs(60);
    let mut command = Command::new(env!("CARGO_BIN_EXE_skyoauth-service"));
    database_env::remove_database_settings(&mut command)
        .env("SKYOAUTH_ADDR", "127.0.0.1:0")
        .env("RUST_LOG", "info")
        .env("NO_COLOR", "1")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (key, value) in env {
        command.env(key, value);
    }
    let mut child = command.spawn().unwrap();
    let start = Instant::now();
    while child.try_wait().unwrap().is_none() {
        if start.elapsed() > DEADLINE {
            let _ = child.kill();
            let output = child.wait_with_output().unwrap();
            panic!(
                "the server did not exit within {DEADLINE:?}: {}",
                all_output(&output)
            );
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let output = child.wait_with_output().unwrap();
    let lines = all_output(&output);
    assert_eq!(output.status.code(), Some(1), "{lines}");
    assert!(
        lines.contains("SKYOAUTH_DATABASE_URL is not set"),
        "{lines}"
    );
    lines
}

#[test]
fn the_server_warns_when_the_migrate_url_is_in_its_environment() {
    let migrate = split_migrate_url();
    let lines = server_start_lines(&[("SKYOAUTH_DATABASE_MIGRATE_URL", &migrate)]);
    let warning = lines
        .lines()
        .find(|line| line.contains("SKYOAUTH_DATABASE_MIGRATE_URL is set in the server's"))
        .unwrap_or_else(|| panic!("no WARN: {lines}"));
    assert!(warning.contains("WARN"), "{warning}");
    assert_no_split_secret(&strip_timestamps(&lines));
    for env in [&[][..], &[("SKYOAUTH_DATABASE_MIGRATE_URL", "")][..]] {
        let lines = server_start_lines(env);
        assert!(!lines.contains("SKYOAUTH_DATABASE_MIGRATE_URL"), "{lines}");
    }
}
