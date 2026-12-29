//! Target `pkcs11`: the PKCS#11 key source of `remote` (`--key-source
//! pkcs11`, docs/proposals/operator-cli-pkcs11.md) against SoftHSM2, through
//! the built binary.
//!
//! Each test makes its own SoftHSM2 token store in a fresh temporary
//! directory, with a configuration file there that only the child
//! processes see (`SOFTHSM2_CONF` in the environment of each
//! `softhsm2-util` run and each run of the binary; this process's
//! environment is never changed). The keys are the shared TLS fixture's
//! (`tests/conformance/fixtures/_tls/tls.test-key.json`), imported into the
//! token as PKCS#8 files, so each signature is checked against the
//! fixture's certificates. The server is in-process: a `rustls` TLS 1.3
//! server on 127.0.0.1, port 0, with the fixture's `server_localhost` leaf,
//! client certificates required under `client_ca`, at the fixture's clock,
//! which answers the instance read and records the client's chain.
//!
//! - an Ed25519 and an ECDSA P-256 key on the token each sign a real
//!   handshake: exit 0, the fixture's leaf seen by the server;
//! - the module file: a symbolic link, a file its group or others may
//!   write, a directory or a missing file is exit 3; a copy the user owns
//!   is loaded; a file that is not a module is exit 1;
//! - the token: no present token, or two, with the label is exit 1;
//! - the PIN file: of another mode than 0600 exit 3, empty or of two lines
//!   exit 1; a wrong PIN is exit 1 and tried once, so the right PIN still
//!   logs in after it;
//! - the key objects: none, two private keys or no public key with the
//!   label, and a P-384, P-521 or RSA pair, are exit 1; a private key
//!   object beside the public key object of another key, of one ID (the
//!   test signature does not verify) or of two, is exit 1, and the pair
//!   itself imported the same way is taken; a pair that is not the first
//!   certificate's key is exit 1;
//! - a token that cannot sign once the handshake has begun (its store
//!   deleted after the server accepts) is exit 6, nothing sent;
//!
//! each refusal before any connection is made, and no run prints the PIN,
//! the security officer's PIN, the temporary directory or a byte of a
//! private key.
//!
//! What the tests need, each a failure when missing (never a skip):
//! `softhsm2-util` on the `PATH` and the SoftHSM2 module (Debian and
//! Ubuntu package `softhsm2`) at one of [`MODULES`]. The manifest gives the
//! target `test = false`: only a run that names it (`--test pkcs11`) builds
//! and runs it. An owner other than root or the user, which needs a file of
//! another owner, is checked by the library's unit test of the module
//! check, not here.

#![cfg(unix)]

use std::{
    fs,
    io::{self, Read as _, Write as _},
    net::{TcpListener, TcpStream},
    os::unix::fs::{PermissionsExt as _, symlink},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use rustls::{
    RootCertStore, ServerConfig, ServerConnection, StreamOwned,
    crypto::aws_lc_rs,
    pki_types::{CertificateDer, PrivateKeyDer, UnixTime, pem::PemObject as _},
    server::WebPkiClientVerifier,
    time_provider::TimeProvider,
    version::TLS13,
};
use serde_json::Value;

/// Where the SoftHSM2 module may be, in order: Debian and Ubuntu's link,
/// then the paths it links to on x86-64 and arm64. The first that exists
/// is resolved to the file itself (the binary refuses a link).
const MODULES: [&str; 3] = [
    "/usr/lib/softhsm/libsofthsm2.so",
    "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so",
    "/usr/lib/aarch64-linux-gnu/softhsm/libsofthsm2.so",
];

/// The user PIN of every token: never printed.
const PIN: &str = "8146-pin-sentinel";

/// The security officer's PIN: never printed either.
const SO_PIN: &str = "5203-so-sentinel";

/// The label of the token the runs name.
const TOKEN: &str = "skyoauth-test";

/// The label of the key objects the runs name.
const OBJECT: &str = "client";

/// An instance ID that parses: the server's answer.
const INSTANCE: &str = "019a9f3c-5b2e-7c41-9d8e-0000000c1001";

/// The fixture's clock (`clock_unix`), for the server.
const CLOCK: u64 = 1_780_272_000;

/// How long a server waits for its connection, and each read or write.
const TEST_WAIT: Duration = Duration::from_secs(20);

/// The line after the message of exit 6.
const UNCHANGED_NEXT: &str = "Nothing was changed by this command: it may be run again.\n";

/// The SoftHSM2 module, resolved to the file itself.
fn module() -> PathBuf {
    let found = MODULES
        .iter()
        .map(Path::new)
        .find(|path| path.exists())
        .unwrap_or_else(|| {
            panic!("no SoftHSM2 module at {MODULES:?}: install the softhsm2 package")
        });
    fs::canonicalize(found).unwrap()
}

/// The TLS fixture, parsed.
fn tls_fixture() -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("tests")
        .join("conformance")
        .join("fixtures")
        .join("_tls")
        .join("tls.test-key.json");
    serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap()
}

/// The member `member` of the fixture's certificate entry `name`.
fn entry<'a>(fixture: &'a Value, name: &str, member: &str) -> &'a str {
    fixture["certificates"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["name"] == name)
        .unwrap_or_else(|| panic!("no entry {name}"))[member]
        .as_str()
        .unwrap()
}

/// The DER of the fixture's certificate `name`.
fn certificate(fixture: &Value, name: &str) -> CertificateDer<'static> {
    CertificateDer::from_pem_slice(entry(fixture, name, "certificate").as_bytes()).unwrap()
}

/// A fresh directory under the system's temporary directory, removed when
/// dropped.
struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let path = std::env::temp_dir().join(format!(
            "skyoauth-operator-pkcs11-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    /// Writes `bytes` to the file `name` of mode `mode`, and returns its
    /// path.
    fn file(&self, name: &str, bytes: &[u8], mode: u32) -> PathBuf {
        let path = self.0.join(name);
        fs::write(&path, bytes).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// A finished run of the binary.
#[derive(Debug, PartialEq, Eq)]
struct Run {
    code: i32,
    stdout: String,
    stderr: String,
}

/// A refusal: exit `code`, `message` on standard error.
fn failed(code: i32, message: &str) -> Run {
    Run {
        code,
        stdout: String::new(),
        stderr: format!("skyoauth-operator: {message}\n"),
    }
}

/// The success of the instance read.
fn read_ok() -> Run {
    Run {
        code: 0,
        stdout: format!("instance_id: \"{INSTANCE}\"\nresult: ok\n"),
        stderr: String::new(),
    }
}

/// A SoftHSM2 token store of its own: the directory, its configuration
/// file, the fixture, the server CA and the PIN file (mode 0600). The
/// store starts with one token, [`TOKEN`], of [`PIN`].
struct Store {
    dir: TempDir,
    conf: PathBuf,
    fixture: Value,
    ca: PathBuf,
    pin_file: PathBuf,
    /// What no run may print: the directory, the PINs, each line of each
    /// private key imported.
    hidden: Vec<String>,
    /// The ID of the next object imported (`softhsm2-util` refuses an ID
    /// twice).
    next_id: u32,
}

impl Store {
    fn new() -> Self {
        let dir = TempDir::new();
        let tokens = dir.0.join("tokens");
        fs::create_dir(&tokens).unwrap();
        let conf = dir.file(
            "softhsm2.conf",
            format!(
                "directories.tokendir = {}\nobjectstore.backend = file\nlog.level = ERROR\n",
                tokens.display()
            )
            .as_bytes(),
            0o600,
        );
        let fixture = tls_fixture();
        let ca = dir.file(
            "ca.pem",
            entry(&fixture, "server_ca", "certificate").as_bytes(),
            0o600,
        );
        let pin_file = dir.file("pin", format!("{PIN}\n").as_bytes(), 0o600);
        let hidden = vec![
            dir.0.display().to_string(),
            PIN.to_owned(),
            SO_PIN.to_owned(),
            "sentinel".to_owned(),
        ];
        let store = Self {
            dir,
            conf,
            fixture,
            ca,
            pin_file,
            hidden,
            next_id: 1,
        };
        store.init_token(TOKEN);
        store
    }

    /// Runs `softhsm2-util` with `arguments` on this store; it must
    /// succeed.
    fn util(&self, arguments: &[&str]) {
        let output = Command::new("softhsm2-util")
            .args(arguments)
            .env("SOFTHSM2_CONF", &self.conf)
            .stdin(Stdio::null())
            .output()
            .unwrap_or_else(|error| {
                panic!("softhsm2-util cannot be run ({error}): install the softhsm2 package")
            });
        assert!(
            output.status.success(),
            "softhsm2-util {arguments:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    /// Adds a token labelled `label`, of [`PIN`], in the first free slot.
    fn init_token(&self, label: &str) {
        self.util(&[
            "--init-token",
            "--free",
            "--label",
            label,
            "--so-pin",
            SO_PIN,
            "--pin",
            PIN,
        ]);
    }

    /// Imports the private key of the fixture's entry `name` into
    /// [`TOKEN`] as the objects labelled `label`, the public key too
    /// unless `public` is false.
    fn import(&mut self, name: &str, label: &str, public: bool) {
        let id = format!("{:04x}", self.next_id);
        self.next_id += 1;
        self.import_as(name, label, public, &id);
    }

    /// [`Self::import`] with the objects' ID `id` (hexadecimal), which may
    /// be another pair's (`--force`).
    fn import_as(&mut self, name: &str, label: &str, public: bool, id: &str) {
        let pem = entry(&self.fixture, name, "private_key");
        self.hidden.extend(
            pem.lines()
                .filter(|line| !line.starts_with("-----"))
                .map(str::to_owned),
        );
        let file = self
            .dir
            .file(&format!("key-{id}.pem"), pem.as_bytes(), 0o600);
        let file = file.to_str().unwrap();
        let mut arguments = vec![
            "--import", file, "--token", TOKEN, "--label", label, "--id", id, "--pin", PIN,
            "--force",
        ];
        if !public {
            arguments.push("--no-public-key");
        }
        self.util(&arguments);
        fs::remove_file(file).unwrap();
    }

    /// The object files of the store's one token: SoftHSM2's file store
    /// keeps each object in a file of its own, `UUID.object`, beside the
    /// token's own `token.object`.
    fn object_files(&self) -> Vec<PathBuf> {
        let tokens: Vec<PathBuf> = fs::read_dir(self.dir.0.join("tokens"))
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        let [token] = tokens.as_slice() else {
            panic!("not one token directory: {tokens:?}");
        };
        let mut files: Vec<PathBuf> = fs::read_dir(token)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| {
                path.extension()
                    .is_some_and(|extension| extension == "object")
                    && !path.ends_with("token.object")
            })
            .collect();
        files.sort();
        files
    }

    /// Imports the key of the fixture's entry `name` as the objects
    /// labelled [`OBJECT`] of ID `id`, then removes its private key
    /// object, so that only its public key object stays. The private one
    /// is the new object file that does not hold the label: SoftHSM2
    /// encrypts a private object's attributes, its label included, and
    /// keeps a public object's in plain text.
    fn import_public_only(&mut self, name: &str, id: &str) {
        let before = self.object_files();
        self.import_as(name, OBJECT, true, id);
        let added: Vec<PathBuf> = self
            .object_files()
            .into_iter()
            .filter(|path| !before.contains(path))
            .collect();
        let (public, private): (Vec<&PathBuf>, Vec<&PathBuf>) = added.iter().partition(|path| {
            fs::read(path)
                .unwrap()
                .windows(OBJECT.len())
                .any(|window| window == OBJECT.as_bytes())
        });
        assert_eq!(
            (public.len(), private.len()),
            (1, 1),
            "not one public and one private object file: {added:?}"
        );
        fs::remove_file(private[0]).unwrap();
    }

    /// The fixture's certificate `name`, written to a file.
    fn cert(&self, name: &str) -> PathBuf {
        self.dir.file(
            &format!("{name}.pem"),
            entry(&self.fixture, name, "certificate").as_bytes(),
            0o600,
        )
    }

    /// Runs `remote status` at `endpoint` with `--cert` `cert` and the
    /// PKCS#11 flags: `module`, `token`, [`OBJECT`], `pin_file`. Checks
    /// that the run prints none of [`Self::hidden`].
    fn run(&self, endpoint: &str, cert: &Path, module: &Path, token: &str, pin_file: &Path) -> Run {
        let output = Command::new(env!("CARGO_BIN_EXE_skyoauth-operator"))
            .arg("remote")
            .arg("status")
            .args(["--endpoint", endpoint, "--instance-id", INSTANCE])
            .arg("--ca")
            .arg(&self.ca)
            .arg("--cert")
            .arg(cert)
            .args(["--key-source", "pkcs11", "--pkcs11-module"])
            .arg(module)
            .args(["--pkcs11-token", token, "--pkcs11-object", OBJECT])
            .arg("--pkcs11-pin-file")
            .arg(pin_file)
            .env("SOFTHSM2_CONF", &self.conf)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        let run = Run {
            code: output.status.code().unwrap(),
            stdout: String::from_utf8(output.stdout).unwrap(),
            stderr: String::from_utf8(output.stderr).unwrap(),
        };
        for needle in &self.hidden {
            assert!(
                !run.stdout.contains(needle.as_str()) && !run.stderr.contains(needle.as_str()),
                "{needle:?} is printed: {run:?}"
            );
        }
        run
    }

    /// [`Self::run`] with the default module, token and PIN file, against
    /// a listener that never accepts: the run must end before connecting
    /// (no connection is waiting once it has).
    fn refused(&self, cert: &Path) -> Run {
        self.refused_with(cert, &module(), TOKEN, &self.pin_file)
    }

    /// [`Self::refused`] with `module`, `token` and `pin_file`.
    fn refused_with(&self, cert: &Path, module: &Path, token: &str, pin_file: &Path) -> Run {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let endpoint = listener.local_addr().unwrap().to_string();
        let run = self.run(&endpoint, cert, module, token, pin_file);
        assert_eq!(
            listener.accept().map(drop).unwrap_err().kind(),
            io::ErrorKind::WouldBlock,
            "a connection was made: {run:?}"
        );
        run
    }

    /// [`Self::run`] with `module` against a server that answers the
    /// instance read; the run and the client chain the server saw.
    fn served_with(&self, cert: &Path, module: &Path) -> (Run, Vec<Vec<u8>>) {
        let server = Server::start(&self.fixture, || {});
        let run = self.run(&server.endpoint, cert, module, TOKEN, &self.pin_file);
        (run, server.seen())
    }
}

/// The fixture's clock, for the server.
#[derive(Debug)]
struct FixedTime;

impl TimeProvider for FixedTime {
    fn current_time(&self) -> Option<UnixTime> {
        Some(UnixTime::since_unix_epoch(Duration::from_secs(CLOCK)))
    }
}

/// The admin listener's TLS: 1.3 only, the `server_localhost` leaf, client
/// certificates required under `client_ca`, `http/1.1`, no tickets.
fn server_config(fixture: &Value) -> Arc<ServerConfig> {
    let provider = Arc::new(aws_lc_rs::default_provider());
    let mut roots = RootCertStore::empty();
    roots.add(certificate(fixture, "client_ca")).unwrap();
    let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .build()
        .unwrap();
    let key =
        PrivateKeyDer::from_pem_slice(entry(fixture, "server_localhost", "private_key").as_bytes())
            .unwrap();
    let mut config = ServerConfig::builder_with_details(provider, Arc::new(FixedTime))
        .with_protocol_versions(&[&TLS13])
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_single_cert(vec![certificate(fixture, "server_localhost")], key)
        .unwrap();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    config.send_tls13_tickets = 0;
    Arc::new(config)
}

/// A server of one connection on its own thread.
struct Server {
    endpoint: String,
    thread: thread::JoinHandle<Vec<Vec<u8>>>,
}

impl Server {
    /// Starts a server that runs `accepted` once it has accepted its
    /// connection, before the handshake, then answers the instance read
    /// with [`INSTANCE`].
    fn start(fixture: &Value, accepted: impl FnOnce() + Send + 'static) -> Self {
        let config = server_config(fixture);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = listener.local_addr().unwrap().to_string();
        listener.set_nonblocking(true).unwrap();
        let thread = thread::spawn(move || {
            let Some(socket) = accept_within(&listener) else {
                return Vec::new();
            };
            accepted();
            serve(socket, config)
        });
        Self { endpoint, thread }
    }

    /// The client's chain as the server saw it, once the connection ended:
    /// empty if the handshake did not end.
    fn seen(self) -> Vec<Vec<u8>> {
        self.thread.join().unwrap()
    }
}

/// The listener's first connection, or none within [`TEST_WAIT`].
fn accept_within(listener: &TcpListener) -> Option<TcpStream> {
    let deadline = Instant::now() + TEST_WAIT;
    loop {
        match listener.accept() {
            Ok((socket, _)) => {
                socket.set_nonblocking(false).unwrap();
                socket.set_read_timeout(Some(TEST_WAIT)).unwrap();
                socket.set_write_timeout(Some(TEST_WAIT)).unwrap();
                return Some(socket);
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                if Instant::now() > deadline {
                    return None;
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(error) => panic!("accept: {error}"),
        }
    }
}

/// Serves one TLS connection: the handshake, the request up to its empty
/// line, the instance identity and `close_notify`. The client's chain, or
/// nothing if the handshake failed.
fn serve(socket: TcpStream, config: Arc<ServerConfig>) -> Vec<Vec<u8>> {
    let mut stream = StreamOwned::new(ServerConnection::new(config).unwrap(), socket);
    while stream.conn.is_handshaking() {
        if stream.conn.complete_io(&mut stream.sock).is_err() {
            return Vec::new();
        }
    }
    let chain = stream
        .conn
        .peer_certificates()
        .unwrap_or_default()
        .iter()
        .map(|certificate| certificate.to_vec())
        .collect();
    let mut request = Vec::new();
    let mut byte = [0_u8; 1];
    while !request.ends_with(b"\r\n\r\n") {
        match stream.read(&mut byte) {
            Ok(1) => request.push(byte[0]),
            _ => return chain,
        }
    }
    let body = format!("{{\"instance_id\":\"{INSTANCE}\"}}");
    let answer = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: \
         close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(answer.as_bytes()).unwrap();
    stream.conn.send_close_notify();
    let _ = stream.flush();
    chain
}

// Mutants: a scheme other than the key's chosen, or the signature encoded
// otherwise (raw r||s for ECDSA); the digest not taken for ECDSA; the
// public key not the token's; the session dropped after the open.
#[test]
fn each_key_kind_on_the_token_signs_a_real_handshake() {
    for client in ["client_ed25519", "client_p256"] {
        let mut store = Store::new();
        store.import(client, OBJECT, true);
        let cert = store.cert(client);
        let (run, chain) = store.served_with(&cert, &module());
        assert_eq!(run, read_ok(), "{client}");
        assert_eq!(
            chain,
            [certificate(&store.fixture, client).to_vec()],
            "{client}"
        );
    }
}

// Mutants: a link followed; a module its group or others may write
// loaded; a copy the user owns refused; a file that does not load mapped
// to another exit than 1, or a missing one to another than 3.
#[test]
fn the_module_file_is_checked_before_it_is_loaded() {
    let mut store = Store::new();
    store.import("client_ed25519", OBJECT, true);
    let cert = store.cert("client_ed25519");
    let real = module();
    let link = store.dir.0.join("link.so");
    symlink(&real, &link).unwrap();
    let pin = &store.pin_file;
    assert_eq!(
        store.refused_with(&cert, &link, TOKEN, pin),
        failed(3, "--pkcs11-module: a symbolic link, not the file itself")
    );
    let bytes = fs::read(&real).unwrap();
    for mode in [0o775, 0o757, 0o664, 0o646] {
        let copy = store.dir.file("writable.so", &bytes, mode);
        assert_eq!(
            store.refused_with(&cert, &copy, TOKEN, pin),
            failed(
                3,
                "--pkcs11-module: the file can be written by its group or others"
            ),
            "{mode:o}"
        );
    }
    // The user's own copy, of mode 0755 or 0600: loaded, and it signs.
    for mode in [0o755, 0o600] {
        let copy = store.dir.file("own.so", &bytes, mode);
        let (run, chain) = store.served_with(&cert, &copy);
        assert_eq!(run, read_ok(), "{mode:o}");
        assert_eq!(chain.len(), 1, "{mode:o}");
    }
    let garbage = store.dir.file("garbage.so", b"not a module\n", 0o644);
    assert_eq!(
        store.refused_with(&cert, &garbage, TOKEN, pin),
        failed(
            1,
            "--pkcs11-module: the file cannot be loaded as a PKCS#11 module"
        )
    );
    assert_eq!(
        store.refused_with(&cert, &store.dir.0, TOKEN, pin),
        failed(3, "--pkcs11-module: not a regular file")
    );
    assert_eq!(
        store.refused_with(&cert, &store.dir.0.join("none.so"), TOKEN, pin),
        failed(
            3,
            "--pkcs11-module: the file cannot be read (entity not found)"
        )
    );
}

// Mutants: the first token of several with the label taken; a token
// matched by a prefix of its label, or with its padding.
#[test]
fn the_token_is_the_one_present_token_of_the_label() {
    let mut store = Store::new();
    store.import("client_ed25519", OBJECT, true);
    let cert = store.cert("client_ed25519");
    let pin = store.pin_file.clone();
    for label in ["skyoauth", "skyoauth-test2", "other"] {
        assert_eq!(
            store.refused_with(&cert, &module(), label, &pin),
            failed(1, "--pkcs11-token: no present token has this label"),
            "{label}"
        );
    }
    store.init_token(TOKEN);
    assert_eq!(
        store.refused(&cert),
        failed(
            1,
            "--pkcs11-token: more than one present token has this label"
        )
    );
}

// Mutants: a wrong PIN tried again (or a lockout risked); a PIN file of
// another mode read; a second line or an empty file taken; the PIN printed.
#[test]
fn the_pin_file_is_checked_and_its_pin_tried_once() {
    let mut store = Store::new();
    store.import("client_p256", OBJECT, true);
    let cert = store.cert("client_p256");
    let wrong = store.dir.file("wrong", b"1111-pin-sentinel\n", 0o600);
    assert_eq!(
        store.refused_with(&cert, &module(), TOKEN, &wrong),
        failed(
            1,
            "--pkcs11-pin-file: the token refused the PIN (tried once and not again, so as not \
             to lock the token)"
        )
    );
    // Not locked: the right PIN logs in.
    let (run, _) = store.served_with(&cert, &module());
    assert_eq!(run, read_ok());
    // The PIN with no final newline is the same PIN.
    let bare = store.dir.file("bare", PIN.as_bytes(), 0o600);
    let server = Server::start(&store.fixture, || {});
    assert_eq!(
        store.run(&server.endpoint, &cert, &module(), TOKEN, &bare),
        read_ok()
    );
    assert_eq!(server.seen().len(), 1);
    for mode in [0o644, 0o640, 0o400] {
        let file = store
            .dir
            .file("pin-mode", format!("{PIN}\n").as_bytes(), mode);
        assert_eq!(
            store.refused_with(&cert, &module(), TOKEN, &file),
            failed(3, "--pkcs11-pin-file: the file's mode is not exactly 0600"),
            "{mode:o}"
        );
    }
    let link = store.dir.0.join("pin-link");
    symlink(&store.pin_file, &link).unwrap();
    assert_eq!(
        store.refused_with(&cert, &module(), TOKEN, &link),
        failed(3, "--pkcs11-pin-file: a symbolic link, not the file itself")
    );
    let form = failed(
        1,
        "--pkcs11-pin-file: the file is not one line of UTF-8 text: at most one final newline \
         and no other control character",
    );
    for text in [
        format!("{PIN}\n{PIN}\n"),
        format!("{PIN}\n\n"),
        format!("{PIN}\r\n"),
    ] {
        let file = store.dir.file("pin-form", text.as_bytes(), 0o600);
        assert_eq!(
            store.refused_with(&cert, &module(), TOKEN, &file),
            form,
            "{text:?}"
        );
    }
    for text in ["", "\n"] {
        let file = store.dir.file("pin-empty", text.as_bytes(), 0o600);
        assert_eq!(
            store.refused_with(&cert, &module(), TOKEN, &file),
            failed(1, "--pkcs11-pin-file: the file holds no PIN"),
            "{text:?}"
        );
    }
}

// Mutants: the first of two private keys taken; a pair without its public
// key object taken (the public key read from elsewhere); a P-384, P-521 or
// RSA pair taken.
#[test]
fn the_key_objects_are_one_pair_of_a_kind_the_client_signs_with() {
    let mut store = Store::new();
    let cert = store.cert("client_ed25519");
    assert_eq!(
        store.refused(&cert),
        failed(1, "--pkcs11-object: no private key object has this label")
    );
    store.import("client_ed25519", "other", true);
    assert_eq!(
        store.refused(&cert),
        failed(1, "--pkcs11-object: no private key object has this label")
    );
    store.import("client_ed25519", OBJECT, false);
    assert_eq!(
        store.refused(&cert),
        failed(1, "--pkcs11-object: no public key object has this label")
    );
    store.import("client_ed25519", OBJECT, false);
    assert_eq!(
        store.refused(&cert),
        failed(
            1,
            "--pkcs11-object: more than one private key object has this label"
        )
    );
    for client in ["client_p384", "client_p521", "client_rsa2048"] {
        let mut store = Store::new();
        store.import(client, OBJECT, true);
        let cert = store.cert(client);
        assert_eq!(
            store.refused(&cert),
            failed(
                1,
                "--pkcs11-object: the key objects are not an Ed25519 or ECDSA P-256 key pair of \
                 one kind"
            ),
            "{client}"
        );
    }
}

// Mutants: the key objects paired by their label alone (the test signature
// not made, or not verified); their IDs not compared, or an ID compared
// with none.
#[test]
fn the_private_and_public_key_objects_are_one_key_pair() {
    for (private, public) in [
        ("client_ed25519_mismatched_key", "client_ed25519"),
        ("client_rsa_ca_p256", "client_p256"),
    ] {
        // Of one ID: the test signature does not verify.
        let mut store = Store::new();
        store.import_public_only(public, "0a");
        store.import_as(private, OBJECT, false, "0a");
        let cert = store.cert(public);
        assert_eq!(
            store.refused(&cert),
            failed(
                1,
                "--pkcs11-object: the private and public key objects are not one key pair: a \
                 test signature does not verify"
            ),
            "{private}"
        );
        // Of two IDs: refused before the test signature.
        let mut store = Store::new();
        store.import_public_only(public, "0a");
        store.import_as(private, OBJECT, false, "0b");
        assert_eq!(
            store.refused(&store.cert(public)),
            failed(
                1,
                "--pkcs11-object: the private and public key objects have different IDs (CKA_ID)"
            ),
            "{private}"
        );
        // The pair itself, its private object and its public object
        // imported apart under one ID, is taken: the removal of the other
        // private object leaves the store as SoftHSM2 reads it.
        let mut store = Store::new();
        store.import_public_only(public, "0a");
        store.import_as(public, OBJECT, false, "0a");
        let (run, chain) = store.served_with(&store.cert(public), &module());
        assert_eq!(run, read_ok(), "{public}");
        assert_eq!(chain.len(), 1, "{public}");
    }
}

// Mutants: the token's key not matched with the first certificate, or
// matched after a connection is made.
#[test]
fn a_token_key_that_is_not_the_certificates_is_refused_before_any_connection() {
    for (key, cert) in [
        ("client_ed25519", "client_p256"),
        ("client_p256", "client_ed25519"),
        ("client_ed25519_mismatched_key", "client_ed25519"),
    ] {
        let mut store = Store::new();
        store.import(key, OBJECT, true);
        let cert = store.cert(cert);
        assert_eq!(
            store.refused(&cert),
            failed(
                1,
                "--pkcs11-object: the key is not the key of the first --cert certificate"
            ),
            "{key}"
        );
    }
}

// Mutants: a signing failure retried, mapped to another exit than 6, or
// sent as an empty signature.
#[test]
fn a_token_that_does_not_sign_ends_the_handshake_with_nothing_sent() {
    for client in ["client_ed25519", "client_p256"] {
        let mut store = Store::new();
        store.import(client, OBJECT, true);
        let cert = store.cert(client);
        let tokens = store.dir.0.join("tokens");
        let server = Server::start(&store.fixture, move || {
            fs::remove_dir_all(&tokens).unwrap();
        });
        assert_eq!(
            store.run(&server.endpoint, &cert, &module(), TOKEN, &store.pin_file),
            Run {
                code: 6,
                stdout: String::new(),
                stderr: format!(
                    "skyoauth-operator: remote status: nothing was sent: the TLS handshake \
                     failed: --pkcs11-object: the token did not sign the handshake\n\
                     {UNCHANGED_NEXT}"
                ),
            },
            "{client}"
        );
        assert!(server.seen().is_empty(), "{client}");
    }
}
