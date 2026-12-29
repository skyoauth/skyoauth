//! Self-tests of the request parser of the mocks' loopback server
//! (`skyoauth_scenarios::mock_http::read_request`): its head limit holds
//! whatever the reads return, and body bytes read with the head do not
//! count toward it. A reader that hands out chosen chunks stands in for the
//! socket, so each split is exact. A helper's tests, not scenario tests:
//! no name here matches `a\d\d_`.

use std::{collections::VecDeque, io::Read};

use skyoauth_scenarios::mock_http::{MAX_BODY, MAX_HEAD, ReadError, read_request};

/// Returns its chunks one per read (a chunk longer than the caller's
/// buffer over several reads), then the end of the stream.
struct Chunks(VecDeque<Vec<u8>>);

impl Read for Chunks {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let Some(chunk) = self.0.front_mut() else {
            return Ok(0);
        };
        let n = chunk.len().min(buf.len());
        buf[..n].copy_from_slice(&chunk[..n]);
        chunk.drain(..n);
        if chunk.is_empty() {
            self.0.pop_front();
        }
        Ok(n)
    }
}

/// `bytes` cut at each of `cuts` (ascending offsets).
fn split(bytes: &[u8], cuts: &[usize]) -> Chunks {
    let mut chunks = VecDeque::new();
    let mut start = 0;
    for &cut in cuts.iter().chain([&bytes.len()]) {
        chunks.push_back(bytes[start..cut].to_vec());
        start = cut;
    }
    Chunks(chunks)
}

/// A head of exactly `length` bytes before its `CRLF CRLF`.
fn head(method: &str, length: usize, extra: &str) -> Vec<u8> {
    let start = format!("{method} /jwks HTTP/1.1\r\n{extra}x-pad: ");
    assert!(length > start.len());
    let mut head = start.into_bytes();
    head.resize(length, b'a');
    head.extend_from_slice(b"\r\n\r\n");
    head
}

fn outcome(chunks: Chunks) -> Result<(String, usize), ReadError> {
    let mut chunks = chunks;
    read_request(&mut chunks).map(|r| (r.target, r.body.len()))
}

fn refused(status: u16) -> Result<(String, usize), ReadError> {
    Err(ReadError::Refused {
        status,
        line: "GET /jwks HTTP/1.1".to_owned(),
    })
}

#[test]
fn a_head_of_the_limit_is_read_however_it_is_split() {
    let bytes = head("GET", MAX_HEAD, "");
    let ok = Ok(("/jwks".to_owned(), 0));
    // One chunk, the parser's own 4096-byte reads, the terminator alone,
    // a chunk ending in `CRLF CR`, single bytes at the end.
    for cuts in [
        vec![],
        vec![MAX_HEAD],
        vec![MAX_HEAD + 3],
        vec![MAX_HEAD + 1, MAX_HEAD + 2, MAX_HEAD + 3],
        vec![100, MAX_HEAD - 1, MAX_HEAD + 3],
    ] {
        assert_eq!(outcome(split(&bytes, &cuts)), ok, "cuts {cuts:?}");
    }
}

#[test]
fn a_head_over_the_limit_is_refused_however_it_is_split() {
    let bytes = head("GET", MAX_HEAD + 1, "");
    // The last chunk carries the end of the head and its terminator, so
    // the limit is first passed by a read that also completes the head.
    for cuts in [
        vec![],
        vec![MAX_HEAD - 10],
        vec![MAX_HEAD + 1],
        vec![MAX_HEAD + 4],
        vec![4096, 8192],
    ] {
        assert_eq!(outcome(split(&bytes, &cuts)), refused(431), "cuts {cuts:?}");
    }
    // No terminator ever: refused once the head cannot fit any more.
    let endless = vec![b'a'; MAX_HEAD + 4];
    let mut unterminated = b"GET /jwks HTTP/1.1\r\n".to_vec();
    unterminated.extend_from_slice(&endless);
    assert_eq!(outcome(split(&unterminated, &[])), refused(431));
}

#[test]
fn body_bytes_read_with_the_head_do_not_count_toward_it() {
    let body = vec![b'b'; 30_000];
    for length in [60, MAX_HEAD] {
        let mut bytes = head(
            "POST",
            length,
            &format!("content-length: {}\r\n", body.len()),
        );
        bytes.extend_from_slice(&body);
        let ok = Ok(("/jwks".to_owned(), body.len()));
        // The whole request in one chunk, and head and body cut apart.
        assert_eq!(outcome(split(&bytes, &[])), ok, "head {length}");
        assert_eq!(outcome(split(&bytes, &[length + 4])), ok, "head {length}");
        assert_eq!(outcome(split(&bytes, &[length + 2])), ok, "head {length}");
    }
    let mut small = head("POST", 60, "content-length: 5\r\n");
    small.extend_from_slice(b"hello");
    let mut reader = split(&small, &[]);
    assert_eq!(read_request(&mut reader).unwrap().body, b"hello");
}

#[test]
fn other_refusals_and_a_closed_stream() {
    let line = |text: &str| text.to_owned();
    let mut over = head("POST", 60, &format!("content-length: {}\r\n", MAX_BODY + 1));
    over.extend_from_slice(b"x");
    assert_eq!(
        outcome(split(&over, &[])),
        Err(ReadError::Refused {
            status: 413,
            line: line("POST /jwks HTTP/1.1")
        })
    );
    let chunked = head("POST", 60, "transfer-encoding: chunked\r\n");
    assert_eq!(
        outcome(split(&chunked, &[])),
        Err(ReadError::Refused {
            status: 501,
            line: line("POST /jwks HTTP/1.1")
        })
    );
    assert_eq!(
        outcome(split(b"NONSENSE\r\n\r\n", &[])),
        Err(ReadError::Refused {
            status: 400,
            line: line("NONSENSE")
        })
    );
    assert_eq!(
        outcome(split(b"GET /jwks HTTP/1.1\r\n", &[])),
        Err(ReadError::Closed)
    );
    let mut short = head("POST", 60, "content-length: 10\r\n");
    short.extend_from_slice(b"12345");
    assert_eq!(outcome(split(&short, &[])), Err(ReadError::Closed));
}
