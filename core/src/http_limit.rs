//! Bodies of HTTP answers, read up to a limit of size and of time.
//!
//! `response.json()` and `response.text()` read whatever the server sends: a node or an
//! indexer that answers with gigabytes, by fault or on purpose, would fill the memory
//! until the app stops. Every body is therefore read here, up to a limit, and refused
//! beyond it. `clippy.toml` forbids reqwest's own `json`, `text` and `bytes`, so that a
//! new call cannot read without a limit by oversight. Found in audit round 34.
//!
//! Reading a body by hand changes one thing in reqwest: the timeout of the client then
//! applies to each read, no longer to the body as a whole. Measured: a body sent one
//! byte at a time outlives a 400 ms client timeout for as long as the server likes,
//! where `text()` gives up after 400 ms. The time a body takes is therefore limited
//! here too. Otherwise a node could accept a transaction and then keep the app waiting
//! for the end of its answer, with no word to the user that the transaction is out.

use std::io::Read;
use std::time::{Duration, Instant};

use serde::de::DeserializeOwned;

/// The largest body read by [`Limited`]: about twenty times the largest answer measured
/// from the services the app calls (1.5 MiB, a list of validators). A history or a list
/// of tokens grows with the account, hence the margin; beyond it, it is not an answer.
pub const MAX_BODY: u64 = 32 * 1024 * 1024;

/// The longest a body may take to arrive once its head is there, whatever its size. The
/// timeouts of the clients go from 6 to 45 seconds, 30 for most of them.
pub const MAX_TIME: Duration = Duration::from_secs(30);

/// Why a body was not read. The texts are technical and in English, like those of the
/// libraries they stand in for: they only show up after the caller's own message.
#[derive(Debug)]
pub enum BodyError {
    /// Longer than the limit.
    TooLarge,
    /// Not complete when the time allowed ran out.
    TooSlow,
    /// The connection failed. Only the kind of the failure is kept: the error of the
    /// HTTP library can name the address called, and some addresses hold an API key.
    Read(std::io::ErrorKind),
    /// Complete, but not the JSON expected.
    Json(serde_json::Error),
}

impl std::fmt::Display for BodyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::TooLarge => "response body larger than the limit",
            Self::TooSlow => "response body too slow to arrive",
            Self::Read(_) => "error reading response body",
            Self::Json(_) => "error decoding response body",
        })
    }
}

impl std::error::Error for BodyError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Json(error) => Some(error),
            _ => None,
        }
    }
}

/// Reads `body` to its end: at most `max` bytes, within [`MAX_TIME`]. Nothing beyond
/// the limit is kept in memory.
pub fn read(body: impl Read, max: u64) -> Result<Vec<u8>, BodyError> {
    read_within(body, max, MAX_TIME)
}

/// [`read`] with the time allowed as a parameter. The time is checked between two reads:
/// one read of an HTTP body is itself bounded by the timeout of its client.
fn read_within(mut body: impl Read, max: u64, time: Duration) -> Result<Vec<u8>, BodyError> {
    let started = Instant::now();
    let mut bytes = Vec::new();
    let mut chunk = [0u8; 16 * 1024];
    loop {
        let read = match body.read(&mut chunk) {
            Ok(0) => return Ok(bytes),
            Ok(read) => read,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(BodyError::Read(error.kind())),
        };
        if bytes.len() as u64 + read as u64 > max {
            return Err(BodyError::TooLarge);
        }
        bytes.extend_from_slice(&chunk[..read]);
        if started.elapsed() > time {
            return Err(BodyError::TooSlow);
        }
    }
}

/// The body of an HTTP answer, read up to [`MAX_BODY`] and within [`MAX_TIME`]: in
/// place of reqwest's `json()` and `text()`, with the same results on a body that fits.
pub trait Limited: Sized {
    /// The body, whatever it holds.
    fn bytes_limited(self) -> Result<Vec<u8>, BodyError>;

    /// The body as JSON.
    fn json_limited<T: DeserializeOwned>(self) -> Result<T, BodyError> {
        serde_json::from_slice(&self.bytes_limited()?).map_err(BodyError::Json)
    }

    /// The body as text. As with reqwest, a byte that is not UTF-8 becomes the
    /// replacement character and a leading byte order mark is dropped. Unlike reqwest,
    /// another encoding announced by the server is not followed: these texts are JSON,
    /// hexadecimal or error pages searched for ASCII words.
    fn text_limited(self) -> Result<String, BodyError> {
        let bytes = self.bytes_limited()?;
        let text = String::from_utf8_lossy(&bytes);
        Ok(text.strip_prefix('\u{feff}').unwrap_or(&text).to_string())
    }
}

impl Limited for reqwest::blocking::Response {
    fn bytes_limited(self) -> Result<Vec<u8>, BodyError> {
        read(self, MAX_BODY)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn a_body_is_read_up_to_the_limit_and_refused_beyond() {
        assert_eq!(read(&b"abcd"[..], 4).unwrap(), b"abcd");
        assert_eq!(read(&b""[..], 0).unwrap(), b"");
        assert!(matches!(read(&b"abcde"[..], 4), Err(BodyError::TooLarge)));
        // Longer than one read of the loop, on both sides of the limit.
        let long = vec![7u8; 50_000];
        assert_eq!(read(&long[..], 50_000).unwrap(), long);
        assert!(matches!(read(&long[..], 49_999), Err(BodyError::TooLarge)));
        // A body that never ends is refused once the limit is passed, not read forever.
        assert!(matches!(
            read(std::io::repeat(7), 1024),
            Err(BodyError::TooLarge)
        ));
    }

    /// Gives one byte per read, each after a pause.
    struct Drip {
        left: usize,
        pause: Duration,
    }

    impl Read for Drip {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            if self.left == 0 {
                return Ok(0);
            }
            std::thread::sleep(self.pause);
            self.left -= 1;
            buffer[0] = b'1';
            Ok(1)
        }
    }

    #[test]
    fn a_body_that_drips_is_given_up_after_the_time_allowed() {
        let drip = |left| Drip {
            left,
            pause: Duration::from_millis(20),
        };
        // Three seconds of body against 200 ms allowed.
        let started = Instant::now();
        assert!(matches!(
            read_within(drip(150), 1024, Duration::from_millis(200)),
            Err(BodyError::TooSlow)
        ));
        assert!(started.elapsed() < Duration::from_secs(2));
        // A slow body that ends in time is read whole.
        assert_eq!(
            read_within(drip(3), 1024, Duration::from_secs(20)).unwrap(),
            b"111"
        );
    }

    #[test]
    fn a_failed_read_keeps_only_its_kind() {
        struct Broken;
        impl Read for Broken {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::new(
                    std::io::ErrorKind::ConnectionReset,
                    "https://example.org/v2/SECRET-KEY",
                ))
            }
        }
        let error = read(Broken, 1024).unwrap_err();
        assert!(matches!(
            error,
            BodyError::Read(std::io::ErrorKind::ConnectionReset)
        ));
        assert!(!format!("{:#}", anyhow::Error::new(error)).contains("SECRET"));
    }

    /// One answer on a local port: the head, then each piece after `pause`.
    fn serve(pieces: Vec<Vec<u8>>, pause: Duration) -> String {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            let Ok((mut stream, _)) = listener.accept() else {
                return;
            };
            let _ = stream.set_nodelay(true);
            let (mut request, mut buffer) = (Vec::new(), [0u8; 1024]);
            while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                match stream.read(&mut buffer) {
                    Ok(read) if read > 0 => request.extend_from_slice(&buffer[..read]),
                    _ => return,
                }
            }
            let head =
                b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\nconnection: close\r\n\r\n";
            if stream.write_all(head).is_err() {
                return;
            }
            for piece in pieces {
                std::thread::sleep(pause);
                if stream.write_all(&piece).is_err() || stream.flush().is_err() {
                    return;
                }
            }
        });
        url
    }

    /// A real answer from the local server, through a client whose own timeout is far.
    fn answer(pieces: Vec<Vec<u8>>, pause: Duration) -> reqwest::blocking::Response {
        reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(30))
            .no_proxy()
            .build()
            .unwrap()
            .get(serve(pieces, pause))
            .send()
            .unwrap()
    }

    #[test]
    fn a_real_answer_is_read_as_json_and_as_text() {
        let json = br#"{"result":["a",1]}"#.to_vec();
        let value: serde_json::Value = answer(vec![json.clone()], Duration::ZERO)
            .json_limited()
            .unwrap();
        assert_eq!(value["result"][1], 1);
        assert_eq!(
            answer(vec![json], Duration::ZERO).text_limited().unwrap(),
            r#"{"result":["a",1]}"#
        );
        // The JSON error keeps its cause, as reqwest's did.
        let error = answer(vec![b"<html>".to_vec()], Duration::ZERO)
            .json_limited::<serde_json::Value>()
            .unwrap_err();
        assert!(matches!(error, BodyError::Json(_)));
        assert!(format!("{:#}", anyhow::Error::new(error))
            .starts_with("error decoding response body: expected value"));
        // Text: byte order mark dropped, a byte that is not UTF-8 replaced.
        assert_eq!(
            answer(vec![b"\xEF\xBB\xBFab\xFFc".to_vec()], Duration::ZERO)
                .text_limited()
                .unwrap(),
            "ab\u{fffd}c"
        );
    }

    #[test]
    fn a_real_answer_is_refused_beyond_the_size_or_the_time() {
        // 64 KiB in four pieces against a limit of 50,000 bytes.
        let pieces = vec![vec![b'1'; 16 * 1024]; 4];
        assert!(matches!(
            read(answer(pieces.clone(), Duration::ZERO), 50_000),
            Err(BodyError::TooLarge)
        ));
        assert_eq!(
            read(answer(pieces, Duration::ZERO), 64 * 1024)
                .unwrap()
                .len(),
            64 * 1024
        );
        // Three seconds of body, one byte at a time, against 300 ms allowed: the
        // client's own timeout (30 s per read) would never end it.
        let started = Instant::now();
        assert!(matches!(
            read_within(
                answer(vec![b"1".to_vec(); 60], Duration::from_millis(50)),
                1024,
                Duration::from_millis(300)
            ),
            Err(BodyError::TooSlow)
        ));
        assert!(started.elapsed() < Duration::from_millis(2500));
    }
}
