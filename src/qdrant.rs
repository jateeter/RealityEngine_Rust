//! The Qdrant snapshot store's client (RealityEngine_CI#900, SURFACE_SPEC "The
//! Qdrant store"): https only, the lane CA alone and this instance's
//! certificate when the lane is on, the system's roots otherwise.
//!
//! It is blocking on purpose. The snapshot store is called under the engine
//! lock, as C++ calls it, and Qdrant is not a clock participant, so a call
//! carries no `RE-Clock` and never moves the engine's clock: none of the PE
//! client's clocked, async machinery applies.

use std::io::{ErrorKind, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, StreamOwned};
use serde_json::{Value, json};

const TIMEOUT: Duration = Duration::from_secs(30);

pub(crate) struct Qdrant {
    host: String,
    port: u16,
    /// Any path the URL carries before `/collections`.
    prefix: String,
    pub(crate) collection: String,
    pub(crate) instance: String,
    ready: AtomicBool,
    config: OnceLock<Result<Arc<ClientConfig>, String>>,
}

impl Qdrant {
    /// From `RE_SNAPSHOT_STORE=qdrant:<url>`: None unless the URL is https.
    pub(crate) fn new(url: &str, collection: String, instance: String) -> Option<Self> {
        let rest = url.trim_end_matches('/').strip_prefix("https://")?;
        let (authority, prefix) = match rest.find('/') {
            Some(i) => (&rest[..i], rest[i..].to_owned()),
            None => (rest, String::new()),
        };
        let (host, port) = match authority.rsplit_once(':') {
            Some((h, p)) => (h.to_owned(), p.parse().ok()?),
            None => (authority.to_owned(), 443),
        };
        if host.is_empty() {
            return None;
        }
        Some(Self {
            host,
            port,
            prefix,
            collection,
            instance,
            ready: AtomicBool::new(false),
            config: OnceLock::new(),
        })
    }

    fn tls(&self) -> Result<Arc<ClientConfig>, String> {
        self.config
            .get_or_init(|| {
                let config = if crate::tls::lane_on() {
                    let ca = std::env::var("RE_TLS_CA").unwrap_or_default();
                    let crl = std::env::var("RE_TLS_CRL")
                        .ok()
                        .filter(|v| !v.trim().is_empty());
                    let own = crate::tls::Settings::serving().ok().flatten();
                    crate::tls::internal_client_config(ca.trim(), &crl, own.as_ref())
                } else {
                    crate::tls::external_client_config()
                };
                config.map(Arc::new)
            })
            .clone()
    }

    /// One call: Qdrant's `result`, or why there is none.
    pub(crate) fn call(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
    ) -> Result<Value, String> {
        let raw = self
            .exchange(method, path, body)
            .map_err(|e| format!("Qdrant: {e}"))?;
        let doc: Value = serde_json::from_slice(&raw)
            .map_err(|_| "Qdrant answered something that is not JSON".to_owned())?;
        if doc["status"] != "ok" {
            let why = doc["status"]["error"].as_str().unwrap_or("an error");
            return Err(format!("Qdrant: {why}"));
        }
        Ok(doc["result"].clone())
    }

    fn exchange(&self, method: &str, path: &str, body: Option<&Value>) -> Result<Vec<u8>, String> {
        // Every address the name resolves to, in turn: `localhost` is ::1 first
        // on a Mac, and a Qdrant may listen on IPv4 alone.
        let addresses: Vec<_> = (self.host.as_str(), self.port)
            .to_socket_addrs()
            .map_err(|e| format!("{}: {e}", self.host))?
            .collect();
        let mut last = format!("{}: no address", self.host);
        let mut connected = None;
        for address in &addresses {
            match TcpStream::connect_timeout(address, TIMEOUT) {
                Ok(tcp) => {
                    connected = Some(tcp);
                    break;
                }
                Err(e) => last = format!("{address}: {e}"),
            }
        }
        let tcp = connected.ok_or(last)?;
        tcp.set_read_timeout(Some(TIMEOUT))
            .map_err(|e| e.to_string())?;
        tcp.set_write_timeout(Some(TIMEOUT))
            .map_err(|e| e.to_string())?;
        let name = ServerName::try_from(self.host.clone()).map_err(|e| e.to_string())?;
        let connection = ClientConnection::new(self.tls()?, name).map_err(|e| e.to_string())?;
        let mut stream = StreamOwned::new(connection, tcp);
        let payload = body.map(Value::to_string).unwrap_or_default();
        let request = format!(
            "{method} {}{path} HTTP/1.1\r\nHost: {}:{}\r\nAccept: application/json\r\n\
             Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
            self.prefix,
            self.host,
            self.port,
            payload.len()
        );
        stream
            .write_all(request.as_bytes())
            .and_then(|()| stream.flush())
            .map_err(|e| e.to_string())?;
        let mut raw = Vec::new();
        match stream.read_to_end(&mut raw) {
            Ok(_) => {}
            // A peer that closes without close_notify, after the whole answer.
            Err(e) if e.kind() == ErrorKind::UnexpectedEof && !raw.is_empty() => {}
            Err(e) => return Err(e.to_string()),
        }
        response_body(&raw)
    }

    /// The collection, created on first use when absent; an existing one is
    /// used as it is. Nothing happens at boot.
    pub(crate) fn ensure_collection(&self) -> Result<(), String> {
        if self.ready.load(Ordering::Acquire) {
            return Ok(());
        }
        let c = &self.collection;
        let exists = self.call("GET", &format!("/collections/{c}/exists"), None)?;
        if exists["exists"] != true {
            self.call(
                "PUT",
                &format!("/collections/{c}"),
                Some(&json!({ "sparse_vectors": { "isre": {} } })),
            )?;
            self.call(
                "PUT",
                &format!("/collections/{c}/index?wait=true"),
                Some(&json!({ "field_name": "instance", "field_schema": "keyword" })),
            )?;
        }
        self.ready.store(true, Ordering::Release);
        Ok(())
    }

    /// The point id: the UUID formed from the first 16 bytes of
    /// sha256(`<instance uuid>:<snapshot id>`).
    pub(crate) fn point_id(&self, id: &str) -> String {
        let h = crate::kline::sha256_hex(format!("{}:{id}", self.instance).as_bytes());
        format!(
            "{}-{}-{}-{}-{}",
            &h[0..8],
            &h[8..12],
            &h[12..16],
            &h[16..20],
            &h[20..32]
        )
    }

    /// Every read and delete is this instance's points only.
    pub(crate) fn instance_filter(&self) -> Value {
        json!({ "must": [{ "key": "instance", "match": { "value": self.instance } }] })
    }
}

/// The body of an HTTP/1.1 answer read to its close: by Content-Length, or
/// de-chunked.
fn response_body(raw: &[u8]) -> Result<Vec<u8>, String> {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("an answer without headers")?;
    let head = String::from_utf8_lossy(&raw[..split]).to_ascii_lowercase();
    let mut body = raw[split + 4..].to_vec();
    if head
        .lines()
        .any(|l| l.starts_with("transfer-encoding:") && l.contains("chunked"))
    {
        let mut out = Vec::new();
        let mut rest = &body[..];
        loop {
            let line_end = rest
                .windows(2)
                .position(|w| w == b"\r\n")
                .ok_or("a truncated chunk")?;
            let size_text = String::from_utf8_lossy(&rest[..line_end]);
            let size = usize::from_str_radix(size_text.split(';').next().unwrap_or("").trim(), 16)
                .map_err(|_| "a malformed chunk size")?;
            rest = &rest[line_end + 2..];
            if size == 0 {
                break;
            }
            if rest.len() < size {
                return Err("a truncated chunk".to_owned());
            }
            out.extend_from_slice(&rest[..size]);
            rest = rest.get(size + 2..).unwrap_or_default();
        }
        body = out;
    } else if let Some(n) = head
        .lines()
        .find_map(|l| l.strip_prefix("content-length:"))
        .and_then(|v| v.trim().parse::<usize>().ok())
    {
        body.truncate(n);
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_an_https_url_makes_a_store() {
        assert!(Qdrant::new("http://127.0.0.1:6333", "c".into(), "i".into()).is_none());
        let q = Qdrant::new("https://qdrant.local:6334/", "c".into(), "i".into()).unwrap();
        assert_eq!(
            (q.host.as_str(), q.port, q.prefix.as_str()),
            ("qdrant.local", 6334, "")
        );
    }

    #[test]
    fn a_point_id_is_a_uuid_of_the_instance_and_snapshot() {
        let q = Qdrant::new("https://h:1", "c".into(), "inst".into()).unwrap();
        let h = crate::kline::sha256_hex(b"inst:abc");
        let id = q.point_id("abc");
        assert_eq!(id.replace('-', ""), h[..32]);
        assert_eq!(id.len(), 36);
    }

    #[test]
    fn answers_are_read_by_length_or_dechunked() {
        let plain = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}xx";
        assert_eq!(response_body(plain).unwrap(), b"{}");
        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\n{\"a\r\n4\r\n\":1}\r\n0\r\n\r\n";
        assert_eq!(response_body(chunked).unwrap(), b"{\"a\":1}");
    }
}
