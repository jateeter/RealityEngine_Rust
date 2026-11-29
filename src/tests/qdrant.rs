//! `src/qdrant.rs`'s unit tests.

use super::*;

#[test]
fn only_an_https_url_makes_a_store() {
    let plaintext = Qdrant::new("http://qdrant.invalid:6333", "c".into(), "i".into()); // insecure-transport: negative-test
    assert!(plaintext.is_none());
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
