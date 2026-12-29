use super::*;

/// A2A § 7.4: under RE_TLS a plaintext target is refused before any send, and
/// so is a lane without its material; without RE_TLS neither is refused here.
#[test]
fn plaintext_dispatch_is_refused_before_transport() {
    let plaintext = "http://a2a-negative.invalid:8090"; // insecure-transport: negative-test
    assert_eq!(
        A2AService::tls_refusal(plaintext, true, true),
        Some("tls_profile_violation: RE_TLS=on refuses plaintext target URL")
    );
    assert_eq!(
        A2AService::tls_refusal("https://agent.localhost", true, false),
        Some("tls_profile_violation: RE_TLS=on requires RE_TLS_CA, RE_TLS_CERT, and RE_TLS_KEY")
    );
    assert_eq!(
        A2AService::tls_refusal("https://agent.localhost", true, true),
        None
    );
    assert_eq!(A2AService::tls_refusal(plaintext, false, false), None);
    let mut svc = A2AService::from_environment("inst-rust-tls-negative".to_owned(), 5500);
    let prep = svc
        .prepare_dispatch(&json!({"dispatchId": "disp-tls-fail", "targetUrl": plaintext}))
        .unwrap();
    let (failed, upd) = svc.fail_prepared(
        &prep,
        "tls_profile_violation: RE_TLS=on refuses plaintext target URL",
    );
    assert_eq!(failed["status"], "failed");
    assert_eq!(failed["chainHash"], prep["chainHash"]);
    assert_eq!(upd, Some(("disp-tls-fail".to_owned(), "failed".to_owned())));
}
