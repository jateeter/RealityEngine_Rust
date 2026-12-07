use super::*;

#[test]
fn plaintext_dispatch_is_refused_before_transport() {
    let mut svc = A2AService::from_environment("inst-rust-tls-negative".to_owned(), 5500);
    let directory =
        std::env::temp_dir().join(format!("rust-a2a-negative-{}.json", std::process::id()));
    std::fs::write(&directory, r#"{"a2a":{"agents":{"localLangChainStack":{"url":"https://127.0.0.1:8090","mtls":true}}}}"#).unwrap();
    svc.load_directory(Some(directory.to_str().unwrap()));
    std::fs::remove_file(directory).unwrap();
    let tls_fail = svc
        .dispatch_a2a_with_transport::<fn(&str, &[(&str, &str)], &Value) -> Result<Value, String>>(
            &json!({"dispatchId": "disp-tls-fail", "agentId": "localLangChainStack", "targetUrl": "http://a2a-negative.invalid:8090"}), // insecure-transport: negative-test
            None,
            None,
        );
    assert_eq!(tls_fail["status"], "failed");
    assert!(
        tls_fail["error"]
            .as_str()
            .unwrap_or("")
            .contains("tls_profile_violation")
    );
}
