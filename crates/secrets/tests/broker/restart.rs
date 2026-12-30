use super::{Harness, TOKEN_A, token};

fn hello_instance(header: &str) -> String {
    let fields = header.trim().strip_prefix("OK\t").unwrap();
    fields
        .split(' ')
        .find_map(|field| field.strip_prefix("instance="))
        .unwrap()
        .to_owned()
}

#[test]
fn a_restarted_daemon_is_detectable_and_recovers_by_re_registering() {
    let token = token(TOKEN_A);
    let hello = format!("HELLO\tversion={}", secrets::proto::PROTOCOL_VERSION);
    let register = format!("REGISTER\ttoken={token}\tsession=ses_a\tpid=1");
    let get = format!("GET\tkey=DEEL_API_KEY\ttoken={token}");

    // Given: a daemon that has granted a key to a registered session.
    let first_instance = {
        let harness = Harness::start(&["DEEL_API_KEY"]);
        let (header, _) = harness.send(&hello);
        harness.send(&register);
        let (granted, payload) = harness.send(&get);
        // Release the harness (and its fake-sops env lock) before the next
        // daemon starts: only one may hold it at a time.
        drop(harness);
        assert!(granted.starts_with("OK\tlen="), "{granted}");
        assert_eq!(payload, b"value-for-DEEL_API_KEY");
        hello_instance(&header)
    };

    // When: a fresh daemon process serves the same session, as a restart leaves
    // things -- registrations and grants are memory-only, so both are gone.
    let harness = Harness::start(&["DEEL_API_KEY"]);
    let (header, _) = harness.send(&hello);
    let second_instance = hello_instance(&header);

    // Then: the restart is visible in the handshake. This is what lets a harness
    // re-register before its session's requests start failing.
    assert_ne!(
        first_instance, second_instance,
        "a restarted daemon reported the same instance id, so a restart is undetectable"
    );

    // And: the registration the restart destroyed fails closed. It must never
    // degrade to the tokenless path.
    let (stale, _) = harness.send(&get);
    assert!(stale.contains("UNKNOWN_TOKEN"), "{stale}");

    // And: re-registering the same token restores access.
    harness.send(&register);
    let (recovered, payload) = harness.send(&get);
    assert!(recovered.starts_with("OK\tlen="), "{recovered}");
    assert_eq!(payload, b"value-for-DEEL_API_KEY");

    // And: re-registering a session the daemon already knows keeps its live
    // grant, so a harness may re-register defensively without spending a touch.
    let decrypts = harness.sops_invocations();
    harness.send(&register);
    let (kept, payload) = harness.send(&get);
    assert!(kept.starts_with("OK\tlen="), "{kept}");
    assert_eq!(payload, b"value-for-DEEL_API_KEY");
    assert_eq!(
        harness.sops_invocations(),
        decrypts,
        "re-registering a live session forced a new decrypt, so it would cost a new touch"
    );
    drop(harness);
}
