use super::*;

#[test]
fn a_foreign_process_cannot_take_over_a_session_that_holds_a_grant() {
    // A same-uid process can read a session's token file -- an accepted residual.
    // It must not be able to turn that into the session's grant. REGISTER pins the
    // caller as the session's root, so if re-registering an existing session
    // replaced that root, a foreign caller could pass the ancestry check and
    // inherit a live grant with no touch.
    let token = token(TOKEN_A);
    let register = format!("REGISTER\ttoken={token}\tsession=ses_a\tpid=1");
    let get = format!("GET\tkey=DEEL_API_KEY\ttoken={token}");
    let harness = Harness::start(&["DEEL_API_KEY"]);

    // Given: this process owns the session and holds a grant.
    harness.send(&register);
    let (granted, payload) = harness.send(&get);
    assert!(granted.starts_with("OK\tlen="), "{granted}");
    assert_eq!(payload, b"value-for-DEEL_API_KEY");
    let decrypts = harness.sops_invocations();

    // When: a process outside this session's tree re-registers the same session
    // and token, as a caller that had read the token file could.
    let Some(reply) = send_from_another_process(harness.socket(), &register) else {
        // python3 absent: nothing to assert rather than a false pass.
        drop(harness);
        return;
    };
    assert!(!reply.is_empty(), "the foreign REGISTER got no reply");

    // Then: the session's root is untouched, so its owner still reads the value
    // from the same grant -- no new decrypt, so no new touch.
    let (still_ours, payload) = harness.send(&get);
    assert!(
        still_ours.starts_with("OK\tlen="),
        "a foreign REGISTER displaced the session's pinned root: {still_ours}"
    );
    assert_eq!(payload, b"value-for-DEEL_API_KEY");
    assert_eq!(
        harness.sops_invocations(),
        decrypts,
        "the foreign REGISTER cost the session a fresh decrypt"
    );
    drop(harness);
}
