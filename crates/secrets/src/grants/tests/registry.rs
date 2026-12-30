use containment::omp::OmpProcess;

use super::*;

#[allow(
    clippy::unnecessary_wraps,
    reason = "the injectable registry locator is a function pointer returning Option"
)]
fn found_omp(_: &crate::peer::PeerIdentity) -> Option<OmpProcess> {
    Some(OmpProcess::new(42, 84))
}

fn no_omp(_: &crate::peer::PeerIdentity) -> Option<OmpProcess> {
    None
}

#[test]
#[cfg_attr(miri, ignore)]
fn omp_scope_tty_stays_the_scope_when_an_omp_is_available() {
    let registry = Registry::new_with_omp_locator("test-boot".to_owned(), found_omp);
    let terminal = nix::pty::openpty(None, None).unwrap();
    let path = nix::unistd::ttyname(&terminal.slave).unwrap();
    let scope = registry
        .tokenless_scope(path.to_str(), ScopeUse::Capability)
        .and_then(|scope| scope.resolve(&crate::peer::current_for_test()))
        .unwrap();

    assert_eq!(scope.kind(), ScopeKind::TokenlessTty);
}

#[test]
#[cfg_attr(miri, ignore)]
fn omp_scope_capability_uses_the_injected_omp() {
    let registry = Registry::new_with_omp_locator("test-boot".to_owned(), found_omp);

    let scope = registry
        .tokenless_scope(None, ScopeUse::Capability)
        .and_then(|scope| scope.resolve(&crate::peer::current_for_test()))
        .unwrap();

    assert_eq!(scope, Scope::Omp { pid: 42, start: 84 });
    assert_eq!(scope.kind(), ScopeKind::OmpProcess);
}

#[test]
#[cfg_attr(miri, ignore)]
fn omp_scope_capability_without_an_omp_has_no_scope() {
    let registry = Registry::new_with_omp_locator("test-boot".to_owned(), no_omp);

    assert_eq!(
        registry
            .tokenless_scope(None, ScopeUse::Capability)
            .and_then(|scope| scope.resolve(&crate::peer::current_for_test()))
            .err(),
        Some(ErrCode::NoScope)
    );
}

#[test]
#[cfg_attr(miri, ignore)]
fn omp_scope_secret_use_never_falls_back_to_an_omp() {
    let registry = Registry::new_with_omp_locator("test-boot".to_owned(), found_omp);

    assert_eq!(
        registry
            .tokenless_scope(None, ScopeUse::Secret)
            .and_then(|scope| scope.resolve(&crate::peer::current_for_test()))
            .err(),
        Some(ErrCode::NoScope)
    );
}
