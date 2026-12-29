use super::{
    AUTHORIZE_ENV, AUTHORIZE_WITHOUT_SCOPE, AUTHORIZED, AuthorizeEnvironment, BrokerError,
    CAP_BROWSER, FakeBroker, Path, secretsd,
};

fn refuse_before_connecting(broker: FakeBroker, token_file: &Path) -> BrokerError {
    let _environment = AuthorizeEnvironment::set(&broker.path, Some(token_file));
    let result = secretsd::authorize(CAP_BROWSER);
    let frames = broker.observed_frames();
    assert!(frames.is_empty(), "broker received {frames:?}");
    result.unwrap_err()
}

#[test]
fn authorize_refuses_an_empty_token_path() {
    let _lock = AUTHORIZE_ENV.lock();
    let broker = FakeBroker::start(AUTHORIZE_WITHOUT_SCOPE, AUTHORIZED);
    let error = refuse_before_connecting(broker, Path::new("")).to_string();
    assert!(error.contains("token path is empty"), "{error}");
    assert!(error.contains("secrets are switched off"), "{error}");
    assert!(error.contains("omp session's own shell"), "{error}");
}

#[test]
fn authorize_refuses_a_missing_token_file() {
    let _lock = AUTHORIZE_ENV.lock();
    let broker = FakeBroker::start(AUTHORIZE_WITHOUT_SCOPE, AUTHORIZED);
    let token_file = broker.dir.path().join("missing.token");
    let error = refuse_before_connecting(broker, &token_file).to_string();
    assert!(error.contains(token_file.to_str().unwrap()), "{error}");
    assert!(error.contains("has ended or moved on"), "{error}");
    assert!(error.contains("current session's own shell"), "{error}");
}

#[test]
fn authorize_refuses_an_unreadable_token_file() {
    let _lock = AUTHORIZE_ENV.lock();
    let broker = FakeBroker::start(AUTHORIZE_WITHOUT_SCOPE, AUTHORIZED);
    let token_file = broker.dir.path().join("directory");
    std::fs::create_dir(&token_file).unwrap();
    let error = refuse_before_connecting(broker, &token_file).to_string();
    assert!(error.contains("unreadable or malformed"), "{error}");
}

#[test]
fn authorize_sends_a_tokenless_frame_when_the_variable_is_absent() {
    let _lock = AUTHORIZE_ENV.lock();
    let broker = FakeBroker::start(AUTHORIZE_WITHOUT_SCOPE, AUTHORIZED);
    let _environment = AuthorizeEnvironment::set(&broker.path, None);

    let result = secretsd::authorize(CAP_BROWSER);
    broker.finish();
    assert!(result.is_ok());
}
