use std::io::{BufRead as _, BufReader};
use std::time::Duration;

use super::*;
use crate::peer::ChildPeer;
use crate::server::registration_tests::fixture;

#[test]
fn ninth_live_subscriber_is_refused_until_a_holder_exits() {
    let (_dir, shared) = fixture();
    let hub = std::sync::Arc::clone(&lock_state(&shared.0).subscribers);
    let attach = |holder: &ChildPeer| {
        let (server, client) = UnixStream::pair().unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        hub.attach(&shared, server, holder.identity().clone())
            .unwrap();
        let mut client = BufReader::new(client);
        let mut response = String::new();
        client.read_line(&mut response).unwrap();
        (client, response)
    };
    let mut attached = Vec::new();
    for _ in 0..8 {
        let holder = ChildPeer::spawn();
        let (client, response) = attach(&holder);
        assert_eq!(
            ::proto::parse_authority_event(&response).map(|(_, epoch)| epoch),
            Some(0)
        );
        attached.push((holder, client));
    }
    let ninth = ChildPeer::spawn();
    let (_, refused) = attach(&ninth);
    assert_eq!(
        refused, "ERR SUBSCRIBER_CAPACITY\n",
        "ninth live subscriber"
    );

    attached.first_mut().unwrap().0.exit();
    let (_client, accepted) = attach(&ninth);
    assert_eq!(
        ::proto::parse_authority_event(&accepted).map(|(_, epoch)| epoch),
        Some(0)
    );
    assert_eq!(hub.subscribers.lock().unwrap().len(), 8);
}
