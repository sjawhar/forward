use std::io::ErrorKind;
use std::net::{Ipv4Addr, Ipv6Addr, TcpListener};

use super::ServeError;
use super::listener::bind_polling;

/// Ephemeral port numbers tried before a port-0 request gives up.
const EPHEMERAL_ATTEMPTS: usize = 8;

/// Binds `port` on IPv4 loopback and the same number on IPv6 loopback, and
/// returns both listeners with the number bound.
///
/// A missing IPv6 listener is tolerated when IPv6 is unavailable: a host with
/// IPv6 disabled must still get callbacks, which is all `ssh -L 127.0.0.1:N`
/// ever delivered. Not when another process owns `[::1]:N`: a browser
/// resolving `localhost` to IPv6 would reach that process, not the devbox.
/// For port `0` that refuses only the number the kernel offered, so another
/// number is tried. Each refused IPv4 listener stays bound until this returns,
/// so the kernel cannot offer the same number again.
pub(super) fn loopback(port: u16) -> Result<(TcpListener, u16, Option<TcpListener>), ServeError> {
    let mut refused = Vec::new();
    loop {
        let ipv4 = bind_polling(Ipv4Addr::LOCALHOST.into(), port)
            .map_err(|source| ServeError::Bind { port, source })?;
        let bound = ipv4
            .local_addr()
            .map_err(|source| ServeError::Unnamed { source })?
            .port();
        #[cfg(test)]
        tests::take_ipv6_twin(bound);
        match bind_polling(Ipv6Addr::LOCALHOST.into(), bound) {
            Ok(ipv6) => return Ok((ipv4, bound, Some(ipv6))),
            Err(source) if source.kind() == ErrorKind::AddrInUse => {
                if port != 0 || refused.len() + 1 >= EPHEMERAL_ATTEMPTS {
                    return Err(ServeError::Bind {
                        port: bound,
                        source,
                    });
                }
                refused.push(ipv4);
            }
            Err(error) => {
                eprintln!("forward: callback port {bound} has no [::1] listener: {error}");
                return Ok((ipv4, bound, None));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream};

    use crate::callback::{Leases, request_on};
    use crate::config::Config;

    thread_local! {
        // How many of the next offered numbers another process holds on `[::1]`.
        static TWINS_TO_TAKE: RefCell<usize> = const { RefCell::new(0) };
        static TAKEN_TWINS: RefCell<Vec<TcpListener>> = const { RefCell::new(Vec::new()) };
    }

    pub(super) fn take_ipv6_twin(port: u16) {
        TWINS_TO_TAKE.with_borrow_mut(|remaining| {
            if *remaining > 0 {
                *remaining -= 1;
                let twin = TcpListener::bind(SocketAddr::from((Ipv6Addr::LOCALHOST, port)))
                    .expect("the test could not take the [::1] twin first");
                TAKEN_TWINS.with_borrow_mut(|taken| taken.push(twin));
            }
        });
    }

    #[test]
    fn an_ephemeral_port_whose_ipv6_twin_is_taken_is_replaced() {
        if TcpListener::bind("[::1]:0").is_err() {
            eprintln!("skipping: no IPv6 loopback on this host");
            return;
        }
        // Given: the next two numbers the kernel offers already have a real
        // listener on `[::1]`, as another process on a busy host can hold them.
        TWINS_TO_TAKE.set(2);
        let mut cfg = Config::default_values_for_test();
        cfg.peer = "127.0.0.1".to_owned();
        let leases = Leases::new();

        // When: an ephemeral callback port is requested.
        let served = request_on(&cfg, &leases, 0);

        // Then: both taken numbers were refused and a third is served on both
        // loopback families, while the other listeners keep their ports.
        let taken: Vec<u16> = TAKEN_TWINS.with_borrow(|twins| {
            twins
                .iter()
                .map(|twin| twin.local_addr().unwrap().port())
                .collect()
        });
        assert_eq!(
            taken.len(),
            2,
            "the kernel offered fewer numbers: {taken:?}"
        );
        let port = served.expect("an ephemeral port was refused for its taken [::1] twin");
        assert!(!taken.contains(&port), "served a taken number {port}");
        for address in [Ipv4Addr::LOCALHOST.into(), Ipv6Addr::LOCALHOST.into()] {
            TcpStream::connect(SocketAddr::new(address, port)).unwrap();
        }
        eprintln!("ports {taken:?} were refused and port {port} is served on both families");
    }
}
