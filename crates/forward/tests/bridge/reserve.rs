use std::io::ErrorKind;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

use socket2::{Domain, Protocol, Socket, Type};

/// A socket bound to `address` with SO_REUSEADDR, not listening.
pub fn bound_socket(address: SocketAddr) -> std::io::Result<Socket> {
    let socket = Socket::new(
        Domain::for_address(address),
        Type::STREAM,
        Some(Protocol::TCP),
    )?;
    socket.set_reuse_address(true)?;
    socket.bind(&address.into())?;
    Ok(socket)
}

/// Reserve a port that nothing uses on 127.0.0.1 or on [::1], without
/// listening on it, and return the reservations with the port. A holder dials
/// 127.0.0.1 and, when that is refused, [::1] (`connect_loopback`), so a
/// listener on either one would take a connection the test expects refused. A
/// host has many servers on [::1] in the range the kernel picks free ports
/// from. While the reservations live, a connection to the port is refused on
/// both, and the kernel gives the port to no socket that asks for a free one.
pub fn reserve_port() -> (Vec<Socket>, u16) {
    loop {
        let v4 = bound_socket(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
        let port = v4.local_addr().unwrap().as_socket().unwrap().port();
        match bound_socket(SocketAddr::from((Ipv6Addr::LOCALHOST, port))) {
            Ok(v6) => return (vec![v4, v6], port),
            // Something uses [::1] at this port: take another one.
            Err(error) if error.kind() == ErrorKind::AddrInUse => {}
            // No IPv6 loopback, so the holder's fallback reaches nothing either.
            Err(error) if error.kind() == ErrorKind::AddrNotAvailable => return (vec![v4], port),
            Err(error) => panic!("could not reserve [::1]:{port}: {error}"),
        }
    }
}
