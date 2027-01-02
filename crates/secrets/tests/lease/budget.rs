use super::*;

/// Test-analyzer H7: a direct launch at a literal soft descriptor limit of 420
/// sizes each table on its own, to 15 legacy rows and 7 leases, and short
/// work still proceeds with both tables full.
#[test]
fn a_low_descriptor_limit_sizes_each_table_and_short_work_continues() {
    let daemon = Daemon::spawn("43200", Some(420));
    let instance = daemon.instance();
    let register = |number: u32| {
        daemon
            .short(&format!(
                "REGISTER\ttoken={number:064x}\tsession=legacy{number}\tpid=1"
            ))
            .0
    };
    for number in 0..15 {
        assert_eq!(register(number), "OK\n");
    }
    assert_eq!(
        register(15),
        "ERR\tINTERNAL\tlegacy registration capacity reached\n"
    );
    let leases: Vec<_> = (50..57_u32)
        .map(|number| daemon.lease(&format!("{number:064x}"), &format!("s{number}")))
        .collect();
    let mut refused = daemon.connect();
    writeln!(
        refused.get_mut(),
        "REGISTER_LEASE\tversion=5\tinstance={instance}\ttoken={:064x}\tsession=s57",
        57
    )
    .unwrap();
    assert_eq!(
        line(&mut refused),
        "ERR\tINTERNAL\tlease capacity reached\n"
    );
    assert_eq!(daemon.short("LOCK").0, "OK\n");
    assert!(
        daemon
            .short("HELLO\tversion=4")
            .0
            .starts_with("OK\tversion=4 ")
    );
    drop(leases);
}
