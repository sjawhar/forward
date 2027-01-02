use super::*;

#[test]
#[cfg_attr(miri, ignore)]
fn tty_and_omp_scopes_are_written_as_tty_path_and_omp_pid() {
    let (mut tables, t) = (Tables::new(), Instant::now());
    let (tty, _pty) = crate::grants::test_scope("/dev/pts/3");
    tables.grant(tty, "T", t, secs(100));
    let omp = Scope::Omp {
        pid: 4242,
        start: 7,
    };
    tables.request(omp, "CAP_BROWSER", t);

    let answer = tables.render(t);
    let rows: Vec<&str> = answer
        .lines()
        .filter(|line| line.contains("\ttty ") || line.contains("\tomp "))
        .collect();
    assert_eq!(
        rows,
        [
            "T\ttty /dev/pts/3\t100s",
            "request\tCAP_BROWSER\tomp 4242\tpending, id 1\t90s"
        ]
    );
}

#[test]
#[cfg_attr(miri, ignore)]
fn a_tty_is_written_with_each_control_character_escaped() {
    let (mut tables, t) = (Tables::new(), Instant::now());
    let (tty, _pty) = crate::grants::test_scope("/x\0\x1b[2Ky\r");
    tables.request(tty, "K", t);

    let answer = tables.render(t);
    let row = format!(
        "request\tK\ttty {}\tpending, id 1\t90s",
        r"/x\0\u{001B}[2Ky\r"
    );
    let rows: Vec<&str> = answer
        .lines()
        .filter(|line| line.contains("\ttty "))
        .collect();
    assert_eq!(rows, [row.as_str()]);
    let control = |byte: u8| (byte < 0x20 && !matches!(byte, b'\t' | b'\n')) || byte == 0x7f;
    assert!(!answer.bytes().any(control), "{answer:?}");
}
