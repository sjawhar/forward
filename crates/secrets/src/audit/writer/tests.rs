use std::sync::mpsc::{Receiver, Sender};
use std::time::Duration;

use tracing_subscriber::fmt::MakeWriter as _;

use super::*;
use crate::audit::sanitize_audit_value;

struct GatedSink {
    entered: Option<Sender<()>>,
    release: Receiver<()>,
    records: Sender<Vec<u8>>,
}

impl Write for GatedSink {
    fn write(&mut self, record: &[u8]) -> io::Result<usize> {
        if let Some(entered) = self.entered.take() {
            entered.send(()).unwrap();
            self.release.recv_timeout(Duration::from_secs(3)).unwrap();
        }
        self.records
            .send(record.to_vec())
            .map_err(|_| io::ErrorKind::BrokenPipe)?;
        Ok(record.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn blocked_stderr_drops_audit_records_and_keeps_escaped_records_bounded() {
    let (enter, entered) = mpsc::channel();
    let (release, resume) = mpsc::channel();
    let (records, delivered) = mpsc::channel();
    let (writer, drain) = AuditWriter::channel();
    drain
        .start(GatedSink {
            entered: Some(enter),
            release: resume,
            records,
        })
        .unwrap();
    {
        let subscriber = tracing_subscriber::fmt()
            .without_time()
            .with_ansi(false)
            .with_target(false)
            .with_writer(writer.clone())
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            let name = format!("session\nforged=field{}", "x".repeat(2048));
            tracing::info!(untrusted_registered_session = ?sanitize_audit_value(&name), "audit fixture");
        });
    }
    entered.recv_timeout(Duration::from_secs(2)).unwrap();
    assert!(delivered.try_recv().is_err());
    for _ in 0..1_024 {
        writer
            .make_writer()
            .write_all("ü".repeat(2_048).as_bytes())
            .unwrap();
    }
    writer.make_writer().write_all(b"overflow").unwrap();
    assert_eq!(writer.dropped.load(Ordering::Relaxed), 1, "queue capacity");
    release.send(()).unwrap();
    let record = delivered.recv_timeout(Duration::from_secs(2)).unwrap();
    let line = String::from_utf8(record).unwrap();
    assert!(line.contains(r"session\\nforged=field"));
    assert!(line.contains('…') && line.lines().count() == 1 && line.len() <= 1_024);
    let dropped = delivered.recv_timeout(Duration::from_secs(2)).unwrap();
    assert_eq!(dropped, b"secretsd audit records dropped=1\n");
    assert!(writer.drain(None));
    let clipped: Vec<_> = delivered.try_iter().collect();
    assert_eq!(clipped.len(), 1_024, "delivered audit records");
    for record in clipped {
        assert!(record.len() <= 1_024, "record size was {}", record.len());
        assert!(record.ends_with(b"\n"));
        assert!(std::str::from_utf8(&record).is_ok());
    }
}

#[test]
fn draining_waits_for_queued_records_and_the_final_diagnostic() {
    let (enter, entered) = mpsc::channel();
    let (release, resume) = mpsc::channel();
    let (records, delivered) = mpsc::channel();
    let (writer, drain) = AuditWriter::channel();
    writer.make_writer().write_all(b"first").unwrap();
    drain
        .start(GatedSink {
            entered: Some(enter),
            release: resume,
            records,
        })
        .unwrap();
    entered.recv_timeout(Duration::from_secs(2)).unwrap();
    writer.make_writer().write_all(b"second").unwrap();
    assert!(!writer.drain(None));
    release.send(()).unwrap();
    assert!(writer.drain(Some("final diagnostic".into())));
    assert_eq!(
        delivered.try_iter().collect::<Vec<_>>(),
        [b"first\n".as_slice(), b"second\n", b"final diagnostic\n"]
    );
}
