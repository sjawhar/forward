use std::io::{self, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, Sender, SyncSender, TrySendError};
use std::time::{Duration, Instant};

const QUEUE_DEPTH: usize = 1024;
const MAX_RECORD_BYTES: usize = 1024;
const DRAIN_TIMEOUT: Duration = Duration::from_secs(1);

enum Message {
    Record(Vec<u8>),
    Drain {
        final_line: Option<String>,
        done: Sender<bool>,
    },
}

#[derive(Clone)]
pub(crate) struct AuditWriter {
    records: SyncSender<Message>,
    dropped: Arc<AtomicU64>,
}

impl AuditWriter {
    pub(crate) fn channel() -> (Self, AuditDrain) {
        let (records, receiver) = mpsc::sync_channel(QUEUE_DEPTH);
        let dropped = Arc::new(AtomicU64::new(0));
        let drain = AuditDrain {
            records: receiver,
            dropped: Arc::clone(&dropped),
        };
        (Self { records, dropped }, drain)
    }

    pub(crate) fn drain(&self, final_line: Option<String>) -> bool {
        let started = Instant::now();
        let (done, flushed) = mpsc::channel();
        let final_line = final_line.map(|mut line| {
            line.truncate(line.floor_char_boundary(MAX_RECORD_BYTES - 1));
            line
        });
        let mut marker = Message::Drain { final_line, done };
        loop {
            let remaining = DRAIN_TIMEOUT.saturating_sub(started.elapsed());
            if remaining.is_zero() {
                return false;
            }
            match self.records.try_send(marker) {
                Ok(()) => {
                    return flushed
                        .recv_timeout(DRAIN_TIMEOUT.saturating_sub(started.elapsed()))
                        .unwrap_or(false);
                }
                Err(TrySendError::Full(returned)) => {
                    marker = returned;
                    std::thread::sleep(remaining.min(Duration::from_millis(2)));
                }
                Err(TrySendError::Disconnected(_)) => return false,
            }
        }
    }
}

pub(crate) struct AuditDrain {
    records: Receiver<Message>,
    dropped: Arc<AtomicU64>,
}

impl AuditDrain {
    pub(crate) fn start(self, mut sink: impl Write + Send + 'static) -> io::Result<()> {
        std::thread::Builder::new()
            .name("secretsd-audit".into())
            .spawn(move || {
                let mut written = true;
                while let Ok(message) = self.records.recv() {
                    let dropped = self.dropped.swap(0, Ordering::Relaxed);
                    if dropped != 0 {
                        written &= sink
                            .write_all(
                                format!("secretsd audit records dropped={dropped}\n").as_bytes(),
                            )
                            .is_ok();
                    }
                    match message {
                        Message::Record(record) => written &= sink.write_all(&record).is_ok(),
                        Message::Drain { final_line, done } => {
                            if let Some(line) = final_line {
                                written &= sink.write_all(format!("{line}\n").as_bytes()).is_ok();
                            }
                            written &= sink.flush().is_ok();
                            let _ = done.send(written);
                            written = true;
                        }
                    }
                }
            })?;
        Ok(())
    }
}

impl tracing_subscriber::fmt::MakeWriter<'_> for AuditWriter {
    type Writer = Record;

    fn make_writer(&self) -> Self::Writer {
        Record {
            writer: self.clone(),
            bytes: Vec::new(),
            clipped: false,
        }
    }
}

pub(crate) struct Record {
    writer: AuditWriter,
    bytes: Vec<u8>,
    clipped: bool,
}

impl Write for Record {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if !self.clipped {
            let room = (MAX_RECORD_BYTES - 1).saturating_sub(self.bytes.len());
            let take = room.min(bytes.len());
            let piece = bytes
                .get(..take)
                .ok_or_else(|| io::Error::other("invalid audit bounds"))?;
            self.bytes.extend_from_slice(piece);
            self.clipped = take < bytes.len();
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for Record {
    fn drop(&mut self) {
        if self.bytes.is_empty() {
            return;
        }
        if let Err(error) = std::str::from_utf8(&self.bytes) {
            self.bytes.truncate(error.valid_up_to());
        }
        if self.bytes.last() != Some(&b'\n') {
            self.bytes.push(b'\n');
        }
        if self
            .writer
            .records
            .try_send(Message::Record(std::mem::take(&mut self.bytes)))
            .is_err()
        {
            self.writer.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
}

#[cfg(test)]
mod tests;
