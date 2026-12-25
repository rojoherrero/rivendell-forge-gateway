use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use chrono::Utc;
use tracing_subscriber::fmt::MakeWriter;

/// Thread-safe daily UTC rolling file writer (`<dir>/<prefix>-YYYY-MM-DD.log`).
#[derive(Clone)]
pub struct DailyFileWriter {
    inner: Arc<Mutex<DailyFileState>>,
}

struct DailyFileState {
    dir: PathBuf,
    prefix: String,
    current_date: String,
    file: Option<File>,
}

impl DailyFileWriter {
    pub fn new(dir: impl Into<PathBuf>, prefix: impl Into<String>) -> io::Result<Self> {
        let dir = dir.into();
        fs::create_dir_all(&dir)?;
        let prefix = prefix.into();
        let state = DailyFileState {
            dir,
            prefix,
            current_date: String::new(),
            file: None,
        };
        let writer = Self {
            inner: Arc::new(Mutex::new(state)),
        };
        writer.ensure_file()?;
        Ok(writer)
    }

    fn ensure_file(&self) -> io::Result<()> {
        let today = Utc::now().format("%Y-%m-%d").to_string();
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| io::Error::other("daily log lock poisoned"))?;
        if guard.current_date == today && guard.file.is_some() {
            return Ok(());
        }
        let path = guard.dir.join(format!("{}-{today}.log", guard.prefix));
        let file = OpenOptions::new().create(true).append(true).open(path)?;
        guard.current_date = today;
        guard.file = Some(file);
        Ok(())
    }

    pub fn write_bytes(&self, buf: &[u8]) -> io::Result<usize> {
        self.ensure_file()?;
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| io::Error::other("daily log lock poisoned"))?;
        if let Some(ref mut file) = guard.file {
            file.write_all(buf)?;
        }
        Ok(buf.len())
    }
}

/// Tees JSONL log lines to both `stdout` and a daily-rolling log file.
#[derive(Clone)]
pub struct StdoutAndDailyFile {
    file: DailyFileWriter,
}

impl StdoutAndDailyFile {
    pub fn new(file: DailyFileWriter) -> Self {
        Self { file }
    }
}

pub struct TeeWriter {
    file: DailyFileWriter,
}

impl Write for TeeWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let _ = io::stdout().write_all(buf);
        let _ = self.file.write_bytes(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        let _ = io::stdout().flush();
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for StdoutAndDailyFile {
    type Writer = TeeWriter;

    fn make_writer(&'a self) -> Self::Writer {
        TeeWriter {
            file: self.file.clone(),
        }
    }
}
