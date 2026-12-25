use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use chrono::{NaiveDate, Utc};
use tracing_subscriber::fmt::MakeWriter;

type DateClock = Box<dyn Fn() -> NaiveDate + Send + Sync>;

struct DailyFileState {
    current_date: NaiveDate,
    file: File,
}

struct DailyFileInner {
    dir: PathBuf,
    prefix: String,
    clock: DateClock,
    state: Mutex<DailyFileState>,
}

/// Concurrency-safe daily UTC rolling file writer (`<dir>/<prefix>-YYYY-MM-DD.log`).
/// Performs date rollover and writes atomically under a single mutex acquisition.
#[derive(Clone)]
pub struct DailyFileWriter {
    inner: Arc<DailyFileInner>,
}

impl DailyFileWriter {
    pub fn new(dir: impl Into<PathBuf>, prefix: impl Into<String>) -> io::Result<Self> {
        Self::with_clock(dir, prefix, Box::new(|| Utc::now().date_naive()))
    }

    pub fn with_clock(
        dir: impl Into<PathBuf>,
        prefix: impl Into<String>,
        clock: DateClock,
    ) -> io::Result<Self> {
        let dir = dir.into();
        let prefix = prefix.into();
        fs::create_dir_all(&dir)?;

        let today = (clock)();
        let file = open_log_file(&dir, &prefix, today)?;

        Ok(Self {
            inner: Arc::new(DailyFileInner {
                dir,
                prefix,
                clock,
                state: Mutex::new(DailyFileState {
                    current_date: today,
                    file,
                }),
            }),
        })
    }

    pub fn write_bytes(&self, buf: &[u8]) -> io::Result<usize> {
        let mut state = self
            .inner
            .state
            .lock()
            .map_err(|_| io::Error::other("daily log writer mutex poisoned"))?;

        let today = (self.inner.clock)();
        if state.current_date != today {
            state.file = open_log_file(&self.inner.dir, &self.inner.prefix, today)?;
            state.current_date = today;
        }

        state.file.write_all(buf)?;
        Ok(buf.len())
    }

    fn flush_file(&self) -> io::Result<()> {
        let mut state = self
            .inner
            .state
            .lock()
            .map_err(|_| io::Error::other("daily log writer mutex poisoned"))?;
        state.file.flush()
    }
}

fn open_log_file(dir: &Path, prefix: &str, date: NaiveDate) -> io::Result<File> {
    let filename = format!("{prefix}-{}.log", date.format("%Y-%m-%d"));
    OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join(filename))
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
    stdout: io::Stdout,
    file: DailyFileWriter,
}

impl Write for TeeWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.stdout.write_all(buf)?;
        self.file.write_bytes(buf)?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stdout.flush()?;
        self.file.flush_file()
    }
}

impl<'a> MakeWriter<'a> for StdoutAndDailyFile {
    type Writer = TeeWriter;

    fn make_writer(&'a self) -> Self::Writer {
        TeeWriter {
            stdout: io::stdout(),
            file: self.file.clone(),
        }
    }
}
