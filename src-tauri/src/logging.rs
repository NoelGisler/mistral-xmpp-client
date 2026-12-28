use std::{
    fs::{File, OpenOptions},
    io::Write,
    path::PathBuf,
    sync::{Mutex, OnceLock},
    time::{SystemTime, UNIX_EPOCH},
};

use serde::Serialize;
use tauri::{AppHandle, Emitter};

#[derive(Debug, Clone, Serialize)]
pub struct LogEvent {
    pub level: String,
    pub message: String,
    pub target: String,
}

pub struct FileLogger {
    file: Mutex<File>,
    app: Option<AppHandle>,
}

impl FileLogger {
    pub fn new(dir: PathBuf, app: Option<AppHandle>) -> std::io::Result<Self> {
        std::fs::create_dir_all(&dir)?;
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(dir.join("xmpp-client.log"))?;
        Ok(Self {
            file: Mutex::new(file),
            app,
        })
    }
}

impl log::Log for FileLogger {
    fn enabled(&self, _metadata: &log::Metadata) -> bool {
        true
    }

    fn log(&self, record: &log::Record) {
        if !self.enabled(record.metadata()) {
            return;
        }
        let message = sanitize_message(&record.args().to_string());
        let level = record.level().to_string();
        let target = record.target().to_string();
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        if let Ok(mut file) = self.file.lock() {
            let _ = writeln!(file, "{timestamp} [{level}] [{target}] {message}");
            let _ = file.flush();
        }
        if let Some(app) = &self.app {
            let _ = app.emit(
                "xmpp://log",
                LogEvent {
                    level,
                    message,
                    target,
                },
            );
        }
    }

    fn flush(&self) {
        if let Ok(mut file) = self.file.lock() {
            let _ = file.flush();
        }
    }
}

pub fn init(dir: PathBuf, app: Option<AppHandle>) {
    let path = dir.join("xmpp-client.log");
    match FileLogger::new(dir, app) {
        Ok(logger) => {
            if log::set_boxed_logger(Box::new(logger)).is_ok() {
                log::set_max_level(log::LevelFilter::Debug);
                let _ = LOG_FILE.set(path.to_string_lossy().to_string());
                log::info!("logging initialized at {}", path.display());
            } else {
                let _ = LOG_FILE.set("logger was already installed".to_string());
            }
        }
        Err(error) => {
            let message = format!(
                "failed to initialize file logger at {}: {error}",
                path.display()
            );
            eprintln!("{message}");
            let _ = LOG_FILE.set(message);
        }
    }
}

pub fn log_file_path() -> String {
    LOG_FILE
        .get()
        .cloned()
        .unwrap_or_else(|| "logging not initialized".to_string())
}

pub fn write_frontend(level: &str, message: &str) {
    let message = sanitize_message(message);
    match parse_level(level) {
        log::Level::Error => log::error!(target: "frontend", "{message}"),
        log::Level::Warn => log::warn!(target: "frontend", "{message}"),
        log::Level::Debug => log::debug!(target: "frontend", "{message}"),
        log::Level::Info => log::info!(target: "frontend", "{message}"),
        log::Level::Trace => log::trace!(target: "frontend", "{message}"),
    }
}

fn parse_level(value: &str) -> log::Level {
    match value.to_ascii_lowercase().as_str() {
        "error" => log::Level::Error,
        "warn" => log::Level::Warn,
        "debug" => log::Level::Debug,
        "trace" => log::Level::Trace,
        _ => log::Level::Info,
    }
}

fn sanitize_message(value: &str) -> String {
    let lowercase = value.to_lowercase();
    if lowercase.contains("private key") && value.contains("-----BEGIN") {
        return "[privater Schlüssel entfernt]".to_string();
    }
    if [
        "password",
        "passwort",
        "token",
        "secret",
        "recovery-code",
        "recovery code",
    ]
    .iter()
    .any(|keyword| lowercase.contains(keyword))
        && (value.contains('=') || value.contains(':'))
    {
        return "[sensible Daten entfernt]".to_string();
    }
    if value.contains('<') && value.contains('>') {
        return "[XML-/Stanza-Inhalte entfernt]".to_string();
    }
    value
        .replace('\r', " ")
        .replace('\n', " ")
        .chars()
        .take(4000)
        .collect()
}

static LOG_FILE: OnceLock<String> = OnceLock::new();

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_logger_appends_sanitized_single_line_entries() {
        let dir =
            std::env::temp_dir().join(format!("xmpp-client-logging-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let logger = FileLogger::new(dir.clone(), None).unwrap();
        log::Log::log(
            &logger,
            &log::Record::builder()
                .args(format_args!("first\nsecond"))
                .level(log::Level::Info)
                .target("test")
                .build(),
        );
        log::Log::flush(&logger);
        drop(logger);

        let logger = FileLogger::new(dir.clone(), None).unwrap();
        log::Log::log(
            &logger,
            &log::Record::builder()
                .args(format_args!("third"))
                .level(log::Level::Info)
                .target("test")
                .build(),
        );
        log::Log::flush(&logger);
        let content = std::fs::read_to_string(dir.join("xmpp-client.log")).unwrap();
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(content.lines().count(), 2);
        assert!(content.contains("[INFO] [test] first second"));
        assert!(content.contains("[INFO] [test] third"));
    }

    #[test]
    fn frontend_messages_are_single_line_and_levels_are_capped() {
        assert_eq!(
            sanitize_message("first\r\nsecond\nthird"),
            "first  second third"
        );
        assert_eq!(parse_level("ERROR"), log::Level::Error);
        assert_eq!(parse_level("debug"), log::Level::Debug);
        assert_eq!(parse_level("unexpected"), log::Level::Info);
        assert_eq!(
            sanitize_message("password=TEST-SECRET"),
            "[sensible Daten entfernt]"
        );
        assert_eq!(
            sanitize_message("<iq><body>TEST-MESSAGE</body></iq>"),
            "[XML-/Stanza-Inhalte entfernt]"
        );
    }
}
