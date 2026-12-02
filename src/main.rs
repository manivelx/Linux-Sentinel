use std::{
    fs::File,
    io::{self, BufRead, BufReader, ErrorKind},
    path::PathBuf,
};

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use linux_sentinel::{
    auth::parse_journal_record,
    config::SentinelConfig,
    rules::detect_ssh_failure_bursts,
};

const DEFAULT_MAX_EVENT_BYTES: usize = 65_536;

#[derive(Debug, Parser)]
#[command(name = "linux-sentinel", version, about = "Local-first Linux host security monitor")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Show the current implementation and collector state.
    Status,
    /// Validate a Linux Sentinel TOML configuration.
    Config {
        #[command(subcommand)]
        command: ConfigCommand,
    },
    /// Replay a saved journalctl -o json export without accessing the live journal.
    ReplayAuth {
        /// Newline-delimited journald JSON input.
        #[arg(short, long)]
        input: PathBuf,
        /// Maximum accepted size of one input record.
        #[arg(long, default_value_t = DEFAULT_MAX_EVENT_BYTES)]
        max_event_bytes: usize,
    },
    /// Analyse a saved journal export for SSH authentication failure bursts.
    DetectAuth {
        /// Newline-delimited journald JSON input.
        #[arg(short, long)]
        input: PathBuf,
        /// Number of failed SSH logins from one address needed to alert.
        #[arg(long, default_value_t = 5)]
        threshold: usize,
        /// Rolling event-time window in seconds.
        #[arg(long, default_value_t = 300)]
        window_seconds: u64,
        /// Maximum accepted size of one input record.
        #[arg(long, default_value_t = DEFAULT_MAX_EVENT_BYTES)]
        max_event_bytes: usize,
    },
}

#[derive(Debug, Subcommand)]
enum ConfigCommand {
    /// Parse and validate a configuration file without changing the system.
    Check {
        /// Path to the TOML configuration file.
        #[arg(short, long, default_value = "config/example.toml")]
        path: PathBuf,
    },
}

/// Read one line while never buffering more than max_bytes + 1 bytes.
/// Oversized lines are drained to their newline so replay can safely continue.
fn read_bounded_line<R: BufRead>(reader: &mut R, max_bytes: usize) -> io::Result<Option<Vec<u8>>> {
    let mut line = Vec::with_capacity(max_bytes.min(8_192));
    let mut oversized = false;
    let mut saw_bytes = false;

    loop {
        let (consumed, found_newline, chunk) = {
            let available = reader.fill_buf()?;
            if available.is_empty() {
                if !saw_bytes {
                    return Ok(None);
                }
                break;
            }

            let newline = available.iter().position(|byte| *byte == b'\n');
            let consumed = newline.map_or(available.len(), |index| index + 1);
            let chunk = if oversized {
                Vec::new()
            } else {
                let remaining = max_bytes.saturating_add(1).saturating_sub(line.len());
                available[..consumed.min(remaining)].to_vec()
            };
            (consumed, newline.is_some(), chunk)
        };

        saw_bytes = true;
        reader.consume(consumed);

        if !oversized {
            line.extend_from_slice(&chunk);
            let content_len = line.len().saturating_sub(usize::from(
                found_newline && line.last() == Some(&b'\\n'),
            ));
            if content_len > max_bytes {
                oversized = true;
                line.clear();
            }
        }

        if found_newline {
            break;
        }
    }

    if oversized {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "input record exceeds configured size limit",
        ));
    }

    if line.last() == Some(&b'\n') {
        line.pop();
    }
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    Ok(Some(line))
}

fn validate_max_event_bytes(max_event_bytes: usize) -> Result<()> {
    if !(1_024..=1_048_576).contains(&max_event_bytes) {
        anyhow::bail!("--max-event-bytes must be between 1024 and 1048576");
    }
    Ok(())
}

fn main() -> Result<()> {
    match Cli::parse().command {
        Command::Status => {
            println!("Linux Sentinel {}", env!("CARGO_PKG_VERSION"));
            println!("Implementation: Rust foundation + offline authentication parser");
            println!("SSH failure-burst rule: implemented (offline analysis)");
            println!("Live authentication collector: not implemented");
            println!("File integrity collector: not implemented");
            println!("Automatic remediation: disabled");
        }
        Command::Config {
            command: ConfigCommand::Check { path },
        } => {
            let config = SentinelConfig::load(&path)?;
            println!("Configuration is valid: {}", path.display());
            println!("Schema version: {}", config.schema_version);
            println!(
                "Journald collector: {}",
                if config.collectors.journald.enabled {
                    "enabled (live collection not implemented)"
                } else {
                    "disabled"
                }
            );
            println!(
                "File integrity collector: {}",
                if config.collectors.file_integrity.enabled {
                    "enabled (not implemented)"
                } else {
                    "disabled"
                }
            );
        }
        Command::ReplayAuth {
            input,
            max_event_bytes,
        } => {
            validate_max_event_bytes(max_event_bytes)?;
            let file = File::open(&input)
                .with_context(|| format!("failed to open replay input {}", input.display()))?;
            let mut reader = BufReader::new(file);
            let mut parsed = 0usize;
            let mut ignored = 0usize;
            let mut malformed = 0usize;
            let mut line_number = 0usize;

            loop {
                let line = match read_bounded_line(&mut reader, max_event_bytes) {
                    Ok(Some(line)) => line,
                    Ok(None) => break,
                    Err(error) if error.kind() == ErrorKind::InvalidData => {
                        line_number += 1;
                        malformed += 1;
                        eprintln!("line {line_number}: skipped oversized record");
                        continue;
                    }
                    Err(error) => return Err(error).context("failed reading replay input"),
                };
                line_number += 1;

                let line = match std::str::from_utf8(&line) {
                    Ok(value) => value,
                    Err(error) => {
                        malformed += 1;
                        eprintln!("line {line_number}: skipped non-UTF-8 record: {error}");
                        continue;
                    }
                };

                match parse_journal_record(line, max_event_bytes) {
                    Ok(Some(event)) => {
                        println!("{}", serde_json::to_string(&event)?);
                        parsed += 1;
                    }
                    Ok(None) => ignored += 1,
                    Err(error) => {
                        malformed += 1;
                        eprintln!("line {line_number}: skipped malformed record: {error:#}");
                    }
                }
            }

            eprintln!(
                "Replay complete: {parsed} events, {ignored} ignored, {malformed} malformed"
            );
        }
        Command::DetectAuth {
            input,
            threshold,
            window_seconds,
            max_event_bytes,
        } => {
            validate_max_event_bytes(max_event_bytes)?;
            let window_micros = window_seconds
                .checked_mul(1_000_000)
                .context("--window-seconds is too large")?;

            let file = File::open(&input)
                .with_context(|| format!("failed to open analysis input {}", input.display()))?;
            let mut reader = BufReader::new(file);
            let mut events = Vec::new();
            let mut ignored = 0usize;
            let mut malformed = 0usize;
            let mut line_number = 0usize;

            loop {
                let line = match read_bounded_line(&mut reader, max_event_bytes) {
                    Ok(Some(line)) => line,
                    Ok(None) => break,
                    Err(error) if error.kind() == ErrorKind::InvalidData => {
                        line_number += 1;
                        malformed += 1;
                        eprintln!("line {line_number}: skipped oversized record");
                        continue;
                    }
                    Err(error) => return Err(error).context("failed reading analysis input"),
                };
                line_number += 1;

                let line = match std::str::from_utf8(&line) {
                    Ok(value) => value,
                    Err(error) => {
                        malformed += 1;
                        eprintln!("line {line_number}: skipped non-UTF-8 record: {error}");
                        continue;
                    }
                };

                match parse_journal_record(line, max_event_bytes) {
                    Ok(Some(event)) => events.push(event),
                    Ok(None) => ignored += 1,
                    Err(error) => {
                        malformed += 1;
                        eprintln!("line {line_number}: skipped malformed record: {error:#}");
                    }
                }
            }

            let alerts = detect_ssh_failure_bursts(&events, threshold, window_micros)?;
            for alert in &alerts {
                println!("{}", serde_json::to_string(alert)?);
            }
            eprintln!(
                "Analysis complete: {} parsed events, {} alerts, {} ignored, {} malformed",
                events.len(),
                alerts.len(),
                ignored,
                malformed
            );
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_reader_reads_lines_and_eof() {
        let mut reader = BufReader::new(&b"one\ntwo\n"[..]);
        assert_eq!(read_bounded_line(&mut reader, 8).unwrap(), Some(b"one".to_vec()));
        assert_eq!(read_bounded_line(&mut reader, 8).unwrap(), Some(b"two".to_vec()));
        assert_eq!(read_bounded_line(&mut reader, 8).unwrap(), None);
    }

    #[test]
    fn bounded_reader_drains_oversized_line_and_continues() {
        let mut reader = BufReader::new(&b"0123456789\nok\n"[..]);
        assert_eq!(
            read_bounded_line(&mut reader, 4).unwrap_err().kind(),
            ErrorKind::InvalidData
        );
        assert_eq!(read_bounded_line(&mut reader, 4).unwrap(), Some(b"ok".to_vec()));
    }

    #[test]
    fn bounded_reader_accepts_exact_limit_with_trailing_newline() {
        let mut reader = BufReader::new(&b"1234\\n"[..]);
        assert_eq!(read_bounded_line(&mut reader, 4).unwrap(), Some(b"1234".to_vec()));
    }

    #[test]
    fn bounded_reader_accepts_final_line_without_newline() {
        let mut reader = BufReader::new(&b"last"[..]);
        assert_eq!(read_bounded_line(&mut reader, 4).unwrap(), Some(b"last".to_vec()));
        assert_eq!(read_bounded_line(&mut reader, 4).unwrap(), None);
    }
}
