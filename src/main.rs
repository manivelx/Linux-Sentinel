use std::{
    fs::File,
    io::{BufRead, BufReader},
    path::PathBuf,
};

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use linux_sentinel::{auth::parse_journal_record, config::SentinelConfig};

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

fn main() -> Result<()> {
    match Cli::parse().command {
        Command::Status => {
            println!("Linux Sentinel {}", env!("CARGO_PKG_VERSION"));
            println!("Implementation: Rust foundation + offline authentication parser");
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
                if config.collectors.journald.enabled { "enabled (live collection not implemented)" } else { "disabled" }
            );
            println!(
                "File integrity collector: {}",
                if config.collectors.file_integrity.enabled { "enabled (not implemented)" } else { "disabled" }
            );
        }
        Command::ReplayAuth { input, max_event_bytes } => {
            if !(1_024..=1_048_576).contains(&max_event_bytes) {
                anyhow::bail!("--max-event-bytes must be between 1024 and 1048576");
            }

            let file = File::open(&input)
                .with_context(|| format!("failed to open replay input {}", input.display()))?;
            let reader = BufReader::new(file);
            let mut parsed = 0usize;
            let mut ignored = 0usize;
            let mut malformed = 0usize;

            for (index, line) in reader.lines().enumerate() {
                let line = line.with_context(|| format!("failed reading input line {}", index + 1))?;
                if line.len() > max_event_bytes {
                    malformed += 1;
                    eprintln!("line {}: skipped oversized record", index + 1);
                    continue;
                }

                match parse_journal_record(&line, max_event_bytes) {
                    Ok(Some(event)) => {
                        println!("{}", serde_json::to_string(&event)?);
                        parsed += 1;
                    }
                    Ok(None) => ignored += 1,
                    Err(error) => {
                        malformed += 1;
                        eprintln!("line {}: skipped malformed record: {error:#}", index + 1);
                    }
                }
            }

            eprintln!(
                "Replay complete: {parsed} events, {ignored} ignored, {malformed} malformed"
            );
        }
    }

    Ok(())
}
