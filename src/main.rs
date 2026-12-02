use std::path::PathBuf;

use anyhow::Result;
use clap::{Parser, Subcommand};
use linux_sentinel::config::SentinelConfig;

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
            println!("Implementation: foundation scaffold");
            println!("Authentication collector: not implemented");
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
                if config.collectors.journald.enabled { "enabled (not implemented)" } else { "disabled" }
            );
            println!(
                "File integrity collector: {}",
                if config.collectors.file_integrity.enabled { "enabled (not implemented)" } else { "disabled" }
            );
        }
    }

    Ok(())
}
