//! Ossyra single-binary composition root and CLI.

#![forbid(unsafe_code)]

pub mod cli;
pub mod runtime;
pub mod starter;

pub use cli::{CliCommand, CliError, execute_command, parse_args};
pub use runtime::{OssyraRuntime, RuntimeConfig, RuntimeError};
