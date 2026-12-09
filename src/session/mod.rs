pub mod pool;
pub mod tmux_runner;

use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use serde::Serialize;

use crate::error::Result;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Debug, Clone)]
pub struct ExecOutput {
    pub stdout_combined: String,
    pub exit_code: i32,
    pub cwd: String,
    pub duration_ms: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct FileChunkOutput {
    pub resolved_path: String,
    pub start_line: i64,
    pub lines_returned: usize,
    pub total_lines: u64,
    pub content: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct HostRuntimeStatus {
    pub online: bool,
    pub rtt_ms: Option<u64>,
    pub cwd: String,
    pub last_error: Option<String>,
}

pub trait RemoteExecutor: Send + Sync {
    fn exec_in_session<'a>(
        &'a self,
        host_id: &'a str,
        command: &'a str,
        timeout: Duration,
    ) -> BoxFuture<'a, Result<ExecOutput>>;

    fn read_file_chunk<'a>(
        &'a self,
        host_id: &'a str,
        path: &'a str,
        start_line: i64,
        lines: usize,
    ) -> BoxFuture<'a, Result<FileChunkOutput>>;

    fn reset_session<'a>(&'a self, host_id: &'a str) -> BoxFuture<'a, Result<String>>;

    fn cached_cwd<'a>(&'a self, host_id: &'a str) -> BoxFuture<'a, String>;

    fn host_status<'a>(&'a self, host_id: &'a str) -> BoxFuture<'a, HostRuntimeStatus>;
}

pub use pool::SshPool;
pub use tmux_runner::SshSessionManager;
