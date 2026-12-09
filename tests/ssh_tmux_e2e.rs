//! Real SSH + tmux end-to-end integration test.
//! Triggered via environment variables:
//!   BASTION_TEST_SSH_ADDR=127.0.0.1:2222
//!   BASTION_TEST_SSH_USER=root
//!   BASTION_TEST_SSH_KEY=/path/to/id_ed25519
//!   BASTION_TEST_SSH_FP=SHA256:...

use std::path::PathBuf;
use std::time::Duration;

use bastion_mcp::config::{
    ApprovalMode, HostConfig, HostEnv, HostSecurityConfig, HostSshConfig,
};
use bastion_mcp::error::BastionError;
use bastion_mcp::session::{RemoteExecutor, SshSessionManager};

fn load_env_host(fingerprint: Option<String>, insecure: bool) -> HostConfig {
    let addr = std::env::var("BASTION_TEST_SSH_ADDR").expect("BASTION_TEST_SSH_ADDR required");
    let user = std::env::var("BASTION_TEST_SSH_USER").unwrap_or_else(|_| "root".into());
    let key = std::env::var("BASTION_TEST_SSH_KEY").expect("BASTION_TEST_SSH_KEY required");

    HostConfig {
        id: "docker-e2e".into(),
        name: "Docker SSHD".into(),
        env: HostEnv::Dev,
        tags: vec!["test".into()],
        description: "Ephemeral sshd+tmux test host".into(),
        approval_mode: ApprovalMode::AutoEdit,
        ssh: HostSshConfig {
            address: addr,
            username: user,
            private_key_path: PathBuf::from(key),
            tmux_session: "bastion_e2e".into(),
            host_key_fingerprint: fingerprint,
            known_hosts_path: None,
            insecure_ignore_host_key: insecure,
        },
        security: HostSecurityConfig {
            denied_paths: vec!["/etc/shadow".into(), "/root/.ssh".into()],
        },
    }
}

#[tokio::test]
#[ignore = "requires live sshd+tmux container via BASTION_TEST_SSH_* env vars"]
async fn real_ssh_tmux_persistence_timeout_and_symlink_protection() {
    let fp = std::env::var("BASTION_TEST_SSH_FP").expect("BASTION_TEST_SSH_FP required");

    // 1. Wrong fingerprint MUST be rejected
    let bad_mgr = SshSessionManager::new(&[load_env_host(
        Some("SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into()),
        false,
    )]);
    let bad_res = bad_mgr
        .exec_in_session("docker-e2e", "echo hi", Duration::from_secs(5))
        .await;
    assert!(bad_res.is_err(), "wrong SSH host key fingerprint must fail");

    // 2. Real fingerprint succeeds
    let mgr = SshSessionManager::new(&[load_env_host(Some(fp), false)]);

    // Reset session cleanly first
    let initial_cwd = mgr.reset_session("docker-e2e").await.unwrap();
    assert!(!initial_cwd.is_empty());

    // 3. Persistent cwd & environment variables across separate calls
    let r1 = mgr
        .exec_in_session(
            "docker-e2e",
            "mkdir -p /tmp/bmcp_state && cd /tmp/bmcp_state && export BMCP_MAGIC=hello_42",
            Duration::from_secs(10),
        )
        .await
        .unwrap();
    assert_eq!(r1.exit_code, 0);
    assert_eq!(r1.cwd, "/tmp/bmcp_state");

    let r2 = mgr
        .exec_in_session("docker-e2e", "pwd && echo $BMCP_MAGIC", Duration::from_secs(10))
        .await
        .unwrap();
    assert_eq!(r2.exit_code, 0);
    assert!(r2.stdout_combined.contains("/tmp/bmcp_state"));
    assert!(r2.stdout_combined.contains("hello_42"));

    // 4. Multiline command with quotes, `# comment`, and non-zero exit code
    let multiline = "echo 'line \"one\"' # inline comment\nprintf 'line two\\n'\n(exit 7)";
    let r3 = mgr
        .exec_in_session("docker-e2e", multiline, Duration::from_secs(10))
        .await
        .unwrap();
    assert_eq!(r3.exit_code, 7);
    assert!(r3.stdout_combined.contains("line \"one\""));
    assert!(r3.stdout_combined.contains("line two"));

    // 5. Timeout interrupts runaway command with Ctrl-C and session recovers
    let t_res = mgr
        .exec_in_session("docker-e2e", "sleep 20", Duration::from_secs(2))
        .await;
    assert!(matches!(t_res, Err(BastionError::Timeout(2))));

    // Give tmux 200ms after Ctrl-C and run a new command cleanly
    tokio::time::sleep(Duration::from_millis(200)).await;
    let r4 = mgr
        .exec_in_session("docker-e2e", "echo recovered_ok", Duration::from_secs(10))
        .await
        .unwrap();
    assert_eq!(r4.exit_code, 0);
    assert!(r4.stdout_combined.contains("recovered_ok"));

    // 6. read_file_chunk (positive lines, negative tail lines, symlink bypass blocked)
    mgr.exec_in_session(
        "docker-e2e",
        "printf 'L1\\nL2\\nL3\\nL4\\nL5\\n' > /tmp/bmcp_sample.txt && ln -sf /etc/shadow /tmp/bmcp_evil_link",
        Duration::from_secs(10),
    )
    .await
    .unwrap();

    let chunk_pos = mgr
        .read_file_chunk("docker-e2e", "/tmp/bmcp_sample.txt", 2, 2)
        .await
        .unwrap();
    assert_eq!(chunk_pos.total_lines, 5);
    assert_eq!(chunk_pos.content, "L2\nL3\n");

    let chunk_neg = mgr
        .read_file_chunk("docker-e2e", "/tmp/bmcp_sample.txt", -2, 10)
        .await
        .unwrap();
    assert_eq!(chunk_neg.content, "L4\nL5\n");

    let symlink_res = mgr
        .read_file_chunk("docker-e2e", "/tmp/bmcp_evil_link", 1, 10)
        .await;
    assert!(
        matches!(symlink_res, Err(BastionError::PolicyDenied(_))),
        "symlink to /etc/shadow must be denied via realpath, got: {symlink_res:?}"
    );

    // 7. reset_session clears exported env var & resets cwd
    mgr.reset_session("docker-e2e").await.unwrap();
    let r5 = mgr
        .exec_in_session("docker-e2e", "echo \"val=${BMCP_MAGIC:-empty}\"", Duration::from_secs(10))
        .await
        .unwrap();
    assert!(r5.stdout_combined.contains("val=empty"));
}
