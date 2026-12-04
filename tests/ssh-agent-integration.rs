use std::{ffi::OsString, io};

use harness::SshAgentInstance;

mod harness;
mod keys;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn make_openssh_agent_with_keys() -> io::Result<SshAgentInstance> {
    let agent = SshAgentInstance::new_openssh()?;
    println!("{:#?}", agent);

    for key in keys::PRIVATE {
        agent.add(key)?;
    }

    Ok(agent)
}

fn assert_all_keys_in_agent(agent: &SshAgentInstance) -> TestResult {
    let keys_in_agent = agent.list()?;
    for key in keys::PUBLIC {
        assert!(keys_in_agent.iter().any(|v| v == key));
    }

    Ok(())
}

#[test]
fn add_keys_to_openssh_agent() -> TestResult {
    let agent = make_openssh_agent_with_keys()?;

    assert_all_keys_in_agent(&agent)?;

    Ok(())
}

#[test]
fn empty_mux_agent() -> TestResult {
    let agent = SshAgentInstance::new_mux("", None::<OsString>)?;

    let keys_in_agent = agent.list()?;
    assert!(keys_in_agent.is_empty());

    Ok(())
}

#[test]
fn mux_with_one_agent() -> TestResult {
    let openssh_agent = make_openssh_agent_with_keys()?;
    let mux_agent = SshAgentInstance::new_mux(
        &format!(
            r##"agent_sock_paths = ["{}"]"##,
            openssh_agent.sock_path.display()
        ),
        None::<OsString>,
    )?;

    assert_all_keys_in_agent(&mux_agent)?;

    Ok(())
}

#[test]
fn mux_with_three_agents() -> TestResult {
    let agent_rsa = SshAgentInstance::new_openssh()?;
    agent_rsa.add(keys::TEST_KEY_RSA)?;
    let agent_ecdsa = SshAgentInstance::new_openssh()?;
    agent_ecdsa.add(keys::TEST_KEY_ECDSA)?;
    let agent_ed25519 = SshAgentInstance::new_openssh()?;
    agent_ed25519.add(keys::TEST_KEY_ED25519)?;

    let mux_agent = SshAgentInstance::new_mux(
        &format!(
            r##"agent_sock_paths = ["{}", "{}", "{}"]"##,
            dbg!(&agent_rsa).sock_path.display(),
            dbg!(&agent_ecdsa).sock_path.display(),
            dbg!(&agent_ed25519).sock_path.display()
        ),
        None::<OsString>,
    )?;

    assert_all_keys_in_agent(dbg!(&mux_agent))?;

    Ok(())
}

#[test]
fn mux_accepts_repeated_same_uid_connections() -> TestResult {
    let openssh_agent = make_openssh_agent_with_keys()?;
    let mux_agent = SshAgentInstance::new_mux(
        &format!(
            r##"agent_sock_paths = ["{}"]"##,
            openssh_agent.sock_path.display()
        ),
        None::<OsString>,
    )?;

    // Peer credential checks must let our own UID through on every connection,
    // including after a client that disconnects without sending anything
    for _ in 0..3 {
        drop(std::os::unix::net::UnixStream::connect(
            &mux_agent.sock_path,
        )?);
        assert_all_keys_in_agent(&mux_agent)?;
    }

    Ok(())
}

/// Start the mux with `listen_path` and return its combined output, failing if it
/// is still running after a few seconds (i.e. it bound the socket successfully)
fn run_mux_expecting_failure(
    listen_path: &std::path::Path,
) -> Result<String, Box<dyn std::error::Error>> {
    let config = tempfile::NamedTempFile::new_in(env!("CARGO_TARGET_TMPDIR"))?;
    let handle = duct::cmd!(
        harness::CRATE_MAIN_BIN,
        "--config",
        config.path(),
        "--listen",
        listen_path
    )
    .unchecked()
    .stderr_to_stdout()
    .stdout_capture()
    .start()?;
    let start = std::time::Instant::now();
    while handle.try_wait()?.is_none() {
        if start.elapsed() > std::time::Duration::from_secs(5) {
            handle.kill()?;
            return Err("mux kept running instead of refusing the listen path".into());
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let output = handle.wait()?;
    assert!(!output.status.success());
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

#[test]
fn mux_refuses_to_replace_non_socket_listen_path() -> TestResult {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;

    // A regular file at the listen path must survive untouched
    let file_path = dir.path().join("not-a-socket");
    std::fs::write(&file_path, "precious")?;
    let output = run_mux_expecting_failure(&file_path)?;
    println!("{output}");
    assert!(output.contains(&file_path.display().to_string()));
    assert!(output.contains("not a socket"));
    assert_eq!(std::fs::read_to_string(&file_path)?, "precious");

    // So must a symlink (and the file it points to)
    let link_path = dir.path().join("link");
    std::os::unix::fs::symlink(&file_path, &link_path)?;
    let output = run_mux_expecting_failure(&link_path)?;
    println!("{output}");
    assert!(output.contains("not a socket"));
    assert!(std::fs::symlink_metadata(&link_path)?
        .file_type()
        .is_symlink());
    assert_eq!(std::fs::read_to_string(&file_path)?, "precious");

    Ok(())
}

#[test]
fn mux_first_agent_wins_for_duplicate_keys() -> TestResult {
    let agent_first = SshAgentInstance::new_openssh()?;
    agent_first.add(keys::TEST_KEY_ED25519)?;
    let agent_second = SshAgentInstance::new_openssh()?;
    agent_second.add(keys::TEST_KEY_ED25519)?;
    agent_second.add(keys::TEST_KEY_ECDSA)?;

    let mux_agent = SshAgentInstance::new_mux(
        &format!(
            r##"agent_sock_paths = ["{}", "{}"]"##,
            agent_first.sock_path.display(),
            agent_second.sock_path.display()
        ),
        None::<OsString>,
    )?;

    // The shared key is listed once, before the second agent's own key
    let keys_in_agent = mux_agent.list()?;
    assert_eq!(
        keys_in_agent,
        [keys::TEST_KEY_ED25519_PUB, keys::TEST_KEY_ECDSA_PUB]
    );

    // Signing must use the first agent: it still works with the key gone from the second
    agent_second.remove(keys::TEST_KEY_ED25519_PUB)?;
    let signature = mux_agent.sign(keys::TEST_KEY_ED25519_PUB, b"first agent wins")?;
    assert!(signature.starts_with("-----BEGIN SSH SIGNATURE-----"));

    Ok(())
}
