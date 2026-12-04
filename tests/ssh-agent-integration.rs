use std::{
    ffi::OsString,
    io,
    time::{Duration, Instant},
};

use harness::{
    fake_agent::{self, Event, FakeAgent},
    SshAgentInstance,
};
use ssh_agent_lib::{
    error::AgentError,
    proto::{Extension, SignRequest},
    ssh_key::{public::KeyData, PublicKey},
};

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

fn mux_for(upstream: &FakeAgent) -> io::Result<SshAgentInstance> {
    SshAgentInstance::new_mux(
        &format!(
            r##"agent_sock_paths = ["{}"]"##,
            upstream.sock_path.display()
        ),
        None::<OsString>,
    )
}

fn session_bind(details: &[u8]) -> Extension {
    Extension {
        name: "session-bind@openssh.com".into(),
        details: details.to_vec().into(),
    }
}

fn sign_request(pubkey: &KeyData, data: &[u8]) -> SignRequest {
    SignRequest {
        pubkey: pubkey.clone(),
        data: data.to_vec(),
        flags: 0,
    }
}

#[tokio::test]
async fn mux_signs_on_the_session_bound_upstream_connection() -> TestResult {
    let upstream = FakeAgent::start(keys::TEST_KEY_ED25519_PUB)?;
    let mux_agent = mux_for(&upstream)?;

    let mut client = fake_agent::connect(&mux_agent.sock_path).await?;
    assert_eq!(client.extension(session_bind(b"A")).await?, None);
    let pubkey = client.request_identities().await?.remove(0).pubkey;
    client.sign(sign_request(&pubkey, b"A")).await?;

    // One upstream connection, reused for every request, carrying the bind before the sign
    assert_eq!(
        upstream.connections(),
        [vec![
            Event::session_bind(b"A"),
            Event::RequestIdentities,
            Event::sign(b"A")
        ]]
    );

    Ok(())
}

#[tokio::test]
async fn mux_sessions_do_not_share_upstream_connections() -> TestResult {
    let upstream = FakeAgent::start(keys::TEST_KEY_ED25519_PUB)?;
    let mux_agent = mux_for(&upstream)?;

    let mut client_a = fake_agent::connect(&mux_agent.sock_path).await?;
    let mut client_b = fake_agent::connect(&mux_agent.sock_path).await?;
    client_a.extension(session_bind(b"A")).await?;
    client_b.extension(session_bind(b"B")).await?;
    let pubkey = client_a.request_identities().await?.remove(0).pubkey;
    client_b.request_identities().await?;
    client_a.sign(sign_request(&pubkey, b"A")).await?;
    client_b.sign(sign_request(&pubkey, b"B")).await?;

    assert_eq!(
        upstream.connections(),
        [
            vec![
                Event::session_bind(b"A"),
                Event::RequestIdentities,
                Event::sign(b"A")
            ],
            vec![
                Event::session_bind(b"B"),
                Event::RequestIdentities,
                Event::sign(b"B")
            ],
        ]
    );

    Ok(())
}

#[tokio::test]
async fn mux_replays_session_bind_after_upstream_reconnect() -> TestResult {
    let mut upstream = FakeAgent::start(keys::TEST_KEY_ED25519_PUB)?;
    let mux_agent = mux_for(&upstream)?;

    let mut client = fake_agent::connect(&mux_agent.sock_path).await?;
    client.extension(session_bind(b"A")).await?;
    let pubkey = client.request_identities().await?.remove(0).pubkey;

    upstream.restart(false)?;
    client.sign(sign_request(&pubkey, b"A")).await?;

    assert_eq!(
        upstream.connections(),
        [
            vec![Event::session_bind(b"A"), Event::RequestIdentities],
            vec![Event::session_bind(b"A"), Event::sign(b"A")],
        ]
    );

    Ok(())
}

#[tokio::test]
async fn mux_does_not_sign_when_session_bind_replay_fails() -> TestResult {
    let mut upstream = FakeAgent::start(keys::TEST_KEY_ED25519_PUB)?;
    let mux_agent = mux_for(&upstream)?;

    let mut client = fake_agent::connect(&mux_agent.sock_path).await?;
    client.extension(session_bind(b"A")).await?;
    let pubkey = client.request_identities().await?.remove(0).pubkey;

    // The restarted upstream refuses the replayed bind, so the sign must not be sent
    upstream.restart(true)?;
    assert!(client.sign(sign_request(&pubkey, b"A")).await.is_err());

    assert_eq!(
        upstream.connections(),
        [
            vec![Event::session_bind(b"A"), Event::RequestIdentities],
            vec![Event::session_bind(b"A")],
        ]
    );

    Ok(())
}

#[tokio::test]
async fn mux_slow_upstream_sign_does_not_stall_other_sessions() -> TestResult {
    let upstream = FakeAgent::start(keys::TEST_KEY_ED25519_PUB)?;
    let mux_agent = mux_for(&upstream)?;

    let mut client_a = fake_agent::connect(&mux_agent.sock_path).await?;
    let mut client_b = fake_agent::connect(&mux_agent.sock_path).await?;
    let pubkey = client_a.request_identities().await?.remove(0).pubkey;

    // Session A's sign waits upstream, like a user prompt that hasn't been answered yet
    let blocked_sign = tokio::spawn({
        let pubkey = pubkey.clone();
        async move { client_a.sign(sign_request(&pubkey, b"block A")).await }
    });
    let started = Instant::now();
    while !upstream
        .connections()
        .iter()
        .flatten()
        .any(|e| *e == Event::sign(b"block A"))
    {
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "sign never arrived"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // Meanwhile, session B can still refresh identities and sign
    tokio::time::timeout(Duration::from_secs(2), async {
        client_b.request_identities().await?;
        client_b.sign(sign_request(&pubkey, b"B")).await?;
        Ok::<_, AgentError>(())
    })
    .await??;
    assert!(!blocked_sign.is_finished());

    upstream.release_sign();
    blocked_sign.await??;

    Ok(())
}

/// Upper bound for a request that has to wait out the mux's 2 second upstream timeout
const TIMED_OUT_REQUEST_MAX: Duration = Duration::from_millis(3500);

#[tokio::test]
async fn mux_skips_hung_upstream_when_binding_and_listing() -> TestResult {
    let hung = FakeAgent::start(keys::TEST_KEY_ED25519_PUB)?;
    hung.set_hang(true);
    let healthy = FakeAgent::start(keys::TEST_KEY_ECDSA_PUB)?;
    let mux_agent = SshAgentInstance::new_mux(
        &format!(
            r##"agent_sock_paths = ["{}", "{}"]"##,
            hung.sock_path.display(),
            healthy.sock_path.display()
        ),
        None::<OsString>,
    )?;
    let mut client = fake_agent::connect(&mux_agent.sock_path).await?;

    let started = Instant::now();
    assert_eq!(client.extension(session_bind(b"A")).await?, None);
    assert!(started.elapsed() < TIMED_OUT_REQUEST_MAX);

    let started = Instant::now();
    let identities = client.request_identities().await?;
    assert!(started.elapsed() < TIMED_OUT_REQUEST_MAX);
    let healthy_key = PublicKey::from_openssh(keys::TEST_KEY_ECDSA_PUB)?;
    assert_eq!(identities.len(), 1);
    assert_eq!(&identities[0].pubkey, healthy_key.key_data());

    client
        .sign(sign_request(healthy_key.key_data(), b"A"))
        .await?;
    assert_eq!(
        healthy.connections(),
        [vec![
            Event::session_bind(b"A"),
            Event::RequestIdentities,
            Event::sign(b"A")
        ]]
    );

    Ok(())
}

#[tokio::test]
async fn mux_does_not_time_out_slow_sign() -> TestResult {
    let upstream = FakeAgent::start(keys::TEST_KEY_ED25519_PUB)?;
    let mux_agent = mux_for(&upstream)?;
    let mut client = fake_agent::connect(&mux_agent.sock_path).await?;
    let pubkey = client.request_identities().await?.remove(0).pubkey;

    // Like a user taking longer than the list timeout to approve the key
    let sign = tokio::spawn(async move { client.sign(sign_request(&pubkey, b"block A")).await });
    tokio::time::sleep(TIMED_OUT_REQUEST_MAX).await;
    assert!(!sign.is_finished());
    upstream.release_sign();
    sign.await??;

    Ok(())
}

#[tokio::test]
async fn mux_logs_which_process_requested_a_signature() -> TestResult {
    let upstream = FakeAgent::start(keys::TEST_KEY_ED25519_PUB)?;
    let mut mux_agent = mux_for(&upstream)?;
    let mut client = fake_agent::connect(&mux_agent.sock_path).await?;
    let pubkey = client.request_identities().await?.remove(0).pubkey;
    client.sign(sign_request(&pubkey, b"A")).await?;
    drop(client);

    // The client is this test process
    let log = mux_agent.stop()?;
    let expected = format!(
        "Sign request for {} from pid {} ({}, parent ",
        pubkey.fingerprint(Default::default()),
        std::process::id(),
        std::env::current_exe()?.display()
    );
    assert!(log.contains(&expected), "{expected:?} not in log:\n{log}");

    Ok(())
}
