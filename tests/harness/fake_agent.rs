//! A scriptable upstream SSH agent, built with ssh-agent-lib, that records which requests
//! arrive on each of its connections. It runs on its own thread and Tokio runtime.
#![allow(dead_code)]

use std::{
    io,
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    thread::JoinHandle,
};

use ssh_agent_lib::{
    agent::{self, Agent, Session},
    error::AgentError,
    proto::{Extension, Identity, SignRequest},
    ssh_key::{public::KeyData, Algorithm, PublicKey, Signature},
};
use tokio::{
    net::{UnixListener, UnixStream},
    sync::{oneshot, Semaphore},
};

/// Sign requests whose data starts with this wait until [`FakeAgent::release_sign`]
pub const BLOCKING_SIGN_PREFIX: &[u8] = b"block";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    RequestIdentities,
    Extension { name: String, details: Vec<u8> },
    Sign { data: Vec<u8> },
}

impl Event {
    pub fn session_bind(details: &[u8]) -> Self {
        Self::Extension {
            name: "session-bind@openssh.com".into(),
            details: details.to_vec(),
        }
    }

    pub fn sign(data: &[u8]) -> Self {
        Self::Sign {
            data: data.to_vec(),
        }
    }
}

/// State shared by every connection, and kept across restarts
#[derive(Clone)]
struct Shared {
    /// Requests received, one list per connection in the order connections were accepted
    connections: Arc<Mutex<Vec<Vec<Event>>>>,
    identity: KeyData,
    reject_binds: Arc<AtomicBool>,
    /// Never answer list or extension requests, like a frozen agent
    hang: Arc<AtomicBool>,
    sign_permits: Arc<Semaphore>,
}

pub struct FakeAgent {
    pub sock_path: PathBuf,
    shared: Shared,
    shutdown: Option<(oneshot::Sender<()>, JoinHandle<()>)>,
    _dir: tempfile::TempDir,
}

impl FakeAgent {
    /// Start an agent that offers `public_key` (OpenSSH format)
    pub fn start(public_key: &str) -> io::Result<Self> {
        let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
        let identity = PublicKey::from_openssh(public_key)
            .map_err(io::Error::other)?
            .key_data()
            .clone();
        let mut agent = Self {
            sock_path: dir.path().join("fake-agent.sock"),
            shared: Shared {
                connections: Default::default(),
                identity,
                reject_binds: Default::default(),
                hang: Default::default(),
                sign_permits: Arc::new(Semaphore::new(0)),
            },
            shutdown: None,
            _dir: dir,
        };
        agent.listen()?;
        Ok(agent)
    }

    fn listen(&mut self) -> io::Result<()> {
        // Bind before returning, so the socket is ready (again) as soon as this returns
        let _ = std::fs::remove_file(&self.sock_path);
        let listener = std::os::unix::net::UnixListener::bind(&self.sock_path)?;
        listener.set_nonblocking(true)?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let factory = Factory(self.shared.clone());
        let (tx, rx) = oneshot::channel();
        let thread = std::thread::spawn(move || {
            runtime.block_on(async move {
                let listener = UnixListener::from_std(listener).expect("fake agent listener");
                tokio::select! {
                    res = agent::listen(listener, factory) => res.expect("fake agent failed"),
                    _ = rx => {},
                }
            });
            // Dropping the runtime here drops every session task, closing their connections
        });
        self.shutdown = Some((tx, thread));
        Ok(())
    }

    fn stop(&mut self) {
        if let Some((tx, thread)) = self.shutdown.take() {
            let _ = tx.send(());
            thread.join().expect("fake agent thread panicked");
        }
    }

    /// Close every open connection, as if the agent had restarted, and listen again on the
    /// same socket. When `reject_binds` is set, the restarted agent refuses session-bind.
    pub fn restart(&mut self, reject_binds: bool) -> io::Result<()> {
        self.stop();
        self.shared
            .reject_binds
            .store(reject_binds, Ordering::SeqCst);
        self.listen()
    }

    /// Stop (or resume) answering list and extension requests
    pub fn set_hang(&self, hang: bool) {
        self.shared.hang.store(hang, Ordering::SeqCst);
    }

    /// Let one blocked sign request (see [`BLOCKING_SIGN_PREFIX`]) complete
    pub fn release_sign(&self) {
        self.shared.sign_permits.add_permits(1);
    }

    /// The requests received so far, per connection
    pub fn connections(&self) -> Vec<Vec<Event>> {
        self.shared.connections.lock().unwrap().clone()
    }
}

impl Drop for FakeAgent {
    fn drop(&mut self) {
        self.stop();
        println!("\nFake agent connections:\n{:#?}", self.connections());
    }
}

/// Opens a test client connection, e.g. to a mux agent
pub async fn connect(sock_path: &std::path::Path) -> io::Result<Box<dyn Session>> {
    let stream = UnixStream::connect(sock_path).await?;
    Ok(Box::new(ssh_agent_lib::client::Client::new(stream)))
}

struct Factory(Shared);

impl Agent<UnixListener> for Factory {
    fn new_session(&mut self, _socket: &UnixStream) -> impl Session {
        let mut connections = self.0.connections.lock().unwrap();
        connections.push(vec![]);
        FakeSession {
            id: connections.len() - 1,
            shared: self.0.clone(),
        }
    }
}

struct FakeSession {
    id: usize,
    shared: Shared,
}

impl FakeSession {
    fn record(&self, event: Event) {
        self.shared.connections.lock().unwrap()[self.id].push(event);
    }

    async fn maybe_hang(&self) {
        if self.shared.hang.load(Ordering::SeqCst) {
            std::future::pending::<()>().await;
        }
    }
}

#[ssh_agent_lib::async_trait]
impl Session for FakeSession {
    async fn request_identities(&mut self) -> Result<Vec<Identity>, AgentError> {
        self.record(Event::RequestIdentities);
        self.maybe_hang().await;
        Ok(vec![Identity {
            pubkey: self.shared.identity.clone(),
            comment: "fake-agent".into(),
        }])
    }

    async fn extension(&mut self, extension: Extension) -> Result<Option<Extension>, AgentError> {
        self.record(Event::Extension {
            name: extension.name.clone(),
            details: extension.details.clone().into_bytes(),
        });
        self.maybe_hang().await;
        if extension.name == "session-bind@openssh.com"
            && !self.shared.reject_binds.load(Ordering::SeqCst)
        {
            Ok(None)
        } else {
            Err(AgentError::Failure)
        }
    }

    async fn sign(&mut self, request: SignRequest) -> Result<Signature, AgentError> {
        self.record(Event::Sign {
            data: request.data.clone(),
        });
        if request.data.starts_with(BLOCKING_SIGN_PREFIX) {
            self.shared
                .sign_permits
                .acquire()
                .await
                .map_err(AgentError::other)?
                .forget();
        }
        // Nothing in the tests verifies signatures; only the plumbing matters
        Signature::new(Algorithm::Ed25519, vec![0; 64]).map_err(AgentError::other)
    }
}
