use std::{
    collections::{hash_map::Entry, HashMap},
    future::Future,
    os::unix::fs::FileTypeExt,
    path::{Path, PathBuf},
    pin::Pin,
    sync::Arc,
    time::Duration,
};

use ssh_agent_lib::{
    agent::{self, Agent, ListeningSocket, Session},
    client,
    error::AgentError,
    proto::{extension::QueryResponse, Extension, Identity, ProtoError, SignRequest},
    ssh_key::{public::KeyData as PubKeyData, Signature},
};
use tokio::{
    net::{UnixListener, UnixStream},
    sync::Mutex,
};

type KnownPubKeysMap = HashMap<PubKeyData, PathBuf>;
type KnownPubKeys = Arc<Mutex<KnownPubKeysMap>>;
type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

const SESSION_BIND: &str = "session-bind@openssh.com";

/// How long to wait for an upstream agent to connect and answer a request that needs no user
/// interaction (listing keys, session-bind), so that one hung agent can't stall every client
const UPSTREAM_QUICK_TIMEOUT: Duration = Duration::from_secs(2);

/// Only the `request_identities`, `sign`, and `extension` commands are implemented. For
/// `extension`, only the `session-bind@openssh.com` and `query` extensions are supported.
#[ssh_agent_lib::async_trait]
impl Session for MuxSession {
    async fn request_identities(&mut self) -> Result<Vec<Identity>, AgentError> {
        log::trace!("incoming: request_identities");
        self.refresh_identities().await
    }

    async fn sign(&mut self, request: SignRequest) -> Result<Signature, AgentError> {
        let fingerprint = request.pubkey.fingerprint(Default::default());
        log::info!(
            "Sign request for {} from {}",
            fingerprint,
            describe_process(self.client_pid)
        );

        if let Some(agent_sock_path) = self.get_agent_sock_for_pubkey(&request.pubkey).await? {
            log::info!(
                "Requesting signature with key {} from upstream agent <{}>",
                fingerprint,
                agent_sock_path.display()
            );

            // No lock is held here: the upstream agent may wait a long time for the user to
            // confirm, and other sessions must not stall meanwhile
            self.call_upstream(&agent_sock_path, |conn| conn.sign(request.clone()))
                .await
        } else {
            log::error!("No upstream agent found for public key {}", fingerprint);
            log::trace!("Known keys:\n{:#?}", self.agent.known_keys);
            Err(AgentError::Other(
                format!("No agent found for public key: {}", fingerprint).into(),
            ))
        }
    }

    async fn extension(&mut self, request: Extension) -> Result<Option<Extension>, AgentError> {
        log::trace!("incoming: extension({})", request.name);
        match request.name.as_str() {
            "query" => Ok(Some(Extension::new_message(QueryResponse {
                extensions: [SESSION_BIND].map(String::from).to_vec(),
            })?)),
            SESSION_BIND => self.session_bind(request).await,
            _ => Err(AgentError::Failure),
        }
    }
}

#[derive(Clone)]
pub struct MuxAgent {
    socket_paths: Arc<[PathBuf]>,
    known_keys: KnownPubKeys,
}

impl MuxAgent {
    /// Run a MuxAgent, listening for SSH agent protocol requests on `listen_sock`, forwarding
    /// requests to the specified paths in `agent_socks`
    pub async fn run<I, P>(listen_sock: impl AsRef<Path>, agent_socks: I) -> Result<(), AgentError>
    where
        I: IntoIterator<Item = P>,
        P: AsRef<Path>,
    {
        let listen_sock = listen_sock.as_ref();
        let socket_paths: Vec<_> = agent_socks
            .into_iter()
            .map(|p| p.as_ref().to_path_buf())
            .collect();
        if socket_paths.is_empty() {
            log::warn!("Mux agent running but no upstream agents configured");
        }
        log::info!(
            "Starting agent for {} upstream agents; listening on <{}>",
            socket_paths.len(),
            listen_sock.display()
        );
        log::debug!("Upstream agent sockets: {:?}", socket_paths);

        let listen_sock = match SelfDeletingUnixListener::bind(listen_sock) {
            Ok(s) => s,
            err => {
                log::error!(
                    "Failed to open listening socket at {}",
                    listen_sock.display()
                );
                err?
            }
        };
        let this = Self {
            socket_paths: socket_paths.into(),
            known_keys: Default::default(),
        };
        agent::listen(listen_sock, this).await
    }
}

/// One client connection to the mux. OpenSSH applies `session-bind@openssh.com` per
/// connection, so each session owns its upstream connections: the binds it forwards and the
/// requests that follow them all travel over the same connection to each upstream agent.
struct MuxSession {
    agent: MuxAgent,
    /// PID of the process that connected, for logging
    client_pid: Option<i32>,
    /// At most one connection per upstream socket, opened on first use
    upstreams: HashMap<PathBuf, Upstream>,
    /// `session-bind@openssh.com` requests forwarded so far, in order, for replay on reconnect
    binds: Vec<Extension>,
}

#[derive(Default)]
struct Upstream {
    conn: Option<Box<dyn Session>>,
    /// Whether this agent accepted each of the session's `binds`, as far as known
    binds_accepted: Vec<bool>,
}

impl MuxSession {
    /// Run `op` on this session's connection to the upstream agent at `sock_path`, opening it
    /// first if needed. If the connection turns out to be broken, it is reopened once, the
    /// session's binds are replayed on it, and `op` is retried.
    async fn call_upstream<T>(
        &mut self,
        sock_path: &Path,
        mut op: impl for<'a> FnMut(&'a mut Box<dyn Session>) -> BoxFuture<'a, Result<T, AgentError>>
            + Send,
    ) -> Result<T, AgentError> {
        let mut retried = false;
        loop {
            let upstream = self.upstreams.entry(sock_path.to_path_buf()).or_default();
            if upstream.conn.is_none() {
                let mut conn = connect_upstream_agent(sock_path).await?;
                replay_binds(
                    &mut conn,
                    &self.binds,
                    &mut upstream.binds_accepted,
                    sock_path,
                )
                .await?;
                upstream.conn = Some(conn);
            }
            let conn = upstream.conn.as_mut().expect("connection was just opened");
            match op(conn).await {
                Err(e) if is_connection_error(&e) => {
                    upstream.conn = None;
                    if retried {
                        return Err(e);
                    }
                    log::warn!(
                        "Lost connection to upstream agent <{}> ({}); reconnecting",
                        sock_path.display(),
                        e
                    );
                    retried = true;
                }
                Err(e) if !is_refusal(&e) => {
                    // A malformed reply may leave the stream out of sync; reconnect next time
                    upstream.conn = None;
                    return Err(e);
                }
                result => return result,
            }
        }
    }

    /// Like [`Self::call_upstream`], but give up after [`UPSTREAM_QUICK_TIMEOUT`]. For requests
    /// an agent should answer at once; never for `sign`, which may wait for user confirmation.
    async fn call_upstream_quick<T>(
        &mut self,
        sock_path: &Path,
        op: impl for<'a> FnMut(&'a mut Box<dyn Session>) -> BoxFuture<'a, Result<T, AgentError>> + Send,
    ) -> Result<T, AgentError> {
        match tokio::time::timeout(UPSTREAM_QUICK_TIMEOUT, self.call_upstream(sock_path, op)).await
        {
            Ok(result) => result,
            Err(_) => {
                // A late reply would be taken as the answer to the next request, so the
                // connection can't be reused
                if let Some(upstream) = self.upstreams.get_mut(sock_path) {
                    upstream.conn = None;
                }
                Err(AgentError::IO(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    format!(
                        "no response from upstream agent within {} seconds",
                        UPSTREAM_QUICK_TIMEOUT.as_secs()
                    ),
                )))
            }
        }
    }

    async fn session_bind(&mut self, request: Extension) -> Result<Option<Extension>, AgentError> {
        let bind_index = self.binds.len();
        let mut session_bind_succeeded = false;
        let socket_paths = Arc::clone(&self.agent.socket_paths);
        for sock_path in socket_paths.iter() {
            // Try extension on upstream agents; discard any upstream failures from agents
            // that don't support the extension (but the default is Failure if there are no
            // successful upstream responses)
            let accepted = match self
                .call_upstream_quick(sock_path, |conn| conn.extension(request.clone()))
                .await
            {
                // Any agent succeeding is an overall success
                Ok(v) => {
                    session_bind_succeeded = true;
                    if v.is_some() {
                        log::warn!("{SESSION_BIND} request succeeded on socket <{}>, but an invalid response was received", sock_path.display());
                    }
                    true
                }
                // Don't propagate upstream lack of extension support
                Err(e) if is_refusal(&e) => {
                    log::debug!(
                        "Upstream agent <{}> refused {SESSION_BIND}: {}",
                        sock_path.display(),
                        e
                    );
                    false
                }
                // Report but ignore unreachable agents and unexpected errors
                Err(e) => {
                    log::error!(
                        "Unexpected error on socket <{}> when requesting {SESSION_BIND} extension: {}",
                        sock_path.display(),
                        e
                    );
                    continue;
                }
            };
            let upstream = self.upstreams.entry(sock_path.clone()).or_default();
            if upstream.binds_accepted.len() == bind_index {
                upstream.binds_accepted.push(accepted);
            }
        }
        self.binds.push(request);

        if session_bind_succeeded {
            Ok(None)
        } else {
            Err(AgentError::Failure)
        }
    }

    async fn get_agent_sock_for_pubkey(
        &mut self,
        pubkey: &PubKeyData,
    ) -> Result<Option<PathBuf>, AgentError> {
        // Refresh available identities if the public key isn't found. The lock is only held
        // to look the key up, never while waiting on an upstream agent.
        let known = self.agent.known_keys.lock().await.get(pubkey).cloned();
        if known.is_some() {
            return Ok(known);
        }
        log::debug!("Key not found, re-requesting keys from upstream agents");
        self.refresh_identities().await?;
        Ok(self.agent.known_keys.lock().await.get(pubkey).cloned())
    }

    async fn refresh_identities(&mut self) -> Result<Vec<Identity>, AgentError> {
        let mut identities = vec![];
        let mut known_keys = KnownPubKeysMap::new();

        log::debug!("Refreshing identities");
        let socket_paths = Arc::clone(&self.agent.socket_paths);
        for sock_path in socket_paths.iter() {
            let agent_identities = match self
                .call_upstream_quick(sock_path, |conn| conn.request_identities())
                .await
            {
                Ok(ids) => ids,
                Err(e) => {
                    // A missing socket, or a reachable-but-misbehaving upstream (e.g. one
                    // mid-restart, a hung one, or one with a partial agent-protocol
                    // implementation), must not take down every other agent's keys. Skip it.
                    log::warn!(
                        "Ignoring upstream agent that failed to list identities <{}>: {}",
                        sock_path.display(),
                        e
                    );
                    continue;
                }
            };
            log::trace!(
                "Got {} identities from {}",
                agent_identities.len(),
                sock_path.display()
            );
            // The first agent in configured order that offers a key owns it; a later agent
            // offering the same key is neither listed again nor used for signing
            for id in agent_identities {
                match known_keys.entry(id.pubkey.clone()) {
                    Entry::Occupied(owner) => log::debug!(
                        "Ignoring duplicate key {} from <{}>; already provided by <{}>",
                        id.pubkey.fingerprint(Default::default()),
                        sock_path.display(),
                        owner.get().display()
                    ),
                    Entry::Vacant(slot) => {
                        slot.insert(sock_path.clone());
                        identities.push(id);
                    }
                }
            }
        }

        // Publish the result; the lock is not held across the upstream requests above
        *self.agent.known_keys.lock().await = known_keys;
        Ok(identities)
    }
}

/// The connection to the upstream agent failed, as opposed to the agent answering
fn is_connection_error(e: &AgentError) -> bool {
    matches!(e, AgentError::IO(_) | AgentError::Proto(ProtoError::IO(_)))
}

/// The upstream agent answered with a well-formed refusal (the client library reports an
/// agent's FAILURE reply as an unexpected response)
fn is_refusal(e: &AgentError) -> bool {
    matches!(
        e,
        AgentError::Failure
            | AgentError::ExtensionFailure
            | AgentError::Proto(ProtoError::UnexpectedResponse)
    )
}

/// Replay a session's binds, in order, on a fresh connection to an upstream agent. A bind
/// that the agent accepted before must be accepted again; otherwise the connection would lack
/// restrictions the client asked for, so it is not used. A bind whose outcome on this agent
/// is not known yet is treated like a live one: a refusal means the agent doesn't support it.
async fn replay_binds(
    conn: &mut Box<dyn Session>,
    binds: &[Extension],
    binds_accepted: &mut Vec<bool>,
    sock_path: &Path,
) -> Result<(), AgentError> {
    for (i, bind) in binds.iter().enumerate() {
        let accepted = match conn.extension(bind.clone()).await {
            Ok(_) => true,
            Err(e) if is_refusal(&e) => false,
            Err(e) => {
                return Err(AgentError::Other(
                    format!(
                        "Failed to replay {SESSION_BIND} on upstream agent <{}>: {}",
                        sock_path.display(),
                        e
                    )
                    .into(),
                ))
            }
        };
        match binds_accepted.get(i) {
            Some(true) if !accepted => {
                return Err(AgentError::Other(
                    format!(
                        "Upstream agent <{}> refused to replay {SESSION_BIND}; not using an unbound connection",
                        sock_path.display()
                    )
                    .into(),
                ))
            }
            Some(_) => {}
            None => binds_accepted.push(accepted),
        }
    }
    if !binds.is_empty() {
        log::debug!(
            "Replayed {} {SESSION_BIND} request(s) on upstream agent <{}>",
            binds.len(),
            sock_path.display()
        );
    }
    Ok(())
}

/// Describe a client process for the log, e.g. `pid 1234 (/usr/bin/ssh, parent 1200
/// /usr/bin/git)`. The process that signs is usually ssh or ssh-keygen, so its parent tells
/// more about who wanted the signature. Best effort: the details come from /proc (Linux).
fn describe_process(pid: Option<i32>) -> String {
    let Some(pid) = pid else {
        return "an unknown process".into();
    };
    let exe = |pid: i32| {
        std::fs::read_link(format!("/proc/{pid}/exe"))
            .map(|path| path.display().to_string())
            .unwrap_or_else(|_| "unknown executable".into())
    };
    let parent = std::fs::read_to_string(format!("/proc/{pid}/status"))
        .ok()
        .and_then(|status| {
            status
                .lines()
                .find_map(|line| line.strip_prefix("PPid:"))
                .and_then(|ppid| ppid.trim().parse::<i32>().ok())
        })
        .filter(|&ppid| ppid > 0);
    match parent {
        Some(ppid) => format!("pid {pid} ({}, parent {ppid} {})", exe(pid), exe(ppid)),
        None => format!("pid {pid} ({})", exe(pid)),
    }
}

async fn connect_upstream_agent(
    sock_path: impl AsRef<Path>,
) -> Result<Box<dyn Session>, AgentError> {
    let sock_path = sock_path.as_ref();
    // Connect asynchronously: a blocking connect to an agent whose backlog is full would
    // stall the whole (single-threaded) mux
    let stream = UnixStream::connect(sock_path).await?;
    log::trace!(
        "Connected to upstream agent on socket: {}",
        sock_path.display()
    );
    Ok(Box::new(client::Client::new(stream)))
}

impl Agent<SelfDeletingUnixListener> for MuxAgent {
    #[doc = "Create new session object when a new socket is accepted."]
    fn new_session(
        &mut self,
        socket: &<SelfDeletingUnixListener as ListeningSocket>::Stream,
    ) -> impl Session {
        // Upstream connections belong to the session and close when the client disconnects
        MuxSession {
            agent: self.clone(),
            client_pid: socket.peer_cred().ok().and_then(|cred| cred.pid()),
            upstreams: HashMap::new(),
            binds: Vec::new(),
        }
    }
}

#[derive(Debug)]
/// A wrapper for UnixListener that keeps the socket path around so it can be deleted
struct SelfDeletingUnixListener {
    path: PathBuf,
    listener: UnixListener,
    /// Effective UID of this process; connections from any other UID are refused
    euid: u32,
}

impl SelfDeletingUnixListener {
    fn bind(path: impl AsRef<Path>) -> std::io::Result<Self> {
        let path = path.as_ref().to_path_buf();
        // Only ever replace a stale socket; never delete a regular file, directory or
        // symlink that happens to be at the listen path
        match std::fs::symlink_metadata(&path) {
            Ok(meta) if meta.file_type().is_socket() => {
                std::fs::remove_file(&path)?;
                log::debug!("Deleted existing socket {}", path.display());
            }
            Ok(_) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::AlreadyExists,
                    format!(
                        "{} already exists and is not a socket; refusing to replace it",
                        path.display()
                    ),
                ))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        // The peer credentials of a socketpair are the creating process's own (see
        // unix(7), SO_PEERCRED), which gives our effective UID without a libc dependency.
        let euid = tokio::net::UnixStream::pair()?.0.peer_cred()?.uid();
        UnixListener::bind(&path).map(|listener| Self {
            path,
            listener,
            euid,
        })
    }
}

impl Drop for SelfDeletingUnixListener {
    fn drop(&mut self) {
        log::debug!("Cleaning up socket {}", self.path.display());
        let _ = std::fs::remove_file(&self.path);
    }
}

#[ssh_agent_lib::async_trait]
impl ListeningSocket for SelfDeletingUnixListener {
    type Stream = tokio::net::UnixStream;

    /// Like OpenSSH's ssh-agent, only accept clients running as our own effective UID.
    /// Rejected connections are dropped and accepting continues, because an error
    /// returned from here would stop the listener.
    async fn accept(&mut self) -> std::io::Result<Self::Stream> {
        loop {
            let (stream, _addr) = UnixListener::accept(&self.listener).await?;
            match stream.peer_cred() {
                Ok(cred) if cred.uid() == self.euid => return Ok(stream),
                Ok(cred) => log::warn!(
                    "Refusing connection from UID {} (pid {:?}); only UID {} is allowed",
                    cred.uid(),
                    cred.pid(),
                    self.euid
                ),
                Err(e) => log::warn!("Refusing connection with unknown peer credentials: {e}"),
            }
        }
    }
}
