//! Forwarding agent requests to the provider, and policing what comes back.
//!
//! The agent points its SDK at this proxy instead of the provider. Requests
//! are forwarded unchanged apart from keys. In the provider's response, each
//! tool call the model asks for is checked against the policy, and a blocked
//! call is removed before the agent sees it. A call a `review` rule holds
//! waits here until a human approves or denies it.

use std::{
    collections::HashSet,
    convert::Infallible,
    future::Future,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex as StdMutex, PoisonError, RwLock,
    },
    time::Duration,
};

use axum::{
    body::{Body, Bytes},
    extract::{ConnectInfo, State},
    http::{header, HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri},
    response::Response,
};
use futures_util::{future::join_all, stream};
use serde_json::{json, Value};
use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore};

use crate::{
    alerts::{Alerts, Kind},
    approvals::{shown_arguments, Approvals, HoldError, Outcome},
    audit::{now_ms, Audit},
    auth::{self, Keys, Role},
    executor::Executor,
    limits::{Limits, Refusal},
    openai,
    policy::{Mode, Policy},
    sse::{self, Captured, StreamCapture},
};

/// Largest request body the proxy accepts. Chat requests can carry images.
pub const MAX_BODY_BYTES: usize = 32 * 1024 * 1024;

/// Largest streamed response that is held back to be checked.
const MAX_STREAM_BYTES: usize = 32 * 1024 * 1024;

/// How many tool-result ids are remembered before the set is reset.
const MAX_SEEN_RESULTS: usize = 100_000;

/// Requests handled at once. More are turned away rather than queued.
const MAX_IN_FLIGHT: usize = 512;

/// Tool calls that can wait for approval at once.
pub const MAX_PENDING_APPROVALS: usize = 256;

/// Longest the provider may go quiet before the request is given up.
const UPSTREAM_READ_TIMEOUT: Duration = Duration::from_secs(600);

/// Failed key checks written to the audit log per minute. The rest are
/// counted, so a flood of bad keys cannot fill the disk.
const MAX_LOGGED_FAILURES_PER_MINUTE: u32 = 20;

/// Header an agent uses to say who it is when no agent keys are set up.
/// With agent keys, the name comes from the key and this header is ignored.
pub const AGENT_HEADER: &str = "x-agent-name";

/// Request headers that are not forwarded. `accept-encoding` is dropped so the
/// provider answers uncompressed and the response can be inspected.
const SKIP_REQUEST_HEADERS: [&str; 12] = [
    "host",
    "content-length",
    "connection",
    "keep-alive",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "accept-encoding",
    AGENT_HEADER,
];

/// Response headers that are not passed back. The body is re-framed here.
const SKIP_RESPONSE_HEADERS: [&str; 6] = [
    "content-length",
    "connection",
    "keep-alive",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

/// Settings read once at startup.
pub struct Settings {
    pub upstream: String,
    /// `Authorization` value sent to the provider in place of whatever the
    /// agent sent. When set, agents never hold the provider key.
    pub upstream_key: Option<HeaderValue>,
    /// The proxy listens on this machine only.
    pub loopback: bool,
    pub policy_path: Option<String>,
    pub keys_path: Option<String>,
    pub approval_timeout: Duration,
    /// Under an enforced policy, send a streamed reply's text on as it
    /// arrives and hold back only from the first tool call. Off, the whole
    /// stream is held until it has been checked.
    pub live_streams: bool,
}

/// What `razorwire reload` can change.
pub struct Config {
    pub policy: Option<Arc<Policy>>,
    pub keys: Keys,
}

impl Config {
    pub fn summary(&self) -> Value {
        json!({
            "policy": self.policy.as_ref().map(|policy| json!({
                "rules": policy.rule_count(),
                "undo": policy.undo_count(),
                "mode": match policy.mode() { Mode::Enforce => "enforce", Mode::Shadow => "shadow" },
            })),
            "agent_keys": self.keys.count(Role::Agent),
            "admin_keys": self.keys.count(Role::Admin),
        })
    }
}

#[derive(Default)]
struct FailureWindow {
    start_ms: u64,
    logged: u32,
    suppressed: u64,
}

pub struct AppState {
    client: reqwest::Client,
    pub settings: Settings,
    config: RwLock<Arc<Config>>,
    pub audit: Arc<Audit>,
    pub approvals: Approvals,
    /// Carries out undos and parked calls. `None` if none is set up.
    pub executor: Option<Executor>,
    /// Tells a person when a call is held, parked or blocked.
    pub alerts: Option<Arc<Alerts>>,
    /// One rollback runs at a time.
    pub rollback_lock: Mutex<()>,
    /// Tool results already recorded. Agents resend the whole conversation on
    /// every request, so without this each result would be logged many times.
    seen_results: Mutex<HashSet<String>>,
    next_request_id: AtomicU64,
    in_flight: Arc<Semaphore>,
    failures: StdMutex<FailureWindow>,
    limits: Arc<Limits>,
}

impl AppState {
    pub fn new(
        settings: Settings,
        config: Config,
        audit: Arc<Audit>,
        executor: Option<Executor>,
        alerts: Option<Arc<Alerts>>,
        limits: Arc<Limits>,
    ) -> Result<AppState, String> {
        let mut client = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .read_timeout(UPSTREAM_READ_TIMEOUT)
            // A redirect is passed back to the agent, never followed with the
            // provider key attached.
            .redirect(reqwest::redirect::Policy::none());
        let plain_http = settings
            .upstream
            .get(..7)
            .is_some_and(|scheme| scheme.eq_ignore_ascii_case("http://"));
        if plain_http {
            // Plain http is only allowed to this machine. An HTTP_PROXY
            // setting would send the provider key, in the clear, through
            // the proxy instead.
            client = client.no_proxy();
        }
        let client = client
            .build()
            .map_err(|err| format!("cannot build the HTTP client: {err}"))?;
        Ok(AppState {
            client,
            settings,
            config: RwLock::new(Arc::new(config)),
            approvals: Approvals::new(
                MAX_PENDING_APPROVALS,
                audit.clone(),
                executor.is_some(),
                alerts.clone(),
            ),
            audit,
            executor,
            alerts,
            rollback_lock: Mutex::new(()),
            seen_results: Mutex::new(HashSet::new()),
            next_request_id: AtomicU64::new(1),
            in_flight: Arc::new(Semaphore::new(MAX_IN_FLIGHT)),
            failures: StdMutex::new(FailureWindow::default()),
            limits,
        })
    }

    /// The configuration as it is now. A request keeps the one it started
    /// with, even if a reload happens meanwhile.
    pub fn config(&self) -> Arc<Config> {
        self.config
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Read the policy and keys files again. If either is invalid, nothing
    /// changes.
    pub fn reload(&self) -> Result<Value, String> {
        let policy = match &self.settings.policy_path {
            Some(path) => Some(Arc::new(Policy::load(path).map_err(|err| err.to_string())?)),
            None => None,
        };
        let keys = match &self.settings.keys_path {
            Some(path) => Keys::load(path).map_err(|err| err.to_string())?,
            None => Keys::default(),
        };
        check_exposure(self.settings.loopback, &keys)?;
        let config = Config { policy, keys };
        let summary = config.summary();
        *self.config.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(config);
        Ok(summary)
    }

    pub async fn record(&self, request_id: Option<u64>, event: Value) {
        self.audit.record(request_id, event).await;
    }

    /// Log a request that was turned away for its key. Never logs the key.
    pub async fn auth_failed(
        &self,
        request_id: Option<u64>,
        peer: SocketAddr,
        path: &str,
        reason: &str,
    ) {
        let now = now_ms();
        let (log, suppressed) = {
            let mut window = self.failures.lock().unwrap_or_else(PoisonError::into_inner);
            let mut suppressed = 0;
            if now.saturating_sub(window.start_ms) >= 60_000 {
                suppressed = window.suppressed;
                *window = FailureWindow {
                    start_ms: now,
                    ..FailureWindow::default()
                };
            }
            let log = window.logged < MAX_LOGGED_FAILURES_PER_MINUTE;
            if log {
                window.logged += 1;
            } else {
                window.suppressed += 1;
            }
            (log, suppressed)
        };
        if suppressed > 0 {
            let event = json!({ "event": "auth_failures_suppressed", "count": suppressed });
            self.record(None, event).await;
        }
        if log {
            let path: String = path.chars().take(200).collect();
            let event = json!({
                "event": "auth_failed",
                "peer": peer.ip().to_string(),
                "path": path,
                "reason": reason,
            });
            self.record(request_id, event).await;
        }
    }
}

/// Refuse a configuration that would let anyone on the network use the
/// proxy without a key.
pub fn check_exposure(loopback: bool, keys: &Keys) -> Result<(), String> {
    if loopback || keys.count(Role::Agent) > 0 {
        return Ok(());
    }
    Err("Razorwire listens on an address other machines can reach, so every agent needs a key. \
         Create one with `razorwire new-key agent <name>` and set KEYS_FILE, or listen on 127.0.0.1."
        .to_string())
}

/// Check `UPSTREAM_URL` and return it without a trailing slash. The URL is
/// not echoed in errors, in case it holds a secret.
pub fn check_upstream(raw: &str) -> Result<String, String> {
    let url = reqwest::Url::parse(raw.trim())
        .map_err(|_| "UPSTREAM_URL is not a valid URL".to_string())?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err(
            "UPSTREAM_URL must not hold credentials. Put the provider key in UPSTREAM_API_KEY"
                .into(),
        );
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err("UPSTREAM_URL must not have a query string or a fragment".into());
    }
    match url.scheme() {
        "https" => {}
        "http" if url.host_str().is_some_and(is_loopback_host) => {}
        "http" => {
            return Err(
                "UPSTREAM_URL uses plain http to another machine, so prompts, replies and keys \
                        would cross the network unencrypted. Use https"
                    .into(),
            )
        }
        _ => return Err("UPSTREAM_URL must start with https://".into()),
    }
    Ok(raw.trim().trim_end_matches('/').to_string())
}

pub fn is_loopback_host(host: &str) -> bool {
    let host = host.trim_start_matches('[').trim_end_matches(']');
    host.eq_ignore_ascii_case("localhost")
        || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// The `Authorization` value for `UPSTREAM_API_KEY`, marked sensitive so it
/// is never printed. The key is not echoed in errors.
pub fn upstream_authorization(key: &str) -> Result<HeaderValue, String> {
    let mut value = HeaderValue::from_str(&format!("Bearer {}", key.trim()))
        .map_err(|_| "UPSTREAM_API_KEY holds characters that cannot go in a header".to_string())?;
    value.set_sensitive(true);
    Ok(value)
}

/// Paths under `/razorwire` belong to the proxy and are never forwarded.
fn is_own_path(path: &str) -> bool {
    let path = path.trim_start_matches('/').to_ascii_lowercase();
    path == "razorwire" || path.starts_with("razorwire/")
}

/// Forward one request to the provider, then record and police the response.
pub async fn forward(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let request_id = state.next_request_id.fetch_add(1, Ordering::Relaxed);
    if is_own_path(uri.path()) {
        return refuse(
            StatusCode::NOT_FOUND,
            "not_found",
            "There is no such Razorwire endpoint.",
        );
    }

    let config = state.config();
    let agent = match identify_agent(&state, &config, &headers, peer, uri.path(), request_id).await
    {
        Ok(agent) => agent,
        Err(refusal) => return *refusal,
    };
    // One client cannot take every slot, or more than its share a minute.
    // An agent with a key is one client wherever it connects from; with no
    // agent keys the proxy only listens on this machine, where every agent
    // shares one address, so no per-client limit applies there.
    let client = if config.keys.count(Role::Agent) > 0 {
        Some(format!("agent:{agent}"))
    } else if !peer.ip().is_loopback() {
        Some(format!("ip:{}", peer.ip()))
    } else {
        None
    };
    let _client_slot = match client.map(|client| state.limits.request(&client)) {
        None => None,
        Some(Ok(slot)) => Some(slot),
        Some(Err(refusal)) => return refuse_client(refusal),
    };
    let path = uri.path_and_query().map(|p| p.as_str()).unwrap_or("/");
    let enforcing = config
        .policy
        .as_ref()
        .is_some_and(|policy| policy.mode() == Mode::Enforce);
    // An enforced policy forwards only endpoints known to be safe or checked.
    let endpoint = known_endpoint(&method, uri.path());
    if enforcing && endpoint.is_none() {
        let reason = endpoint_refused(&method, uri.path());
        state
            .record(
                Some(request_id),
                json!({
                    "event": "request_refused",
                    "method": method.as_str(),
                    "path": uri.path(),
                    "reason": reason,
                }),
            )
            .await;
        return refuse(StatusCode::FORBIDDEN, "endpoint_not_checked", &reason);
    }
    let Ok(permit) = state.in_flight.clone().try_acquire_owned() else {
        let mut response = refuse(
            StatusCode::SERVICE_UNAVAILABLE,
            "busy",
            "Razorwire is handling too many requests at once. Try again shortly.",
        );
        response
            .headers_mut()
            .insert(header::CONNECTION, HeaderValue::from_static("close"));
        return response;
    };
    // The body is read only now, once the client is known and has a slot,
    // and only while the memory set aside for bodies has room: a crowd of
    // clients sending large bodies slowly cannot fill memory.
    let length = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse::<u64>().ok());
    if length.is_some_and(|length| length > MAX_BODY_BYTES as u64) {
        return refuse(
            StatusCode::PAYLOAD_TOO_LARGE,
            "request_too_large",
            "The request body is larger than Razorwire accepts.",
        );
    }
    let Some(body_room) = state.limits.body(length, MAX_BODY_BYTES) else {
        return refuse(
            StatusCode::SERVICE_UNAVAILABLE,
            "busy",
            "Razorwire is reading too many request bodies at once. Try again shortly.",
        );
    };
    let body = match axum::body::to_bytes(body, MAX_BODY_BYTES).await {
        Ok(body) => body,
        Err(_) => {
            return refuse(
                StatusCode::BAD_REQUEST,
                "request_unreadable",
                "The request body was cut short or is larger than Razorwire accepts.",
            )
        }
    };
    drop(body_room);

    let url = format!("{}{}", state.settings.upstream, path);

    // The conversation the agent sent tells us where its run stands. Read it
    // here so the parsed request is not held while the provider answers.
    // Whether it asked for a stream decides how its client reads the reply,
    // whatever the provider labels it.
    let (history, wants_stream) = match serde_json::from_slice::<Value>(&body) {
        Ok(request) => {
            for (call_id, mut event) in openai::tool_results(&request) {
                // Call ids are only unique per agent, so results are told
                // apart by both. Rollback pairs a result with its call.
                if !agent.is_empty() {
                    event["agent"] = json!(agent);
                }
                let is_new = match call_id {
                    Some(id) => {
                        let mut seen = state.seen_results.lock().await;
                        if seen.len() >= MAX_SEEN_RESULTS {
                            seen.clear();
                        }
                        seen.insert(format!("{agent}\n{id}"))
                    }
                    None => true,
                };
                if is_new {
                    state.record(Some(request_id), event).await;
                }
            }
            let wants_stream = request.get("stream") == Some(&Value::Bool(true));
            (openai::History::from_request(&request), wants_stream)
        }
        Err(_) => {
            // Under enforcement the run's counts come from this conversation.
            // A body the agent's client wrote but serde cannot read (a lone
            // surrogate escape such as "\ud800", which JavaScript writes)
            // would otherwise reset them to zero, and the loop guard,
            // budget and three-strikes rules would never fire.
            if enforcing && !body.is_empty() && endpoint == Some(Endpoint::Conversation) {
                let message = "razorwire could not read this request as JSON, so it cannot \
                               check the run it belongs to. It was not sent on.";
                state
                    .record(
                        Some(request_id),
                        json!({ "event": "request_refused", "path": uri.path(), "reason": message }),
                    )
                    .await;
                return refuse(StatusCode::BAD_REQUEST, "request_not_inspectable", message);
            }
            (openai::History::default(), false)
        }
    };

    let upstream = match state
        .client
        .request(method, &url)
        .headers(forward_headers(
            &headers,
            state.settings.upstream_key.as_ref(),
        ))
        .body(body)
        .send()
        .await
    {
        Ok(response) => response,
        Err(err) => {
            let message = format!("could not reach upstream: {err}");
            eprintln!("razorwire: {message}");
            return refuse(StatusCode::BAD_GATEWAY, "upstream_unreachable", &message);
        }
    };

    let status = upstream.status();
    let mut response_headers = HeaderMap::new();
    for (name, value) in upstream.headers() {
        let name_text = name.as_str();
        // The provider cannot speak for Razorwire.
        if !SKIP_RESPONSE_HEADERS.contains(&name_text) && !name_text.starts_with("x-razorwire-") {
            response_headers.append(name.clone(), value.clone());
        }
    }

    let policy = config.policy.clone();
    let enforced_policy = policy
        .clone()
        .filter(|policy| policy.mode() == Mode::Enforce);
    let enforced = enforced_policy.as_deref();
    // Calls can only be held when someone is able to approve them.
    let holds = config.keys.count(Role::Admin) > 0;

    // The provider's labels are not trusted under enforcement: clients act on
    // what they asked for and on what they can read, not on the label.
    let raw = if enforcing {
        endpoint == Some(Endpoint::Raw)
    } else {
        raw_reply_path(uri.path())
    };
    if enforced.is_some() && !raw {
        // OpenAI's SDKs follow redirects, so the agent would fetch its reply
        // from wherever the provider points, past every check here.
        if status.is_redirection() && response_headers.contains_key(header::LOCATION) {
            let reason = "the provider redirected the request elsewhere, where the agent would \
                          fetch a reply Razorwire never sees";
            return refuse_response(&state, request_id, uri.path(), reason).await;
        }
        // A compressed reply cannot be read here, but the agent's client
        // would unpack it.
        if is_encoded(&response_headers) {
            let reason = "the response is compressed";
            return refuse_response(&state, request_id, uri.path(), reason).await;
        }
    }
    // A client that asked for a stream reads the reply as one, whatever the
    // provider calls it. Error replies are read as plain JSON errors.
    let read_as_stream = content_type(&response_headers).contains("event-stream")
        || (wants_stream && status.is_success() && !raw);
    if read_as_stream && enforced.is_some() {
        // What goes out is rebuilt events, so it is labelled as such.
        response_headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/event-stream"),
        );
    }
    let job = Job {
        state: &state,
        request_id,
        agent: &agent,
        history: &history,
        holds,
    };

    let response_body = if read_as_stream {
        match enforced_policy {
            Some(policy) if state.settings.live_streams => police_live(Live {
                state: state.clone(),
                request_id,
                agent: agent.clone(),
                history: history.clone(),
                policy,
                holds,
                path: uri.path().to_string(),
                upstream,
                gate: sse::LiveGate::default(),
                read: 0,
                _permit: permit,
            }),
            Some(policy) => {
                match police_stream(&job, &policy, uri.path(), upstream, &mut response_headers)
                    .await
                {
                    Ok(body) => body,
                    Err(refusal) => return *refusal,
                }
            }
            None => watch_stream(
                state.clone(),
                request_id,
                agent.clone(),
                history.clone(),
                policy,
                upstream,
                permit,
            ),
        }
    } else {
        // File and audio content can be large; anything else is read, and a
        // provider that sends without end must not use up the proxy's memory.
        let limit = if raw { usize::MAX } else { MAX_STREAM_BYTES };
        let bytes = match read_capped(upstream, limit).await {
            Ok(Some(bytes)) => bytes,
            Ok(None) => {
                let reason = "the response is too large to check";
                return match enforced {
                    Some(_) => refuse_response(&state, request_id, uri.path(), reason).await,
                    None => refuse(StatusCode::BAD_GATEWAY, "upstream_too_large", reason),
                };
            }
            Err(err) => {
                let message = format!("upstream response was cut short: {err}");
                eprintln!("razorwire: {message}");
                return refuse(StatusCode::BAD_GATEWAY, "upstream_incomplete", &message);
            }
        };

        // A batch started without Razorwire, or before the policy was
        // enforced, leaves its replies in a file.
        if enforced.is_some() && raw && holds_batch_replies(&bytes) {
            let reason = "it is a batch's results, whose tool calls are not checked";
            return refuse_response(&state, request_id, uri.path(), reason).await;
        }

        match serde_json::from_slice::<Value>(&bytes) {
            Ok(mut response) => {
                let blocked = match enforced {
                    Some(policy) => police(&job, policy, &mut response).await,
                    None => {
                        let inspection = openai::inspect_response(
                            &mut response,
                            policy.as_deref(),
                            &agent,
                            &history,
                        );
                        for event in inspection.events {
                            state.record(Some(request_id), event).await;
                        }
                        inspection.blocked
                    }
                };
                if blocked > 0 {
                    response_headers.insert(
                        HeaderName::from_static("x-razorwire-blocked"),
                        HeaderValue::from(blocked),
                    );
                }
                if enforced.is_some() || blocked > 0 {
                    // The agent gets the reply as it was read and checked,
                    // not the provider's bytes, which a client could read
                    // differently (a key given twice, for one).
                    Body::from(response.to_string())
                } else {
                    Body::from(bytes)
                }
            }
            Err(_) => {
                // Under an enforced policy, a response that might carry tool
                // calls but cannot be read is not passed on. The label does
                // not settle it: OpenAI's SDKs read a successful reply as JSON
                // whatever it is labelled, with a parser that takes things
                // this one refuses, such as a byte-order mark or NaN.
                if enforced.is_some()
                    && !bytes.is_empty()
                    && !raw
                    && (status.is_success() || may_carry_tool_calls(&response_headers))
                {
                    return refuse_response(
                        &state,
                        request_id,
                        uri.path(),
                        "the response is not readable JSON",
                    )
                    .await;
                }
                Body::from(bytes)
            }
        }
    };

    let mut response = Response::new(response_body);
    *response.status_mut() = status;
    *response.headers_mut() = response_headers;
    response
}

/// Work out which agent sent a request. With agent keys set up, the key
/// decides and a request without a valid one is refused. Without them, the
/// agent's own `x-agent-name` header is taken at its word.
async fn identify_agent(
    state: &AppState,
    config: &Config,
    headers: &HeaderMap,
    peer: SocketAddr,
    path: &str,
    request_id: u64,
) -> Result<String, Box<Response>> {
    if config.keys.count(Role::Agent) == 0 {
        let claimed = headers
            .get(AGENT_HEADER)
            .and_then(|value| value.to_str().ok())
            .unwrap_or("");
        return Ok(claimed.chars().take(128).collect());
    }
    let identity = auth::presented_key(headers).map(|key| config.keys.identify(key));
    let (reason, refusal) = match identity {
        Some(Some(identity)) if identity.role == Role::Agent => return Ok(identity.name.clone()),
        None => (
            "no Razorwire key",
            refuse_unauthorized(
                "missing_key",
                "This Razorwire needs an agent key. Pass it as the API key, which sends \
                 `Authorization: Bearer rw_...`, or in the x-razorwire-key header.",
            ),
        ),
        Some(Some(_)) => (
            "an admin key was used by an agent",
            refuse(
                StatusCode::FORBIDDEN,
                "wrong_key_role",
                "This is an admin key. Agents need an agent key, so that no agent can approve its own calls.",
            ),
        ),
        Some(None) => (
            "unknown key",
            refuse_unauthorized("invalid_key", "This Razorwire key is not valid."),
        ),
    };
    state
        .auth_failed(Some(request_id), peer, path, reason)
        .await;
    Err(Box::new(refusal))
}

/// The headers sent to the provider. Hop-by-hop headers, Razorwire's own
/// headers and any Razorwire key are removed. With `upstream_key`, the
/// agent's `Authorization` is replaced by the provider key.
pub(crate) fn forward_headers(
    headers: &HeaderMap,
    upstream_key: Option<&HeaderValue>,
) -> HeaderMap {
    // Headers named in `Connection` are hop-by-hop too.
    let listed: Vec<String> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .map(|name| name.trim().to_ascii_lowercase())
        .collect();

    let mut forwarded = HeaderMap::new();
    for (name, value) in headers {
        let text = name.as_str();
        if SKIP_REQUEST_HEADERS.contains(&text)
            || text.starts_with("x-razorwire-")
            || listed.iter().any(|listed| listed == text)
        {
            continue;
        }
        if name == header::AUTHORIZATION {
            let ours = value
                .to_str()
                .ok()
                .and_then(auth::bearer_token)
                .is_some_and(|token| token.starts_with(auth::KEY_PREFIX));
            if ours || upstream_key.is_some() {
                continue;
            }
        }
        forwarded.append(name.clone(), value.clone());
    }
    if let Some(key) = upstream_key {
        forwarded.insert(header::AUTHORIZATION, key.clone());
    }
    forwarded
}

/// One request being policed.
struct Job<'a> {
    state: &'a AppState,
    request_id: u64,
    agent: &'a str,
    history: &'a openai::History,
    holds: bool,
}

/// Decide every tool call in a response under an enforced policy, wait for a
/// human on the held ones, and remove what is blocked. Returns how many calls
/// were removed.
async fn police(job: &Job<'_>, policy: &Policy, response: &mut Value) -> usize {
    let state = job.state;
    let mut plan = openai::plan(response, Some(policy), job.agent, job.history, job.holds);
    let timeout = state.settings.approval_timeout;
    let created = now_ms();
    let expires = created.saturating_add(u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX));

    let mut tickets = Vec::new();
    let mut unheld = Vec::new();
    for (index, hold) in plan.holds.iter().enumerate() {
        let summary = json!({
            "agent": job.agent,
            "tool": hold.tool,
            "arguments": hold.arguments,
            "call_id": hold.call_id,
            "rule": hold.rule,
            "message": hold.message,
            "request_id": job.request_id,
            "created_ms": created,
            "expires_ms": expires,
        });
        match state.approvals.hold(summary) {
            Ok(ticket) => tickets.push((index, ticket)),
            Err(err) => unheld.push((index, err)),
        }
    }
    for (index, ticket) in &tickets {
        let event = plan.holds[*index].event;
        plan.events[event]["approval_id"] = json!(ticket.id);
    }
    for (index, err) in unheld {
        let why = match err {
            HoldError::Full => {
                "Too many tool calls are already waiting for approval, so it was blocked."
            }
            HoldError::NoId => "It could not be registered for approval, so it was blocked.",
        };
        let event = &mut plan.events[plan.holds[index].event];
        if let Some(fields) = event.as_object_mut() {
            fields.remove("held");
        }
        event["blocked"] = json!(true);
        event["approval_error"] = json!(why);
        plan.refuse(index, why);
    }

    if let Some(alerts) = state
        .alerts
        .as_ref()
        .filter(|alerts| alerts.wants(Kind::Blocked))
    {
        for event in plan.events.iter().filter(|event| event["blocked"] == true) {
            let message = match &event["approval_error"] {
                Value::Null => &event["reason"],
                error => error,
            };
            let details = json!({
                "agent": job.agent,
                "tool": event["tool"],
                "rule": event["rule"],
                "message": message,
                "arguments": shown_arguments(&event["arguments"]),
            });
            alerts.notify(Kind::Blocked, details);
        }
    }

    for event in std::mem::take(&mut plan.events) {
        state.record(Some(job.request_id), event).await;
    }
    for (index, ticket) in &tickets {
        let hold = &plan.holds[*index];
        let id = &ticket.id;
        let event = json!({
            "event": "approval_requested",
            "approval_id": id,
            "agent": job.agent,
            "tool": hold.tool,
            "rule": hold.rule,
            "expires_ms": expires,
            "hint": format!("razorwire approve {id}   or   razorwire deny {id} [reason]"),
        });
        state.record(Some(job.request_id), event).await;
    }

    let waits = tickets.into_iter().map(|(index, ticket)| async move {
        let id = ticket.id.clone();
        (index, id, ticket.wait(timeout).await)
    });
    for (index, id, outcome) in join_all(waits).await {
        let (decision, by, reason) = match outcome {
            Outcome::Decided(verdict) if verdict.approved => {
                plan.approve(index);
                ("approved", Some(verdict.by), verdict.reason)
            }
            Outcome::Decided(verdict) => {
                let why = match &verdict.reason {
                    Some(reason) => sentence(&format!("Denied by {}: {reason}", verdict.by)),
                    None => format!("Denied by {}.", verdict.by),
                };
                plan.refuse(index, &why);
                ("denied", Some(verdict.by), verdict.reason)
            }
            Outcome::Expired => {
                let why = format!("No one approved it within {} seconds.", timeout.as_secs());
                plan.refuse(index, &why);
                ("expired", None, None)
            }
            Outcome::Parked => {
                let why = format!(
                    "No one approved it within {} seconds, so it is parked. If a person approves it \
                     later, Razorwire carries it out itself, so do not try it again.",
                    timeout.as_secs()
                );
                plan.refuse(index, &why);
                ("parked", None, None)
            }
        };
        let event = json!({
            "event": "approval_decided",
            "approval_id": id,
            "decision": decision,
            "by": by,
            "reason": reason,
            "blocked": decision != "approved",
        });
        state.record(Some(job.request_id), event).await;
    }

    openai::apply(response, &plan)
}

fn sentence(text: &str) -> String {
    if text.ends_with(['.', '!', '?']) {
        text.to_string()
    } else {
        format!("{text}.")
    }
}

/// Under an enforced policy: hold the whole stream back, check it, then send
/// it in one go. It is read by the same gate as a live stream, so the text
/// it would have let through goes first, and the rest is rebuilt from the
/// checked reply, without the blocked calls. Nothing reaches the agent until
/// the check is done.
async fn police_stream(
    job: &Job<'_>,
    policy: &Policy,
    path: &str,
    mut upstream: reqwest::Response,
    headers: &mut HeaderMap,
) -> Result<Body, Box<Response>> {
    let mut gate = sse::LiveGate::default();
    let mut ready: Vec<u8> = Vec::new();
    let mut read = 0usize;
    loop {
        match upstream.chunk().await {
            Ok(Some(chunk)) => {
                read = read.saturating_add(chunk.len());
                if read > MAX_STREAM_BYTES {
                    let reason = "the streamed response is too large to check";
                    return Err(Box::new(
                        refuse_response(job.state, job.request_id, path, reason).await,
                    ));
                }
                ready.extend(gate.feed(&chunk));
            }
            Ok(None) => break,
            Err(err) => {
                let message = format!("upstream response was cut short: {err}");
                eprintln!("razorwire: {message}");
                return Err(Box::new(refuse(
                    StatusCode::BAD_GATEWAY,
                    "upstream_incomplete",
                    &message,
                )));
            }
        }
    }

    let (captured, held, sent) = gate.finish();
    let (blocked, rest) = match captured {
        Captured::Nothing => (0, held),
        Captured::Unreadable(reason) => {
            return Err(Box::new(
                refuse_response(job.state, job.request_id, path, reason).await,
            ));
        }
        Captured::ProviderError(error) => (0, sse::provider_error(&error).into_bytes()),
        Captured::Chat(mut completion) => {
            let blocked = police(job, policy, &mut completion).await;
            (blocked, sse::chat_tail(&completion, &sent).into_bytes())
        }
        Captured::Responses {
            event,
            mut response,
        } => {
            let blocked = police(job, policy, &mut response).await;
            let tail = sse::responses_tail(&event, &response, &sent);
            (blocked, tail.into_bytes())
        }
    };

    if blocked > 0 {
        headers.insert(
            HeaderName::from_static("x-razorwire-blocked"),
            HeaderValue::from(blocked),
        );
    }
    ready.extend_from_slice(&rest);
    Ok(Body::from(ready))
}

/// A streamed reply being policed live.
struct Live {
    state: Arc<AppState>,
    request_id: u64,
    agent: String,
    history: openai::History,
    policy: Arc<Policy>,
    holds: bool,
    path: String,
    upstream: reqwest::Response,
    gate: sse::LiveGate,
    /// Bytes read from the provider so far.
    read: usize,
    /// The request's slot, held until the stream ends.
    _permit: OwnedSemaphorePermit,
}

/// While a streamed reply waits for a human, this comment is sent every
/// `HEARTBEAT`. Clients skip comments. It keeps idle connections open, and
/// writing to an agent that hung up fails, which withdraws its held calls.
const HEARTBEAT: Duration = Duration::from_secs(5);
const HEARTBEAT_LINE: &[u8] = b": razorwire is waiting for a decision\n\n";

/// The check of a finished stream, which may wait for a human.
type Checking = Pin<Box<dyn Future<Output = Vec<u8>> + Send>>;

enum Phase {
    Reading(Box<Live>),
    Checking(Checking),
}

impl Live {
    /// The stream is complete: check it, wait for a human on held calls,
    /// and return what is left to send. The request's slot goes with it.
    async fn finish(mut self) -> Vec<u8> {
        let responses = self.gate.is_responses();
        let (captured, held, sent) = std::mem::take(&mut self.gate).finish();
        let job = Job {
            state: &self.state,
            request_id: self.request_id,
            agent: &self.agent,
            history: &self.history,
            holds: self.holds,
        };
        // The held part is rebuilt from the checked reply even when nothing
        // was blocked, so the agent gets exactly the calls that were judged,
        // whole, however the provider spread them over its events.
        match captured {
            Captured::Nothing => held,
            Captured::Unreadable(reason) => self.refuse(reason, responses).await,
            Captured::ProviderError(error) => sse::provider_error(&error).into_bytes(),
            Captured::Chat(mut completion) => {
                police(&job, &self.policy, &mut completion).await;
                sse::chat_tail(&completion, &sent).into_bytes()
            }
            Captured::Responses {
                event,
                mut response,
            } => {
                police(&job, &self.policy, &mut response).await;
                sse::responses_tail(&event, &response, &sent).into_bytes()
            }
        }
    }

    /// End the stream with an error instead of the rest of the reply. What
    /// was already sent was only text, so no tool call got through.
    async fn refuse(&self, reason: &str, responses: bool) -> Vec<u8> {
        let message = format!(
            "razorwire could not check the provider's response, so the rest of it was not passed on: {reason}."
        );
        let event = json!({ "event": "response_refused", "path": self.path, "reason": message });
        self.state.record(Some(self.request_id), event).await;
        sse::stream_error(responses, "response_not_inspectable", &message).into_bytes()
    }
}

/// Under an enforced policy, with live streaming: pass the reply on as it
/// arrives while it is only text, and hold everything from the first event
/// that could carry a tool call until the whole reply is checked. Then send
/// the held part rebuilt from the checked reply, without the blocked calls.
/// Every event is rebuilt from what was read, never forwarded as is. A tool
/// call never reaches the agent before its decision. If the agent hangs up,
/// the stream is dropped, and with it any held approval.
fn police_live(live: Live) -> Body {
    let start = Some(Phase::Reading(Box::new(live)));
    let stream = stream::unfold(start, |phase| async move {
        let mut live = match phase? {
            Phase::Reading(live) => live,
            Phase::Checking(checking) => return check_step(checking).await,
        };
        loop {
            let responses = live.gate.is_responses();
            match live.upstream.chunk().await {
                Ok(Some(chunk)) => {
                    live.read = live.read.saturating_add(chunk.len());
                    if live.read > MAX_STREAM_BYTES {
                        let end = live
                            .refuse("the streamed response is too large to check", responses)
                            .await;
                        return Some((Ok(Bytes::from(end)), None));
                    }
                    let ready = live.gate.feed(&chunk);
                    if !ready.is_empty() {
                        return Some((Ok(Bytes::from(ready)), Some(Phase::Reading(live))));
                    }
                }
                Ok(None) => return check_step(Box::pin(live.finish())).await,
                Err(err) => {
                    eprintln!("razorwire: upstream response was cut short: {err}");
                    let reason = format!("the provider's stream was cut short: {err}");
                    let end = live.refuse(&reason, responses).await;
                    return Some((Ok(Bytes::from(end)), None));
                }
            }
        }
    });
    Body::from_stream(stream)
}

/// Wait for the check to end, sending a heartbeat comment meanwhile.
async fn check_step(mut checking: Checking) -> Option<(Result<Bytes, Infallible>, Option<Phase>)> {
    tokio::select! {
        end = &mut checking => Some((Ok(Bytes::from(end)), None)),
        () = tokio::time::sleep(HEARTBEAT) => Some((
            Ok(Bytes::from_static(HEARTBEAT_LINE)),
            Some(Phase::Checking(checking)),
        )),
    }
}

/// With no policy enforced: pass the stream on as it arrives, and read it on
/// the side so its tool calls still reach the audit log. The request's slot
/// is held until the stream ends.
fn watch_stream(
    state: Arc<AppState>,
    request_id: u64,
    agent: String,
    history: openai::History,
    policy: Option<Arc<Policy>>,
    upstream: reqwest::Response,
    permit: OwnedSemaphorePermit,
) -> Body {
    // The stream is passed on whatever its size, but read on the side only
    // up to the same cap as a checked one, so it cannot use up memory.
    let stream = stream::unfold(
        Some((
            upstream,
            Some(StreamCapture::default()),
            0usize,
            history,
            permit,
        )),
        move |progress| {
            let state = state.clone();
            let agent = agent.clone();
            let policy = policy.clone();
            async move {
                let (mut upstream, mut capture, mut read, history, permit) = progress?;
                match upstream.chunk().await {
                    Ok(Some(chunk)) => {
                        read = read.saturating_add(chunk.len());
                        if read > MAX_STREAM_BYTES && capture.take().is_some() {
                            let event = json!({
                                "event": "capture_truncated",
                                "reason": "the streamed response is too large to read on the side; its tool calls are not in this log",
                            });
                            state.record(Some(request_id), event).await;
                        }
                        if let Some(capture) = capture.as_mut() {
                            capture.feed(&chunk);
                        }
                        Some((Ok(chunk), Some((upstream, capture, read, history, permit))))
                    }
                    Ok(None) => {
                        let mut reply = match capture.map(StreamCapture::finish) {
                            None => return None,
                            Some(captured) => match captured {
                                Captured::Chat(completion) => completion,
                                Captured::Responses { response, .. } => response,
                                Captured::Unreadable(_)
                                | Captured::ProviderError(_)
                                | Captured::Nothing => return None,
                            },
                        };
                        let inspection = openai::inspect_response(
                            &mut reply,
                            policy.as_deref(),
                            &agent,
                            &history,
                        );
                        for event in inspection.events {
                            state.record(Some(request_id), event).await;
                        }
                        None
                    }
                    Err(err) => Some((Err(err), None)),
                }
            }
        },
    );
    Body::from_stream(stream)
}

/// The whole body, or nothing if it grows past `limit` bytes.
async fn read_capped(
    mut upstream: reqwest::Response,
    limit: usize,
) -> Result<Option<Bytes>, reqwest::Error> {
    if upstream
        .content_length()
        .is_some_and(|length| length > limit as u64)
    {
        return Ok(None);
    }
    let mut body = Vec::new();
    while let Some(chunk) = upstream.chunk().await? {
        if body.len().saturating_add(chunk.len()) > limit {
            return Ok(None);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(Some(Bytes::from(body)))
}

/// Record that a response was withheld and build the error the agent gets.
async fn refuse_response(state: &AppState, request_id: u64, path: &str, reason: &str) -> Response {
    let message = format!(
        "razorwire could not check the provider's response, so it was not passed on: {reason}."
    );
    state
        .record(
            Some(request_id),
            json!({ "event": "response_refused", "path": path, "reason": message }),
        )
        .await;
    refuse(
        StatusCode::BAD_GATEWAY,
        "response_not_inspectable",
        &message,
    )
}

fn content_type(headers: &HeaderMap) -> String {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase()
}

/// Whether an unreadable response could still be hiding tool calls: it claims
/// to be JSON, or it is compressed.
fn may_carry_tool_calls(headers: &HeaderMap) -> bool {
    content_type(headers).contains("json") || is_encoded(headers)
}

/// Whether the body is compressed or otherwise encoded.
fn is_encoded(headers: &HeaderMap) -> bool {
    headers
        .get_all(header::CONTENT_ENCODING)
        .iter()
        .any(|value| {
            let value = value.to_str().unwrap_or("?").trim();
            !value.is_empty() && !value.eq_ignore_ascii_case("identity")
        })
}

/// What Razorwire does with an endpoint it forwards under an enforced policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Endpoint {
    /// The request carries the conversation a run is counted from, so it must
    /// be readable, and the reply is read and checked.
    Conversation,
    /// The reply is read and checked for tool calls, and must be readable.
    Read,
    /// Clients read the reply as raw bytes or plain text, never as a model's
    /// reply, so it may come back in any form.
    Raw,
}

/// Every endpoint forwarded under an enforced policy; anything else is
/// refused. `{id}` is any one segment that `is_plain_id` accepts, and
/// `{model}` one that may also hold an escaped slash.
///
/// Add one only when its reply cannot hold a tool call for the agent to run,
/// or holds it in a shape `openai::inspect_response` finds, and when it does
/// not hand out a key that works without Razorwire. Keep the list in
/// SECURITY.md the same.
const ENDPOINTS: [(&[&str], &[&str], Endpoint); 22] = [
    (&["POST"], &["chat", "completions"], Endpoint::Conversation),
    (
        &["GET", "POST", "DELETE"],
        &["chat", "completions", "{id}"],
        Endpoint::Read,
    ),
    (&["POST"], &["completions"], Endpoint::Read),
    (&["POST"], &["responses"], Endpoint::Conversation),
    (&["POST"], &["responses", "compact"], Endpoint::Conversation),
    (&["POST"], &["responses", "input_tokens"], Endpoint::Read),
    (&["GET", "DELETE"], &["responses", "{id}"], Endpoint::Read),
    (&["POST"], &["responses", "{id}", "cancel"], Endpoint::Read),
    (&["POST"], &["embeddings"], Endpoint::Read),
    (&["POST"], &["moderations"], Endpoint::Read),
    (&["GET"], &["models"], Endpoint::Read),
    (&["GET"], &["models", "{model}"], Endpoint::Read),
    (&["GET"], &["models", "{id}", "{id}"], Endpoint::Read),
    (&["GET", "POST"], &["files"], Endpoint::Read),
    (&["GET", "DELETE"], &["files", "{id}"], Endpoint::Read),
    (&["GET"], &["files", "{id}", "content"], Endpoint::Raw),
    (&["POST"], &["images", "generations"], Endpoint::Read),
    (&["POST"], &["images", "edits"], Endpoint::Read),
    (&["POST"], &["images", "variations"], Endpoint::Read),
    (&["POST"], &["audio", "speech"], Endpoint::Raw),
    (&["POST"], &["audio", "transcriptions"], Endpoint::Raw),
    (&["POST"], &["audio", "translations"], Endpoint::Raw),
];

/// What may stand before an endpoint: nothing, OpenAI's `/v1`, and the bases
/// of OpenAI-compatible providers and Azure. Listed rather than guessed, so
/// that an unknown path ending like a known one is not taken for it. Any
/// other base belongs in `UPSTREAM_URL`.
const BASES: [&[&str]; 9] = [
    &[],
    &["v1"],
    &["openai"],
    &["openai", "v1"],
    &["api", "v1"],
    &["inference", "v1"],
    &["v1beta", "openai"],
    &["deployments", "{id}"],
    &["openai", "deployments", "{id}"],
];

/// The endpoint a request is for, if Razorwire knows it. Fixed parts of the
/// path must be written out plainly, in any case; empty segments are skipped.
/// So the provider cannot take a path that is known here for another one.
fn known_endpoint(method: &Method, path: &str) -> Option<Endpoint> {
    let segments: Vec<&str> = path.split('/').filter(|part| !part.is_empty()).collect();
    let fits = |base: &[&str], endpoint: &[&str]| {
        base.len() + endpoint.len() == segments.len()
            && base
                .iter()
                .chain(endpoint)
                .zip(&segments)
                .all(|(want, segment)| match *want {
                    "{id}" => is_plain_id(&percent_decoded(segment.as_bytes())),
                    "{model}" => percent_decoded(segment.as_bytes())
                        .split(|byte| *byte == b'/')
                        .all(is_plain_id),
                    want => segment.eq_ignore_ascii_case(want),
                })
    };
    ENDPOINTS
        .iter()
        .find(|(methods, endpoint, _)| {
            // A browser asks with OPTIONS before it sends the request itself.
            (methods.contains(&method.as_str()) || method == Method::OPTIONS)
                && BASES.iter().any(|base| fits(base, endpoint))
        })
        .map(|(_, _, kind)| *kind)
}

/// Whether a decoded path segment can only be a name: nothing in it that
/// could end the segment, climb out of it, or be decoded once more.
fn is_plain_id(id: &[u8]) -> bool {
    id.iter().any(|byte| *byte != b'.')
        && id
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_.:~@+=,".contains(byte))
}

/// Why a request to an endpoint that is not known was refused.
fn endpoint_refused(method: &Method, path: &str) -> String {
    if is_assistants_path(path) {
        return ASSISTANTS_REFUSED.into();
    }
    let shown: String = path.chars().take(200).collect();
    format!(
        "Razorwire does not know {method} {shown} as an endpoint it can check, so it does not \
         forward it while a policy is enforced. SECURITY.md lists the endpoints it forwards and \
         how to ask for one to be added. A provider whose paths start differently needs that \
         part in UPSTREAM_URL."
    )
}

/// Whether a file holds model replies from a batch, read every way the
/// agent's client might read it: as UTF-8 and, where Python's `json.loads`
/// would take it so, as UTF-16 or UTF-32.
///
/// A batch result is a value whose `response` is an object. `custom_id` is
/// not needed, because an agent can read the reply without it, and a key may
/// be spelled with escapes, so keys are only looked for once parsed.
fn holds_batch_replies(file: &[u8]) -> bool {
    if text_holds_batch_replies(&String::from_utf8_lossy(file)) {
        return true;
    }
    python_json_text(file).is_some_and(|text| text_holds_batch_replies(&text))
}

/// Whether text holds a batch reply: as JSON values one after another,
/// however they are laid out, or line by line. A line, or the whole text,
/// that looks like JSON but cannot be read here, which a more lenient parser
/// might read (`NaN`, a lone surrogate, deep nesting), counts if it has a
/// `"response"` key.
fn text_holds_batch_replies(text: &str) -> bool {
    let whole = json_trimmed(text);
    let mut unreadable = false;
    for value in serde_json::Deserializer::from_str(whole).into_iter::<Value>() {
        match value {
            Ok(value) if is_batch_reply(&value) => return true,
            Ok(_) => {}
            Err(_) => {
                unreadable = true;
                break;
            }
        }
    }
    // Lines are checked even when the whole text reads, because a break
    // that Python's `splitlines` honours may stand inside a JSON string.
    for line in text.split(is_line_break) {
        let line = json_trimmed(line);
        if line.is_empty() {
            continue;
        }
        match serde_json::from_str::<Value>(line) {
            Ok(value) if is_batch_reply(&value) => return true,
            Ok(_) => {}
            Err(_) if looks_like_json(line) && names_response(line) => return true,
            Err(_) => {}
        }
    }
    unreadable && looks_like_json(whole) && names_response(whole)
}

/// An object whose `response` is an object, or an array holding one.
fn is_batch_reply(value: &Value) -> bool {
    let reply = |value: &Value| value.get("response").is_some_and(Value::is_object);
    match value {
        Value::Array(items) => items.iter().any(reply),
        _ => reply(value),
    }
}

/// Where Python's `str.splitlines` ends a line.
fn is_line_break(c: char) -> bool {
    matches!(
        c,
        '\n' | '\r'
            | '\u{0b}'
            | '\u{0c}'
            | '\u{1c}'
            | '\u{1d}'
            | '\u{1e}'
            | '\u{85}'
            | '\u{2028}'
            | '\u{2029}'
    )
}

/// The text without the JSON whitespace and byte-order marks around it.
fn json_trimmed(text: &str) -> &str {
    text.trim_matches(|c| matches!(c, ' ' | '\t' | '\n' | '\r' | '\u{feff}'))
}

fn looks_like_json(text: &str) -> bool {
    text.starts_with(['{', '[']) && text.ends_with(['}', ']'])
}

/// Whether the text has a `"response"` key once `\u` escapes are undone.
fn names_response(text: &str) -> bool {
    let text = json_escapes_undone(text);
    text.match_indices("\"response\"").any(|(at, key)| {
        text[at + key.len()..]
            .trim_start_matches([' ', '\t', '\n', '\r'])
            .starts_with(':')
    })
}

/// The text with each `\uXXXX` escape replaced by the character it stands
/// for, or by U+FFFD where it stands for none.
fn json_escapes_undone(text: &str) -> String {
    let mut undone = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find("\\u") {
        undone.push_str(&rest[..at]);
        let hex = rest
            .get(at + 2..at + 6)
            .filter(|hex| hex.bytes().all(|byte| byte.is_ascii_hexdigit()));
        match hex.and_then(|hex| u32::from_str_radix(hex, 16).ok()) {
            Some(code) => {
                undone.push(char::from_u32(code).unwrap_or(char::REPLACEMENT_CHARACTER));
                rest = &rest[at + 6..];
            }
            None => {
                undone.push_str("\\u");
                rest = &rest[at + 2..];
            }
        }
    }
    undone.push_str(rest);
    undone
}

/// The file as Python's `json.loads` reads bytes that are not UTF-8, as the
/// `.json()` of an OpenAI SDK reply does: UTF-16 or UTF-32, told by a
/// byte-order mark or by where the zero bytes are (`json.detect_encoding`).
/// `None` when Python would read it as UTF-8.
fn python_json_text(file: &[u8]) -> Option<String> {
    // (bytes per unit, big-endian, bytes of byte-order mark)
    let (width, big, mark) = match file {
        [0, 0, 0xfe, 0xff, ..] => (4, true, 4),
        [0xff, 0xfe, 0, 0, ..] => (4, false, 4),
        [0xfe, 0xff, ..] => (2, true, 2),
        [0xff, 0xfe, ..] => (2, false, 2),
        [0, second, _, _, ..] => (if *second == 0 { 4 } else { 2 }, true, 0),
        [_, 0, third, fourth, ..] => (if *third == 0 && *fourth == 0 { 4 } else { 2 }, false, 0),
        [0, _] => (2, true, 0),
        [_, 0] => (2, false, 0),
        _ => return None,
    };
    let body = file.get(mark..).unwrap_or_default();
    if width == 2 {
        let units = body.as_chunks::<2>().0.iter().map(|&unit| {
            if big {
                u16::from_be_bytes(unit)
            } else {
                u16::from_le_bytes(unit)
            }
        });
        Some(
            char::decode_utf16(units)
                .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
                .collect(),
        )
    } else {
        let chars = body.as_chunks::<4>().0.iter().map(|&unit| {
            let code = if big {
                u32::from_be_bytes(unit)
            } else {
                u32::from_le_bytes(unit)
            };
            char::from_u32(code).unwrap_or(char::REPLACEMENT_CHARACTER)
        });
        Some(chars.collect())
    }
}

const ASSISTANTS_REFUSED: &str = "Razorwire does not check the tool calls of the Assistants API \
    (/threads), so it does not forward them while a policy is enforced. Use chat completions or \
    responses instead.";

/// Whether a request is for the Assistants API's threads and runs. A run asks
/// for tool calls in a shape that is not checked here. Judged by the path as
/// the provider may read it: dot segments resolved, and escapes decoded.
fn is_assistants_path(path: &str) -> bool {
    let resolved = reqwest::Url::parse(&format!("http://provider{path}"))
        .map_or_else(|_| path.to_owned(), |url| url.path().to_owned());
    let mut path = resolved.into_bytes();
    // More than once, in case something on the way decodes it too.
    for _ in 0..3 {
        path = percent_decoded(&path);
    }
    path.split(|byte| matches!(byte, b'/' | b'\\'))
        .any(|segment| segment.eq_ignore_ascii_case(b"threads"))
}

/// The bytes with each `%xx` escape replaced by the byte it stands for.
fn percent_decoded(text: &[u8]) -> Vec<u8> {
    let digit = |byte: Option<&u8>| byte.and_then(|byte| char::from(*byte).to_digit(16));
    let mut decoded = Vec::with_capacity(text.len());
    let mut at = 0;
    while let Some(&byte) = text.get(at) {
        match (byte, digit(text.get(at + 1)), digit(text.get(at + 2))) {
            (b'%', Some(high), Some(low)) => {
                decoded.push((high * 16 + low) as u8);
                at += 3;
            }
            _ => {
                decoded.push(byte);
                at += 1;
            }
        }
    }
    decoded
}

/// Endpoints whose replies clients read as raw bytes or plain text: file and
/// media content, speech, and transcripts. Used when no policy is enforced
/// and any endpoint is forwarded; otherwise `ENDPOINTS` says.
fn raw_reply_path(path: &str) -> bool {
    let path = path.trim_end_matches('/').to_ascii_lowercase();
    [
        "/content",
        "/audio/speech",
        "/audio/transcriptions",
        "/audio/translations",
    ]
    .iter()
    .any(|end| path.ends_with(end))
}

/// A client over one of its limits. OpenAI's SDKs wait and retry on 429.
/// The connection is closed after the answer, so a crowd that is turned
/// away does not keep holding connections.
fn refuse_client(refusal: Refusal) -> Response {
    let mut response = refuse_client_answer(refusal);
    response
        .headers_mut()
        .insert(header::CONNECTION, HeaderValue::from_static("close"));
    response
}

fn refuse_client_answer(refusal: Refusal) -> Response {
    match refusal {
        Refusal::TooManyAtOnce(limit) => refuse(
            StatusCode::TOO_MANY_REQUESTS,
            "too_many_at_once",
            &format!("This agent already has {limit} requests in flight, its most at once. Try again when one ends."),
        ),
        Refusal::RateLimited(wait) => {
            let mut response = refuse(
                StatusCode::TOO_MANY_REQUESTS,
                "rate_limited",
                "This agent sent more requests this minute than Razorwire allows. Try again shortly.",
            );
            response
                .headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from(wait.as_secs().max(1)));
            response
        }
    }
}

/// An error produced by the proxy itself, in the shape OpenAI SDKs expect.
pub fn refuse(status: StatusCode, code: &str, message: &str) -> Response {
    let body = json!({
        "error": { "message": message, "type": "razorwire_error", "code": code }
    });
    json_response(status, &body)
}

/// A JSON answer from the proxy itself. It is never cached and never
/// sniffed as another content type.
pub fn json_response(status: StatusCode, body: &Value) -> Response {
    let mut response = Response::new(Body::from(body.to_string()));
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    response
}

pub fn refuse_unauthorized(code: &str, message: &str) -> Response {
    let mut response = refuse(StatusCode::UNAUTHORIZED, code, message);
    response.headers_mut().insert(
        header::WWW_AUTHENTICATE,
        HeaderValue::from_static("Bearer realm=\"razorwire\""),
    );
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            map.append(
                HeaderName::from_bytes(name.as_bytes()).unwrap(),
                HeaderValue::from_str(value).unwrap(),
            );
        }
        map
    }

    #[test]
    fn razorwire_keys_never_reach_the_provider() {
        let sent = headers(&[
            ("authorization", "Bearer rw_agentkey"),
            ("x-razorwire-key", "rw_other"),
            ("x-razorwire-anything", "x"),
            ("x-agent-name", "liar"),
            ("content-type", "application/json"),
        ]);
        let forwarded = forward_headers(&sent, None);
        assert!(forwarded.get("authorization").is_none());
        assert!(forwarded
            .keys()
            .all(|name| !name.as_str().starts_with("x-razorwire")));
        assert!(forwarded.get("x-agent-name").is_none());
        assert_eq!(forwarded["content-type"], "application/json");
    }

    #[test]
    fn the_agents_provider_key_passes_unless_the_proxy_holds_one() {
        let sent = headers(&[("authorization", "Bearer sk-agents-own")]);
        assert_eq!(
            forward_headers(&sent, None)["authorization"],
            "Bearer sk-agents-own"
        );

        let ours = upstream_authorization(" gsk-held-by-proxy \n").unwrap();
        let forwarded = forward_headers(&sent, Some(&ours));
        let values: Vec<_> = forwarded.get_all("authorization").iter().collect();
        assert_eq!(
            values,
            [&HeaderValue::from_static("Bearer gsk-held-by-proxy")]
        );
        assert!(values[0].is_sensitive());

        // With no Authorization at all, the proxy's key is still sent.
        let forwarded = forward_headers(&HeaderMap::new(), Some(&ours));
        assert_eq!(forwarded["authorization"], "Bearer gsk-held-by-proxy");
    }

    #[test]
    fn headers_named_in_connection_are_dropped() {
        let sent = headers(&[
            ("connection", "keep-alive, X-Secret-Hop"),
            ("x-secret-hop", "1"),
            ("x-kept", "1"),
        ]);
        let forwarded = forward_headers(&sent, None);
        assert!(forwarded.get("x-secret-hop").is_none());
        assert!(forwarded.get("x-kept").is_some());
    }

    #[test]
    fn the_upstream_must_be_encrypted_unless_it_is_local() {
        assert_eq!(
            check_upstream("https://api.groq.com/openai/").unwrap(),
            "https://api.groq.com/openai"
        );
        assert!(check_upstream("http://127.0.0.1:9911").is_ok());
        assert!(check_upstream("http://localhost:9911").is_ok());
        assert!(check_upstream("http://[::1]:9911").is_ok());
        for bad in [
            "http://api.openai.com",
            "http://10.0.0.5:8000",
            "ftp://api.openai.com",
            "https://user:secret@api.openai.com",
            "https://api.openai.com/?key=secret",
            "not a url",
        ] {
            let err = check_upstream(bad).expect_err(bad);
            assert!(!err.contains("secret"), "{err}");
        }
    }

    #[test]
    fn only_local_listeners_may_go_without_agent_keys() {
        let none = Keys::default();
        assert!(check_exposure(true, &none).is_ok());
        assert!(check_exposure(false, &none).is_err());
        let key = auth::generate().unwrap();
        let admin_only = Keys::parse(&auth::key_line(Role::Admin, "mann", &key)).unwrap();
        assert!(check_exposure(false, &admin_only).is_err());
        let agent = Keys::parse(&auth::key_line(Role::Agent, "bot", &key)).unwrap();
        assert!(check_exposure(false, &agent).is_ok());
    }

    #[test]
    fn the_proxys_own_paths_are_recognised() {
        for path in ["/razorwire", "/razorwire/approvals", "//RAZORWIRE/reload"] {
            assert!(is_own_path(path), "{path}");
        }
        for path in ["/v1/chat/completions", "/razorwirex", "/v1/razorwire"] {
            assert!(!is_own_path(path), "{path}");
        }
    }

    #[test]
    fn only_content_endpoints_may_send_what_cannot_be_read() {
        for path in [
            "/v1/files/file-abc/content",
            "/v1/containers/c1/files/f1/content/",
            "/v1/audio/speech",
            "/openai/v1/audio/transcriptions",
            "/v1/AUDIO/translations",
        ] {
            assert!(raw_reply_path(path), "{path}");
        }
        for path in [
            "/v1/chat/completions",
            "/v1/responses",
            "/v1/responses/resp_1",
            "/v1/content/chat/completions",
            "/v1/contents",
        ] {
            assert!(!raw_reply_path(path), "{path}");
        }
    }

    #[test]
    fn only_listed_endpoints_are_known() {
        use Endpoint::{Conversation, Raw, Read};
        for (method, path, kind) in [
            ("POST", "/v1/chat/completions", Conversation),
            ("POST", "//V1/Chat//completions/", Conversation),
            ("POST", "/responses", Conversation),
            ("POST", "/v1/responses/compact", Conversation),
            ("POST", "/v1/responses/input_tokens", Read),
            ("GET", "/v1/responses/compact", Read),
            ("GET", "/v1/chat/completions/content", Read),
            ("GET", "/v1/files/content", Read),
            ("GET", "/v1/files/file-1/content", Raw),
            ("GET", "/v1/models/ft:gpt-test:org::id", Read),
            ("GET", "/v1/models/openai%2Fgpt-oss-120b", Read),
            ("GET", "/v1/models/openai/gpt-oss-120b", Read),
            (
                "POST",
                "/openai/deployments/gpt-4.1/chat/completions",
                Conversation,
            ),
            ("POST", "/openai/deployments/tts/audio/speech", Raw),
            ("OPTIONS", "/v1/embeddings", Read),
        ] {
            let method = Method::from_bytes(method.as_bytes()).unwrap();
            assert_eq!(known_endpoint(&method, path), Some(kind), "{method} {path}");
        }
        for (method, path) in [
            ("GET", "/"),
            ("GET", "/v1"),
            ("PUT", "/v1/chat/completions"),
            ("GET", "/v1/chat/completions"),
            ("HEAD", "/v1/files/file-1/content"),
            ("OPTIONS", "/v1/batches"),
            ("POST", "/v2/chat/completions"),
            ("POST", "/v1/v1/chat/completions"),
            ("POST", "/v1/threads/files"),
            ("GET", "/v1/containers/c/files/f/content"),
            ("GET", "/v1/vector_stores/v/files/f"),
            ("POST", "/v1/chat%2Fcompletions"),
            ("POST", "/v1/%63hat/completions"),
            ("POST", "/v1/chat/completions;x"),
            // An id is one plain name, however it is decoded.
            ("GET", "/v1/files/."),
            ("GET", "/v1/files/.."),
            ("GET", "/v1/files/%2e%2E"),
            ("GET", "/v1/files/a%2Fcontent"),
            ("GET", "/v1/files/a%252Fcontent"),
            ("GET", "/v1/files/a%5Ccontent"),
            ("GET", "/v1/files/a\\content"),
            ("GET", "/v1/files/..;"),
            ("GET", "/v1/files/a%3Fb"),
            ("GET", "/v1/files/a%00"),
            ("GET", "/v1/files/100%"),
            ("GET", "/v1/models/..%2Fbatches"),
            ("GET", "/v1/models/a%2F%2e%2e%2F%2e%2e%2Fbatches"),
            ("GET", "/v1/models/a%2F"),
            ("GET", "/v1/models/a/../../batches"),
            ("POST", "/openai/deployments/..%2f..%2fthreads/completions"),
        ] {
            let method = Method::from_bytes(method.as_bytes()).unwrap();
            assert_eq!(known_endpoint(&method, path), None, "{method} {path}");
        }
    }

    #[test]
    fn a_known_path_is_the_path_the_provider_gets() {
        // The path is judged as the agent wrote it but sent as a parsed URL,
        // so parsing must not turn a known path into another.
        for (methods, endpoint, _) in ENDPOINTS {
            for base in BASES {
                let path = format!("/{}", [base, endpoint].concat().join("/"));
                for id in ["a-1", "..a", "a%2Eb", "x:y@z", "a%7Eb"] {
                    let path = path.replace("{id}", id).replace("{model}", id);
                    let method = Method::from_bytes(methods[0].as_bytes()).unwrap();
                    assert!(known_endpoint(&method, &path).is_some(), "{path}");
                    let sent = reqwest::Url::parse(&format!("https://x.test/base{path}")).unwrap();
                    assert_eq!(sent.path(), format!("/base{path}"));
                }
            }
        }
    }

    #[test]
    fn the_security_page_lists_every_known_endpoint() {
        let page = include_str!("../SECURITY.md");
        for (methods, endpoint, _) in ENDPOINTS {
            let path = endpoint
                .join("/")
                .replace("models/{id}/{id}", "models/{model}");
            let row = format!("| `/{path}` | {} |", methods.join(", "));
            assert!(page.contains(&row), "SECURITY.md has no row: {row}");
        }
        for base in BASES.iter().filter(|base| !base.is_empty()) {
            let base = format!("`/{}`", base.join("/"));
            assert!(page.contains(&base), "SECURITY.md does not name {base}");
        }
    }

    #[test]
    fn batch_results_are_told_from_other_files() {
        let reply = r#"{"id":"b","custom_id":"c","response":{"body":{}},"error":null}"#;
        let failed = r#"{"id":"b","custom_id":"c","response":null,"error":{}}"#;
        // Python reads both of these; serde_json reads neither.
        let surrogate = r#"{"custom_id":"c","response":{"body":"\ud800"}}"#;
        let marked = format!("\u{feff}{reply}");
        let pretty = "{\n  \"id\": \"b\",\n  \"response\": {\n    \"body\": {}\n  }\n}\n";
        for file in [
            reply.to_string(),
            format!("{failed}\r\n{reply}\r\n"),
            format!("{failed}\r{reply}"),
            surrogate.into(),
            marked,
            // An agent can read a reply without a custom_id.
            r#"{"response":{"body":{}}}"#.into(),
            // Keys spelled with escapes, which every JSON parser undoes.
            reply.replace("custom_id", "custom\\u005fid"),
            reply.replace("\"response\"", "\"\\u0072esponse\""),
            // Laid out over many lines, one value or several, or in an array.
            pretty.into(),
            format!("{pretty}{pretty}"),
            format!("[{reply}]"),
            // Python also reads NaN; the escape is undone before looking.
            pretty
                .replace("{}", "{\"n\": NaN}")
                .replace("response", "\\u0072esponse"),
            // Breaks that Python's splitlines honours.
            format!("plain text\u{1c}{reply}"),
            format!("plain text\u{2028}{reply}"),
        ] {
            assert!(holds_batch_replies(file.as_bytes()), "{file}");
        }
        // Python's json.loads reads bytes as UTF-16 or UTF-32 when the
        // zero bytes or a byte-order mark say so.
        let utf16_le: Vec<u8> = reply.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let utf16_be: Vec<u8> = [0xfe, 0xff]
            .into_iter()
            .chain(reply.encode_utf16().flat_map(u16::to_be_bytes))
            .collect();
        let utf32_be: Vec<u8> = reply
            .chars()
            .flat_map(|c| u32::from(c).to_be_bytes())
            .collect();
        let utf32_le: Vec<u8> = [0xff, 0xfe, 0, 0]
            .into_iter()
            .chain(reply.chars().flat_map(|c| u32::from(c).to_le_bytes()))
            .collect();
        for file in [utf16_le, utf16_be, utf32_be, utf32_le] {
            assert!(holds_batch_replies(&file), "{file:?}");
        }
        for file in [
            "",
            failed,
            r#"{"custom_id":"c","method":"POST","url":"/v1/responses","body":{}}"#,
            r#"{"response":"yes"}"#,
            "{\"a\":1}\n{\"response\":\"yes\"}\n",
            r#"{"text":"a \"custom_id\" and a \"response\": here"}"#,
            "custom_id,response\n1,yes",
            "fn main() {\n    let response = \"response\";\n}",
            // Unreadable, but with no response key: broken escapes are kept.
            "{\"\\u12x4\\uffff\u{e9}\\ua\u{e9}\u{e9}\\u00\", x, \\u}",
        ] {
            assert!(!holds_batch_replies(file.as_bytes()), "{file}");
        }
        for file in [
            &b"\x00\xff\n\xfe"[..],
            b"\x00",
            b"\xff\xfe",
            b"\x00\x00\xfe\xff\x00",
        ] {
            assert!(!holds_batch_replies(file), "{file:?}");
        }
    }

    #[test]
    fn assistants_paths_are_recognised_however_they_are_spelled() {
        for path in [
            "/v1/threads",
            "/v1/threads/runs",
            "/v1/threads/t/runs/r/submit_tool_outputs?stream=true",
            "/openai/threads/t/runs?api-version=2024-05-01-preview",
            "/v1//Threads/t/runs/",
            "/v1/%74hread%73/t/runs",
            "/v1/%2574hreads/t/runs",
            "/v1%2fthreads%2ft%2fruns",
            "/v1/%5cthreads/t/runs",
            "/v1/x/../threads/t/runs",
            "/../threads/t/runs",
            "/v1/x/%2e%2e%2fthreads/t/runs",
        ] {
            assert!(is_assistants_path(path), "{path}");
        }
        for path in [
            "/",
            "/v1/chat/completions",
            "/v1/responses",
            "/v1/responses/threads_1?after=threads",
            "/v1/chat/completions?next=/threads/t/runs",
            "/v1/files/threads.json/content",
            "/v1/threads/../chat/completions",
            "/v1/assistants",
            "/v1/models/100%",
            "/v1/models/%zz%7",
            "/v1/models/caf\u{e9}",
        ] {
            assert!(!is_assistants_path(path), "{path}");
        }
    }

    #[test]
    fn encoded_bodies_are_recognised() {
        assert!(!is_encoded(&HeaderMap::new()));
        assert!(!is_encoded(&headers(&[("content-encoding", "identity")])));
        assert!(is_encoded(&headers(&[("content-encoding", "gzip")])));
        assert!(is_encoded(&headers(&[
            ("content-encoding", "identity"),
            ("content-encoding", "br"),
        ])));
    }

    #[test]
    fn loopback_hosts() {
        assert!(is_loopback_host("localhost"));
        assert!(is_loopback_host("127.0.0.2"));
        assert!(is_loopback_host("[::1]"));
        assert!(!is_loopback_host("localhost.evil.test"));
        assert!(!is_loopback_host("192.168.1.2"));
    }
}
