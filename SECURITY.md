# Security

Razorwire is a security product, so this file says plainly what it protects
against, how, and where its protection stops. No software is unbreakable.
The aim is to close the known ways in, to block whatever cannot be checked,
and to make tampering visible.

## What it protects against

| Threat | What Razorwire does |
|---|---|
| A tricked or buggy agent runs a dangerous tool call | The policy removes the call from the model's response before the agent sees it. Anything that cannot be checked is blocked. |
| An agent approves its own held call | Approving needs an admin key. Agent keys are refused on the admin API, and admin keys are refused on the proxy path, so the two roles never mix. |
| A stranger on the network uses the proxy | Razorwire will not start on an address other machines can reach unless agent keys are set up. Every request then needs a valid key. |
| An agent claims to be a different agent to get looser rules | With agent keys, the name comes from the key. The `x-agent-name` header is ignored and never forwarded. |
| An agent goes around the proxy straight to the provider | With `UPSTREAM_API_KEY`, the proxy holds the provider key and the agent never has one. The agent's own `Authorization` header is replaced. |
| Keys leak | The keys file stores SHA-256 hashes only. Keys are never written to the log or the console. The provider key is marked sensitive and never printed. Razorwire keys are stripped before a request is forwarded. |
| The provider, or something between it and the proxy, fakes Razorwire's answers | Headers starting with `x-razorwire-` from the provider are dropped. Razorwire never follows a redirect, so the provider key cannot be sent on to another host. Under enforcement a redirect is not passed back either, since OpenAI's SDKs follow redirects and the agent would fetch an unchecked reply elsewhere; only file and audio content may be redirected. The provider must be reached over https unless it runs on this machine. |
| Someone edits the audit log to hide what happened | With `AUDIT_KEY`, every line carries an HMAC that also covers the line before it. `razorwire verify-log` finds the first line that was edited, added, removed or moved. |
| Text from the model tries to trick the operator's terminal | Control characters and Unicode direction marks are escaped in log lines and in `razorwire approvals`. Reasons typed by an approver are cleaned the same way. |
| A reply that carries one tool for the check and another for the client | A chat tool call is read by its `type`, as OpenAI's SDKs read it. One that carries both a `function` and a `custom` object, or a type that does not match its object, has no name and is blocked. |
| A request the check cannot read | Under enforcement, a chat or responses request that is not valid JSON is refused, since the run's counts (loop guard, budget, three strikes) come from it. |
| An endpoint hands the agent an unchecked tool call, or a key that goes around the proxy | Under enforcement, only [the endpoints listed below](#endpoints-under-an-enforced-policy) are forwarded. Anything else is refused with 403 `endpoint_not_checked` and logged, before it reaches the provider. |
| Many machines at once | At most 1,024 connections (`MAX_CONNECTIONS`), 256 from one address (`MAX_CONNECTIONS_PER_IP`). A connection that sends nothing, or is slow to send its headers, is closed after 15 seconds. With agent keys, one agent may have 128 requests in flight and start 600 a minute; past that it gets 429 and the connection is closed. A request body is read only after the key is checked and a slot is free, and at most 256 MB of bodies are held at once. |
| A flood of requests | Request bodies are capped at 32 MB (16 KB on the admin API), and so are replies other than file and audio content. A streamed reply with more than 4,096 tool calls cannot be checked and is refused. At most 512 requests run at once; more get 503. At most 256 calls wait for approval at once. Failed key checks are logged at most 20 times a minute. A provider that goes silent for 10 minutes is given up on. |
| The admin key crosses a network in the clear | The admin commands refuse a plain-http `RAZORWIRE_URL` unless it points at this machine. With `TLS_CERT` and `TLS_KEY`, Razorwire serves https itself (TLS 1.2 or later). A slow TLS handshake is cut off after 10 seconds, and at most 256 run at once. |
| A bad config silently turns protection off | A policy, keys file, audit key, certificate, executor or alert setting that is missing or invalid stops the proxy from starting. A reload that finds an invalid file changes nothing. |
| A reply that the agent's client reads differently from the check | Under enforcement the agent never gets the provider's own bytes. A stream is split into lines at CRLF, LF or a lone CR, the way the SSE standard and the OpenAI SDK split it, and every event, like every non-streamed reply, is written out again from what was checked. An odd line break, a duplicate key or a stray field cannot carry a tool call past the check. The provider's labels are not trusted: a reply to a request that asked for a stream is read as a stream whatever its `Content-Type`, and a successful reply that cannot be read, or that is compressed, is refused whatever it claims to be, since OpenAI's SDKs read it anyway. Only file and audio content endpoints may answer with bytes that are not JSON. |
| A streamed reply slips a tool call through while it is still arriving | Under enforcement, only events known to carry nothing but text go out as they arrive. From the first event that could carry a tool call, or that is not understood, everything is held until the whole reply is checked. A stream that cannot be read, or that is cut off, ends with an error instead of the rest. |
| Someone forges a request to the executor | Every request is signed with HMAC-SHA256 over a timestamp and the body, using `EXECUTOR_KEY`. The example executor and the Python SDK's `Executor` refuse a bad signature or a timestamp more than 5 minutes off, and never run the same id twice. `EXECUTOR_URL` must be https unless it is on this machine, and redirects are not followed. |
| The Python SDK sends a key somewhere it should not | `Admin` sends the admin key only over https, or plain http to this machine, never through an environment proxy over plain http, and never follows a redirect. `openai_client()` refuses plain http to another machine unless told otherwise. Neither prints a key or shows one in an error. |
| A rollback acts on a doctored log | Rollback and the restore of parked calls read the signed audit log, and refuse it if any line fails its check. The calls and arguments they act on come from the log, not from anything an agent sends. |
| Two admins carry out the same thing twice | A parked call is taken out while it runs, and one rollback runs at a time. A step that was undone is recorded and skipped next time. |
| An alert leaks its webhook address | `ALERT_URL` is never printed or logged; the banner and every error show only its scheme and host. It must be https unless it is on this machine, it may not carry a user name or password, and redirects are not followed. |
| Text from the model tricks an approver through an alert | Names and arguments go into an alert as code, with backticks swapped for a look-alike so they cannot end the code early. Slack gets `&`, `<` and `>` escaped everywhere, so nothing can make a link or mention anyone. Discord gets mentions and link previews turned off. Control characters, direction marks and zero-width characters are replaced. An alert carries no power: approving still needs an admin key. |
| A flood of held or blocked calls floods the alert channel | At most 20 alerts go out a minute. The rest are counted, logged as `alerts_dropped`, and summed up in one message. The queue holds 256 and never makes a request wait; a full queue drops and counts. A receiver that is down is tried 3 times, then `alert_failed` is logged. |
| Someone forges an alert | JSON alerts can be signed with `ALERT_KEY`, the same way as requests to the executor. Slack, Discord and ntfy cannot check a signature, and `ALERT_KEY` is refused with them rather than silently ignored. |
| A revoked person keeps approving | `razorwire revoke-key` removes the key and reloads the running proxy when it can, and says so plainly when it cannot. |

## Endpoints under an enforced policy

With `mode: enforce`, these are forwarded and nothing else:

| Path | Methods | The reply |
|---|---|---|
| `/chat/completions` | POST | Checked |
| `/chat/completions/{id}` | GET, POST, DELETE | Checked |
| `/completions` | POST | Checked |
| `/responses` | POST | Checked |
| `/responses/compact` | POST | Checked |
| `/responses/input_tokens` | POST | Checked |
| `/responses/{id}` | GET, DELETE | Checked |
| `/responses/{id}/cancel` | POST | Checked |
| `/embeddings` | POST | Checked |
| `/moderations` | POST | Checked |
| `/models` | GET | Checked |
| `/models/{model}` | GET | Checked |
| `/files` | GET, POST | Checked |
| `/files/{id}` | GET, DELETE | Checked |
| `/files/{id}/content` | GET | Raw bytes. Refused if it holds batch results |
| `/images/generations` | POST | Checked |
| `/images/edits` | POST | Checked |
| `/images/variations` | POST | Checked |
| `/audio/speech` | POST | Raw bytes |
| `/audio/transcriptions` | POST | Raw bytes or text |
| `/audio/translations` | POST | Raw bytes or text |

"Checked" means the reply must be readable, and a tool call in it goes
through the policy. OPTIONS, which a browser sends first, is forwarded for
the same paths. Each path may follow `/v1`, `/openai`, `/openai/v1`,
`/api/v1`, `/inference/v1`, `/v1beta/openai`, `/deployments/{id}` or
`/openai/deployments/{id}`, or stand alone. If your provider's paths start
some other way, put that part in `UPSTREAM_URL`.

Everything else gets 403 `endpoint_not_checked`. That includes:

- Realtime, live and ChatKit sessions, which give the agent a key that works
  without Razorwire, and the organization endpoints, which can create one.
- Batches, Assistants (`/threads`), conversations, agents, evals, the lists of
  stored chat completions and of a response's input items, and other
  providers' own formats such as Anthropic's `/v1/messages`. Tool calls in
  their replies are not checked.
- Vector stores, containers, uploads, fine-tuning, videos, skills and
  deleting a model. Nobody has gone through these yet.
- A known path that is not written plainly: with `.` or `..` in it, an
  escaped slash, or an escape in a fixed part such as `/v1/%63hat`.

With no policy, or in `mode: shadow`, every endpoint is forwarded, and tool
calls in the replies of the refused ones above may not be logged. So a quiet
shadow log does not show that an agent uses none of them.

**To have an endpoint added**, open an issue on the repository with its path,
its method, and what the agent uses it for. That is not a security problem,
so it can be public. It is added once its reply is known to hold no tool
calls and no keys, or once Razorwire can check the ones it holds. There is
no setting that lets an unknown endpoint through; an agent that needs one
now has to run without an enforced policy.

## What it does not protect against

- **Anyone who can read the proxy's environment, memory or files.** They
  have the provider key and the audit key. Run Razorwire as its own
  operating-system user, and make sure the agent cannot read that user's
  files or environment.
- **Someone who holds `AUDIT_KEY`.** They can rewrite the log so that it
  still verifies. Keep the key away from the machine the agent runs on if you
  can, and copy the log somewhere the agent cannot reach.
- **Lines cut off the end of the log.** The file alone cannot show that its
  last lines were removed. Compare the last `seq` with a copy kept elsewhere.
- **Plain HTTP by default.** Without `TLS_CERT` and `TLS_KEY`, Razorwire
  speaks plain HTTP. Anything beyond this machine needs https, from
  Razorwire itself or a TLS proxy in front, or keys and prompts can be read
  on the wire. Razorwire does not ask clients for certificates.
- **Results an agent reports.** An undo recipe that uses `result` trusts what
  the agent said the tool returned. A lying agent could point an undo at
  something else, such as another ticket. Read the plan before `--run`,
  prefer recipes built from `args`, and have the executor check that what it
  is asked to undo is something the agent made.
- **The executor itself.** It holds real credentials. Run it where agents
  cannot reach it, keep `EXECUTOR_KEY` secret, and give it only the actions
  it needs. Anyone with the key can ask it to act.
- **Approving a parked call later.** Its arguments are the ones the model
  asked for back then. The world may have changed since; check before you
  approve.
- **What an alert says, once it is sent.** Slack, Discord, ntfy or your own
  endpoint keep it. Arguments can hold customer data; set
  `ALERT_ARGUMENTS=hide` if they must not leave. On ntfy.sh anyone who knows
  the topic name can read it, so use a long random name, or your own ntfy
  server with access control.
- **A model that argues for its own call.** A model can write "this is
  safe, approve it" into its arguments, and an alert shows them. Decide on
  what the call does, not on what it says about itself.
- **Block notes as proof.** The note left in place of a blocked call is text
  in the model's reply, so a model can write one that looks the same. The
  Python SDK's `blocked()` reads these notes to help an agent react; it does
  not prove anything was blocked. The `x-razorwire-blocked` header comes
  from the proxy alone.
- **An unsigned alert.** Slack, Discord and ntfy alerts cannot be checked.
  Treat an alert as a reason to look, and check `razorwire approvals`
  before approving.
- **Tool calls that never pass through it.** Tools the agent runs without
  asking the model, and tools the provider runs itself (web search, code
  interpreter, remote MCP that needs no approval), are not checked. The
  Responses API's built-in tools that the agent's own client carries out are
  checked as tools named after their type, such as `apply_patch`, `shell`,
  `local_shell` and `computer`, with the item's own fields as `args`. So is
  any kind of output item Razorwire does not know. An MCP approval request is
  checked as the MCP tool it asks for. Under `default: allow` all of these
  pass unless a rule matches. `args` leaves out the item's `type`, `id`,
  `call_id` and `status`, which 0.1.4 still included for the four tools named
  above. Do not use them in a rule for such a call: comparing one is an error,
  which blocks the call, but `has(args.status)` is just false, so a deny rule
  that depends on it no longer matches.
- **What is inside a file.** A file's content is passed on as it is, apart
  from batch results, which are refused. They are looked for the ways an
  agent's client may read the file: as JSON values however they are laid
  out, line by line at every break Python's `splitlines` knows, and as
  UTF-16 or UTF-32 where Python's `json.loads` would take it so. Any value
  whose `response` is an object counts, with or without a `custom_id`, and
  so does a line or a file that looks like JSON, cannot be read here, and
  has a `"response"` key once `\u` escapes are undone. Other files of that
  shape are refused too. Batch results the provider sends compressed, or
  redirects the agent to, are not recognised.
- **What an agent does with the endpoints themselves.** The policy decides
  on tool calls. An agent may still upload, read and delete files, or delete
  stored replies, at the endpoints listed above.
- **An agent that can still reach the provider.** Holding the provider key
  stops an agent from using it, but the network should also stop the agent's
  machine from reaching the provider at all.
- **A wrong policy, or a wrong approval.** Razorwire does what the policy and
  the approver say. Start a new policy in `mode: shadow` and read the log.
- **A large distributed flood.** Razorwire caps connections in total and per
  address, closes slow or idle connections, and limits each agent, so a
  crowd cannot exhaust its memory or file handles or lock other agents out.
  It cannot stop traffic that fills the network link or the machine before
  it arrives: that is the job of a firewall, a reverse proxy or a DDoS
  service in front. Machines behind one address (an office NAT) share that
  address's connection limit.

## A safe setup

1. Give every agent its own key: `razorwire new-key agent <name>`. Give admin
   keys to people only.
2. Set `UPSTREAM_API_KEY`, and give agents no provider key.
3. Set `AUDIT_KEY` from `razorwire new-audit-key`, and copy the log off the
   machine regularly.
4. Run the proxy as its own user. The agent must not be able to read or
   write the keys file, the policy, the audit log or the proxy's environment.
5. Listen on `127.0.0.1`, or turn on https with `TLS_CERT` and `TLS_KEY`.
6. Block the agent's direct network access to the provider.
7. To rotate a key: create the new one, switch the agent over, then
   `razorwire revoke-key <old name> <fingerprint>`. With
   `RAZORWIRE_ADMIN_KEY` set, both commands reload the proxy themselves.
8. If you use rollback or parked calls, run the executor as yet another
   user, on a machine or network the agent cannot reach.
9. If you use alerts, keep `ALERT_URL` as secret as a key, and set
   `ALERT_ARGUMENTS=hide` when tool arguments carry personal data.

## Reporting a problem

Report security problems privately: on the repository's **Security** tab,
choose **Report a vulnerability**. Only the maintainer sees the report. Do
not open a public issue for a security problem.
