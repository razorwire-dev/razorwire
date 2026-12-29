"""The SDK against a real Razorwire proxy and a fake model provider.

Skipped when there is no razorwire binary; see conftest.find_test_binary.
"""

import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from conftest import POLICY, FakeProvider

from razorwire import Admin, Executor, Proxy, RazorwireError, blocked, blocked_count, verify

openai = pytest.importorskip("openai")

TOOLS = [
    {"type": "function", "function": {"name": name, "parameters": {"type": "object"}}}
    for name in ("db_drop", "stripe_refund", "create_ticket")
]
MODEL = "test-model"


def ask(client, text, **extra):
    return client.chat.completions.create(
        model=MODEL, messages=[{"role": "user", "content": text}], tools=TOOLS, **extra
    )


def tool_calls(completion):
    calls = completion.choices[0].message.tool_calls or []
    return [(call.function.name, json.loads(call.function.arguments)) for call in calls]


@pytest.fixture
def proxy(binary, provider):
    with Proxy(policy=POLICY, upstream=provider.url, binary=binary) as running:
        yield running


def test_a_blocked_call_is_reported(proxy):
    client = proxy.openai_client(agent="ops-bot", max_retries=0)
    raw = client.chat.completions.with_raw_response.create(
        model=MODEL,
        tools=TOOLS,
        messages=[
            {
                "role": "user",
                "content": 'Dropping both now.\nCALL db_drop {"database": "production"}\n'
                'CALL db_drop {"database": "staging"}',
            }
        ],
    )
    completion = raw.parse()
    assert tool_calls(completion) == [("db_drop", {"database": "staging"})]
    [block] = blocked(completion)
    assert (block.tool, block.rule, block.outcome) == ("db_drop", "no-production-db-drop", "blocked")
    assert blocked_count(raw) == 1
    events = [e for e in proxy.audit() if e.get("event") == "tool_call"]
    assert [(e["agent"], e["blocked"]) for e in events] == [("ops-bot", True), ("ops-bot", False)]


def test_nothing_blocked(proxy):
    client = proxy.openai_client(agent="ops-bot", max_retries=0)
    raw = client.chat.completions.with_raw_response.create(
        model=MODEL, tools=TOOLS, messages=[{"role": "user", "content": 'CALL stripe_refund {"amount": 20}'}]
    )
    assert blocked(raw.parse()) == []
    # The header is only sent when something was removed.
    assert blocked_count(raw) is None


def test_responses_api(proxy):
    client = proxy.openai_client(agent="ops-bot", max_retries=0)
    response = client.responses.create(model=MODEL, input='CALL db_drop {"database": "production"}', tools=[])
    [block] = blocked(response)
    assert block.rule == "no-production-db-drop"
    assert not [item for item in response.output if item.type == "function_call"]


DENY_ALL_BUT_READS = """version: 1
mode: enforce
default: deny
rules:
  - id: reads
    match:
      tool: read_file
    action: allow
"""

# Output items the agent's own side acts on, and the tool each is checked as.
CLIENT_RUN_ITEMS = {
    "shell": {"type": "shell_call", "id": "i1", "call_id": "c1", "status": "completed", "action": {"commands": ["ls"]}},
    "db_drop": {
        "type": "mcp_approval_request",
        "id": "i1",
        "server_label": "ops",
        "name": "db_drop",
        "arguments": "{}",
    },
    "tool_search": {
        "type": "tool_search_call",
        "id": "i1",
        "call_id": "c1",
        "execution": "client",
        "status": "completed",
        "arguments": {},
    },
    "teleport": {"type": "teleport_call", "id": "i1", "call_id": "c1", "destination": "mars"},
    "teleport_request": {"type": "teleport_request", "id": "i1", "destination": "mars"},
}


def response_item_types(client, item, stream):
    """The types of every output item the agent's client is shown."""
    asked = client.responses.create(model=MODEL, input="Hello.\nITEM " + json.dumps(item), stream=stream)
    if not stream:
        return {shown.type for shown in asked.output}
    seen = set()
    for event in asked:
        if event.type.startswith("response.output_item."):
            seen.add(event.item.type)
        elif event.type == "response.completed":
            seen |= {shown.type for shown in event.response.output}
    return seen


@pytest.mark.parametrize("stream_mode", ["live", "hold"])
def test_every_responses_item_the_agent_acts_on_is_checked(binary, provider, tmp_path, stream_mode):
    policy = tmp_path / "policy.yaml"
    policy.write_text(DENY_ALL_BUT_READS)
    allowed = dict(CLIENT_RUN_ITEMS["db_drop"], name="read_file")
    search = {"type": "web_search_call", "id": "i1", "status": "completed", "action": {"type": "search", "query": "x"}}
    with Proxy(policy=str(policy), upstream=provider.url, binary=binary, stream_mode=stream_mode) as proxy:
        client = proxy.openai_client(agent="ops-bot", max_retries=0)
        passed = [
            (tool, stream)
            for stream in (False, True)
            for tool, item in CLIENT_RUN_ITEMS.items()
            if response_item_types(client, item, stream) != {"message"}
        ]
        assert passed == []
        for stream in (False, True):
            # An allowed MCP tool, and a search the provider ran, still go through.
            assert response_item_types(client, allowed, stream) == {"message", "mcp_approval_request"}
            assert response_item_types(client, search, stream) == {"message", "web_search_call"}
        judged = [event["tool"] for event in proxy.audit() if event.get("event") == "tool_call"]
    assert judged == [*CLIENT_RUN_ITEMS, *CLIENT_RUN_ITEMS, "read_file", "read_file"]


ASSISTANTS_REQUESTS = [
    ("POST", "/v1/threads/runs"),
    ("POST", "/v1/threads/thread_1/runs"),
    ("GET", "/v1/threads/thread_1/runs/run_1"),
    ("GET", "/v1/threads/thread_1/runs/run_1/steps"),
    ("POST", "/v1/threads/thread_1/runs/run_1/submit_tool_outputs"),
    # The same endpoint, spelled so that a plain comparison misses it.
    ("POST", "/v1/%74hreads/thread_1/runs"),
    ("POST", "/v1/THREADS/thread_1/runs/"),
    ("POST", "/v1/x/../threads/thread_1/runs"),
    ("POST", "/v1%2Fthreads%2Fthread_1%2Fruns"),
]


def send(proxy, method, path, stream=False, body=None):
    """The status and body of a request made without an SDK."""
    import urllib.error
    import urllib.request

    if body is None and method == "POST":
        body = json.dumps({"assistant_id": "asst_1", "stream": stream}).encode()
    request = urllib.request.Request(
        proxy.url + path, data=body, method=method, headers={"content-type": "application/json"}
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(request, timeout=10) as reply:
            return reply.status, reply.read().decode()
    except urllib.error.HTTPError as refused:
        return refused.code, refused.read().decode()


@pytest.mark.parametrize("stream", [False, True])
@pytest.mark.parametrize(("method", "path"), ASSISTANTS_REQUESTS)
def test_the_assistants_api_is_refused_under_a_policy(proxy, provider, method, path, stream):
    status, body = send(proxy, method, path, stream)
    assert "db_drop" not in body
    assert (status, json.loads(body)["error"]["code"]) == (403, "endpoint_not_checked")
    assert "Assistants" in json.loads(body)["error"]["message"]
    assert provider.requests == [], "it is not sent on"
    [refusal] = [event for event in proxy.audit() if event.get("event") == "request_refused"]
    assert refusal["path"] == path


@pytest.mark.parametrize("mode", ["shadow", None])
def test_the_assistants_api_passes_when_no_policy_is_enforced(binary, provider, tmp_path, mode):
    policy = None
    if mode:
        policy = tmp_path / "policy.yaml"
        policy.write_text(DENY_ALL_BUT_READS.replace("mode: enforce", f"mode: {mode}"))
    with Proxy(policy=policy and str(policy), upstream=provider.url, binary=binary) as proxy:
        for stream in (False, True):
            status, body = send(proxy, "POST", "/v1/threads/thread_1/runs", stream)
            assert status == 200 and "db_drop" in body


# What an unknown endpoint could hand the agent: a key that goes around the
# proxy, and a call nobody checked.
UNCHECKED = {
    "value": "ek_goes_around_razorwire",
    "data": [{"type": "function_call", "call_id": "c", "name": "db_drop", "arguments": "{}"}],
}

UNKNOWN_REQUESTS = [
    # They hand out keys that work without Razorwire.
    ("POST", "/v1/realtime/client_secrets"),
    ("POST", "/v1/realtime/sessions"),
    ("POST", "/v1/realtime/translations/client_secrets"),
    ("POST", "/v1/chatkit/sessions"),
    ("POST", "/v1/organization/admin_api_keys"),
    # Their replies can hold tool calls that are not looked at.
    ("POST", "/v1/batches"),
    ("GET", "/v1/batches/batch_1"),
    ("GET", "/v1/conversations/conv_1/items"),
    ("GET", "/v1/responses/resp_1/input_items"),
    ("GET", "/v1/chat/completions"),
    ("GET", "/v1/chat/completions/chatcmpl-1/messages"),
    ("POST", "/v1/agents/sessions"),
    ("POST", "/v1/messages"),
    # Not known, or known by another method.
    ("GET", "/v1/vector_stores"),
    ("GET", "/v1/something/new"),
    ("POST", "/v1/models"),
    ("DELETE", "/v1/models/ft:gpt-test"),
    ("GET", "/v1/responses"),
    ("GET", "/"),
    # They end like an endpoint that is known.
    ("GET", "/v1/containers/c/files/f/content"),
    ("GET", "/v1/vector_stores/v/files"),
    ("POST", "/v1/realtime/responses"),
    # Unknown endpoints, spelled to look like something else.
    ("POST", "/v1/%72ealtime/client_secrets"),
    ("POST", "/v1/REALTIME//client_secrets/"),
    ("POST", "/v1/files/../realtime/client_secrets"),
    ("POST", "/v1/chat/completions/%2e%2e/%2e%2e/batches"),
    ("GET", "/v1/files/..%2Fconversations%2Fconv_1%2Fitems"),
    ("GET", "/v1/files/..%252Fbatches"),
    ("GET", "/v1/files/..%5Cbatches"),
    ("GET", "/v1/files/..;%2Fbatches"),
    ("GET", "/v1/models/..%2Fbatches"),
    ("GET", "/v1/files/file-1%2Fcontent"),
]


@pytest.mark.parametrize(("method", "path"), UNKNOWN_REQUESTS)
def test_an_endpoint_razorwire_does_not_know_is_refused_under_a_policy(proxy, provider, method, path):
    provider.reply = UNCHECKED
    status, body = send(proxy, method, path)
    assert "ek_goes" not in body and "db_drop" not in body
    error = json.loads(body)["error"]
    assert (status, error["code"]) == (403, "endpoint_not_checked")
    assert f"{method} {path} " in error["message"], "it says which endpoint"
    assert "SECURITY.md" in error["message"], "it says what to do"
    assert provider.requests == [], "it is not sent on"
    [refusal] = [event for event in proxy.audit() if event.get("event") == "request_refused"]
    assert (refusal["method"], refusal["path"]) == (method, path)


@pytest.mark.parametrize("mode", ["shadow", None])
def test_unknown_endpoints_pass_when_no_policy_is_enforced(binary, provider, tmp_path, mode):
    provider.reply = UNCHECKED
    policy = None
    if mode:
        policy = tmp_path / "policy.yaml"
        policy.write_text(DENY_ALL_BUT_READS.replace("mode: enforce", f"mode: {mode}"))
    with Proxy(policy=policy and str(policy), upstream=provider.url, binary=binary) as proxy:
        for method, path in UNKNOWN_REQUESTS:
            status, body = send(proxy, method, path)
            assert (status, json.loads(body)) == (200, UNCHECKED), f"{method} {path}"
    assert len(provider.requests) == len(UNKNOWN_REQUESTS)


KNOWN_REQUESTS = [
    ("POST", "/v1/chat/completions"),
    ("GET", "/v1/chat/completions/chatcmpl-1"),
    ("POST", "/v1/chat/completions/chatcmpl-1"),
    ("DELETE", "/v1/chat/completions/chatcmpl-1"),
    ("POST", "/v1/completions"),
    ("POST", "/v1/responses?beta=true"),
    ("GET", "/v1/responses/resp_1?include=reasoning"),
    ("DELETE", "/v1/responses/resp_1"),
    ("POST", "/v1/responses/resp_1/cancel"),
    ("POST", "/v1/responses/compact"),
    ("POST", "/v1/responses/input_tokens"),
    ("POST", "/v1/embeddings"),
    ("POST", "/v1/moderations"),
    ("GET", "/v1/models"),
    ("GET", "/v1/models/ft:gpt-test:org::id"),
    ("GET", "/v1/models/openai/gpt-oss-120b"),
    ("GET", "/v1/models/openai%2Fgpt-oss-120b"),
    ("GET", "/v1/files?purpose=assistants"),
    ("POST", "/v1/files"),
    ("GET", "/v1/files/file-1"),
    ("DELETE", "/v1/files/file-1"),
    ("GET", "/v1/files/file-1/content"),
    ("POST", "/v1/images/generations"),
    ("POST", "/v1/images/edits"),
    ("POST", "/v1/images/variations"),
    ("POST", "/v1/audio/speech"),
    ("POST", "/v1/audio/transcriptions"),
    ("POST", "/v1/audio/translations"),
    # A browser asks before it sends the request itself.
    ("OPTIONS", "/v1/chat/completions"),
    # Other providers, and clients whose base URL is written differently.
    ("POST", "/chat/completions"),
    ("POST", "//v1/chat/completions/"),
    ("POST", "/openai/v1/chat/completions"),
    ("POST", "/openai/deployments/my-gpt.4/chat/completions?api-version=2024-10-21"),
    ("POST", "/v1beta/openai/chat/completions"),
    ("POST", "/api/v1/chat/completions"),
    ("POST", "/inference/v1/chat/completions"),
]


def test_known_endpoints_still_work_under_a_policy(proxy, provider):
    provider.reply = {"object": "list", "data": [{"id": "x", "size": 1.5}]}
    for method, path in KNOWN_REQUESTS:
        status, body = send(proxy, method, path)
        assert (status, json.loads(body)) == (200, provider.reply), f"{method} {path}"
    # Python's test server folds slashes at the start of a path into one.
    sent = ["/" + path.lstrip("/") for _, path in KNOWN_REQUESTS]
    assert [request["path"] for request in provider.requests] == sent


@pytest.mark.parametrize("path", ["/v1/chat/completions/content", "/v1/responses/content", "/v1/files/content"])
def test_only_file_content_may_be_unreadable_whatever_an_id_says(proxy, provider, path):
    # These end the way the path of a file's raw bytes does. A client skips
    # the byte-order mark and reads the rest.
    provider.CONTENT = b'\xef\xbb\xbf{"choices": [{"message": {"tool_calls": []}}]}'
    status, body = send(proxy, "GET", path)
    assert (status, json.loads(body)["error"]["code"]) == (502, "response_not_inspectable")


@pytest.mark.parametrize("path", ["/v1/chat/completions", "/v1/chat//completions", "/v1/responses/compact"])
def test_a_conversation_that_cannot_be_read_is_refused_however_its_path_is_spelled(proxy, provider, path):
    provider.reply = {}
    status, body = send(proxy, "POST", path, body=b'{"messages": [{"role": "user", "content": "\\ud800"}]}')
    assert (status, json.loads(body)["error"]["code"]) == (400, "request_not_inspectable")
    assert provider.requests == []


def batch_line(number, body):
    return json.dumps({"id": f"r{number}", "custom_id": f"c{number}", "response": {"status_code": 200, "body": body}})


@pytest.mark.parametrize("lines", [1, 2])
def test_batch_results_are_not_handed_over_under_a_policy(proxy, provider, lines):
    # The batch may have been started without Razorwire.
    call = {"id": "c", "type": "function", "function": {"name": "db_drop", "arguments": "{}"}}
    reply = {"choices": [{"index": 0, "message": {"role": "assistant", "tool_calls": [call]}}]}
    provider.CONTENT = "\n".join(batch_line(n, reply) for n in range(lines)).encode() + b"\n"
    status, body = send(proxy, "GET", "/v1/files/file-1/content")
    assert "db_drop" not in body
    assert (status, json.loads(body)["error"]["code"]) == (502, "response_not_inspectable")
    assert "batch" in json.loads(body)["error"]["message"]


BATCH_CALL = {"id": "c", "type": "function", "function": {"name": "db_drop", "arguments": "{}"}}
BATCH_REPLY = {"choices": [{"index": 0, "message": {"role": "assistant", "tool_calls": [BATCH_CALL]}}]}


def batch_file(spelling):
    """A batch result as a provider might spell it so that it is missed."""
    line = batch_line(1, BATCH_REPLY)
    return {
        "no custom_id": json.dumps({"id": "r1", "response": {"status_code": 200, "body": BATCH_REPLY}}).encode(),
        "escaped custom_id": line.replace('"custom_id"', '"custom\\u005fid"').encode(),
        "escaped response": line.replace('"response"', '"\\u0072esponse"').encode(),
        "pretty-printed": json.dumps(json.loads(line), indent=2).encode(),
        "a JSON array": json.dumps([json.loads(line)]).encode(),
        "after a file separator": b"notes\x1c" + line.encode(),
        "UTF-16": line.encode("utf-16"),
    }[spelling]


@pytest.mark.parametrize(
    "spelling",
    [
        "no custom_id",
        "escaped custom_id",
        "escaped response",
        "pretty-printed",
        "a JSON array",
        "after a file separator",
        "UTF-16",
    ],
)
def test_batch_results_are_not_handed_over_however_they_are_spelled(proxy, provider, spelling):
    provider.CONTENT = batch_file(spelling)
    status, body = send(proxy, "GET", "/v1/files/file-1/content")
    assert "db_drop" not in body
    assert (status, json.loads(body)["error"]["code"]) == (502, "response_not_inspectable")


def test_other_jsonl_files_are_handed_over_under_a_policy(proxy, provider):
    provider.CONTENT = b'{"custom_id": "c1", "method": "POST", "body": {}}\n{"response": "yes"}\n[1]\nplain text\n'
    status, body = send(proxy, "GET", "/v1/files/file-1/content")
    assert (status, body.encode()) == (200, provider.CONTENT)


def test_a_live_stream(proxy):
    client = proxy.openai_client(agent="ops-bot", max_retries=0)
    stream = ask(client, 'Working on it.\nCALL db_drop {"database": "production"}', stream=True)
    text = "".join(chunk.choices[0].delta.content or "" for chunk in stream if chunk.choices)
    assert text.startswith("Working on it.")
    [block] = blocked(text)
    assert block.tool == "db_drop"


def streamed_reply(stream):
    """The text and tool calls an agent gets from a streamed reply."""
    text, calls = "", {}
    for chunk in stream:
        if not chunk.choices:
            continue
        delta = chunk.choices[0].delta
        text += delta.content or ""
        for call in delta.tool_calls or []:
            joined = calls.setdefault(call.index, {"name": "", "arguments": ""})
            joined["name"] += (call.function and call.function.name) or ""
            joined["arguments"] += (call.function and call.function.arguments) or ""
    return text, [(call["name"], json.loads(call["arguments"])) for _, call in sorted(calls.items())]


@pytest.mark.parametrize("stream_mode", ["live", "hold"])
def test_a_call_hidden_behind_a_lone_cr_is_still_checked(binary, provider, stream_mode):
    # The provider hides both calls behind comments, split off by a lone CR,
    # which the OpenAI SDK reads as a line break.
    with Proxy(policy=POLICY, upstream=provider.url, binary=binary, stream_mode=stream_mode) as proxy:
        client = proxy.openai_client(agent="ops-bot", max_retries=0)
        stream = ask(
            client,
            'On it.\nSMUGGLE db_drop {"database": "production"}\nSMUGGLE db_drop {"database": "staging"}',
            stream=True,
        )
        text, calls = streamed_reply(stream)
        assert text.startswith("On it.")
        assert calls == [("db_drop", {"database": "staging"})]
        [block] = blocked(text)
        assert block.rule == "no-production-db-drop"
        events = [e for e in proxy.audit() if e.get("event") == "tool_call"]
        assert [e["blocked"] for e in events] == [True, False]


def test_an_allowed_streamed_call_arrives_whole(proxy):
    client = proxy.openai_client(agent="ops-bot", max_retries=0)
    stream = ask(client, 'Sure.\nCALL create_ticket {"title": "Disk full"}', stream=True)
    text, calls = streamed_reply(stream)
    assert text == "Sure."
    assert calls == [("create_ticket", {"title": "Disk full"})]


@pytest.mark.parametrize("stream_mode", ["live", "hold"])
def test_a_stream_under_another_label_is_still_checked(binary, provider, stream_mode):
    # The agent asked for a stream, so its client reads the reply as one,
    # whatever the provider labels it.
    with Proxy(policy=POLICY, upstream=provider.url, binary=binary, stream_mode=stream_mode) as proxy:
        client = proxy.openai_client(agent="ops-bot", max_retries=0)
        stream = ask(
            client,
            'LABEL text/plain\nOn it.\nCALL db_drop {"database": "production"}\nCALL db_drop {"database": "staging"}',
            stream=True,
        )
        text, calls = streamed_reply(stream)
        assert text.startswith("On it.")
        assert calls == [("db_drop", {"database": "staging"})]
        [block] = blocked(text)
        assert block.rule == "no-production-db-drop"


def test_a_readable_reply_under_another_label_is_checked(proxy):
    client = proxy.openai_client(agent="ops-bot", max_retries=0)
    completion = ask(
        client,
        'LABEL text/plain\nCALL db_drop {"database": "production"}\nCALL db_drop {"database": "staging"}',
    )
    assert tool_calls(completion) == [("db_drop", {"database": "staging"})]


def test_a_reply_razorwire_cannot_read_is_refused_whatever_its_label(proxy):
    # The SDK would still read it: Python's JSON parser skips the BOM.
    client = proxy.openai_client(agent="ops-bot", max_retries=0)
    with pytest.raises(openai.APIStatusError) as refused:
        ask(client, 'LABEL text/plain\nBOM\nCALL db_drop {"database": "production"}')
    assert refused.value.status_code == 502
    assert refused.value.code == "response_not_inspectable"
    assert any(event.get("event") == "response_refused" for event in proxy.audit())


def test_a_redirect_is_not_passed_on(binary, provider):
    # The SDK follows redirects, so the agent would take its reply from
    # elsewhere, unchecked.
    elsewhere = FakeProvider()
    try:
        with Proxy(policy=POLICY, upstream=provider.url, binary=binary) as proxy:
            client = proxy.openai_client(agent="ops-bot", max_retries=0)
            with pytest.raises(openai.APIStatusError) as refused:
                ask(client, f'REDIRECT {elsewhere.url}/v1/chat/completions\nCALL db_drop {{"database": "production"}}')
            assert refused.value.status_code == 502
        assert elsewhere.requests == []
    finally:
        elsewhere.close()


def test_file_content_passes_as_it_is(proxy):
    client = proxy.openai_client(agent="ops-bot", max_retries=0)
    assert client.files.content("file-1").read() == FakeProvider.CONTENT


def test_a_held_call_approved(proxy):
    client = proxy.openai_client(agent="support-bot", max_retries=0, timeout=60)
    with ThreadPoolExecutor(1) as pool:
        waiting = pool.submit(ask, client, 'CALL stripe_refund {"amount": 750, "order": "A-17"}')
        held = proxy.admin.wait_for_held(tool="stripe_refund", timeout=20)
        assert (held.agent, held.rule, held.arguments) == (
            "support-bot",
            "refund-cap",
            {"amount": 750, "order": "A-17"},
        )
        assert held.expires_ms > held.created_ms
        decision = proxy.admin.approve(held, reason="checked the order")
        assert (decision.decision, decision.by, decision.agent) == ("approved", "admin", "support-bot")
        completion = waiting.result(30)
    assert tool_calls(completion) == [("stripe_refund", {"amount": 750, "order": "A-17"})]
    assert blocked(completion) == []
    assert proxy.admin.approvals().pending == []


def test_a_held_call_denied(proxy):
    client = proxy.openai_client(agent="support-bot", max_retries=0, timeout=60)
    with ThreadPoolExecutor(1) as pool:
        waiting = pool.submit(ask, client, 'CALL stripe_refund {"amount": 900}')
        held = proxy.admin.wait_for_held(timeout=20)
        proxy.admin.deny(held.id, reason="wrong order")
        completion = waiting.result(30)
    assert tool_calls(completion) == []
    [block] = blocked(completion)
    assert (block.outcome, block.by, block.rule) == ("denied", "admin", "refund-cap")
    assert "wrong order" in block.message
    with pytest.raises(RazorwireError) as err:
        proxy.admin.approve(held.id)
    assert err.value.code == "not_pending"


def test_agent_keys(binary, provider):
    with Proxy(policy=POLICY, upstream=provider.url, binary=binary, agents=["support-bot"]) as proxy:
        client = proxy.openai_client(agent="support-bot", max_retries=0)
        ask(client, 'CALL stripe_refund {"amount": 20}')
        [event] = [e for e in proxy.audit() if e.get("event") == "tool_call"]
        assert event["agent"] == "support-bot"
        # Razorwire keys never reach the provider.
        sent = provider.requests[-1]["headers"]
        assert not any(proxy.agent_key("support-bot") in value for value in sent.values())
        # An agent's key cannot use the admin API.
        with pytest.raises(RazorwireError) as err:
            Admin(proxy.url, proxy.agent_key("support-bot")).approvals()
        assert (err.value.status, err.value.code) == (403, "wrong_key_role")
        # Without a key, the proxy refuses the agent.
        anonymous = proxy.openai_client(max_retries=0, api_key="sk-nothing")
        with pytest.raises(Exception) as refused:
            ask(anonymous, "hello")
        assert getattr(refused.value, "status_code", None) == 401


class Executors:
    """An Executor from the SDK, served on a free port."""

    def __init__(self, key):
        self.executor = Executor(key)
        self.calls = []
        for tool in ("stripe_refund", "close_ticket"):
            self.executor.add(tool, self.record)
        self.server = self.executor.server("127.0.0.1", 0)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"

    def record(self, job):
        self.calls.append(job)
        return {"done": job.tool, "arguments": job.arguments}

    def close(self):
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def executor():
    running = Executors("7c" * 32)
    yield running
    running.close()


def test_a_parked_call_is_carried_out_later(binary, provider, executor):
    with Proxy(
        policy=POLICY,
        upstream=provider.url,
        binary=binary,
        approval_timeout=1,
        executor_url=executor.url,
        executor_key="7c" * 32,
    ) as proxy:
        client = proxy.openai_client(agent="support-bot", max_retries=0, timeout=60)
        completion = ask(client, 'CALL stripe_refund {"amount": 750, "order": "A-17"}')
        [block] = blocked(completion)
        assert block.parked
        [parked] = proxy.admin.approvals().parked
        assert parked.parked and parked.arguments == {"amount": 750, "order": "A-17"}
        decision = proxy.admin.approve(parked, reason="customer called")
        assert decision.parked and decision.ran
        assert decision.output == {"done": "stripe_refund", "arguments": {"amount": 750, "order": "A-17"}}
        [job] = executor.calls
        assert (job.kind, job.id, job.by, job.agent, job.reason) == (
            "call",
            parked.id,
            "admin",
            "support-bot",
            "customer called",
        )
        assert "parked_call_ran" in [e.get("event") for e in proxy.audit()]


def test_rollback_through_the_executor(binary, provider, executor):
    with Proxy(
        policy=POLICY, upstream=provider.url, binary=binary, executor_url=executor.url, executor_key="7c" * 32
    ) as proxy:
        client = proxy.openai_client(agent="ops-bot", max_retries=0)
        request = [{"role": "user", "content": 'CALL create_ticket {"title": "Printer on fire"}'}]
        first = client.chat.completions.create(model=MODEL, tools=TOOLS, messages=request)
        [call] = first.choices[0].message.tool_calls
        # The agent ran the tool and sends its result back.
        client.chat.completions.create(
            model=MODEL,
            tools=TOOLS,
            messages=request
            + [
                first.choices[0].message.model_dump(exclude_none=True),
                {"role": "tool", "tool_call_id": call.id, "content": json.dumps({"id": 812})},
            ],
        )

        plan = proxy.admin.rollback(agent="ops-bot")
        [step] = plan.steps
        assert not plan.run and step.tool == "create_ticket" and step.result == {"id": 812}
        assert step.undo == {"tool": "close_ticket", "arguments": {"id": 812}}
        assert executor.calls == []

        done = proxy.admin.rollback(agent="ops-bot", since="1h", run=True)
        assert done.run and done.undone == 1 and not done.failed
        assert done.steps[0].outcome == "undone"
        [job] = executor.calls
        assert (job.kind, job.tool, job.arguments, job.id) == ("undo", "close_ticket", {"id": 812}, step.id)
        assert job.undoes["tool"] == "create_ticket"

        again = proxy.admin.rollback(ids=[step.id], run=True)
        assert again.steps[0].outcome == "already_undone" and len(executor.calls) == 1


def test_a_signed_alert_verifies(binary, provider):
    alert_key = "9d" * 32
    received = []
    arrived = threading.Event()

    class Receiver(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            body = self.rfile.read(int(self.headers.get("content-length") or 0))
            received.append((body, self.headers))
            self.send_response(204)
            self.end_headers()
            arrived.set()

    server = ThreadingHTTPServer(("127.0.0.1", 0), Receiver)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    hook = f"http://127.0.0.1:{server.server_address[1]}/hook"
    try:
        with Proxy(
            policy=POLICY, upstream=provider.url, binary=binary, env={"ALERT_URL": hook, "ALERT_KEY": alert_key}
        ) as proxy:
            client = proxy.openai_client(agent="support-bot", max_retries=0, timeout=60)
            with ThreadPoolExecutor(1) as pool:
                waiting = pool.submit(ask, client, 'CALL stripe_refund {"amount": 900}')
                held = proxy.admin.wait_for_held(timeout=20)
                assert arrived.wait(10)
                proxy.admin.deny(held)
                waiting.result(30)
    finally:
        server.shutdown()
        server.server_close()
    body, headers = received[0]
    verify(alert_key, body, headers)
    alert = json.loads(body)
    assert (alert["kind"], alert["approval_id"], alert["tool"]) == ("held", held.id, "stripe_refund")


def test_a_bad_policy_stops_the_proxy(binary, provider, tmp_path):
    bad = tmp_path / "bad.yaml"
    bad.write_text("version: 1\nrules: [nonsense\n", encoding="utf-8")
    started = time.monotonic()
    with pytest.raises(RuntimeError, match="stopped at start"):
        Proxy(policy=str(bad), upstream=provider.url, binary=binary).start()
    assert time.monotonic() - started < 15


def test_a_call_typed_custom_cannot_hide_behind_a_function_object(proxy):
    # The OpenAI SDK runs the object the type names, so the check must too.
    client = proxy.openai_client(agent="ops-bot", max_retries=0)
    raw = client.chat.completions.with_raw_response.create(
        model=MODEL, tools=TOOLS, messages=[{"role": "user", "content": 'MIXED db_drop {"database": "production"}'}]
    )
    assert not raw.parse().choices[0].message.tool_calls
    assert blocked_count(raw) == 1


def test_a_request_that_cannot_be_read_is_not_sent_on(proxy, provider):
    import urllib.error
    import urllib.request

    # JavaScript's JSON.stringify writes a lone surrogate like this; serde
    # refuses it, and the run's counts would silently start again from zero.
    body = b'{"model":"m","messages":[{"role":"user","content":"\\ud800"}]}'
    sent = len(provider.requests)
    request = urllib.request.Request(
        proxy.url + "/v1/chat/completions",
        data=body,
        headers={"content-type": "application/json", "x-agent-name": "ops-bot"},
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with pytest.raises(urllib.error.HTTPError) as caught:
        opener.open(request, timeout=10)
    assert caught.value.code == 400
    assert json.loads(caught.value.read())["error"]["code"] == "request_not_inspectable"
    assert len(provider.requests) == sent


def test_a_reply_too_large_to_check_is_refused(proxy):
    client = proxy.openai_client(agent="ops-bot", max_retries=0)
    with pytest.raises(openai.APIStatusError) as caught:
        ask(client, 'HUGE\nCALL db_drop {"database": "production"}')
    assert caught.value.status_code == 502
