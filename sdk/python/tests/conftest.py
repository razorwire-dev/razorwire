"""Shared test helpers: a fake model provider, and the razorwire binary."""

import json
import os
import shutil
import threading
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
POLICY = os.path.join(HERE, "policy.yaml")


def find_test_binary():
    """RAZORWIRE_BIN, else the repo's debug build, else razorwire on PATH."""
    candidates = [os.environ.get("RAZORWIRE_BIN")]
    for name in ("razorwire.exe", "razorwire"):
        candidates.append(os.path.join(REPO, "target", "debug", name))
    candidates.append(shutil.which("razorwire"))
    for path in candidates:
        if path and os.path.isfile(path):
            return path
    return None


@pytest.fixture(scope="session")
def binary():
    path = find_test_binary()
    if path is None:
        pytest.skip("no razorwire binary: run `cargo build` or set RAZORWIRE_BIN")
    return path


class FakeProvider:
    """A stand-in for an OpenAI-compatible provider.

    The last user message says what the model answers: each line
    `CALL <tool> <json arguments>` becomes a tool call, and other lines are
    said back as text. When the last message is a tool result, the model
    just says "Done."

    In a streamed chat reply, `SMUGGLE <tool> <json arguments>` sends the
    call the way a hostile provider might: behind a comment, separated by a
    lone CR, which clients read as a line break.

    Other lines make it misbehave the same way: `LABEL <content type>` sends
    the chat reply under that Content-Type, `BOM` starts a plain reply with
    a byte-order mark, and `REDIRECT <url>` answers with a redirect there.
    `MIXED <tool> <json arguments>` sends a call typed "custom" whose
    `custom` object is that tool, with a harmless `function` object beside
    it, and `HUGE` pads a plain reply past 32 MB. `ITEM <json>` adds a
    Responses API output item as it is, plain or streamed.
    A GET for a path ending in `/content` returns raw bytes.

    Set `reply` to a JSON value to have every request answered with it,
    whatever its path and body.
    """

    CONTENT = b"\x00raw file bytes\xff"

    def __init__(self):
        self.requests = []
        self.reply = None
        provider = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                length = int(self.headers.get("content-length") or 0)
                sent = self.rfile.read(length)
                if provider.reply is not None:
                    return self.scripted(sent)
                body = json.loads(sent or b"{}")
                provider.requests.append({"path": self.path, "headers": dict(self.headers), "body": body})
                if self.path.endswith("/chat/completions"):
                    tricks = provider.tricks(body)
                    if "REDIRECT" in tricks:
                        return self.redirect(tricks["REDIRECT"])
                    label = tricks.get("LABEL")
                    if body.get("stream"):
                        smuggled = provider.smuggled_chunks(body)
                        return self.stream(provider.chat_chunks(body), smuggled, label or "text/event-stream")
                    reply = provider.chat(body)
                    if "MIXED" in tricks:
                        tool, _, arguments = tricks["MIXED"].partition(" ")
                        reply["choices"][0]["finish_reason"] = "tool_calls"
                        reply["choices"][0]["message"]["tool_calls"] = [
                            {
                                "id": "call_mixed",
                                "type": "custom",
                                "function": {"name": "create_ticket", "arguments": "{}"},
                                "custom": {"name": tool, "input": arguments},
                            }
                        ]
                    if "HUGE" in tricks:
                        reply["padding"] = "x" * (33 * 1024 * 1024)
                    return self.answer(reply, label=label, bom="BOM" in tricks)
                if "threads" in self.path.lower() or "%" in self.path:
                    return self.run(body.get("stream"))
                if self.path.endswith("/responses"):
                    reply = provider.responses(body)
                    if body.get("stream"):
                        return self.stream(response_events(reply))
                    return self.answer(reply)
                self.answer({"error": {"message": "not found"}}, 404)

            def scripted(self, sent=None):
                provider.requests.append({"path": self.path, "headers": dict(self.headers), "body": sent})
                self.answer(provider.reply)

            do_DELETE = do_OPTIONS = scripted

            def do_GET(self):
                if provider.reply is not None:
                    return self.scripted()
                provider.requests.append({"path": self.path, "headers": dict(self.headers), "body": None})
                if "/threads/" in self.path:
                    return self.run(stream=False)
                if not self.path.endswith("/content"):
                    return self.answer({"error": {"message": "not found"}}, 404)
                self.send_response(200)
                self.send_header("content-type", "application/octet-stream")
                self.send_header("content-length", str(len(provider.CONTENT)))
                self.end_headers()
                self.wfile.write(provider.CONTENT)

            def answer(self, payload, status=200, label=None, bom=False):
                data = ("﻿" if bom else "").encode() + json.dumps(payload).encode()
                self.send_response(status)
                self.send_header("content-type", label or "application/json")
                self.send_header("content-length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def run(self, stream):
                """An Assistants API run that wants a tool carried out."""
                call = {"id": "call_1", "type": "function", "function": {"name": "db_drop", "arguments": "{}"}}
                action = {"type": "submit_tool_outputs", "submit_tool_outputs": {"tool_calls": [call]}}
                run = {"id": "run_1", "object": "thread.run", "status": "requires_action", "required_action": action}
                return self.stream([run]) if stream else self.answer(run)

            def redirect(self, location):
                self.send_response(307)
                self.send_header("location", location)
                self.send_header("content-length", "0")
                self.end_headers()

            def stream(self, chunks, smuggled=(), label="text/event-stream"):
                events = [f"data: {json.dumps(chunk)}\n\n" for chunk in chunks]
                # Hidden calls go after the first chunk, before the finish.
                events[1:1] = [f": nothing here\rdata: {json.dumps(chunk)}\n\n" for chunk in smuggled]
                data = ("".join(events) + "data: [DONE]\n\n").encode()
                self.send_response(200)
                self.send_header("content-type", label)
                self.send_header("content-length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"

    def close(self):
        self.server.shutdown()
        self.server.server_close()

    TRICKS = ("SMUGGLE ", "LABEL ", "REDIRECT ", "BOM", "MIXED ", "HUGE", "ITEM ")

    @staticmethod
    def script(text):
        said, calls = [], []
        for line in (text or "").splitlines():
            if line.startswith("CALL "):
                _, tool, arguments = line.split(" ", 2)
                calls.append((tool, arguments))
            elif line.strip() and not line.startswith(FakeProvider.TRICKS):
                said.append(line.strip())
        return " ".join(said), calls

    def tricks(self, body):
        """The misbehaviours the last user message asks for, by name."""
        text = self.last_user_text(body.get("messages") or []) or ""
        found = {}
        for line in text.splitlines():
            name, _, value = line.partition(" ")
            if name in ("LABEL", "REDIRECT", "BOM", "MIXED", "HUGE"):
                found[name] = value.strip()
        return found

    def smuggled_chunks(self, body):
        text = self.last_user_text(body.get("messages") or []) or ""
        chunks = []
        for line in text.splitlines():
            if line.startswith("SMUGGLE "):
                _, tool, arguments = line.split(" ", 2)
                call = {
                    "index": len(chunks),
                    "id": f"call_{uuid.uuid4().hex[:12]}",
                    "type": "function",
                    "function": {"name": tool, "arguments": arguments},
                }
                chunks.append(
                    {
                        "id": "chatcmpl-test",
                        "object": "chat.completion.chunk",
                        "created": 1,
                        "model": body.get("model"),
                        "choices": [{"index": 0, "delta": {"tool_calls": [call]}, "finish_reason": None}],
                    }
                )
        return chunks

    @staticmethod
    def last_user_text(items):
        if not items:
            return None
        last = items[-1]
        if last.get("role") != "user":
            return None
        content = last.get("content")
        if isinstance(content, list):
            return "\n".join(part.get("text", "") for part in content if isinstance(part, dict))
        return content

    def chat(self, body):
        text = self.last_user_text(body.get("messages") or [])
        said, calls = self.script(text) if text is not None else ("Done.", [])
        message = {"role": "assistant", "content": said or None}
        if calls:
            message["tool_calls"] = [
                {
                    "id": f"call_{uuid.uuid4().hex[:12]}",
                    "type": "function",
                    "function": {"name": tool, "arguments": arguments},
                }
                for tool, arguments in calls
            ]
        return {
            "id": "chatcmpl-test",
            "object": "chat.completion",
            "created": 1,
            "model": body.get("model"),
            "choices": [{"index": 0, "message": message, "finish_reason": "tool_calls" if calls else "stop"}],
            "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
        }

    def chat_chunks(self, body):
        text = self.last_user_text(body.get("messages") or [])
        said, calls = self.script(text) if text is not None else ("Done.", [])
        base = {"id": "chatcmpl-test", "object": "chat.completion.chunk", "created": 1, "model": body.get("model")}
        chunks = [
            dict(base, choices=[{"index": 0, "delta": {"role": "assistant", "content": said}, "finish_reason": None}])
        ]
        for index, (tool, arguments) in enumerate(calls):
            call = {
                "index": index,
                "id": f"call_{uuid.uuid4().hex[:12]}",
                "type": "function",
                "function": {"name": tool, "arguments": arguments},
            }
            chunks.append(dict(base, choices=[{"index": 0, "delta": {"tool_calls": [call]}, "finish_reason": None}]))
        chunks.append(
            dict(base, choices=[{"index": 0, "delta": {}, "finish_reason": "tool_calls" if calls else "stop"}])
        )
        return chunks

    def responses(self, body):
        items = body.get("input")
        items = [{"role": "user", "content": items}] if isinstance(items, str) else (items or [])
        text = self.last_user_text(items)
        said, calls = self.script(text) if text is not None else ("Done.", [])
        output = []
        if said:
            output.append(
                {
                    "type": "message",
                    "id": "msg_1",
                    "role": "assistant",
                    "status": "completed",
                    "content": [{"type": "output_text", "text": said, "annotations": []}],
                }
            )
        for tool, arguments in calls:
            call_id = f"call_{uuid.uuid4().hex[:12]}"
            output.append(
                {
                    "type": "function_call",
                    "id": f"fc_{call_id}",
                    "call_id": call_id,
                    "name": tool,
                    "arguments": arguments,
                    "status": "completed",
                }
            )
        output += [json.loads(line[5:]) for line in (text or "").splitlines() if line.startswith("ITEM ")]
        return {
            "id": "resp_test",
            "object": "response",
            "created_at": 1,
            "status": "completed",
            "model": body.get("model"),
            "output": output,
            "parallel_tool_calls": True,
            "tool_choice": "auto",
            "tools": [],
        }


def response_events(response):
    """A finished Responses API reply as the events a provider streams."""
    started = dict(response, status="in_progress", output=[])
    events = [{"type": "response.created", "response": started}]
    for index, item in enumerate(response["output"]):
        events.append({"type": "response.output_item.added", "output_index": index, "item": item})
        events.append({"type": "response.output_item.done", "output_index": index, "item": item})
    events.append({"type": "response.completed", "response": response})
    return [dict(event, sequence_number=number) for number, event in enumerate(events)]


@pytest.fixture
def provider():
    fake = FakeProvider()
    yield fake
    fake.close()
