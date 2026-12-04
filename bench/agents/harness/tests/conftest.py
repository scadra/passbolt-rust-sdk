"""Fixtures: a fake benchmark root (fake venvs, infra, tasks) and a fake LLM server."""

import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

FAKE_SDK = '''
class PassboltError(Exception):
    pass

class NotFound(PassboltError):
    pass

class Client:
    def __init__(self, server_url, user_id):
        self.server_url = server_url

    def answer(self):
        return 42

    def find(self, name):
        raise NotFound("Not found: " + name)
'''

CHECK = '''
import os
def check(task_id, env, stdout, exit_code):
    if task_id == "answer":
        ok = stdout.strip() == "42"
        return {"pass": ok, "reason": "ok" if ok else "expected the answer 42 on stdout, got %r" % stdout.strip()}
    return {"pass": exit_code == 0, "reason": "exit code %s" % exit_code}
'''


@pytest.fixture
def bench_root(tmp_path):
    """Build a complete fake benchmark tree."""
    root = tmp_path / "bench"
    (root / "infra").mkdir(parents=True)
    (root / "infra" / "reset.sh").write_text(f"#!/bin/bash\necho reset >> '{root}/resets.log'\n")
    (root / "infra" / "ada.key").write_text("-----BEGIN PGP PRIVATE KEY BLOCK-----\nfake\n")
    (root / "infra" / "env.json").write_text(json.dumps({
        "server_url": "https://passbolt.test", "tls_skip_verify": True,
        "users": {"ada": {"private_key_path": "ada.key", "passphrase": "pw-ada", "user_id": "uid-ada"},
                  "betty": {"private_key_path": "ada.key", "passphrase": "pw-betty", "user_id": "uid-betty"}},
    }))
    for version in ("before", "after", "after-2", "after-3", "after-4", "after-5", "after-6"):
        lib = root / "sdk" / version / "lib"
        lib.mkdir(parents=True)
        (lib / "passbolt.py").write_text(FAKE_SDK)
        bindir = root / "sdk" / version / "venv" / "bin"
        bindir.mkdir(parents=True)
        python = bindir / "python"
        python.write_text(f"#!/bin/sh\nPYTHONPATH='{lib}' exec '{sys.executable}' \"$@\"\n")
        python.chmod(0o755)
        (root / "sdk" / version / "context.md").write_text(f"# passbolt SDK ({version})\nClient(server_url, user_id).answer()\n")
    (root / "tasks").mkdir()
    (root / "tasks" / "tasks.yaml").write_text(
        "tasks:\n"
        "  - id: answer\n    prompt: Print the answer.\n    categories: [read]\n"
        "  - id: other\n    prompt: Exit cleanly.\n    user: betty\n    categories: [misc]\n")
    (root / "tasks" / "check.py").write_text(CHECK)
    return root


class FakeLLM:
    """Scripted OpenAI-compatible server. replies: list of assistant contents, consumed in order."""

    def __init__(self, replies):
        self.replies = list(replies)
        self.requests = []
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                fake.requests.append((self.path, body))
                content = fake.replies.pop(0)
                if self.path.endswith("/api/chat"):
                    data = {"message": {"role": "assistant", "content": content}, "done": True,
                            "done_reason": "stop", "prompt_eval_count": 500, "eval_count": 50}
                else:
                    data = {"choices": [{"index": 0, "finish_reason": "stop",
                                         "message": {"role": "assistant", "content": content}}],
                            "usage": {"prompt_tokens": 500, "completion_tokens": 50, "cost": 0.001,
                                      "completion_tokens_details": {"reasoning_tokens": 20}}}
                payload = json.dumps(data).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}/v1"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()


@pytest.fixture
def fake_llm():
    """Factory for scripted fake LLM servers."""
    servers = []

    def make(replies):
        server = FakeLLM(replies)
        servers.append(server)
        return server

    yield make
    for server in servers:
        server.close()
