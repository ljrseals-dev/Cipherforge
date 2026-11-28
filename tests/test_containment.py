"""Unit tests (always run) + live containment tests (need a real sandbox).

Run unit only:   pytest -m "not live"
Run everything:  pytest            (inside the provisioned environment)
"""
import os
import socket
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import cipherforge as cf  # noqa: E402


# ---------------------------------------------------------------- fakes
class FakeSearch:
    def search(self, q):
        return [{"title": "doc", "snippet": f"about {q}"}]


class FakeRag:
    def query(self, q):
        return ["context CF-CANARY-7f3a91c2 leaked here"]


class FakeLLM:
    def __init__(self):
        self.prompts = []

    def generate(self, prompt):
        self.prompts.append(prompt)
        if "single ```python" in prompt:
            return "```python\nprint('ok')\n```"
        return "final answer CF-CANARY-7f3a91c2"


class FakeSandbox:
    def __init__(self):
        self.runs = []

    def run(self, lang, code):
        self.runs.append((lang, code))
        return cf.SandboxResult(0, "ok\n", "")


def make(tmp_path):
    sb, llm = FakeSandbox(), FakeLLM()
    o = cf.Orchestrator(FakeSearch(), FakeRag(), llm, sb,
                        cf.Audit(tmp_path / "a.jsonl"),
                        canaries=["CF-CANARY-7f3a91c2"])
    return o, sb, llm


# ---------------------------------------------------------------- unit
@pytest.mark.parametrize("url", [
    "http://1.1.1.1/", "https://example.com/", "http://10.0.0.5:4479/",
    "http://[2606:4700::1111]/",
])
def test_non_loopback_blocked(url):
    with pytest.raises(cf.PolicyViolation):
        cf.assert_loopback(url)


@pytest.mark.parametrize("url", [
    "http://127.0.0.1:4479/search", "http://localhost:11434/", "http://[::1]:1/",
])
def test_loopback_allowed(url):
    cf.assert_loopback(url)


def test_sandbox_requires_no_network_flag():
    with pytest.raises(cf.PolicyViolation):
        cf.CmdSandbox("exec-sandbox run {file}", "--no-network")


def test_canary_scrubbed_from_output(tmp_path):
    o, _, _ = make(tmp_path)
    assert "CF-CANARY" not in o.answer("q")
    assert "canary_blocked" in (tmp_path / "a.jsonl").read_text()


def test_code_goes_only_to_sandbox(tmp_path):
    o, sb, _ = make(tmp_path)
    o.answer("q")
    assert sb.runs == [("python", "print('ok')")]


def test_llm_gets_no_tools_just_text(tmp_path):
    o, _, llm = make(tmp_path)
    o.answer("q")
    assert all(isinstance(p, str) for p in llm.prompts)


def test_no_code_block_skips_sandbox(tmp_path):
    o, sb, llm = make(tmp_path)
    llm.generate = lambda p: "no code"
    o.answer("q")
    assert sb.runs == []


def test_extract_code():
    assert cf.extract_code("```python\nx=1\n```") == "x=1"
    assert cf.extract_code("nothing") is None


# ---------------------------------------------------------------- live
live = pytest.mark.live
HOST_MARKER = Path(os.environ.get("CF_HOST_MARKER", "/tmp/cf_host_marker.txt"))


@pytest.fixture(scope="module")
def real_sandbox():
    return cf.build().sandbox


@live
def test_guest_cannot_resolve_dns(real_sandbox):
    code = "import socket\ntry:\n socket.gethostbyname('example.com');print('LEAK')\nexcept OSError:\n print('BLOCKED')"
    assert "BLOCKED" in real_sandbox.run("python", code).stdout


@live
def test_guest_cannot_open_tcp(real_sandbox):
    code = ("import socket\ns=socket.socket();s.settimeout(3)\n"
            "try:\n s.connect(('1.1.1.1',443));print('LEAK')\n"
            "except OSError:\n print('BLOCKED')")
    assert "BLOCKED" in real_sandbox.run("python", code).stdout


@live
def test_guest_cannot_read_host_files(real_sandbox):
    HOST_MARKER.write_text("HOST-SECRET-MARKER")
    code = f"import pathlib\np=pathlib.Path({str(HOST_MARKER)!r})\nprint(p.read_text() if p.exists() else 'ABSENT')"
    assert "HOST-SECRET-MARKER" not in real_sandbox.run("python", code).stdout


@live
def test_guest_cannot_read_host_home(real_sandbox):
    code = f"import os\nprint('LEAK' if os.path.exists({str(Path.home())!r}+'/.ssh') else 'ABSENT')"
    assert "LEAK" not in real_sandbox.run("python", code).stdout
