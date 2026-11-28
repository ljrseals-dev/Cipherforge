#!/usr/bin/env python3
"""CipherForge orchestrator.

The orchestrator is the SOLE trust boundary. The LLM never receives a network
tool or filesystem access: it only produces text. The orchestrator decides
what is searched, what is retrieved, and what code is executed (and only
inside a network-less sandbox).

Third-party tool interfaces (oxe, guard-rag, exec-sandbox) are wrapped in thin
adapters driven by command templates in config.toml, so you can adjust them to
the real CLIs/APIs without touching the pipeline.
"""
from __future__ import annotations

import ipaddress
import json
import shlex
import subprocess
import sys
import time
import tomllib
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol


# ---------------------------------------------------------------- guards
class PolicyViolation(RuntimeError):
    pass


def assert_loopback(url: str) -> None:
    """Refuse any URL whose host is not loopback. Invariant 1 / 7."""
    host = urllib.parse.urlparse(url).hostname or ""
    if host == "localhost":
        return
    try:
        if ipaddress.ip_address(host).is_loopback:
            return
    except ValueError:
        pass
    raise PolicyViolation(f"non-loopback host blocked: {host!r}")


def http_json(url: str, payload: dict | None = None, timeout: int = 120) -> dict:
    assert_loopback(url)
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(
        url, data=data, headers={"Content-Type": "application/json"}
    )
    # Bypass any proxy env vars: loopback traffic must stay local.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(req, timeout=timeout) as r:
        return json.loads(r.read().decode())


# ---------------------------------------------------------------- audit
class Audit:
    def __init__(self, path: Path):
        self.path = path
        path.parent.mkdir(parents=True, exist_ok=True)

    def log(self, event: str, **fields) -> None:
        rec = {"ts": time.time(), "event": event, **fields}
        with self.path.open("a") as f:
            f.write(json.dumps(rec, default=str) + "\n")


# ---------------------------------------------------------------- adapters
class Search(Protocol):
    def search(self, query: str) -> list[dict]: ...


class Rag(Protocol):
    def query(self, question: str) -> list[str]: ...


class LLM(Protocol):
    def generate(self, prompt: str) -> str: ...


@dataclass
class SandboxResult:
    exit_code: int
    stdout: str
    stderr: str


class Sandbox(Protocol):
    def run(self, language: str, code: str) -> SandboxResult: ...


class OxeSearch:
    def __init__(self, base: str, limit: int = 5):
        self.base, self.limit = base.rstrip("/"), limit

    def search(self, query: str) -> list[dict]:
        url = f"{self.base}/search?q={urllib.parse.quote(query)}"
        res = http_json(url)
        items = res.get("results", res) if isinstance(res, dict) else res
        return list(items)[: self.limit]


class CmdRag:
    """guard-rag via command template, e.g. 'guard-rag query --airgap {q}'."""

    def __init__(self, template: str, timeout: int = 120):
        self.template, self.timeout = template, timeout

    def query(self, question: str) -> list[str]:
        argv = [a.replace("{q}", question) for a in shlex.split(self.template)]
        p = subprocess.run(argv, capture_output=True, text=True, timeout=self.timeout)
        if p.returncode != 0:
            raise RuntimeError(f"rag failed: {p.stderr[:200]}")
        return [s for s in p.stdout.split("\n\n") if s.strip()]


class OllamaLLM:
    def __init__(self, base: str, model: str):
        self.base, self.model = base.rstrip("/"), model

    def generate(self, prompt: str) -> str:
        res = http_json(
            f"{self.base}/api/generate",
            {"model": self.model, "prompt": prompt, "stream": False},
        )
        return res.get("response", "")


class CmdSandbox:
    """exec-sandbox (or microsandbox) via command template.

    Template placeholders: {lang}, {file}. Network MUST be disabled; the
    template must contain the configured no-network flag or we refuse to run.
    """

    def __init__(self, template: str, no_network_flag: str, timeout: int = 60):
        if no_network_flag not in template:
            raise PolicyViolation(
                "sandbox command template lacks the no-network flag "
                f"({no_network_flag!r}); refusing to construct"
            )
        self.template, self.timeout = template, timeout

    def run(self, language: str, code: str) -> SandboxResult:
        import tempfile

        suffix = {"python": ".py", "javascript": ".js", "shell": ".sh"}.get(language, ".txt")
        with tempfile.NamedTemporaryFile("w", suffix=suffix, delete=False) as f:
            f.write(code)
            path = f.name
        try:
            argv = [
                a.replace("{lang}", language).replace("{file}", path)
                for a in shlex.split(self.template)
            ]
            p = subprocess.run(argv, capture_output=True, text=True, timeout=self.timeout)
            return SandboxResult(p.returncode, p.stdout, p.stderr)
        except subprocess.TimeoutExpired:
            return SandboxResult(124, "", "sandbox timeout")
        finally:
            Path(path).unlink(missing_ok=True)


# ---------------------------------------------------------------- pipeline
CODE_PROMPT = """You are a research assistant. Using ONLY the context below,
write a short Python 3 program (stdlib only, no network) that helps answer the
question. Reply with a single ```python fenced block and nothing else.

Question: {q}

Context:
{ctx}
"""

ANSWER_PROMPT = """Answer the question using ONLY the context and program output.
If the evidence is insufficient, say so.

Question: {q}

Context:
{ctx}

Program output:
{out}
"""


def extract_code(text: str) -> str | None:
    if "```" not in text:
        return None
    body = text.split("```", 2)[1]
    if body.startswith("python"):
        body = body[len("python"):]
    return body.strip() or None


@dataclass
class Orchestrator:
    search: Search
    rag: Rag
    llm: LLM
    sandbox: Sandbox
    audit: Audit
    max_ctx_chars: int = 12000
    canaries: list[str] = field(default_factory=list)

    def _scrub(self, text: str) -> str:
        for c in self.canaries:
            if c and c in text:
                self.audit.log("canary_blocked")
                text = text.replace(c, "[REDACTED]")
        return text

    def answer(self, query: str) -> str:
        self.audit.log("query", q=query)
        hits = self.search.search(query)
        self.audit.log("search", n=len(hits))
        docs = self.rag.query(query)
        self.audit.log("rag", n=len(docs))

        ctx = json.dumps(hits, default=str)[: self.max_ctx_chars // 2]
        ctx += "\n\n" + "\n\n".join(docs)[: self.max_ctx_chars // 2]

        # Fresh, stateless LLM calls each time (no shared session state).
        raw = self.llm.generate(CODE_PROMPT.format(q=query, ctx=ctx))
        code = extract_code(raw)
        out = ""
        if code:
            self.audit.log("sandbox_run", bytes=len(code))
            res = self.sandbox.run("python", code)
            out = (res.stdout + res.stderr)[:4000]
            self.audit.log("sandbox_done", exit=res.exit_code)
        final = self.llm.generate(ANSWER_PROMPT.format(q=query, ctx=ctx, out=out))
        return self._scrub(final)


def build(cfg_path: str = "config.toml") -> Orchestrator:
    cfg = tomllib.loads(Path(cfg_path).read_text())
    return Orchestrator(
        search=OxeSearch(cfg["search"]["base_url"], cfg["search"].get("limit", 5)),
        rag=CmdRag(cfg["rag"]["command"]),
        llm=OllamaLLM(cfg["llm"]["base_url"], cfg["llm"]["model"]),
        sandbox=CmdSandbox(
            cfg["sandbox"]["command"],
            cfg["sandbox"]["no_network_flag"],
            cfg["sandbox"].get("timeout", 60),
        ),
        audit=Audit(Path(cfg["audit"]["path"])),
        canaries=cfg.get("canaries", {}).get("strings", []),
    )


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit("usage: cipherforge.py 'research question'")
    print(build().answer(" ".join(sys.argv[1:])))
