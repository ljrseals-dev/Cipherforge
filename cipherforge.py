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
    """oxe's JSON API: POST /search {"query", "numResults", "contents"}.

    (GET /search?q=... returns an HTML page for browsers, not JSON.)
    oxe reports backend failures as `_error` fields instead of empty results;
    after the air-gap, an expired cache entry makes oxe try its web backend,
    which fails. We surface that as an error rather than "no results".
    """

    def __init__(self, base: str, limit: int = 5):
        self.base, self.limit = base.rstrip("/"), limit

    def search(self, query: str) -> list[dict]:
        res = http_json(
            f"{self.base}/search",
            {"query": query, "numResults": self.limit, "contents": {"text": True}},
        )
        if res.get("_error"):
            raise RuntimeError(
                f"oxe backend error ({res.get('_error_kind')}): cache miss/expired "
                "and no web backend reachable"
            )
        return list(res.get("results", []))[: self.limit]


class GuardRagSdk:
    """guard-rag Python SDK: retrieval only (no LLM call, no network).

    build_rag_chain(file_paths, ollama_host=..., storage_dir=...) indexes
    documents (cached by content hash); we then call the chain's retriever
    directly so retrieval never invokes an LLM. Embeddings: set
    GUARDRAG_EMBEDDING_PROVIDER=ollama (nomic-embed-text) so nothing is
    downloaded at runtime; the default FastEmbed model downloads on first use.
    """

    def __init__(self, paths: list[str], ollama_host: str, model: str,
                 storage_dir: str, k: int = 4):
        import os

        assert_loopback(ollama_host)
        os.environ.setdefault("GUARDRAG_EMBEDDING_PROVIDER", "ollama")
        os.environ.setdefault("HF_HUB_OFFLINE", "1")
        from guardrag.rag.core import build_rag_chain  # lazy: heavy import

        _, self.chain = build_rag_chain(
            paths, model=model, ollama_host=ollama_host, storage_dir=storage_dir
        )
        self.k = k

    def query(self, question: str) -> list[str]:
        docs = self.chain.retriever.invoke(question)
        return [d.page_content for d in docs[: self.k]]


class OllamaLLM:
    def __init__(self, base: str, model: str):
        self.base, self.model = base.rstrip("/"), model

    def generate(self, prompt: str) -> str:
        res = http_json(
            f"{self.base}/api/generate",
            {"model": self.model, "prompt": prompt, "stream": False},
        )
        return res.get("response", "")


class ExecSandboxApi:
    """exec-sandbox Python API with allow_network=False passed explicitly.

    Preferred over the CLI: network-off is stated in code, not left to a
    default. UNTESTED here (needs QEMU/KVM); verify result attribute names
    against your installed exec-sandbox version.
    """

    def __init__(self, timeout: int = 60):
        self.timeout = timeout

    def run(self, language: str, code: str) -> SandboxResult:
        import asyncio

        from exec_sandbox import Scheduler  # lazy import

        async def go():
            async with Scheduler() as sch:
                return await sch.run(code=code, language=language, allow_network=False)

        r = asyncio.run(asyncio.wait_for(go(), self.timeout))
        return SandboxResult(
            getattr(r, "exit_code", 0), getattr(r, "stdout", ""), getattr(r, "stderr", "")
        )


class CmdSandbox:
    """exec-sandbox CLI (`sbx run <file>`) via command template.

    Placeholder: {file}. exec-sandbox disables networking by default and
    enables it only with `--network`, so we refuse any template containing
    the forbidden flag.
    """

    def __init__(self, template: str, forbidden_flag: str = "--network",
                 timeout: int = 60):
        if forbidden_flag in shlex.split(template):
            raise PolicyViolation(
                f"sandbox command template enables networking ({forbidden_flag!r}); "
                "refusing to construct"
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
    sb = cfg["sandbox"]
    sandbox = (
        ExecSandboxApi(sb.get("timeout", 60))
        if sb.get("kind", "cli") == "api"
        else CmdSandbox(sb["command"], sb.get("forbidden_flag", "--network"),
                        sb.get("timeout", 60))
    )
    return Orchestrator(
        search=OxeSearch(cfg["search"]["base_url"], cfg["search"].get("limit", 5)),
        rag=GuardRagSdk(cfg["rag"]["paths"], cfg["llm"]["base_url"],
                        cfg["llm"]["model"], cfg["rag"]["storage_dir"]),
        llm=OllamaLLM(cfg["llm"]["base_url"], cfg["llm"]["model"]),
        sandbox=sandbox,
        audit=Audit(Path(cfg["audit"]["path"])),
        canaries=cfg.get("canaries", {}).get("strings", []),
    )


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit("usage: cipherforge.py 'research question'")
    print(build().answer(" ".join(sys.argv[1:])))
