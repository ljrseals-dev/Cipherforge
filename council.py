"""Optional multi-role council on Ollama (plain prompts only).

Roles: planner, coder, reviewer. No external dependencies beyond the
existing OllamaLLM adapter. Every JSON-looking tool-call recovery is
logged to the audit log. Stateless: each role call is a fresh prompt.
"""
from __future__ import annotations

from typing import Callable

from cipherforge import Audit, LLM


PLANNER = """You are the planner. Given the research question and context,
produce a short numbered plan (3-6 steps). Reply with the plan only.
Question: {q}
Context: {ctx}
"""

CODER = """You are the coder. Implement the plan as a short Python 3 program
(stdlib only, no network). Reply with a single ```python fenced block.
Plan:
{plan}
Question: {q}
Context: {ctx}
"""

REVIEWER = """You are the reviewer. Check the program output against the
question. Reply with a concise final answer. If evidence is insufficient, say so.
Question: {q}
Plan: {plan}
Program output: {out}
"""


class Council:
    """Three sequential roles, each a fresh Ollama call."""

    def __init__(self, llm: LLM, audit: Audit | None = None):
        self.llm = llm
        self.audit = audit

    def _log(self, event: str, **kw) -> None:
        if self.audit:
            self.audit.log(event, **kw)

    def run(self, question: str, context: str, sandbox_run: Callable[[str, str], object] | None = None) -> str:
        plan = self.llm.generate(PLANNER.format(q=question, ctx=context[:6000]))
        self._log("council_plan", chars=len(plan))

        code_raw = self.llm.generate(CODER.format(plan=plan, q=question, ctx=context[:4000]))
        self._log("council_code", chars=len(code_raw))

        # Recover fenced code the same way the main orchestrator does
        from cipherforge import extract_code
        code = extract_code(code_raw)
        out = ""
        if code and sandbox_run:
            res = sandbox_run("python", code)
            out = (getattr(res, "stdout", "") + getattr(res, "stderr", ""))[:4000]
            self._log("council_sandbox", exit=getattr(res, "exit_code", -1))

        final = self.llm.generate(REVIEWER.format(q=question, plan=plan, out=out))
        self._log("council_final", chars=len(final))
        return final
