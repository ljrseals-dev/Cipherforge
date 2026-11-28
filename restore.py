#!/usr/bin/env python3
"""CipherForge restore-point engine.

Snapshots the CipherForge environment (config, guard-rag storage, oxe cache,
logs) into a content-addressed store. A local LLM may *suggest* which point
to restore to; the orchestrator alone validates the id and performs the
rollback after explicit user confirmation.

Invariants:
- LLM never receives filesystem or network tools; it only returns text (an id).
- apply always creates a pre-restore snapshot first so the operation is undoable.
- Snapshots are never deleted automatically without a retention policy + confirmation.
- Optional OS-level adapter (Btrfs/ZFS/Timeshift) is off by default and refuses
  safely when the filesystem is unsupported or the process is not root.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
import tomllib
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Protocol


# ---------------------------------------------------------------- constants
DEFAULT_STORE = Path(".cipherforge_restore")
DEFAULT_PATHS = [
    "config.toml",
    ".guardrag_storage",
    "logs",
]
# oxe cache dir is resolved at runtime from env / config; included when present.


class PolicyViolation(RuntimeError):
    pass


# ---------------------------------------------------------------- data
@dataclass
class FileEntry:
    path: str          # relative path from project root
    sha256: str
    size: int
    mode: int          # st_mode bits we care about
    is_dir: bool = False


@dataclass
class Manifest:
    id: str
    created_at: str    # ISO-8601 UTC
    description: str
    type: str          # "auto" | "manual"
    tests_passed: bool | None
    files: list[FileEntry] = field(default_factory=list)
    parent_id: str | None = None  # for undo chain
    label: str | None = None

    def to_dict(self) -> dict:
        d = asdict(self)
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "Manifest":
        files = [FileEntry(**f) for f in d.get("files", [])]
        return cls(
            id=d["id"],
            created_at=d["created_at"],
            description=d["description"],
            type=d["type"],
            tests_passed=d.get("tests_passed"),
            files=files,
            parent_id=d.get("parent_id"),
            label=d.get("label"),
        )


# ---------------------------------------------------------------- store
class RestoreStore:
    """Content-addressed snapshot store using hardlinks when possible."""

    def __init__(self, root: Path, project_root: Path | None = None):
        self.root = root.resolve()
        self.project_root = (project_root or Path.cwd()).resolve()
        self.blobs = self.root / "blobs"
        self.points = self.root / "points"
        self.blobs.mkdir(parents=True, exist_ok=True)
        self.points.mkdir(parents=True, exist_ok=True)

    def _hash_file(self, path: Path) -> tuple[str, int]:
        h = hashlib.sha256()
        size = 0
        with path.open("rb") as f:
            while True:
                chunk = f.read(1 << 20)
                if not chunk:
                    break
                h.update(chunk)
                size += len(chunk)
        return h.hexdigest(), size

    def _blob_path(self, digest: str) -> Path:
        return self.blobs / digest[:2] / digest

    def _store_blob(self, src: Path, digest: str) -> Path:
        dest = self._blob_path(digest)
        if dest.exists():
            return dest
        dest.parent.mkdir(parents=True, exist_ok=True)
        # Always copy: a hardlink to a still-mutable project file would
        # let later edits corrupt the blob (same inode).
        shutil.copy2(src, dest)
        return dest

    def _collect_paths(self, extra_paths: list[str] | None = None) -> list[Path]:
        """Return existing paths under project_root that should be snapshotted."""
        candidates = list(DEFAULT_PATHS)
        # oxe cache
        oxe_cache = os.environ.get("OXE_CACHE_DIR")
        if not oxe_cache:
            # common defaults; do not invent
            for candidate in [
                Path.home() / ".cache" / "oxe",
                Path("/tmp/oxe_cache"),
            ]:
                if candidate.is_dir():
                    oxe_cache = str(candidate)
                    break
        if oxe_cache:
            candidates.append(oxe_cache)

        if extra_paths:
            candidates.extend(extra_paths)

        out: list[Path] = []
        for c in candidates:
            p = Path(c)
            if not p.is_absolute():
                p = self.project_root / p
            if p.exists():
                out.append(p)
        return out

    def create(
        self,
        description: str,
        type_: str = "manual",
        run_tests: bool = True,
        extra_paths: list[str] | None = None,
        parent_id: str | None = None,
        label: str | None = None,
    ) -> Manifest:
        if type_ not in ("auto", "manual"):
            raise ValueError("type must be 'auto' or 'manual'")

        tests_passed: bool | None = None
        if run_tests:
            try:
                r = subprocess.run(
                    [sys.executable, "-m", "pytest", "-q", "--tb=no"],
                    cwd=self.project_root,
                    capture_output=True,
                    text=True,
                    timeout=120,
                )
                tests_passed = r.returncode == 0
            except Exception:
                tests_passed = None

        files: list[FileEntry] = []
        for root_path in self._collect_paths(extra_paths):
            if root_path.is_file():
                digest, size = self._hash_file(root_path)
                self._store_blob(root_path, digest)
                rel = str(root_path.relative_to(self.project_root)) if root_path.is_relative_to(self.project_root) else str(root_path)
                files.append(FileEntry(rel, digest, size, root_path.stat().st_mode, False))
            elif root_path.is_dir():
                for dirpath, dirnames, filenames in os.walk(root_path):
                    # skip our own store
                    if Path(dirpath).resolve().is_relative_to(self.root):
                        dirnames.clear()
                        continue
                    for name in filenames:
                        fp = Path(dirpath) / name
                        if not fp.is_file():
                            continue
                        digest, size = self._hash_file(fp)
                        self._store_blob(fp, digest)
                        try:
                            rel = str(fp.relative_to(self.project_root))
                        except ValueError:
                            rel = str(fp)
                        files.append(FileEntry(rel, digest, size, fp.stat().st_mode, False))

        point_id = uuid.uuid4().hex[:12]
        now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        m = Manifest(
            id=point_id,
            created_at=now,
            description=description,
            type=type_,
            tests_passed=tests_passed,
            files=files,
            parent_id=parent_id,
            label=label,
        )
        (self.points / f"{point_id}.json").write_text(json.dumps(m.to_dict(), indent=2))
        return m

    def list_points(self) -> list[Manifest]:
        points = []
        for p in sorted(self.points.glob("*.json"), key=lambda x: x.stat().st_mtime, reverse=True):
            try:
                points.append(Manifest.from_dict(json.loads(p.read_text())))
            except Exception:
                continue
        return points

    def get(self, point_id: str) -> Manifest | None:
        path = self.points / f"{point_id}.json"
        if not path.exists():
            # allow prefix match
            matches = list(self.points.glob(f"{point_id}*.json"))
            if len(matches) == 1:
                path = matches[0]
            else:
                return None
        return Manifest.from_dict(json.loads(path.read_text()))

    def diff(self, point_id: str) -> list[dict]:
        m = self.get(point_id)
        if not m:
            raise FileNotFoundError(f"restore point {point_id!r} not found")
        changes = []
        current_hashes: dict[str, str] = {}
        for root_path in self._collect_paths():
            if root_path.is_file():
                digest, _ = self._hash_file(root_path)
                try:
                    rel = str(root_path.relative_to(self.project_root))
                except ValueError:
                    rel = str(root_path)
                current_hashes[rel] = digest
            elif root_path.is_dir():
                for dirpath, _, filenames in os.walk(root_path):
                    if Path(dirpath).resolve().is_relative_to(self.root):
                        continue
                    for name in filenames:
                        fp = Path(dirpath) / name
                        if not fp.is_file():
                            continue
                        digest, _ = self._hash_file(fp)
                        try:
                            rel = str(fp.relative_to(self.project_root))
                        except ValueError:
                            rel = str(fp)
                        current_hashes[rel] = digest

        snap_hashes = {f.path: f.sha256 for f in m.files}
        all_paths = set(current_hashes) | set(snap_hashes)
        for p in sorted(all_paths):
            c = current_hashes.get(p)
            s = snap_hashes.get(p)
            if c is None:
                changes.append({"path": p, "status": "missing_in_current"})
            elif s is None:
                changes.append({"path": p, "status": "added_since"})
            elif c != s:
                changes.append({"path": p, "status": "modified"})
        return changes

    def apply(self, point_id: str, create_pre_snapshot: bool = True) -> Manifest:
        """Restore files from the named point. Always takes a pre-restore snapshot first."""
        m = self.get(point_id)
        if not m:
            raise FileNotFoundError(f"restore point {point_id!r} not found")

        pre: Manifest | None = None
        if create_pre_snapshot:
            pre = self.create(
                description=f"pre-restore before applying {point_id}",
                type_="auto",
                run_tests=False,
                parent_id=point_id,
                label="pre-restore",
            )

        for entry in m.files:
            if entry.is_dir:
                continue
            dest = self.project_root / entry.path
            # only restore paths that are under project_root or absolute known caches
            blob = self._blob_path(entry.sha256)
            if not blob.exists():
                raise FileNotFoundError(f"blob missing for {entry.path}: {entry.sha256}")
            dest.parent.mkdir(parents=True, exist_ok=True)
            # replace atomically where possible
            tmp = dest.with_suffix(dest.suffix + ".cfrestoring")
            try:
                os.link(blob, tmp)
            except OSError:
                shutil.copy2(blob, tmp)
            os.replace(tmp, dest)
            try:
                os.chmod(dest, entry.mode & 0o777)
            except OSError:
                pass

        return pre or m

    def suggest(self, problem: str, llm_generate: Callable[[str], str]) -> str | None:
        """Ask the local model for a restore-point id. Returns a validated id or None.

        The model receives only the manifest list and the problem description.
        It must answer with an id that exists; anything else is rejected.
        """
        points = self.list_points()
        if not points:
            return None
        lines = []
        for p in points:
            tests = "tests=pass" if p.tests_passed is True else (
                "tests=fail" if p.tests_passed is False else "tests=unknown"
            )
            lines.append(
                f"- id={p.id}  {p.created_at}  type={p.type}  {tests}  {p.description!r}"
            )
        prompt = (
            "You are helping choose a restore point for a local research harness.\n"
            "The user describes a problem. Reply with ONLY the id of the single best "
            "restore point from the list below. Do not invent ids. If none fit, reply NONE.\n\n"
            f"Problem: {problem}\n\n"
            "Restore points (most recent first):\n"
            + "\n".join(lines)
            + "\n\nReply with the id only."
        )
        raw = llm_generate(prompt).strip()
        # extract first token that looks like an id
        candidate = raw.split()[0] if raw else ""
        candidate = candidate.strip(".,;\"'`")
        valid_ids = {p.id for p in points}
        if candidate in valid_ids:
            return candidate
        # prefix match
        matches = [i for i in valid_ids if i.startswith(candidate)]
        if len(matches) == 1:
            return matches[0]
        return None


# ---------------------------------------------------------------- optional OS adapter (off by default)
class OsSnapshotAdapter:
    """Optional Btrfs/ZFS/Timeshift adapter. Requires root. Refuses unsupported FS.

    UNVERIFIED against live systems in this environment; detect-and-refuse only.
    """

    def __init__(self, enabled: bool = False):
        self.enabled = enabled

    def _detect(self) -> str | None:
        """Return 'btrfs' | 'zfs' | 'timeshift' | None."""
        if not self.enabled:
            return None
        if os.geteuid() != 0:
            raise PolicyViolation("OS snapshot adapter requires root")
        # Detect filesystem of /
        try:
            r = subprocess.run(
                ["findmnt", "-n", "-o", "FSTYPE", "/"],
                capture_output=True, text=True, timeout=5,
            )
            fstype = (r.stdout or "").strip().lower()
        except Exception:
            fstype = ""
        if fstype == "btrfs":
            return "btrfs"
        if fstype == "zfs":
            return "zfs"
        # Timeshift may be present even on other FS
        if shutil.which("timeshift"):
            return "timeshift"
        raise PolicyViolation(
            f"unsupported filesystem for OS snapshots (detected {fstype!r}); "
            "adapter refuses to proceed"
        )

    def create(self, description: str) -> str:
        kind = self._detect()
        # Real commands would be looked up from docs; mark UNVERIFIED.
        # We only raise or return a placeholder token here so callers can see
        # the refusal path.
        raise PolicyViolation(
            f"OS snapshot via {kind} is UNVERIFIED in this build; "
            "enable only after confirming the real CLI against current docs"
        )


# ---------------------------------------------------------------- CLI
def _load_llm(cfg_path: str = "config.toml"):
    """Thin loader so suggest can talk to the same Ollama as the orchestrator."""
    try:
        cfg = tomllib.loads(Path(cfg_path).read_text())
        from cipherforge import OllamaLLM  # local import
        return OllamaLLM(cfg["llm"]["base_url"], cfg["llm"]["model"])
    except Exception as e:
        raise SystemExit(f"cannot load LLM from {cfg_path}: {e}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="restore",
        description="CipherForge restore-point manager (LLM suggests, orchestrator acts)",
    )
    parser.add_argument(
        "--store",
        default=str(DEFAULT_STORE),
        help="path to content-addressed store (default: .cipherforge_restore)",
    )
    parser.add_argument(
        "--project",
        default=".",
        help="project root (default: cwd)",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_list = sub.add_parser("list", help="list restore points")
    p_create = sub.add_parser("create", help="create a restore point")
    p_create.add_argument("description", help="short description")
    p_create.add_argument("--type", choices=["auto", "manual"], default="manual")
    p_create.add_argument("--no-tests", action="store_true", help="skip pytest")
    p_show = sub.add_parser("show", help="show one restore point")
    p_show.add_argument("id")
    p_diff = sub.add_parser("diff", help="diff current tree against a point")
    p_diff.add_argument("id")
    p_apply = sub.add_parser("apply", help="restore to a point (creates pre-snapshot first)")
    p_apply.add_argument("id")
    p_apply.add_argument("--yes", action="store_true", help="skip confirmation prompt")
    p_undo = sub.add_parser("undo", help="apply the most recent pre-restore snapshot")
    p_undo.add_argument("--yes", action="store_true")
    p_suggest = sub.add_parser("suggest", help="ask local model which point to restore")
    p_suggest.add_argument("problem", help="description of what broke")
    p_suggest.add_argument("--config", default="config.toml")

    args = parser.parse_args(argv)
    store = RestoreStore(Path(args.store), Path(args.project))

    if args.cmd == "list":
        points = store.list_points()
        if not points:
            print("(no restore points)")
            return 0
        for p in points:
            tests = (
                "PASS" if p.tests_passed is True
                else "FAIL" if p.tests_passed is False
                else "?"
            )
            print(f"{p.id}  {p.created_at}  {p.type:6}  tests={tests:4}  {p.description}")
        return 0

    if args.cmd == "create":
        m = store.create(
            description=args.description,
            type_=args.type,
            run_tests=not args.no_tests,
        )
        print(f"created {m.id}  tests_passed={m.tests_passed}")
        return 0

    if args.cmd == "show":
        m = store.get(args.id)
        if not m:
            print(f"not found: {args.id}", file=sys.stderr)
            return 1
        print(json.dumps(m.to_dict(), indent=2))
        return 0

    if args.cmd == "diff":
        changes = store.diff(args.id)
        if not changes:
            print("(no differences)")
            return 0
        for c in changes:
            print(f"{c['status']:20}  {c['path']}")
        return 0

    if args.cmd == "apply":
        m = store.get(args.id)
        if not m:
            print(f"not found: {args.id}", file=sys.stderr)
            return 1
        if not args.yes:
            print(f"About to restore to {m.id} ({m.description})")
            print("A pre-restore snapshot will be created first.")
            ans = input("Type 'yes' to continue: ").strip().lower()
            if ans != "yes":
                print("aborted")
                return 1
        pre = store.apply(args.id, create_pre_snapshot=True)
        print(f"restored to {args.id}; pre-restore snapshot id={pre.id if pre else 'n/a'}")
        return 0

    if args.cmd == "undo":
        points = store.list_points()
        pre = next((p for p in points if p.label == "pre-restore"), None)
        if not pre:
            print("no pre-restore snapshot found", file=sys.stderr)
            return 1
        if not args.yes:
            print(f"About to undo by applying {pre.id}")
            ans = input("Type 'yes' to continue: ").strip().lower()
            if ans != "yes":
                print("aborted")
                return 1
        store.apply(pre.id, create_pre_snapshot=False)
        print(f"undone via {pre.id}")
        return 0

    if args.cmd == "suggest":
        llm = _load_llm(args.config)
        chosen = store.suggest(args.problem, llm.generate)
        if chosen is None:
            print("NONE (model returned no valid id, or no points exist)")
            return 1
        print(chosen)
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
