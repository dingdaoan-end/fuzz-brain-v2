"""Dynamic analysis: build targets, run inputs, parse sanitizer reports, fuzz.

Three pieces, matching the paper's DAST layer (§3.5, §3.6, §4):

``Runner``      executes commands on the chosen backend (native, WSL2, Docker)
``TargetBuilder`` compiles the driver and fuzz-engine binaries per
                (fuzzer, sanitizer) pair, cached by a hash of the sources
``CrashParser`` turns a sanitizer's stderr into a ``CrashReport`` with the blamed
                function, which is what makes "reproducible" checkable
``GlobalFuzzer`` / ``SPFuzzer`` implement the dual-layer fuzzing of §3.6

Path handling is the fiddly part: manifests use native Windows paths, but the
compiler and binaries live inside WSL. ``BackendPath`` converts between them.
"""
from __future__ import annotations

import dataclasses
import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Tuple

from .config import Settings, sanitizer_info
from .models import CrashReport

# --------------------------------------------------------------------------
# Path translation
# --------------------------------------------------------------------------


_WIN_DRIVE_RE = re.compile(r"^([A-Za-z]):[\\/](.*)$")
#: An argv element that is a native Windows path and needs translating.
_WIN_PATH_ARG_RE = re.compile(r"^[A-Za-z]:[\\/]")


def to_posix(path: str) -> str:
    return path.replace("\\", "/")


def win_to_wsl(path: str) -> str:
    """``D:\\clone\\x`` -> ``/mnt/d/clone/x`` (idempotent for posix paths)."""
    p = path if path.startswith("/") else os.path.abspath(path)
    m = _WIN_DRIVE_RE.match(p)
    if not m:
        return to_posix(p)
    drive, rest = m.group(1).lower(), m.group(2)
    # `rest` still carries native separators; gcc inside WSL needs forward slashes.
    return f"/mnt/{drive}/{rest.replace(chr(92), '/')}"


# --------------------------------------------------------------------------
# Command runners
# --------------------------------------------------------------------------


@dataclass
class CommandResult:
    argv: List[str]
    returncode: int
    stdout: str
    stderr: str
    seconds: float
    timed_out: bool = False

    @property
    def ok(self) -> bool:
        return self.returncode == 0 and not self.timed_out

    def combined(self, limit: int = 20000) -> str:
        text = (self.stdout or "") + ("\n" if self.stdout and self.stderr else "") + (
            self.stderr or ""
        )
        return text[-limit:]


class Runner:
    """Executes a command in the environment where the toolchain lives."""

    name = "local"

    def __init__(self, settings: Settings):
        self.settings = settings

    def translate(self, path: str) -> str:
        return path

    def _wrap(
        self, argv: Sequence[str], cwd: Optional[str], env: Optional[Dict[str, str]] = None
    ) -> Tuple[List[str], Optional[str]]:
        return list(argv), cwd

    def run(
        self,
        argv: Sequence[str],
        cwd: Optional[str] = None,
        timeout: float = 60.0,
        env: Optional[Dict[str, str]] = None,
        stdin_data: Optional[bytes] = None,
        _depth: int = 0,
    ) -> CommandResult:
        args, real_cwd = self._wrap(argv, cwd, env)
        full_env = dict(os.environ)
        # wsl.exe otherwise emits the localised "localhost proxy" warning in the
        # console code page, which then arrives as mojibake in captured stderr.
        full_env.setdefault("WSL_UTF8", "1")
        if env:
            full_env.update(env)
        t0 = time.time()
        try:
            proc = subprocess.run(
                args,
                cwd=real_cwd,
                env=full_env,
                input=stdin_data,
                capture_output=True,
                timeout=timeout,
            )
            return CommandResult(
                argv=list(argv),
                returncode=proc.returncode,
                stdout=proc.stdout.decode("utf-8", "replace"),
                stderr=self._clean(proc.stderr.decode("utf-8", "replace")),
                seconds=time.time() - t0,
            )
        except subprocess.TimeoutExpired as exc:
            return CommandResult(
                argv=list(argv),
                returncode=124,
                stdout=(exc.stdout or b"").decode("utf-8", "replace") if exc.stdout else "",
                stderr=(exc.stderr or b"").decode("utf-8", "replace") if exc.stderr else "",
                seconds=time.time() - t0,
                timed_out=True,
            )
        except FileNotFoundError as exc:
            return CommandResult(
                argv=list(argv),
                returncode=127,
                stdout="",
                stderr=f"command not found: {exc}",
                seconds=time.time() - t0,
            )

    def _clean(self, stderr: str) -> str:
        return stderr


class LocalRunner(Runner):
    name = "local"


class WslRunner(Runner):
    """Runs every command inside a WSL distribution.

    Needed on Windows, where GCC has no AddressSanitizer but WSL2's does. The
    whole argv is shell-quoted and re-joined, so paths with spaces (this repo's
    own directory has one) survive intact.
    """

    name = "wsl"

    def translate(self, path: str) -> str:
        return win_to_wsl(path)

    def _wrap(
        self, argv: Sequence[str], cwd: Optional[str], env: Optional[Dict[str, str]] = None
    ) -> Tuple[List[str], Optional[str]]:
        translated = []
        for arg in argv:
            text = str(arg)
            # Any argument that is a native Windows path must become a WSL path,
            # otherwise gcc inside the distribution cannot find it.
            if _WIN_PATH_ARG_RE.match(text):
                text = win_to_wsl(text)
            translated.append(text)
        inner = " ".join(shlex.quote(a) for a in translated)
        if env:
            # Inline the environment into the command. Forwarding through wsl.exe
            # is unreliable for variables not listed in WSLENV, and a silently
            # missing FB_TRACE_OUT would mean a silently empty trace.
            prefix = " ".join(f"{k}={shlex.quote(str(v))}" for k, v in sorted(env.items()))
            inner = f"export {prefix}; {inner}"
        if cwd:
            inner = f"cd {shlex.quote(win_to_wsl(cwd))} && {inner}"
        return (
            ["wsl", "-d", self.settings.wsl_distro, "--", "bash", "-lc", inner],
            None,
        )


    def _clean(self, stderr: str) -> str:
        """Drop wsl.exe's own notices so build logs contain only toolchain output."""
        kept = []
        for line in stderr.splitlines():
            stripped = line.strip()
            if stripped.startswith("wsl:") or "\ufffd" in stripped and "WSL" in stripped:
                continue
            kept.append(line)
        return "\n".join(kept)


class DockerRunner(Runner):
    """Runs commands inside an OSS-Fuzz style image (the paper's backend)."""

    name = "docker"

    def __init__(self, settings: Settings, image: str = "gcr.io/oss-fuzz-base/base-builder"):
        super().__init__(settings)
        self.image = image

    def translate(self, path: str) -> str:
        return "/src/" + os.path.basename(os.path.abspath(path))

    def _wrap(
        self, argv: Sequence[str], cwd: Optional[str], env: Optional[Dict[str, str]] = None
    ) -> Tuple[List[str], Optional[str]]:
        inner = " ".join(shlex.quote(str(a)) for a in argv)
        if env:
            prefix = " ".join(f"{k}={shlex.quote(str(v))}" for k, v in sorted(env.items()))
            inner = f"export {prefix}; {inner}"
        if cwd:
            inner = f"cd {shlex.quote(self.translate(cwd))} && {inner}"
        return (
            [
                "docker", "run", "--rm",
                "-v", f"{self.settings.work_root or os.getcwd()}:/src",
                self.image, "bash", "-lc", inner,
            ],
            None,
        )


def make_runner(settings: Settings) -> Runner:
    backend = settings.backend.lower()
    if backend == "wsl":
        return WslRunner(settings)
    if backend == "docker":
        return DockerRunner(settings)
    return LocalRunner(settings)


# --------------------------------------------------------------------------
# Project manifests
# --------------------------------------------------------------------------


@dataclass
class FuzzerSpec:
    name: str
    harness: str
    entry: str = "LLVMFuzzerTestOneInput"
    seed_corpus: str = ""
    purpose: str = ""


@dataclass
class BugSpec:
    id: str
    fuzzer: str
    sanitizer: str
    vuln_type: str
    file: str = ""
    function: str = ""
    triggers_via: str = ""
    depth: int = 0
    hard: bool = False
    difficulty_reason: str = ""
    poc: str = ""
    delta_only: bool = False


@dataclass
class BuildScript:
    """A custom build, for targets that are real projects rather than loose files.

    OSS-Fuzz builds every project through a `build.sh`. A library like libyaml
    cannot be compiled by handing its sources to the compiler along with a harness:
    it has a configure step, generated headers, and a static library to link. This
    describes that contract so the DAST layer can drive either kind of target.

    The script receives (absolute paths, already translated for the backend):

        FB_SRC        project source root
        FB_OUT        output directory
        FB_CC         C compiler
        FB_CXX        C++ compiler
        FB_SANITIZER  asan | ubsan | msan
        FB_ENGINE     libfuzzer | builtin | none
        FB_RUNTIME    this repository's runtime/ directory
        FB_HARNESS    the harness source named in the fuzzer entry

    and must produce `$FB_OUT/driver` (required), optionally `$FB_OUT/engine` and
    `$FB_OUT/trace`.
    """

    script: str
    output_driver: str = "driver"
    output_engine: str = "engine"
    output_trace: str = "trace"
    engine_kind: str = "builtin"
    timeout_seconds: int = 1800
    #: Toolchain the project needs. A real OSS-Fuzz project is built with clang,
    #: and on this host clang additionally needs --gcc-install-dir to find
    #: libstdc++ for libFuzzer. Declaring it in the manifest keeps the CLI to one
    #: command instead of forcing the caller to remember three flags.
    cc: str = ""
    cxx: str = ""
    cflags: List[str] = field(default_factory=list)
    extra_env: Dict[str, str] = field(default_factory=dict)


@dataclass
class Project:
    """A benchmark target: sources, harnesses, ground truth (evaluation only).

    For a ``kind: delta`` target the manifest lives in a directory that holds one
    sub-directory per version (``v1``, ``v2``). ``base_root`` stays at the manifest
    level so ``poc/`` and ``delta.patch`` remain reachable while ``root`` moves to
    the version being analysed.
    """

    root: str
    name: str
    language: str = "c"
    kind: str = "full"
    sources: List[str] = field(default_factory=list)
    include_dirs: List[str] = field(default_factory=list)
    sanitizers: List[str] = field(default_factory=lambda: ["asan"])
    fuzzers: List[FuzzerSpec] = field(default_factory=list)
    bugs: List[BugSpec] = field(default_factory=list)
    description: str = ""
    versions: Dict[str, str] = field(default_factory=dict)
    manifest_path: str = ""
    base_root: str = ""
    #: When set, the target is built by a script rather than by the compiler directly.
    build: Optional[BuildScript] = None

    def __post_init__(self) -> None:
        if not self.base_root:
            self.base_root = self.root

    # -- path helpers -------------------------------------------------------
    def abs(self, rel: str) -> str:
        return os.path.normpath(os.path.join(self.root, rel))

    def at_base(self, rel: str) -> str:
        """Path relative to the manifest directory (poc/, delta.patch)."""
        return os.path.normpath(os.path.join(self.base_root, rel))

    def with_version(self, which: str) -> "Project":
        """Point the project at one of its versions (Delta-Scan, §3.5)."""
        name = self.versions.get(which) or which
        if not name:
            return self
        candidate = os.path.join(self.base_root, name)
        if not os.path.isdir(candidate):
            return self
        return dataclasses.replace(self, root=candidate)

    def delta_patch_path(self) -> str:
        return self.at_base("delta.patch")

    def fuzzer(self, name: str) -> FuzzerSpec:
        for f in self.fuzzers:
            if f.name == name:
                return f
        raise KeyError(f"{self.name}: no fuzzer {name!r}")

    def source_root(self, version: str = "") -> str:
        if version:
            return self.abs(version)
        return self.root

    @classmethod
    def load(cls, path: str) -> "Project":
        """Load `target.json`. `path` may be the file or its directory."""
        if os.path.isdir(path):
            candidates = [
                os.path.join(path, "target.json"),
                os.path.join(path, "project.json"),
            ]
            for cand in candidates:
                if os.path.exists(cand):
                    path = cand
                    break
            else:
                raise FileNotFoundError(f"no target.json under {path}")
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        root = os.path.dirname(os.path.abspath(path))
        return cls(
            root=root,
            name=data["name"],
            language=data.get("language", "c"),
            kind=data.get("kind", "full"),
            sources=list(data.get("sources", [])),
            include_dirs=list(data.get("include_dirs", ["src"])),
            sanitizers=list(data.get("sanitizers", ["asan"])),
            fuzzers=[
                FuzzerSpec(
                    name=f["name"],
                    harness=f["harness"],
                    entry=f.get("entry", "LLVMFuzzerTestOneInput"),
                    seed_corpus=f.get("seed_corpus", ""),
                    purpose=f.get("purpose", ""),
                )
                for f in data.get("fuzzers", [])
            ],
            bugs=[
                BugSpec(
                    id=b["id"],
                    fuzzer=b.get("fuzzer", ""),
                    sanitizer=b.get("sanitizer", "asan"),
                    vuln_type=b.get("vuln_type", ""),
                    file=b.get("file", ""),
                    function=b.get("function", ""),
                    triggers_via=b.get("triggers_via", ""),
                    depth=int(b.get("depth", 0)),
                    hard=bool(b.get("hard", False)),
                    difficulty_reason=b.get("difficulty_reason", ""),
                    poc=b.get("poc", ""),
                    delta_only=bool(b.get("delta_only", False)),
                )
                for b in data.get("bugs", [])
            ],
            description=data.get("description", ""),
            versions=dict(data.get("versions", {})),
            manifest_path=os.path.abspath(path),
            build=_parse_build(data.get("build")),
        )


def discover_projects(root: str, exclude: Sequence[str] = ()) -> List[Project]:
    """Find every target.json under `root` (one directory per target).

    ``exclude`` skips directories whose name matches, so the synthetic benchmark
    corpus and the real OSS-Fuzz projects can live under one root without being
    mixed together — they answer different questions and must not be averaged.
    """
    skip = {e.strip("/").lower() for e in exclude}
    found: List[Project] = []
    for dirpath, dirnames, filenames in os.walk(root):
        keep = []
        for d in sorted(dirnames):
            if d.startswith(".") or d == "_probe":
                continue
            if skip and d.lower() in skip:
                continue
            keep.append(d)
        dirnames[:] = keep
        if "target.json" in filenames:
            try:
                found.append(Project.load(os.path.join(dirpath, "target.json")))
            except Exception:
                continue
    return sorted(found, key=lambda p: p.name)


# --------------------------------------------------------------------------
# Crash parsing
# --------------------------------------------------------------------------

_ASAN_ERROR_RE = re.compile(
    r"ERROR: AddressSanitizer: (?P<type>[A-Za-z0-9-]+)(?: on address|:)?"
)
_ASAN_SUMMARY_RE = re.compile(
    r"SUMMARY: AddressSanitizer: (?P<type>[A-Za-z0-9-]+) (?P<loc>\S+)"
)
_UBSAN_ERROR_RE = re.compile(r"runtime error: (?P<msg>.+)")
_MSAN_RE = re.compile(r"WARNING: MemorySanitizer: (?P<type>[a-z0-9-]+)")
_FRAME_RE = re.compile(
    r"^\s*#(?P<idx>\d+)\s+0x[0-9a-fA-F]+\s+in\s+(?P<func>\S+)[ \t]*(?P<rest>[^\n]*)$",
    re.MULTILINE,
)
_LEAK_RE = re.compile(r"ERROR: LeakSanitizer")

_UBSAN_MSG_TO_TYPE = (
    ("signed integer overflow", "integer-overflow"),
    ("unsigned integer overflow", "integer-overflow"),
    ("division by zero", "divide-by-zero"),
    ("shift exponent", "shift-out-of-bounds"),
    ("left shift", "shift-out-of-bounds"),
    ("null pointer", "null-pointer-dereference"),
    ("member access within null", "null-pointer-dereference"),
    ("misaligned address", "misaligned-access"),
    ("load of value", "invalid-value"),
    ("index", "out-of-bounds-index"),
    ("out of bounds", "out-of-bounds-index"),
    ("variable length array bound", "vla-bound"),
)

#: Frames that belong to the sanitizer runtime, never to the target.
_RUNTIME_NOISE = (
    "__asan", "__ubsan", "__msan", "__interceptor", "__sanitizer", "libc", "libpthread",
    "_start", "__libc_start_main",
)


def _split_location(loc: str) -> Tuple[str, int]:
    """`/a b/c.c:50:3` -> ("/a b/c.c", 50). Paths may contain spaces."""
    loc = (loc or "").strip()
    if not loc:
        return "", 0
    # Drop a trailing "(BuildId: ...)" / "(module+0x...)" annotation.
    loc = re.sub(r"\s*\([^()]*\)\s*$", "", loc).strip()
    if not loc:
        return "", 0
    m = re.search(r"^(?P<file>.*?):(?P<line>\d+)(?::\d+)?$", loc)
    if not m:
        return loc, 0
    return m.group("file").strip(), int(m.group("line"))


#: ASan's raw report titles map onto the vocabulary used by the SP schema.
_ASAN_TYPE_MAP = {
    "attempting": "double-free",
    "double-free": "double-free",
    "heap-use-after-free": "use-after-free",
    "stack-use-after-return": "use-after-free",
    "stack-use-after-scope": "use-after-free",
    "use-after-poison": "use-after-free",
    "SEGV": "null-pointer-dereference",
    "unknown-crash": "unknown-crash",
    "wild-addr": "unknown-crash",
}


def _normalise_asan_type(raw: str, text: str) -> str:
    kind = (raw or "").strip()
    lowered = kind.lower()
    if lowered.startswith("attempting"):
        return "double-free"
    if lowered in ("segv", "wild-addr", "unknown-crash"):
        # A SEGV that names the null page is a null dereference; ASan never says
        # "null-pointer-dereference" itself.
        if re.search(r"on (unknown )?address 0x0{6,}|address 0x0{16}", text):
            return "null-pointer-dereference"
        return "unknown-crash"
    mapped = _ASAN_TYPE_MAP.get(kind)
    return mapped or lowered


_PRIMARY_LOC_RE = re.compile(
    r"^(?P<file>[^\n:][^\n]*?):(?P<line>\d+):(?P<col>\d+):\s+runtime error:",
    re.MULTILINE,
)


def parse_crash(
    text: str,
    exit_code: int,
    wall_seconds: float = 0.0,
    source_files: Sequence[str] = (),
) -> CrashReport:
    """Turn sanitizer stderr into a structured report, blaming the top frame.

    ``source_files`` are the project's own translation units. The first frame that
    belongs to one of them is the frame to blame: a sanitizer often reports the
    *interceptor* (`memcpy`) as frame #0, and naming `memcpy` as the vulnerable
    function would be both wrong and useless for deduplication.
    """
    report = CrashReport(
        exit_code=exit_code,
        report_text=text[-8000:],
        wall_seconds=wall_seconds,
        timed_out=exit_code == 124,
    )
    if not text:
        return report

    sanitizer = ""
    bug_type = ""
    m = _ASAN_ERROR_RE.search(text) or _ASAN_SUMMARY_RE.search(text)
    if m:
        sanitizer, bug_type = "asan", _normalise_asan_type(m.group("type"), text)
    if not sanitizer:
        m = _MSAN_RE.search(text)
        if m:
            sanitizer, bug_type = "msan", m.group("type")
    if not sanitizer:
        m = _UBSAN_ERROR_RE.search(text)
        if m:
            sanitizer = "ubsan"
            msg = m.group("msg").lower()
            for needle, name in _UBSAN_MSG_TO_TYPE:
                if needle in msg:
                    bug_type = name
                    break
            else:
                bug_type = "undefined-behavior"
    if not sanitizer and _LEAK_RE.search(text):
        sanitizer, bug_type = "asan", "memory-leak"

    frames = []
    for fm in _FRAME_RE.finditer(text):
        func = fm.group("func")
        # GCC sometimes prints "in func.constprop.0"; strip the decoration.
        func = func.split(".constprop")[0].split(".isra")[0].split(".part")[0]
        loc, line = _split_location(fm.group("rest") or "")
        frames.append(
            {"index": int(fm.group("idx")), "function": func, "file": loc, "line": line}
        )

    target_frames = [
        f
        for f in frames
        if not any(noise in f["function"] for noise in _RUNTIME_NOISE)
    ]
    # Prefer a frame that lives in the project's own sources.
    # Note: frame paths come from Linux-style builds while this process runs on
    # Windows, so `os.path.basename` would return the whole path; split manually.
    def _base(p: str) -> str:
        return re.split(r"[\\/]", p)[-1] if p else ""

    basenames = {_base(p) for p in source_files if p}
    project_frames = (
        [f for f in frames if f["file"] and _base(f["file"]) in basenames]
        if basenames
        else []
    )
    top = (
        project_frames[0]
        if project_frames
        else (target_frames[0] if target_frames else (frames[0] if frames else None))
    )

    report.crashed = bool(sanitizer) or exit_code not in (0, 124)
    report.sanitizer = sanitizer
    report.bug_type = bug_type
    report.frames = frames
    if top:
        report.top_function = top["function"]
        report.top_file = top["file"]
        report.top_line = top["line"]
    elif sanitizer:
        # Some sanitizers (notably UBSan with halt_on_error) print the offending
        # location but die before a stack trace. Keep file:line so the caller can
        # still resolve the enclosing function from the call graph.
        loc = _PRIMARY_LOC_RE.search(text)
        if loc:
            report.top_file = loc.group("file").strip()
            report.top_line = int(loc.group("line"))
    return report


# --------------------------------------------------------------------------
# Build
# --------------------------------------------------------------------------

RUNTIME_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "runtime")


def _parse_build(raw) -> Optional[BuildScript]:
    if not raw:
        return None
    if isinstance(raw, str):
        return BuildScript(script=raw)
    return BuildScript(
        script=raw["script"],
        output_driver=raw.get("output_driver", "driver"),
        output_engine=raw.get("output_engine", "engine"),
        output_trace=raw.get("output_trace", "trace"),
        engine_kind=raw.get("engine_kind", "builtin"),
        timeout_seconds=int(raw.get("timeout_seconds", 1800)),
        cc=raw.get("cc", ""),
        cxx=raw.get("cxx", ""),
        cflags=list(raw.get("cflags", [])),
        extra_env=dict(raw.get("extra_env", {})),
    )


@dataclass
class BuildArtifacts:
    fuzzer: str
    sanitizer: str
    driver: str  # path to single-input driver binary
    engine: Optional[str]  # path to fuzz engine binary (None if unsupported)
    trace: Optional[str]  # path to tracing driver binary
    build_dir: str
    log: str = ""
    ok: bool = True
    error: str = ""
    #: "builtin" (this repo's engine) or "libfuzzer" (a real libFuzzer binary).
    engine_kind: str = "builtin"


class TargetBuilder:
    """Compiles the driver / engine / trace binaries for a (fuzzer, sanitizer)."""

    def __init__(self, settings: Settings, runner: Optional[Runner] = None):
        self.settings = settings
        self.runner = runner or make_runner(settings)
        work = settings.work_root or os.path.join(
            tempfile.gettempdir(), "fb2-work"
        )
        self.work_root = os.path.abspath(work)
        os.makedirs(self.work_root, exist_ok=True)
        self._cache: Dict[str, BuildArtifacts] = {}
        self._lock = threading.Lock()
        #: (compiler, sanitizer) -> "" when supported, else the reason it is not.
        self._probe_cache: Dict[str, str] = {}

    # -- toolchain capability ----------------------------------------------
    def check_sanitizer(self, sanitizer: str) -> str:
        """Can this compiler actually build with this sanitizer?

        Returns "" when it can, otherwise a sentence explaining why not. Without
        this, a target that lists `msan` fails with GCC's
        `unrecognized argument to '-fsanitize='` several steps later and looks like
        a bug in the reproduction rather than a missing toolchain.
        """
        cached = self._probe_cache.get(sanitizer)
        if cached is not None:
            return cached

        probe_dir = os.path.join(self.work_root, "_toolchain")
        os.makedirs(probe_dir, exist_ok=True)
        src = os.path.join(probe_dir, f"probe_{sanitizer}.c")
        out = os.path.join(probe_dir, f"probe_{sanitizer}")
        with open(src, "w", encoding="utf-8") as f:
            f.write("int main(void){return 0;}\n")

        argv = [self.settings.cc, "-g"]
        argv.extend(str(sanitizer_info(sanitizer)["flag"]).split())
        argv.extend([src, "-o", out])
        result = self.runner.run(argv, timeout=120)
        if result.ok and self._exists(out):
            reason = ""
        else:
            detail = (result.combined(400) or "").strip().splitlines()
            hint = (
                "MemorySanitizer requires clang; GCC has no -fsanitize=memory. "
                "Use --backend docker (the OSS-Fuzz image ships clang) or drop "
                "'msan' from the target's sanitizers."
                if sanitizer == "msan"
                else "check that the compiler supports this sanitizer."
            )
            reason = f"{self.settings.cc} cannot build with {sanitizer}: {hint}"
            if detail:
                reason += f" [{detail[0][:160]}]"
        self._probe_cache[sanitizer] = reason
        return reason

    def supported_sanitizers(self, project: Project) -> Tuple[List[str], Dict[str, str]]:
        """Split a project's sanitizers into (usable, {unsupported: reason})."""
        usable: List[str] = []
        unsupported: Dict[str, str] = {}
        for sanitizer in project.sanitizers:
            reason = self.check_sanitizer(sanitizer)
            if reason:
                unsupported[sanitizer] = reason
            else:
                usable.append(sanitizer)
        return usable, unsupported

    # -- helpers ------------------------------------------------------------
    def _build_key(self, project: Project, fuzzer: FuzzerSpec, sanitizer: str) -> str:
        h = hashlib.sha1()
        h.update(project.name.encode())
        h.update(fuzzer.name.encode())
        h.update(sanitizer.encode())
        h.update(self.settings.cc.encode())
        h.update(self.settings.optimizer.encode())
        for path in sorted(self._source_paths(project)):
            try:
                st = os.stat(path)
                h.update(f"{path}:{st.st_size}:{int(st.st_mtime)}".encode())
            except OSError:
                h.update(path.encode())
        return h.hexdigest()[:16]

    def _source_paths(self, project: Project) -> List[str]:
        paths = [project.abs(s) for s in project.sources]
        for root in project.include_dirs:
            d = project.abs(root)
            if os.path.isdir(d):
                for dirpath, _dirnames, filenames in os.walk(d):
                    for name in sorted(filenames):
                        if name.endswith((".c", ".cc", ".cpp")):
                            paths.append(os.path.join(dirpath, name))
        return sorted(set(paths))

    def _flags(self, sanitizer: str) -> List[str]:
        flags = ["-std=c11", "-Wall", "-Wextra", "-g", "-fno-omit-frame-pointer", self.settings.optimizer]
        flags.extend(str(sanitizer_info(sanitizer)["flag"]).split())
        flags.extend(self.settings.extra_cflags)
        return flags

    # -- build --------------------------------------------------------------
    def build(
        self,
        project: Project,
        fuzzer: FuzzerSpec,
        sanitizer: str,
        want_engine: bool = True,
        want_trace: bool = True,
    ) -> BuildArtifacts:
        key = self._build_key(project, fuzzer, sanitizer)
        with self._lock:
            if key in self._cache:
                return self._cache[key]

        build_dir = os.path.join(self.work_root, "build", f"{project.name}-{fuzzer.name}-{sanitizer}", key)
        os.makedirs(build_dir, exist_ok=True)
        r = self.runner

        # Refuse early with a readable message rather than failing deep in gcc.
        unsupported = self.check_sanitizer(sanitizer)
        if unsupported:
            return BuildArtifacts(
                fuzzer=fuzzer.name,
                sanitizer=sanitizer,
                driver="",
                engine=None,
                trace=None,
                build_dir=build_dir,
                ok=False,
                error=unsupported,
            )

        # A real project (libyaml, cJSON, …) is built by its own script, because it
        # needs a configure step and a static library; a benchmark target is built
        # by handing the compiler its sources. Same artifacts either way.
        if project.build is not None:
            return self._build_via_script(project, fuzzer, sanitizer, build_dir)

        includes: List[str] = []
        for inc in project.include_dirs:
            includes.extend(["-I", project.abs(inc)])

        sources = self._source_paths(project)
        harness = project.abs(fuzzer.harness)
        flags = self._flags(sanitizer)

        driver = os.path.join(build_dir, "driver")
        engine = os.path.join(build_dir, "engine")
        trace = os.path.join(build_dir, "trace")

        log_parts: List[str] = []
        artifacts = BuildArtifacts(
            fuzzer=fuzzer.name,
            sanitizer=sanitizer,
            driver=r.translate(driver),
            engine=None,
            trace=None,
            build_dir=build_dir,
        )

        # (1) single-input driver: used for PoV verification and tracing.
        argv = [self.settings.cc] + flags + includes + [
            os.path.join(RUNTIME_DIR, "fb_fuzz_driver.c"),
            harness,
        ] + sources + ["-o", driver]
        res = r.run(argv, timeout=300)
        log_parts.append("$ " + " ".join(argv) + "\n" + res.combined())
        if not res.ok or not self._exists(driver):
            artifacts.ok = False
            artifacts.error = f"driver build failed (rc={res.returncode})\n{res.combined(4000)}"
            artifacts.log = "\n".join(log_parts)
            self._cache[key] = artifacts
            return artifacts

        # (2) coverage-guided engine: harness+targets instrumented, engine not.
        if want_engine:
            engine_ok = False
            for engine_cc_flag in (
                ["-fsanitize-coverage=trace-pc,trace-cmp"],
                ["-fsanitize-coverage=trace-pc"],
                [],
            ):
                cov_objs: List[str] = []
                ok = True
                for idx, src in enumerate([harness] + sources):
                    obj = os.path.join(build_dir, f"cov{idx}.o")
                    a = [self.settings.cc] + flags + engine_cc_flag + includes + ["-c", src, "-o", obj]
                    res2 = r.run(a, timeout=300)
                    if not res2.ok or not self._exists(obj):
                        ok = False
                        log_parts.append("$ " + " ".join(a) + "\n" + res2.combined())
                        break
                    cov_objs.append(obj)
                if not ok:
                    continue
                eng_obj = os.path.join(build_dir, "fb_engine.o")
                a = [self.settings.cc, "-std=c11", "-O2", "-g", *str(sanitizer_info(sanitizer)["flag"]).split(),
                     "-c", os.path.join(RUNTIME_DIR, "fb_fuzz_engine.c"), "-o", eng_obj]
                res3 = r.run(a, timeout=300)
                log_parts.append("$ " + " ".join(a) + "\n" + res3.combined())
                if not res3.ok or not self._exists(eng_obj):
                    continue
                a = [self.settings.cc, *str(sanitizer_info(sanitizer)["flag"]).split(), eng_obj] + cov_objs + ["-o", engine]
                res4 = r.run(a, timeout=300)
                log_parts.append("$ " + " ".join(a) + "\n" + res4.combined())
                if res4.ok and self._exists(engine):
                    artifacts.engine = r.translate(engine)
                    engine_ok = True
                    break
            if not engine_ok:
                artifacts.engine = None

        # (3) tracing driver: -finstrument-functions, fixed addresses so that
        # addr2line can resolve stack-frame addresses after the fact.
        if want_trace:
            trace_objs: List[str] = []
            ok = True
            for idx, src in enumerate([harness] + sources):
                obj = os.path.join(build_dir, f"tr{idx}.o")
                a = [self.settings.cc, "-std=c11", "-g", "-O0", "-fno-omit-frame-pointer",
                     "-finstrument-functions", "-no-pie", *str(sanitizer_info(sanitizer)["flag"]).split(),
                     ] + includes + ["-c", src, "-o", obj]
                res5 = r.run(a, timeout=300)
                if not res5.ok or not self._exists(obj):
                    ok = False
                    log_parts.append("$ " + " ".join(a) + "\n" + res5.combined())
                    break
                trace_objs.append(obj)
            if ok:
                hook = os.path.join(build_dir, "fb_trace.o")
                drv = os.path.join(build_dir, "drv_trace.o")
                a = [self.settings.cc, "-std=c11", "-g", "-O0", "-no-pie",
                     *str(sanitizer_info(sanitizer)["flag"]).split(), "-c",
                     os.path.join(RUNTIME_DIR, "fb_trace.c"), "-o", hook]
                res6 = r.run(a, timeout=300)
                b = [self.settings.cc, "-std=c11", "-g", "-O0", "-no-pie",
                     *str(sanitizer_info(sanitizer)["flag"]).split(), "-c",
                     os.path.join(RUNTIME_DIR, "fb_fuzz_driver.c"), "-o", drv]
                res7 = r.run(b, timeout=300)
                log_parts.append("$ " + " ".join(a) + "\n" + res6.combined())
                log_parts.append("$ " + " ".join(b) + "\n" + res7.combined())
                if res6.ok and res7.ok:
                    a = [self.settings.cc, "-no-pie", *str(sanitizer_info(sanitizer)["flag"]).split(),
                         drv, hook] + trace_objs + ["-o", trace]
                    res8 = r.run(a, timeout=300)
                    log_parts.append("$ " + " ".join(a) + "\n" + res8.combined())
                    if res8.ok and self._exists(trace):
                        artifacts.trace = r.translate(trace)

        artifacts.log = "\n".join(log_parts)
        self._cache[key] = artifacts
        return artifacts

    def _exists(self, path: str) -> bool:
        """Check existence on the *build* side (WSL paths are not os.stat-able)."""
        if self.runner.name == "local":
            return os.path.exists(path)
        res = self.runner.run(["test", "-f", path], timeout=30)
        return res.ok

    # -- script-driven build (real OSS-Fuzz projects) -----------------------
    def _build_via_script(
        self, project: Project, fuzzer: FuzzerSpec, sanitizer: str, build_dir: str
    ) -> BuildArtifacts:
        assert project.build is not None
        spec = project.build
        r = self.runner
        out_dir = os.path.join(build_dir, "out")
        os.makedirs(out_dir, exist_ok=True)
        script = project.abs(spec.script)
        if not os.path.exists(script):
            return BuildArtifacts(
                fuzzer=fuzzer.name, sanitizer=sanitizer, driver="", engine=None,
                trace=None, build_dir=build_dir, ok=False,
                error=f"build script not found: {spec.script}",
            )

        cc = spec.cc or self.settings.cc
        cxx = spec.cxx or cc
        cflags = list(spec.cflags) or list(self.settings.extra_cflags)
        engine_kind = self._engine_for(project, spec, cc, cflags)
        env = {
            "FB_SRC": r.translate(project.root),
            "FB_OUT": r.translate(out_dir),
            "FB_CC": cc,
            "FB_CXX": cxx,
            "FB_SANITIZER": sanitizer,
            "FB_ENGINE": engine_kind,
            "FB_RUNTIME": r.translate(RUNTIME_DIR),
            "FB_HARNESS": r.translate(project.abs(fuzzer.harness)),
            "FB_MANIFEST_DIR": r.translate(project.base_root),
        }
        env.update(spec.extra_env)

        artifacts = BuildArtifacts(
            fuzzer=fuzzer.name, sanitizer=sanitizer, driver="", engine=None,
            trace=None, build_dir=build_dir, engine_kind=engine_kind,
        )
        command = ["bash", script]
        res = r.run(command, timeout=spec.timeout_seconds, env=env,
                    cwd=project.root)
        artifacts.log = (
            "$ " + " ".join(command) + "\n"
            + "  env: " + " ".join(f"{k}={v}" for k, v in sorted(env.items())) + "\n"
            + res.combined(12000)
        )
        if not res.ok:
            artifacts.ok = False
            artifacts.error = (
                f"build script failed (rc={res.returncode})\n{res.combined(4000)}"
            )
            return artifacts

        def produced(name: str) -> str:
            path = os.path.join(out_dir, name)
            return r.translate(path) if self._exists(path) else ""

        artifacts.driver = produced(spec.output_driver)
        artifacts.engine = produced(spec.output_engine) or None
        artifacts.trace = produced(spec.output_trace) or None
        if not artifacts.driver:
            artifacts.ok = False
            artifacts.error = (
                f"build script did not produce {spec.output_driver!r} in the output "
                f"directory; last log:\n{res.combined(2000)}"
            )
        return artifacts

    def _engine_for(
        self,
        project: Project,
        spec: BuildScript,
        cc: str = "",
        cflags: Optional[List[str]] = None,
    ) -> str:
        """Which fuzz engine the build should produce."""
        want = self.settings.fuzz_engine
        if want == "none":
            return "none"
        if want == "builtin":
            return "builtin"
        # `libfuzzer` explicitly, or `auto`: use libFuzzer when the compiler can
        # actually build one. Probing beats assuming, because a missing libstdc++
        # link path makes clang unable to build libFuzzer binaries.
        if want == "libfuzzer":
            return "libfuzzer" if self.libfuzzer_available(cc, cflags) else "builtin"
        return "libfuzzer" if self.libfuzzer_available(cc, cflags) else "builtin"

    def libfuzzer_available(
        self, cc: str = "", cflags: Optional[List[str]] = None
    ) -> bool:
        """Can this compiler link a `-fsanitize=fuzzer` binary right now?"""
        cc = cc or self.settings.cc
        cflags = list(cflags) if cflags is not None else list(self.settings.extra_cflags)
        key = "__libfuzzer__:" + cc + ":" + " ".join(cflags)
        cached = self._probe_cache.get(key)
        if cached is not None:
            return cached == "yes"
        probe_dir = os.path.join(self.work_root, "_toolchain")
        os.makedirs(probe_dir, exist_ok=True)
        src = os.path.join(probe_dir, "probe_fuzzer.c")
        out = os.path.join(probe_dir, "probe_fuzzer")
        with open(src, "w", encoding="utf-8") as f:
            f.write(
                "#include <stdint.h>\n#include <stddef.h>\n"
                "int LLVMFuzzerTestOneInput(const uint8_t*d, size_t s)"
                "{(void)d;(void)s;return 0;}\n"
            )
        argv = [cc, "-fsanitize=fuzzer,address", "-g", src, "-o", out]
        argv.extend(cflags)
        res = self.runner.run(argv, timeout=180)
        ok = res.ok and self._exists(out)
        self._probe_cache[key] = "yes" if ok else "no"
        return ok


# --------------------------------------------------------------------------
# Execution: run one input, get a CrashReport
# --------------------------------------------------------------------------


class TargetRunner:
    """Runs individual inputs against a built driver and parses the outcome."""

    def __init__(self, settings: Settings, runner: Runner):
        self.settings = settings
        self.runner = runner
        #: Translation units of the target under test; used to pick the frame to
        #: blame when the sanitizer reports a libc interceptor first.
        self.source_files: List[str] = []
        #: Optional call graph, so a file:line report can be mapped to a function.
        self.callgraph = None

    def run_input(
        self,
        artifacts: BuildArtifacts,
        input_path: str,
        timeout: Optional[float] = None,
        trace: bool = False,
    ) -> CrashReport:
        binary = artifacts.trace if trace else artifacts.driver
        if not binary:
            return CrashReport(crashed=False, exit_code=127, report_text="no binary")
        in_path = self.runner.translate(input_path)
        env = {
            "ASAN_OPTIONS": "detect_leaks=0:abort_on_error=1:allocator_may_return_null=1",
            "UBSAN_OPTIONS": "halt_on_error=1:abort_on_error=1:print_stacktrace=1",
            "MSAN_OPTIONS": "halt_on_error=1:exit_code=77",
        }
        if trace:
            env["FB_TRACE_OUT"] = self.runner.translate(
                os.path.join(artifacts.build_dir, "fb_trace.out")
            )
        t0 = time.time()
        res = self.runner.run(
            [binary, in_path],
            timeout=timeout or self.settings.limits.run_timeout_seconds,
            env=env,
        )
        report = parse_crash(
            res.combined(), res.returncode, time.time() - t0, self.source_files
        )
        if not report.top_function and report.top_line and self.callgraph is not None:
            fn = self.callgraph.function_at(report.top_file, report.top_line)
            if fn is not None:
                report.top_function = fn.name
                report.top_file = fn.file
        if res.timed_out:
            report.timed_out = True
            report.crashed = False
        return report

    def explain_failure(self, report: CrashReport, limit: int = 1500) -> str:
        """Compact feedback for the PoV agent after a failed attempt."""
        if report.timed_out:
            return "TIMEOUT: the input made the target run too long (possible hang)."
        if report.crashed:
            return f"CRASHED: {report.summary()}"
        text = report.report_text.strip()
        if not text:
            return "No output: the harness returned cleanly (input rejected or path not taken)."
        return "No crash. Last output:\n" + text[-limit:]

    # -- tracing ------------------------------------------------------------
    def trace_functions(self, artifacts: BuildArtifacts, input_path: str) -> List[Dict]:
        """Function-level execution trace, resolved to names (§3.4.5 trace_pov)."""
        report = self.run_input(artifacts, input_path, trace=True)
        trace_path = os.path.join(artifacts.build_dir, "fb_trace.out")
        if self.runner.name != "local":
            # The trace file lives wherever the backend wrote it; read it there.
            trace_path_b = self.runner.translate(trace_path)
            res = self.runner.run(["cat", trace_path_b], timeout=60)
            text = res.stdout
        else:
            text = ""
            if os.path.exists(trace_path):
                with open(trace_path, "r", encoding="utf-8", errors="replace") as f:
                    text = f.read()

        addresses: List[str] = []
        for line in text.splitlines():
            parts = line.split()
            if len(parts) == 2 and parts[0] == "E":
                addresses.append(parts[1])
        if not addresses:
            return []

        unique = sorted(set(addresses))
        binary = artifacts.trace
        if self.runner.name != "local":
            listing = self.runner.run(
                ["addr2line", "-f", "-C", "-e", binary] + unique, timeout=120
            ).stdout.splitlines()
        else:
            listing = []
            for chunk_start in range(0, len(unique), 200):
                chunk = unique[chunk_start : chunk_start + 200]
                res = subprocess.run(
                    ["addr2line", "-f", "-C", "-e", binary] + chunk,
                    capture_output=True,
                )
                listing.extend(res.stdout.decode("utf-8", "replace").splitlines())

        resolved: Dict[str, Tuple[str, str]] = {}
        for i, addr in enumerate(unique):
            name = listing[2 * i] if 2 * i < len(listing) else "??"
            loc = listing[2 * i + 1] if 2 * i + 1 < len(listing) else "??"
            resolved[addr] = (name, loc)

        events: List[Dict] = []
        seen: Dict[str, int] = {}
        for addr in addresses:
            name, loc = resolved.get(addr, ("??", "??:"))
            seen[name] = seen.get(name, 0) + 1
            events.append({"function": name, "location": loc})
        return events


# --------------------------------------------------------------------------
# Fuzz engines
# --------------------------------------------------------------------------


@dataclass
class FuzzResult:
    iterations: int = 0
    coverage: int = 0
    corpus_size: int = 0
    seconds: float = 0.0
    crashes: List[str] = field(default_factory=list)
    log: str = ""
    ok: bool = True


class FuzzEngine:
    """Runs the coverage-guided engine (or libFuzzer, when clang is available)."""

    def __init__(self, settings: Settings, runner: Runner):
        self.settings = settings
        self.runner = runner

    def available(self) -> str:
        want = self.settings.fuzz_engine
        if want in ("none", "off"):
            return "none"
        if want == "libfuzzer":
            return "libfuzzer"
        if want == "builtin":
            return "builtin"
        # auto
        return "builtin"

    def run(
        self,
        artifacts: BuildArtifacts,
        corpus_dir: str,
        seconds: int,
        max_len: int = 4096,
        seed: Optional[int] = None,
        dict_path: Optional[str] = None,
    ) -> FuzzResult:
        engine = self.available()
        if engine == "none" or not artifacts.engine:
            return FuzzResult(ok=False, log="no fuzz engine available")
        os.makedirs(corpus_dir, exist_ok=True)
        # A fresh artifact directory per round: the build directory is content
        # addressed and reused across runs, so crashes from an earlier run would
        # otherwise be reported again as if they were new.
        artifact_dir = os.path.join(
            artifacts.build_dir, "crashes", f"round-{int(time.time()*1000)%1000000}"
        )
        os.makedirs(artifact_dir, exist_ok=True)
        real_libfuzzer = artifacts.engine_kind == "libfuzzer"
        if real_libfuzzer:
            # libFuzzer names its flags differently: it takes the corpus as a
            # positional argument and writes crashes to -artifact_prefix.
            argv = [
                artifacts.engine,
                self.runner.translate(corpus_dir),
                f"-max_total_time={int(seconds)}",
                f"-max_len={int(max_len)}",
                f"-artifact_prefix={self.runner.translate(artifact_dir)}/",
            ]
            if dict_path:
                argv.append(f"-dict={self.runner.translate(dict_path)}")
        else:
            argv = [
                artifacts.engine,
                self.runner.translate(corpus_dir),
                f"-max_total_time={int(seconds)}",
                f"-max_len={int(max_len)}",
                f"-artifact_dir={self.runner.translate(artifact_dir)}",
                f"-seed={seed if seed is not None else self.settings.seed}",
            ]
        res = self.runner.run(
            argv,
            timeout=seconds + 60,
            env={"ASAN_OPTIONS": "detect_leaks=0:abort_on_error=1:allocator_may_return_null=1",
                 "UBSAN_OPTIONS": "halt_on_error=1:abort_on_error=1"},
        )
        log = res.combined()
        crashes = self._collect(artifact_dir)
        # A round that ends in a sanitizer abort is a *successful* round: the engine
        # stops the process deliberately when it finds a crashing input, exactly as
        # libFuzzer does.
        fuzz = FuzzResult(
            seconds=res.seconds,
            log=log,
            crashes=crashes,
            ok=res.returncode == 0 or bool(crashes),
        )
        if real_libfuzzer:
            m = re.search(r"DONE\s+cov:\s*(\d+)", log)
            if m:
                fuzz.coverage = int(m.group(1))
            m = re.search(r"Done (\d+) runs", log)
            if m:
                fuzz.iterations = int(m.group(1))
        # The engine prints stats at start and at the end; take the last complete line.
        for line in reversed(log.splitlines()):
            m = re.search(r"iters=(\d+) cov=(\d+) corpus=(\d+)", line)
            if m:
                fuzz.iterations, fuzz.coverage, fuzz.corpus_size = map(int, m.groups())
                break
        if crashes and fuzz.coverage == 0:
            m = re.search(r"cov=(\d+)", log)
            if m:
                fuzz.coverage = int(m.group(1))
        return fuzz

    #: libFuzzer writes one file per finding, named after what it found.
    _ARTIFACT_PREFIXES = ("crash-", "timeout-", "oom-", "leak-", "slow-unit-")

    def _collect(self, artifact_dir: str) -> List[str]:
        def interesting(name: str) -> bool:
            return name.startswith(self._ARTIFACT_PREFIXES)

        if self.runner.name == "local":
            if not os.path.isdir(artifact_dir):
                return []
            return [
                os.path.join(artifact_dir, n)
                for n in sorted(os.listdir(artifact_dir))
                if interesting(n)
            ]
        res = self.runner.run(
            ["bash", "-lc", f"ls -1 {shlex.quote(self.runner.translate(artifact_dir))} 2>/dev/null || true"],
            timeout=60,
        )
        out = []
        for name in res.stdout.split():
            if interesting(name):
                out.append(os.path.join(artifact_dir, name))
        return out


# --------------------------------------------------------------------------
# Dual-layer fuzzing (§3.6)
# --------------------------------------------------------------------------


class Corpus:
    """A directory-backed corpus shared between the two fuzzer layers."""

    def __init__(self, root: str, max_entries: int = 512):
        self.root = root
        self.max_entries = max_entries
        os.makedirs(root, exist_ok=True)
        self._n = len(self._existing())

    def _existing(self) -> List[str]:
        if not os.path.isdir(self.root):
            return []
        return sorted(os.listdir(self.root))

    def add(self, data: bytes, tag: str = "seed") -> str:
        digest = hashlib.sha1(data).hexdigest()[:16]
        path = os.path.join(self.root, f"{tag}-{digest}")
        if os.path.exists(path):
            return path
        if len(self._existing()) >= self.max_entries:
            oldest = self._existing()[0]
            try:
                os.remove(os.path.join(self.root, oldest))
            except OSError:
                pass
        with open(path, "wb") as f:
            f.write(data)
        return path

    def add_file(self, path: str) -> str:
        with open(path, "rb") as f:
            return self.add(f.read(), tag="poc")

    def size(self) -> int:
        return len(self._existing())


class GlobalFuzzer:
    """Background breadth-first fuzzer (§3.6).

    Seeds come from two sources, both named in the paper: directions (the Seed
    Generator expands a direction into inputs) and false positives ("near misses"
    where the LLM found a suspicious pattern worth exploring).
    """

    def __init__(
        self,
        engine: FuzzEngine,
        artifacts: BuildArtifacts,
        corpus: Corpus,
        settings: Settings,
        log=None,
    ):
        self.engine = engine
        self.artifacts = artifacts
        self.corpus = corpus
        self.settings = settings
        self._log = log or (lambda *a, **k: None)
        self.crashes: List[str] = []
        self.rounds = 0

    def add_direction_seeds(self, blobs: Sequence[bytes]) -> int:
        added = 0
        for blob in blobs:
            if not blob:
                continue
            self.corpus.add(blob, tag="dir")
            added += 1
        if added:
            self._log("global_fuzzer", f"seeded {added} inputs from directions")
        return added

    def add_fp_seeds(self, blobs: Sequence[bytes]) -> int:
        added = 0
        for blob in blobs:
            if not blob:
                continue
            self.corpus.add(blob, tag="fp")
            added += 1
        if added:
            self._log("global_fuzzer", f"seeded {added} inputs from false positives")
        return added

    def run(self, seconds: Optional[int] = None) -> FuzzResult:
        if not self.settings.ablation.use_global_fuzzer:
            return FuzzResult(ok=False, log="global fuzzer disabled by ablation")
        self.rounds += 1
        secs = seconds if seconds is not None else self.settings.limits.global_fuzz_seconds
        result = self.engine.run(self.artifacts, self.corpus.root, seconds=secs)
        self.crashes.extend(result.crashes)
        self._log(
            "global_fuzzer",
            f"round {self.rounds}: iters={result.iterations} cov={result.coverage} "
            f"crashes={len(result.crashes)}",
        )
        return result


class SPFuzzer:
    """Per-SP depth-first fuzzer with two modes (§3.6).

    verification mode runs the blobs the PoV Generator produced; background mode
    keeps mutating from the blobs that already failed while the LLM reasons about
    the next attempt -- "the fuzzer mutates while the LLM thinks".
    """

    def __init__(
        self,
        engine: FuzzEngine,
        artifacts: BuildArtifacts,
        settings: Settings,
        target_runner: TargetRunner,
        log=None,
    ):
        self.engine = engine
        self.artifacts = artifacts
        self.settings = settings
        self.target_runner = target_runner
        self._log = log or (lambda *a, **k: None)
        self.best: Optional[CrashReport] = None
        self.best_blob: Optional[str] = None

    def verify_blobs(self, blobs: Sequence[str]) -> Tuple[Optional[str], Optional[CrashReport]]:
        for blob in blobs:
            if not blob or not os.path.exists(blob):
                continue
            report = self.target_runner.run_input(self.artifacts, blob)
            if report.crashed:
                self.best, self.best_blob = report, blob
                self._log("sp_fuzzer", f"verification: crash in {report.top_function}")
                return blob, report
        return None, None

    def background_round(
        self, seed_blobs: Sequence[str], seconds: Optional[int] = None, budget: int = 24
    ) -> FuzzResult:
        if not self.settings.ablation.use_sp_fuzzer:
            return FuzzResult(ok=False, log="SP fuzzer disabled by ablation")
        if not seed_blobs:
            return FuzzResult(ok=False, log="no seeds for SP fuzzer")
        corpus = Corpus(
            os.path.join(self.artifacts.build_dir, "sp_corpus"),
            max_entries=max(8, len(seed_blobs)),
        )
        for blob in seed_blobs:
            if os.path.exists(blob):
                corpus.add_file(blob)
        if corpus.size() == 0:
            return FuzzResult(ok=False, log="SP fuzzer corpus empty")
        secs = seconds if seconds is not None else self.settings.limits.sp_fuzz_round_seconds
        result = self.engine.run(self.artifacts, corpus.root, seconds=secs, max_len=budget)
        if result.crashes and self.best is None:
            blob = result.crashes[0]
            report = self.target_runner.run_input(self.artifacts, blob)
            if report.crashed:
                self.best, self.best_blob = report, blob
                self._log("sp_fuzzer", f"background: crash in {report.top_function}")
        return result
