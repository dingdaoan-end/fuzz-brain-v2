"""Static analysis: C function extraction, call graph, reachability (§3.3.1).

The paper uses Fuzz Introspector to obtain function metadata, call edges and
per-fuzzer reachability. This module provides the same three products directly
from source with a lexer-based C scanner, and can also ingest Fuzz-Introspector
shaped JSON when a real OSS-Fuzz build is available (``load_introspector``).

A lexer is used rather than a full C parser on purpose: the task is to find
function bodies and the call sites inside them, and getting that *approximately*
right over thousands of lines is more useful than failing to parse on an exotic
construct. Everything it can get wrong is conservative: a missing edge only makes
reachability smaller, which the tools surface honestly via
``get_unreached_functions``.
"""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

from .models import CallGraph, FunctionInfo

# --------------------------------------------------------------------------
# Lexing
# --------------------------------------------------------------------------

C_KEYWORDS = {
    "auto", "break", "case", "char", "const", "continue", "default", "do",
    "double", "else", "enum", "extern", "float", "for", "goto", "if", "inline",
    "int", "long", "register", "restrict", "return", "short", "signed",
    "sizeof", "static", "struct", "switch", "typedef", "union", "unsigned",
    "void", "volatile", "while", "_Bool", "_Complex", "_Imaginary",
    "__attribute__", "__declspec", "asm", "__asm__", "__inline", "__restrict",
    "__extension__", "typeof", "_Static_assert", "_Alignof", "_Generic",
    "_Noreturn", "_Thread_local",
}

#: Never a call, even when followed by "(".
NOT_A_CALL = C_KEYWORDS | {
    "defined", "offsetof", "NULL", "true", "false", "alignof",
    "static_assert", "likely", "unlikely",
}

_ATTR_NAMES = {"__attribute__", "__declspec", "asm", "__asm__", "__extension__"}

TOK_IDENT = "ident"
TOK_NUMBER = "number"
TOK_STRING = "string"
TOK_CHAR = "char"
TOK_PUNCT = "punct"
TOK_DIRECTIVE = "directive"


@dataclass(frozen=True)
class Token:
    kind: str
    text: str
    line: int
    offset: int


def strip_comments_and_strings(src: str) -> str:
    """Blank out comments and literal contents, preserving offsets and newlines.

    Blanking rather than deleting keeps every token's line/offset identical to the
    original file, which the caller relies on to slice function bodies.
    """
    out = list(src)
    n = len(src)
    i = 0
    while i < n:
        c = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if c == "/" and nxt == "/":
            while i < n and src[i] != "\n":
                out[i] = " "
                i += 1
        elif c == "/" and nxt == "*":
            out[i] = out[i + 1] = " "
            i += 2
            while i < n and not (src[i] == "*" and i + 1 < n and src[i + 1] == "/"):
                if src[i] != "\n":
                    out[i] = " "
                i += 1
            if i < n:
                out[i] = " "
                if i + 1 < n:
                    out[i + 1] = " "
                i += 2
        elif c == '"':
            out[i] = " "
            i += 1
            while i < n:
                if src[i] == "\\" and i + 1 < n:
                    if src[i] != "\n":
                        out[i] = " "
                    if src[i + 1] != "\n":
                        out[i + 1] = " "
                    i += 2
                    continue
                if src[i] == '"':
                    out[i] = " "
                    i += 1
                    break
                if src[i] != "\n":
                    out[i] = " "
                i += 1
        elif c == "'":
            out[i] = " "
            i += 1
            while i < n:
                if src[i] == "\\" and i + 1 < n:
                    if src[i] != "\n":
                        out[i] = " "
                    if src[i + 1] != "\n":
                        out[i + 1] = " "
                    i += 2
                    continue
                if src[i] == "'":
                    out[i] = " "
                    i += 1
                    break
                if src[i] != "\n":
                    out[i] = " "
                i += 1
        else:
            i += 1
    return "".join(out)


_TOKEN_RE = re.compile(
    r"""
    (?P<ws>\s+)
  | (?P<ident>[A-Za-z_][A-Za-z0-9_]*)
  | (?P<number>0[xX][0-9a-fA-F]+[uUlL]*|\d+\.?\d*(?:[eE][+-]?\d+)?[uUlLfF]*)
  | (?P<punct>->|\+\+|--|<<=|>>=|<<|>>|<=|>=|==|!=|&&|\|\||\+=|-=|\*=|/=|%=|&=|\|=|\^=
             |[{}()\[\];,.:?~!%^&*+=|<>/-])
    """,
    re.VERBOSE,
)


def tokenize(src: str) -> List[Token]:
    """Tokenise pre-masked source. Preprocessor lines become TOK_DIRECTIVE."""
    tokens: List[Token] = []
    line = 1
    i = 0
    n = len(src)
    at_line_start = True
    while i < n:
        c = src[i]
        if c == "\n":
            line += 1
            i += 1
            at_line_start = True
            continue
        if at_line_start and c in " \t":
            i += 1
            continue
        if at_line_start and c == "#":
            start = i
            while i < n and src[i] != "\n":
                i += 1
            tokens.append(Token(TOK_DIRECTIVE, src[start:i], line, start))
            continue
        at_line_start = False
        m = _TOKEN_RE.match(src, i)
        if not m:
            i += 1
            continue
        kind = m.lastgroup or "punct"
        text = m.group(0)
        if kind != "ws":
            if kind == "ident":
                tokens.append(Token(TOK_IDENT, text, line, m.start()))
            elif kind == "number":
                tokens.append(Token(TOK_NUMBER, text, line, m.start()))
            else:
                tokens.append(Token(TOK_PUNCT, text, line, m.start()))
        line += text.count("\n")
        i = m.end()
    return tokens


# --------------------------------------------------------------------------
# Function extraction
# --------------------------------------------------------------------------


@dataclass
class ParsedFunction:
    name: str
    file: str
    signature: str
    start_line: int
    end_line: int
    source: str
    body_tokens: List[Token] = field(default_factory=list)
    is_static: bool = False


def _find_matching_back(tokens: Sequence[Token], close_idx: int, open_ch: str, close_ch: str) -> int:
    depth = 0
    for i in range(close_idx, -1, -1):
        t = tokens[i].text
        if t == close_ch:
            depth += 1
        elif t == open_ch:
            depth -= 1
            if depth == 0:
                return i
    return -1


def _skip_attribute_suffix(tokens: Sequence[Token], idx: int) -> int:
    """Step back over trailing `__attribute__((...))` style groups."""
    while idx >= 1 and tokens[idx].text == ")" and tokens[idx - 1].text == ")":
        # candidate attribute group; walk back to its opening "__attribute__"
        k = _find_matching_back(tokens, idx, "(", ")")
        if k <= 0:
            return idx
        k2 = _find_matching_back(tokens, k - 1, "(", ")")
        if k2 >= 1 and tokens[k2 - 1].text in _ATTR_NAMES:
            idx = k2 - 2
            continue
        return idx
    return idx


def _strip_extern_c_blocks(tokens: List[Token]) -> List[Token]:
    """Drop `extern "C" { ... }` wrapper tokens.

    C++-compatible C headers wrap declarations in `extern "C" { ... }`. Since string
    literals are blanked during masking, the wrapper appears as `extern` `{`. Left
    in place, every function inside it sits at brace depth 1, so a parser that only
    collects depth-0 definitions finds *nothing* — which is exactly what happened to
    the cJSON harness. The wrapper is a linkage declaration, not a scope, so
    removing the three tokens restores the right depth.
    """
    out: List[Token] = []
    i = 0
    n = len(tokens)
    while i < n:
        tok = tokens[i]
        if (
            tok.kind == TOK_IDENT
            and tok.text == "extern"
            and i + 1 < n
            and tokens[i + 1].text == "{"
        ):
            depth = 0
            j = i + 1
            while j < n:
                if tokens[j].text == "{":
                    depth += 1
                elif tokens[j].text == "}":
                    depth -= 1
                    if depth == 0:
                        break
                j += 1
            if j < n:
                out.extend(tokens[i + 2 : j])
                i = j + 1
                continue
        out.append(tok)
        i += 1
    return out


def parse_functions(path: str, rel_path: str, source: str) -> List[ParsedFunction]:
    """Return every function *definition* in `source`."""
    masked = strip_comments_and_strings(source)
    tokens = _strip_extern_c_blocks(tokenize(masked))
    funcs: List[ParsedFunction] = []
    depth = 0
    block_start: Optional[int] = None
    i = 0
    while i < len(tokens):
        t = tokens[i]
        if t.kind == TOK_PUNCT:
            if t.text == "{":
                if depth == 0:
                    block_start = i
                depth += 1
            elif t.text == "}":
                depth -= 1
                if depth == 0 and block_start is not None:
                    fn = _try_parse_function(tokens, block_start, i, source, masked, path, rel_path)
                    if fn:
                        funcs.append(fn)
                    block_start = None
                if depth < 0:
                    depth = 0
        i += 1
    return funcs


def _try_parse_function(
    tokens: Sequence[Token],
    open_idx: int,
    close_idx: int,
    source: str,
    masked: str,
    path: str,
    rel_path: str,
) -> Optional[ParsedFunction]:
    j = open_idx - 1
    if j < 1:
        return None
    if tokens[j].text != ")":
        return None
    j = _skip_attribute_suffix(tokens, j)
    if tokens[j].text != ")":
        return None
    open_paren = _find_matching_back(tokens, j, "(", ")")
    if open_paren <= 0:
        return None
    name_tok = tokens[open_paren - 1]
    if name_tok.kind != TOK_IDENT or name_tok.text in _ATTR_NAMES:
        return None
    name = name_tok.text
    if name in NOT_A_CALL:
        return None

    # Reject anything that is really a control block: `if (...) {`, `while (...) {`.
    # Those cannot occur at depth 0 in valid C, but a truncated file can produce it.
    head = tokens[max(0, open_paren - 4) : open_paren - 1]
    if any(h.text in {"if", "while", "for", "switch"} for h in head):
        return None

    # Signature spans from the start of this declaration to the open paren's `)`.
    decl_start = _declaration_start(tokens, open_paren - 1)

    start_off = tokens[decl_start].offset
    start_line = tokens[decl_start].line
    end_line = tokens[close_idx].line
    body = source[start_off : _offset_after(lines=end_line, source=source, fallback=len(source))]
    sig_end = source.find("{", tokens[open_paren].offset)
    signature = source[start_off : sig_end if sig_end > 0 else tokens[open_paren].offset].strip()
    signature = " ".join(signature.split())

    is_static = any(tokens[k].text == "static" for k in range(decl_start, open_paren))
    body_tokens = list(tokens[open_idx : close_idx + 1])

    return ParsedFunction(
        name=name,
        file=rel_path,
        signature=signature,
        start_line=start_line,
        end_line=end_line,
        source=body,
        body_tokens=body_tokens,
        is_static=is_static,
    )


def _offset_after(lines: int, source: str, fallback: int) -> int:
    seen = 0
    for idx, ch in enumerate(source):
        if ch == "\n":
            seen += 1
            if seen >= lines:
                return idx + 1
    return fallback


def _declaration_start(tokens: Sequence[Token], paren_end_idx: int) -> int:
    """Walk back from `)` to the first token of the declaration."""
    i = paren_end_idx
    depth = 0
    while i >= 0:
        t = tokens[i].text
        if t == ")":
            depth += 1
        elif t == "(":
            depth -= 1
        elif depth == 0 and t in {";", "}", "{", ":"}:
            return i + 1
        i -= 1
    return 0


# --------------------------------------------------------------------------
# Call extraction
# --------------------------------------------------------------------------


def extract_calls(body_tokens: Sequence[Token]) -> Tuple[List[str], List[str]]:
    """Return (direct call names, indirect-call hints) from a function body."""
    direct: List[str] = []
    indirect: List[str] = []
    for i, tok in enumerate(body_tokens):
        if tok.kind != TOK_IDENT or i + 1 >= len(body_tokens):
            continue
        if body_tokens[i + 1].text != "(":
            continue
        prev = body_tokens[i - 1] if i >= 1 else None
        if prev is not None and prev.text in {".", "->"}:
            indirect.append(tok.text)
            continue
        if tok.text in NOT_A_CALL:
            continue
        direct.append(tok.text)
    # Deduplicate, keep first-seen order.
    seen: set = set()
    uniq: List[str] = []
    for name in direct:
        if name not in seen:
            seen.add(name)
            uniq.append(name)
    return uniq, indirect


# --------------------------------------------------------------------------
# Call graph construction
# --------------------------------------------------------------------------

C_SUFFIXES = (".c", ".h", ".cc", ".cpp", ".hpp", ".cxx")
_SKIP_DIRS = {
    ".git", "build", ".cache", "__pycache__", "node_modules", ".venv", "venv",
    "seeds", "poc", "artifacts", "corpus",
}


def address_taken_targets(body_tokens: Sequence[Token], known: set) -> set:
    """Names whose address is taken inside one function body.

    Catches `tbl[i].cb = handler;`, `{ .read = my_read, }`, `fn = &thing;`, and a
    bare `handler` inside a designated initialiser. Deliberately over-approximate:
    a false edge costs one wasted analysis, a missing edge hides a real bug.
    """
    found: set = set()
    for i, tok in enumerate(body_tokens):
        if tok.kind != TOK_IDENT or tok.text not in known:
            continue
        prev = body_tokens[i - 1].text if i >= 1 else ""
        nxt = body_tokens[i + 1].text if i + 1 < len(body_tokens) else ""
        if nxt == "(":
            continue  # this is a call, not an address-of
        if prev in {"=", "&", ",", "{", "."} or (
            prev == "}" and i >= 2 and body_tokens[i - 2].text == "="
        ):
            found.add(tok.text)
    return found


def iter_source_files(root: str) -> List[str]:
    """All C-family source files under `root`, skipping build/vendor noise."""
    out: List[str] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(
            d for d in dirnames if d not in _SKIP_DIRS and not d.startswith(".")
        )
        for name in sorted(filenames):
            if name.endswith(C_SUFFIXES):
                out.append(os.path.join(dirpath, name))
    return out


@dataclass
class AnalysisResult:
    callgraph: CallGraph
    #: fuzzer -> list of functions named in its harness, in call order
    entry_points: Dict[str, List[str]]
    files_parsed: int = 0
    functions_found: int = 0
    warnings: List[str] = field(default_factory=list)


class CallGraphBuilder:
    """Builds the global call graph and per-fuzzer reachability (§3.3.1)."""

    def __init__(self, project_root: str):
        self.root = os.path.abspath(project_root)
        self.warnings: List[str] = []

    def build(self, fuzzer_harnesses: Dict[str, str]) -> AnalysisResult:
        """`fuzzer_harnesses` maps fuzzer name -> absolute harness source path."""
        parsed: List[ParsedFunction] = []
        files = iter_source_files(self.root)
        # Harness files usually live outside the source tree; always include them.
        extra = [p for p in fuzzer_harnesses.values() if os.path.abspath(p) not in files]
        for path in files + extra:
            try:
                with open(path, "r", encoding="utf-8", errors="replace") as f:
                    src = f.read()
            except OSError as exc:  # pragma: no cover - unreadable file
                self.warnings.append(f"cannot read {path}: {exc}")
                continue
            rel = os.path.relpath(path, self.root).replace("\\", "/")
            if path in extra and not rel.startswith(".."):
                rel = rel
            elif path in extra:
                rel = os.path.basename(path)
            try:
                parsed.extend(parse_functions(path, rel, src))
            except Exception as exc:  # pragma: no cover - defensive
                self.warnings.append(f"parser failed on {rel}: {exc}")

        cg = CallGraph(fuzzers=sorted(fuzzer_harnesses))
        by_name: Dict[str, List[ParsedFunction]] = {}
        for fn in parsed:
            by_name.setdefault(fn.name, []).append(fn)

        def pick(name: str, prefer_file: str = "") -> Optional[ParsedFunction]:
            cands = by_name.get(name)
            if not cands:
                return None
            if len(cands) == 1:
                return cands[0]
            if prefer_file:
                same = [c for c in cands if c.file == prefer_file]
                if same:
                    return same[0]
            return sorted(cands, key=lambda c: (c.file, c.start_line))[0]

        for fn in parsed:
            key = f"{fn.file}:{fn.name}"
            info = FunctionInfo(
                name=fn.name,
                file=fn.file,
                start_line=fn.start_line,
                end_line=fn.end_line,
                source=fn.source,
                signature=fn.signature,
                is_static=fn.is_static,
            )
            direct, indirect = extract_calls(fn.body_tokens)
            resolved: List[str] = []
            for callee in direct:
                target = pick(callee, prefer_file=fn.file)
                if target is None:
                    continue
                tkey = f"{target.file}:{target.name}"
                if tkey == key:
                    continue  # recursion
                if tkey not in resolved:
                    resolved.append(tkey)
            info.calls = resolved
            cg.add_function(info)

        # Reverse edges are derived, not stored separately at parse time.
        for caller_key, callees in cg.edges.items():
            for callee_key in callees:
                cg.reverse_edges.setdefault(callee_key, []).append(caller_key)

        # Entry points: whatever the harness calls from its fuzz entry function.
        known_names = set(by_name)
        for fuzzer, harness_path in sorted(fuzzer_harnesses.items()):
            harness_abs = os.path.abspath(harness_path)
            rel = os.path.relpath(harness_abs, self.root).replace("\\", "/")
            if rel.startswith(".."):
                rel = os.path.basename(harness_abs)
            entry_key = f"{rel}:LLVMFuzzerTestOneInput"
            entry_fn = cg.functions.get(entry_key)
            roots: List[str] = []
            if entry_fn is None:
                self.warnings.append(
                    f"fuzzer {fuzzer}: LLVMFuzzerTestOneInput not found in {rel}"
                )
            else:
                roots.append(entry_key)
                for callee_key in cg.edges.get(entry_key, []):
                    if callee_key not in roots:
                        roots.append(callee_key)
            cg.entry_points[fuzzer] = roots

        self._annotate_reachability(cg, known_names)
        return AnalysisResult(
            callgraph=cg,
            entry_points=cg.entry_points,
            files_parsed=len(files) + len(extra),
            functions_found=len(cg.functions),
            warnings=self.warnings,
        )

    # -- reachability + depth ----------------------------------------------
    def _annotate_reachability(self, cg: CallGraph, known_names: set) -> None:
        for fuzzer, roots in cg.entry_points.items():
            root_keys: List[str] = []
            for ref in roots:
                fn = cg.resolve(ref)
                if fn is not None:
                    root_keys.append(fn.key())

            reachable = cg.reachable_from(root_keys)

            # Function-pointer fixpoint (§3.3.1: static analysis cannot follow
            # indirect calls; treat any address-taken function used by a reachable
            # function as reachable too).
            changed = True
            while changed:
                changed = False
                for key in list(reachable):
                    fn = cg.functions.get(key)
                    if fn is None:
                        continue
                    for taken in address_taken_targets(
                        _retokenize(fn.source), known_names
                    ):
                        target = cg.resolve(taken)
                        if target is not None and target.key() not in reachable:
                            reachable.add(target.key())
                            changed = True

            for key in reachable:
                fn = cg.functions[key]
                if fuzzer not in fn.reached_by_fuzzers:
                    fn.reached_by_fuzzers.append(fuzzer)

            # BFS depth from the entry points.
            depth: Dict[str, int] = {}
            frontier = [k for k in root_keys if k in reachable]
            for k in frontier:
                depth[k] = 0
            level = 0
            while frontier:
                level += 1
                nxt: List[str] = []
                for k in frontier:
                    for callee in cg.edges.get(k, []):
                        if callee in reachable and callee not in depth:
                            depth[callee] = level
                            nxt.append(callee)
                frontier = nxt

            for key, d in depth.items():
                fn = cg.functions[key]
                if fn.call_depth < 0 or d < fn.call_depth:
                    fn.call_depth = d

            # Functions pulled in only through a function pointer have no BFS depth.
            # Leaving them at -1 would sort them *ahead* of the entry point in the
            # priority scheduler, so give them one level below the deepest known
            # node: "reachable, depth unknown, look at it last".
            deepest = max(depth.values(), default=0)
            for key in reachable:
                fn = cg.functions[key]
                if fn.call_depth < 0:
                    fn.call_depth = deepest + 1


def _retokenize(source: str) -> List[Token]:
    return tokenize(strip_comments_and_strings(source))


# --------------------------------------------------------------------------
# Fuzz Introspector ingestion (the paper's default backend)
# --------------------------------------------------------------------------


def load_introspector(path: str, root: str = "") -> AnalysisResult:
    """Load a Fuzz-Introspector style JSON report into a CallGraph.

    Accepts the shape produced by `fuzz-introspector --report` as well as the
    simplified `{"functions": [...], "fuzzers": [...]}` form. This is the path used
    when a real OSS-Fuzz build is available; `CallGraphBuilder` is the fallback.
    """
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)

    cg = CallGraph()
    warnings: List[str] = []

    def rel(p: str) -> str:
        if root and p:
            try:
                r = os.path.relpath(p, root).replace("\\", "/")
                return r
            except ValueError:
                pass
        return p

    raw_functions = data.get("functions") or data.get("function_list") or []
    for item in raw_functions:
        name = item.get("name") or item.get("function_name") or ""
        if not name:
            continue
        file = rel(item.get("file") or item.get("source_file") or "")
        info = FunctionInfo(
            name=name.split(".")[-1],
            file=file,
            start_line=int(item.get("start_line") or item.get("line") or 0),
            end_line=int(item.get("end_line") or item.get("line") or 0),
            source=item.get("source") or "",
            signature=item.get("signature") or "",
        )
        cg.add_function(info)

    for item in raw_functions:
        name = (item.get("name") or item.get("function_name") or "").split(".")[-1]
        fn = cg.function_by_name(name)
        if fn is None:
            continue
        for callee in item.get("callees") or item.get("called_functions") or []:
            cname = str(callee).split(".")[-1]
            target = cg.function_by_name(cname)
            if target is None or target.key() == fn.key():
                continue
            if target.key() not in cg.edges.setdefault(fn.key(), []):
                cg.edges[fn.key()].append(target.key())

    for caller_key, callees in cg.edges.items():
        for callee_key in callees:
            cg.reverse_edges.setdefault(callee_key, []).append(caller_key)

    fuzzers = data.get("fuzzers") or data.get("fuzzer_list") or []
    for fz in fuzzers:
        if isinstance(fz, str):
            name, entries = fz, [fz]
        else:
            name = fz.get("name") or fz.get("fuzzer") or ""
            entries = fz.get("entry_functions") or fz.get("functions_reached") or []
        if not name:
            continue
        cg.fuzzers.append(name)
        cg.entry_points[name] = [
            str(e).split(".")[-1] for e in entries if str(e)
        ] or [name]

    CallGraphBuilder(".")._annotate_reachability(cg, {f.name for f in cg.functions.values()})
    if not cg.functions:
        warnings.append(f"{path}: no functions in introspector report")
    return AnalysisResult(
        callgraph=cg,
        entry_points=cg.entry_points,
        files_parsed=0,
        functions_found=len(cg.functions),
        warnings=warnings,
    )


# --------------------------------------------------------------------------
# Unified diff parsing (Delta-Scan, §3.5)
# --------------------------------------------------------------------------


@dataclass
class DiffHunk:
    old_start: int
    old_lines: int
    new_start: int
    new_lines: int
    lines: List[str] = field(default_factory=list)

    @property
    def added(self) -> List[str]:
        return [l[1:] for l in self.lines if l.startswith("+") and not l.startswith("+++")]

    @property
    def removed(self) -> List[str]:
        return [l[1:] for l in self.lines if l.startswith("-") and not l.startswith("---")]


@dataclass
class FileDiff:
    path: str
    old_path: str
    new_path: str
    is_new: bool = False
    is_deleted: bool = False
    hunks: List[DiffHunk] = field(default_factory=list)

    @property
    def new_lines(self) -> List[int]:
        out: List[int] = []
        for h in self.hunks:
            out.extend(range(h.new_start, h.new_start + h.new_lines))
        return out


@dataclass
class Patch:
    commit_message: str
    files: List[FileDiff] = field(default_factory=list)

    def touched_files(self) -> List[str]:
        return [f.path for f in self.files if not f.is_deleted]


_HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(.*)$")


def parse_unified_diff(text: str) -> Patch:
    """Parse `diff -ruN` / `git diff` output, keeping the commit message (§3.5)."""
    lines = text.splitlines()
    commit_lines: List[str] = []
    start = 0
    for idx, line in enumerate(lines):
        if line.startswith("--- ") or line.startswith("diff --git"):
            start = idx
            break
        commit_lines.append(line)
    else:
        start = len(lines)

    patch = Patch(commit_message="\n".join(commit_lines).strip())
    current: Optional[FileDiff] = None
    current_hunk: Optional[DiffHunk] = None

    for line in lines[start:]:
        if line.startswith("diff --git"):
            m = re.match(r"diff --git a/(.*) b/(.*)$", line)
            if m:
                current = FileDiff(path=m.group(2), old_path=m.group(1), new_path=m.group(2))
                patch.files.append(current)
                current_hunk = None
            continue
        if line.startswith("--- "):
            old = line[4:].split("\t")[0].strip()
            if current is None or current.hunks:
                current = FileDiff(path=old, old_path=old, new_path=old)
                patch.files.append(current)
            current.old_path = old
            if old in ("/dev/null",):
                current.is_new = True
            current_hunk = None
            continue
        if line.startswith("+++ "):
            new = line[4:].split("\t")[0].strip()
            if current is None:
                current = FileDiff(path=new, old_path=new, new_path=new)
                patch.files.append(current)
            current.new_path = new
            if new == "/dev/null":
                current.is_deleted = True
            current.path = new if not current.is_deleted else current.old_path
            if current.path.startswith(("a/", "b/")):
                current.path = current.path[2:]
            current_hunk = None
            continue
        if line.startswith("new file mode"):
            if current:
                current.is_new = True
            continue
        if line.startswith("deleted file mode"):
            if current:
                current.is_deleted = True
            continue
        m = _HUNK_RE.match(line)
        if m:
            if current is None:
                continue
            current_hunk = DiffHunk(
                old_start=int(m.group(1)),
                old_lines=int(m.group(2) or 1),
                new_start=int(m.group(3)),
                new_lines=int(m.group(4) or 1),
            )
            current.hunks.append(current_hunk)
            continue
        if current_hunk is not None and line[:1] in ("+", "-", " ", "\\"):
            current_hunk.lines.append(line)
    return patch


def functions_touched_by_patch(
    cg: CallGraph, patch: Patch
) -> List[Tuple[FunctionInfo, FileDiff]]:
    """Map a patch onto functions: the Delta-Scan analysis scope (§3.5)."""
    touched: List[Tuple[FunctionInfo, FileDiff]] = []
    for fd in patch.files:
        if fd.is_deleted:
            continue
        new_line_set = set(fd.new_lines)
        if not new_line_set:
            continue
        base = os.path.basename(fd.path)
        for fn in cg.functions.values():
            if os.path.basename(fn.file) != base:
                continue
            span = set(range(fn.start_line, fn.end_line + 1))
            if span & new_line_set:
                touched.append((fn, fd))
    # Stable order: by file then line.
    touched.sort(key=lambda pair: (pair[0].file, pair[0].start_line))
    return touched


def format_diff_context(patch: Patch, max_lines: int = 400) -> str:
    """Render a compact +/- view of a patch for the prompt, commit message first."""
    parts: List[str] = []
    if patch.commit_message:
        parts.append("commit message:\n" + patch.commit_message)
    budget = max_lines
    for fd in patch.files:
        parts.append(f"\n--- {fd.old_path} -> {fd.new_path}")
        for hunk in fd.hunks:
            parts.append(
                f"@@ -{hunk.old_start},{hunk.old_lines} +{hunk.new_start},{hunk.new_lines} @@"
            )
            for line in hunk.lines:
                if budget <= 0:
                    parts.append("... (truncated)")
                    return "\n".join(parts)
                parts.append(line)
                budget -= 1
    return "\n".join(parts)

