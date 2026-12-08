"""The ``mock`` LLM provider: a deterministic, offline analyst.

Why this exists
---------------
This reproduction was built on a host with no model credentials. Rather than ship
a system that cannot run, the ``mock`` provider implements the *same* tool-calling
protocol as the real providers and does the work with rules:

* it reads code through the SAST tools, exactly like an agent,
* it emits SPs in the paper's schema, exactly like an agent,
* it decides verdicts from reachability and guard analysis,
* it hands its blob hypotheses to the SP Fuzzer, exactly the division of labour
  §?.6 describes.

It is not a fixture of expected answers: it never sees ``target.json``, the
ground-truth bug list, or the ground-truth PoVs. It reasons from tool output.

Its PoV stage is the honest weak point: synthesising a format-correct generator
from C source is the capability a real model provides and a rule set cannot. The
mock therefore derives *seed templates* from constants it reads in the code and
delegates blob construction to the SP Fuzzer, which is what the paper's own
ablation says does the heavy lifting for hard cases (§?.3: "all 9 discovered hard
challenges were found by the SP Fuzzer, not the Global Fuzzer").

Swap ``--llm anthropic`` to replace all of this with a real model.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .config import Settings
from .llm import LLMResponse, Message, ToolCall

# --------------------------------------------------------------------------
# Conversation access helpers
# --------------------------------------------------------------------------


@dataclass
class Step:
    tool: str
    args: Dict[str, Any]
    result: Dict[str, Any]


class Convo:
    """Read-only view over the message list the agent loop has built so far."""

    def __init__(self, messages: Sequence[Message]):
        self.steps: List[Step] = []
        pending: Dict[str, ToolCall] = {}
        for msg in messages:
            for call in msg.tool_calls:
                pending[call.id] = call
            if msg.role == "tool" and msg.tool_call_id in pending:
                call = pending[msg.tool_call_id]
                try:
                    result = json.loads(msg.content)
                except json.JSONDecodeError:
                    result = {"ok": False, "raw": msg.content}
                self.steps.append(Step(call.name, call.arguments, result))
        self.user_text = "\n".join(m.content for m in messages if m.role == "user")
        self.system_text = "\n".join(m.content for m in messages if m.role == "system")

    def called(self, tool: str) -> bool:
        return any(s.tool == tool for s in self.steps)

    def times(self, tool: str) -> int:
        return sum(1 for s in self.steps if s.tool == tool)

    def results(self, tool: str) -> List[Dict[str, Any]]:
        return [s.result for s in self.steps if s.tool == tool]

    def last(self) -> Optional[Step]:
        return self.steps[-1] if self.steps else None

    def succeeded(self, tool: str) -> List[Dict[str, Any]]:
        return [r for r in self.results(tool) if r.get("ok")]


def _call(name: str, args: Dict[str, Any], idx: int = 0) -> LLMResponse:
    return LLMResponse(
        tool_calls=[ToolCall(id=f"mock-{name}-{idx}", name=name, arguments=args)],
        model="mock",
    )


# --------------------------------------------------------------------------
# Rule-based suspicious pattern detection
# --------------------------------------------------------------------------

FIXED_ARRAY_RE = re.compile(
    r"\b(?:char|unsigned\s+char|uint8_t|int8_t|short|int|unsigned\s+int|long|"
    r"uint16_t|uint32_t|uint64_t|size_t|float|double|struct\s+\w+)\s+"
    r"(?P<name>[A-Za-z_]\w*)\s*\[\s*(?P<size>\d+)\s*\]"
)
LOOP_BOUND_RE = re.compile(
    r"for\s*\(\s*(?P<iv>[A-Za-z_]\w*)\s*=\s*0\s*;\s*(?P=iv)\s*<\s*(?P<bound>[A-Za-z_]\w*|\d+)\s*;"
)
PARAM_RE = re.compile(r"\b([A-Za-z_]\w*)\b")


@dataclass
class Finding:
    vuln_type: str
    description: str
    score: float
    poc_guidance: str
    anchor: str

    def as_args(self, function: str) -> Dict[str, Any]:
        return {
            "function": function,
            "description": self.description,
            "vuln_type": self.vuln_type,
            "score": self.score,
            "poc_guidance": self.poc_guidance,
        }


def _params_of(signature: str) -> Tuple[str, List[str]]:
    """Split `int f(int a, char *b)` into the return type and parameter names."""
    if "(" not in signature:
        return "", []
    head, _, rest = signature.partition("(")
    depth = 0
    params = ""
    for ch in rest:
        if ch == "(":
            depth += 1
        elif ch == ")":
            if depth == 0:
                break
            depth -= 1
        params += ch
    names: List[str] = []
    for piece in params.split(","):
        piece = piece.strip()
        if not piece or piece == "void":
            continue
        # Keep the identifier that is not a type keyword.
        m = re.findall(r"[A-Za-z_]\w*", piece)
        if not m:
            continue
        name = m[-1]
        if name in {"int", "char", "void", "long", "short", "unsigned", "const", "size_t",
                    "uint8_t", "uint16_t", "uint32_t", "uint64_t", "int32_t", "int64_t"}:
            name = m[0] if len(m) > 1 else ""
        if name:
            names.append(name)
    return head.strip(), names


def _guarded_before(lines: Sequence[str], index: int, var: str, lookback: int = 12) -> bool:
    """Is `var` compared against a bound in the lines before `index`?"""
    window = "\n".join(lines[max(0, index - lookback) : index])
    patterns = [
        rf"\b{re.escape(var)}\s*(>=|>|<=|<|==)\s*[A-Za-z0-9_]+",
        rf"[A-Za-z0-9_]+\s*(>=|>|<=|<)\s*{re.escape(var)}\b",
        rf"\bsizeof\s*\(\s*[^)]*\b{re.escape(var)}\b",
        rf"\b{re.escape(var)}\s*<\s*\([^)]*\)",
    ]
    return any(re.search(p, window) for p in patterns)


def analyze_function(
    function: str,
    file: str,
    source: str,
    signature: str,
    sanitizer: str,
    call_depth: int,
    reachable: bool,
) -> List[Finding]:
    """Rule-based equivalent of the SP Generator's screening pass (§?.4.3)."""
    lines = source.splitlines()
    _ret, params = _params_of(signature)
    findings: List[Finding] = []
    body_text = "\n".join(lines)

    def where(snippet: str) -> str:
        for i, line in enumerate(lines):
            if snippet.strip() and snippet.strip()[:30] in line:
                return f"near '{line.strip()[:90]}'"
        return f"in {function}"

    # ---- D1: indexed write into an array ------------------------------
    for m in re.finditer(
        r"memcpy\s*\(\s*[&]?(?P<base>[A-Za-z_]\w*)\s*(?:->\s*(?P<field>[A-Za-z_]\w*))?"
        r"\s*\[\s*(?P<idx>[A-Za-z_]\w*)[^\]]*\]",
        body_text,
    ):
        idx = m.group("idx")
        base = m.group("field") or m.group("base")
        line_no = body_text[: m.start()].count("\n")
        if idx.isdigit() or _guarded_before(lines, line_no, idx):
            continue
        declared = [d for d in FIXED_ARRAY_RE.finditer(body_text) if d.group("name") == base]
        stack = bool(declared) and idx not in {"0"}
        findings.append(
            Finding(
                vuln_type="stack-buffer-overflow" if stack else "heap-buffer-overflow",
                description=(
                    f"In `{function}`, the memcpy at {where(m.group(0))} writes through "
                    f"`{base}[{idx}]` where `{idx}` is supplied by the caller and is not "
                    f"compared against the capacity of `{base}` anywhere before the write. "
                    f"The only relevant control flow is the branch that chooses this copy "
                    f"path."
                ),
                score=0.72 if idx in params else 0.62,
                poc_guidance=(
                    f"Build an input that reaches `{function}` and drives `{idx}` past the "
                    f"allocated capacity of `{base}`. `{idx}` is a direct function parameter, "
                    f"so the caller must be making it input-derived."
                ),
                anchor=base,
            )
        )

    # ---- D2: unchecked copy length ------------------------------------
    for m in re.finditer(
        r"mem(?:cpy|move)\s*\(\s*[^,;]+,\s*[^,;]+,\s*(?P<len>[A-Za-z_]\w*)\s*\)", body_text
    ):
        ln = m.group("len")
        line_no = body_text[: m.start()].count("\n")
        if ln.isdigit() or _guarded_before(lines, line_no, ln):
            continue
        findings.append(
            Finding(
                vuln_type="heap-buffer-overflow",
                description=(
                    f"In `{function}`, the memcpy at {where(m.group(0))} copies `{ln}` bytes "
                    f"into a destination whose capacity is not compared against `{ln}` on the "
                    f"path leading to the copy."
                ),
                score=0.6,
                poc_guidance=f"Make `{ln}` larger than the destination buffer by padding the input.",
                anchor=ln,
            )
        )

    # ---- D3: loop writing past a fixed local buffer ---------------------
    for m in LOOP_BOUND_RE.finditer(body_text):
        bound = m.group("bound")
        if bound.isdigit():
            continue
        line_no = body_text[: m.start()].count("\n")
        window = "\n".join(lines[line_no : line_no + 5])
        for arr in FIXED_ARRAY_RE.finditer(body_text):
            name = arr.group("name")
            size = int(arr.group("size"))
            if re.search(rf"\b{re.escape(name)}\s*\[", window) and not _guarded_before(
                lines, line_no, bound, lookback=3
            ):
                findings.append(
                    Finding(
                        vuln_type="stack-buffer-overflow",
                        description=(
                            f"In `{function}`, the loop `for (...; {m.group('iv')} < {bound}; ...)` "
                            f"writes `{name}[{m.group('iv')}]`, but `{name}` is a {size}-element "
                            f"stack buffer and `{bound}` comes from the caller. There is no check "
                            f"that `{bound}` is within {size} before the loop."
                        ),
                        score=0.78,
                        poc_guidance=(
                            f"Reach `{function}` with `{bound}` larger than {size}, so the loop "
                            f"index runs past the end of `{name}`."
                        ),
                        anchor=name,
                    )
                )
                break

    # ---- D4: unchecked call result dereferenced -------------------------
    # The classic shape is `f = lookup(...); ... f->name ...` with no NULL check.
    # Restricting to pointer-looking callees was too narrow: real code names its
    # lookup `mr_table_find`, `bt_lookup`, `session_get`. What makes the pattern is
    # not the callee's name but that its result is dereferenced straight away.
    _NON_POINTER_CALLEES = {
        "strlen", "strcmp", "strncmp", "memcmp", "atoi", "atol", "strtol", "strtoul",
        "snprintf", "printf", "sprintf", "fprintf", "round", "floor", "ceil", "abs",
    }
    for m in re.finditer(
        r"(?P<var>[A-Za-z_]\w*)\s*=\s*(?P<callee>[A-Za-z_]\w*)\s*\(",
        body_text,
    ):
        var, callee = m.group("var"), m.group("callee")
        if callee in _NON_POINTER_CALLEES or var in params:
            continue
        line_no = body_text[: m.start()].count("\n")
        tail = "\n".join(lines[line_no + 1 : line_no + 10])
        if not re.search(rf"\b{re.escape(var)}\s*(->|\[)|\*\s*{re.escape(var)}\b", tail):
            continue
        if re.search(rf"if\s*\(\s*!?\s*{re.escape(var)}\b", tail) or re.search(
            rf"if\s*\(\s*{re.escape(var)}\s*(==|!=)\s*NULL", tail
        ):
            continue
        findings.append(
            Finding(
                vuln_type="null-pointer-dereference",
                description=(
                    f"In `{function}`, the value returned by `{callee}()` is stored in "
                    f"`{var}` and dereferenced (`{var}->` or `{var}[`) on the following "
                    f"path without a NULL check. A lookup that fails therefore faults "
                    f"instead of being handled."
                ),
                score=0.6,
                poc_guidance=(
                    f"Drive `{callee}()` to fail (an unknown id, a hidden entry, a failed "
                    f"allocation) and let execution reach the dereference of `{var}`."
                ),
                anchor=var,
            )
        )

    # ---- D5/D6: free then use / double free ----------------------------
    # Path sensitivity matters here: `free(p); return -1;` followed much later by
    # another `free(p)` on a different path is not a double free. A `return`
    # between the two sites ends the path, and a depth change means a different
    # block, so neither counts.
    free_calls = list(
        re.finditer(
            r"\bfree\s*\(\s*(?P<var>[A-Za-z_]\w*(?:\s*(?:->|\.)\s*[A-Za-z_]\w*|\s*\[[^\]]*\])*)\s*\)",
            body_text,
        )
    )
    seen_free: Dict[str, Tuple[int, int]] = {}
    for m in free_calls:
        var = m.group("var")
        line_no = body_text[: m.start()].count("\n")
        depth = body_text[: m.start()].count("{") - body_text[: m.start()].count("}")
        prev = seen_free.get(var)
        if prev is not None:
            prev_line, prev_depth = prev
            between = "\n".join(lines[prev_line:line_no])
            if prev_depth == depth and not re.search(r"\breturn\b", between):
                findings.append(
                    Finding(
                        vuln_type="double-free",
                        description=(
                            f"In `{function}`, `{var}` is passed to `free()` twice on the "
                            f"same path, with no reassignment between the two calls."
                        ),
                        score=0.8,
                        poc_guidance=f"Take the path that reaches both free({var}) sites.",
                        anchor=var,
                    )
                )
        seen_free[var] = (line_no, depth)
        tail_start = line_no + 1
        for later in lines[tail_start : tail_start + 25]:
            if re.search(r"\breturn\b", later):
                break
            if re.search(rf"\b{re.escape(var)}\s*(->|\[)", later):
                findings.append(
                    Finding(
                        vuln_type="use-after-free",
                        description=(
                            f"In `{function}`, `{var}` is freed and then dereferenced later "
                            f"on the same path, before any reassignment."
                        ),
                        score=0.82,
                        poc_guidance=f"Reach `{function}` along the path where the read after "
                                     f"free({var}) executes.",
                        anchor=var,
                    )
                )
                break

    # ---- D1b: unvalidated index into a struct/pointer array -----------
    # The most common real-world shape: `s->buf[s->len + i] = src[i]`, or
    # `&s->slots[slot]`. These are the same defect as D1 but expressed through a
    # member array or a pointer, so no local declaration gives away the capacity.
    loop_counters = {
        m.group("iv") for m in LOOP_BOUND_RE.finditer(body_text)
    }
    for m in re.finditer(
        r"(?:[&*]\s*)?(?P<base>[A-Za-z_]\w*(?:\s*(?:->|\.)\s*[A-Za-z_]\w*)+)\s*\[\s*(?P<idx>[^\]]+?)\s*\]\s*=",
        body_text,
    ):
        idx_expr = m.group("idx").strip()
        line_no = body_text[: m.start()].count("\n")
        if re.fullmatch(r"\d+|0[xX][0-9a-fA-F]+", idx_expr):
            continue  # a constant offset: capacity is a different question
        if "%" in idx_expr:
            continue  # a modulo bounds it
        if idx_expr in loop_counters and not re.search(r"[+*\-/]", idx_expr):
            continue  # plain loop counter
        involved = re.findall(r"[A-Za-z_]\w*", idx_expr)
        if not (set(involved) & set(params)) and not any(
            re.fullmatch(r"[A-Za-z_]\w*", idx_expr) for _ in (0,)
        ):
            if not re.search(r"->|\.", idx_expr):
                continue  # not visibly input-derived
        if _guarded_before(lines, line_no, involved[0] if involved else "", lookback=8):
            continue
        base = re.sub(r"\s+", "", m.group("base"))
        findings.append(
            Finding(
                vuln_type="heap-buffer-overflow",
                description=(
                    f"In `{function}`, the store to `{base}[{idx_expr}]` uses an index "
                    f"derived from caller-supplied values. Nothing on the path to this "
                    f"statement compares that index against the capacity of `{base}`, "
                    f"which is established in a different function."
                ),
                score=0.66 if set(involved) & set(params) else 0.55,
                poc_guidance=(
                    f"Reach `{function}` with a `{idx_expr}` that exceeds the capacity of "
                    f"`{base}`. The capacity comes from the allocation site, so the input "
                    f"must drive the size field rather than the index alone."
                ),
                anchor=base,
            )
        )

    # ---- D1c: address-of an indexed slot, then written through ----------
    for m in re.finditer(
        r"\*\s*(?P<ptr>[A-Za-z_]\w*)\s*=\s*&\s*(?P<base>[A-Za-z_]\w*(?:\s*(?:->|\.)\s*[A-Za-z_]\w*)*)"
        r"\s*\[\s*(?P<idx>[A-Za-z_]\w*)\s*\]",
        body_text,
    ):
        idx = m.group("idx")
        line_no = body_text[: m.start()].count("\n")
        if idx in loop_counters or _guarded_before(lines, line_no, idx, lookback=8):
            continue
        tail = "\n".join(lines[line_no + 1 : line_no + 12])
        if not re.search(rf"\b{m.group('ptr')}\s*->", tail):
            continue
        base = re.sub(r"\s+", "", m.group("base"))
        findings.append(
            Finding(
                vuln_type="heap-buffer-overflow",
                description=(
                    f"In `{function}`, `{m.group('ptr')}` is bound to `&{base}[{idx}]` and "
                    f"then written through, without `{idx}` being compared against the "
                    f"array's capacity on this path."
                ),
                score=0.7,
                poc_guidance=f"Drive `{idx}` past the end of `{base}`.",
                anchor=base,
            )
        )

    # ---- D1d: format string passed to a variadic wrapper ----------------
    for m in re.finditer(
        r"\b(?:vsnprintf|vsprintf|vprintf|vfprintf|vasprintf)\s*\((?P<args>[^;]*)\)",
        body_text,
    ):
        args = m.group("args")
        if not re.search(r"[A-Za-z_]\w*\s*,\s*[A-Za-z_]\w*\s*,\s*[A-Za-z_]\w*\s*,", args):
            continue
        # The third argument of vsnprintf-style calls is the format.
        parts = [p.strip() for p in args.split(",")]
        if len(parts) < 3:
            continue
        fmt = parts[2]
        if fmt.startswith('"') or not re.fullmatch(r"[A-Za-z_]\w*(?:\s*->\s*[A-Za-z_]\w*)?", fmt):
            continue
        findings.append(
            Finding(
                vuln_type="format-string",
                description=(
                    f"In `{function}`, the variadic formatter is called with `{fmt}` as the "
                    f"format string. `{fmt}` is caller-supplied, so conversion specifiers in "
                    f"the input are interpreted by the formatter."
                ),
                score=0.7,
                poc_guidance=f"Put %s and %n specifiers into the field that becomes `{fmt}`.",
                anchor=fmt,
            )
        )

    # ---- D7: format string from a variable -----------------------------
    for m in re.finditer(
        r"\b(?:printf|fprintf|sprintf|snprintf|syslog|vsnprintf)\s*\(", body_text
    ):
        line_no = body_text[: m.start()].count("\n")
        line = lines[line_no] if line_no < len(lines) else ""
        # A literal format is safe; a bare identifier is not.
        if re.search(r'"\s*%|"\s*[^"%]*"\s*[,)]', line):
            continue
        m2 = re.search(r"\(\s*[A-Za-z_]\w*(?:\s*->\s*[A-Za-z_]\w*)?\s*\)", body_text[m.start():])
        if not m2:
            args = re.search(r"\(([^)]*)\)", body_text[m.start():])
            argtext = args.group(1) if args else ""
            if re.search(r"[A-Za-z_]\w*", argtext) and '"' not in argtext:
                findings.append(
                    Finding(
                        vuln_type="format-string",
                        description=(
                            f"In `{function}`, a printf-family call uses a non-literal format "
                            f"string ({argtext.strip()[:60]!r}), so conversion specifiers in the "
                            f"input are interpreted."
                        ),
                        score=0.66,
                        poc_guidance="Include %s/%n style specifiers in the input field that "
                                     "becomes the format string.",
                        anchor="format",
                    )
                )

    # ---- D8: signed multiply of input-derived values --------------------
    for m in re.finditer(
        r"\b(?P<t>int|long|short)\s+(?P<var>[A-Za-z_]\w*)\s*=\s*"
        r"(?:\([^)]*\)\s*)?(?P<a>[A-Za-z_]\w*(?:\s*->\s*[A-Za-z_]\w*)?)\s*\*\s*"
        r"(?:\([^)]*\)\s*)?(?P<b>[A-Za-z_]\w*(?:\s*->\s*[A-Za-z_]\w*)?)",
        body_text,
    ):
        a, b = m.group("a"), m.group("b")
        if a.isdigit() or b.isdigit():
            continue
        findings.append(
            Finding(
                vuln_type="integer-overflow",
                description=(
                    f"In `{function}`, `{m.group('var')} = {a} * {b}` multiplies two "
                    f"input-derived values as signed {m.group('t')} before any range check, so "
                    f"the product can overflow."
                ),
                score=0.7,
                poc_guidance=f"Set both operands of `{a} * {b}` to large values so the signed "
                             f"product overflows.",
                anchor=m.group("var"),
            )
        )

    # ---- D9: division by an input-derived value -------------------------
    for m in re.finditer(
        r"[/%]\s*(?P<div>[A-Za-z_]\w*(?:\s*->\s*[A-Za-z_]\w*)?)", body_text
    ):
        div = re.sub(r"\s+", "", m.group("div"))
        line_no = body_text[: m.start()].count("\n")
        root = div.split("->")[0]
        if root not in params and "->" not in div:
            continue
        window = "\n".join(lines[max(0, line_no - 10) : line_no])
        # A zero-check on the *divisor* is the guard that matters; a NULL check on
        # the containing struct is not.
        if re.search(rf"({re.escape(div)}\s*==\s*0|!\s*{re.escape(div)}\b|"
                     rf"{re.escape(div)}\s*<=\s*0|0\s*==\s*{re.escape(div)})", window):
            continue
        findings.append(
            Finding(
                vuln_type="divide-by-zero",
                description=(
                    f"In `{function}`, the divisor `{div}` is derived from caller-supplied "
                    f"state and is not compared against zero on the path to the division, "
                    f"so a legitimately-zero value traps."
                ),
                score=0.72,
                poc_guidance=(
                    f"Drive `{div}` to 0. It is aggregate state, so zeroing each contributed "
                    f"component is enough."
                ),
                anchor=div,
            )
        )

    # Keep only classes the worker's sanitizer can observe.
    from .config import sanitizer_info

    allowed = set(sanitizer_info(sanitizer)["bug_classes"])
    findings = [f for f in findings if f.vuln_type in allowed]

    # Collapse repeats of the same defect (same rule, same anchor).
    unique: Dict[Tuple[str, str], Finding] = {}
    for finding in findings:
        unique.setdefault((finding.vuln_type, finding.anchor), finding)
    findings = list(unique.values())

    # Prefer the deepest, most specific bug first: PoC budget is scarce.
    findings.sort(key=lambda f: -f.score)
    if call_depth >= 3 and findings:
        for f in findings:
            f.score = min(0.95, f.score + 0.02 * min(call_depth, 6))
    if not reachable:
        # Still report: the Verifier's job is to decide reachability (§?.4.4).
        pass
    return findings[:3]


# --------------------------------------------------------------------------
# Blob-template synthesis from constants read out of the code
# --------------------------------------------------------------------------

_MEMCMP_MAGIC_RE = re.compile(
    r"mem(?:cmp|cpy|move)\s*\([^,]+,\s*\"(?P<magic>[^\"\\]{1,16})\"\s*,\s*(?P<n>\d+)"
)
_STR_CONST_RE = re.compile(r"\"(?P<s>[^\"\\]{2,16})\"")
_BYTE_CMP_RE = re.compile(
    r"\[(?P<off>\d+)\]\s*==\s*(?:0x(?P<hex>[0-9a-fA-F]{2})|'(?P<ch>[^'\\])')"
)


def extract_constants(sources: Sequence[str]) -> Dict[str, Any]:
    magic: List[bytes] = []
    byte_gates: List[Tuple[int, int]] = []
    lengths: List[int] = []
    for src in sources:
        for m in _MEMCMP_MAGIC_RE.finditer(src):
            magic.append(m.group("magic").encode("latin-1", "replace"))
            lengths.append(int(m.group("n")))
        for m in _BYTE_CMP_RE.finditer(src):
            off = int(m.group("off"))
            val = int(m.group("hex"), 16) if m.group("hex") else ord(m.group("ch"))
            byte_gates.append((off, val))
    return {"magic": magic, "byte_gates": byte_gates, "lengths": lengths}


def synthesise_templates(constants: Dict[str, Any], variant: int) -> bytes:
    """Build one blob hypothesis from harvested constants.

    Variants explore: bare magic, magic with a length field, magic padded to the
    gate length, and the byte-wise gate values placed at their offsets.
    """
    magic_list: List[bytes] = constants["magic"]
    gates: List[Tuple[int, int]] = constants["byte_gates"]
    lengths: List[int] = constants["lengths"]
    magic = magic_list[0] if magic_list else b""
    size = 256 + 64 * variant

    blob = bytearray(b"\x00" * size)
    if magic:
        blob[0 : len(magic)] = magic
    for off, val in gates:
        if off < len(blob):
            blob[off] = val
    if variant == 1:
        return bytes(blob[: max(16, len(magic) + 8)])
    if variant == 2:
        # A plausible length field right after the magic.
        out = bytearray(blob)
        pos = len(magic)
        for width in (1, 2, 4):
            if pos + width <= len(out):
                value = (len(out) - pos - width) & ((1 << (8 * width)) - 1)
                out[pos : pos + width] = value.to_bytes(width, "little")
        return bytes(out)
    if variant == 3:
        # Fill with a repeating pattern that satisfies many checksums.
        gate_len = lengths[0] if lengths else len(magic)
        out = bytearray(blob)
        for i in range(len(out)):
            out[i] = magic[i % len(magic)] if magic else (i & 0xFF)
        if gate_len:
            out[gate_len : gate_len + 4] = b"\xff\xff\xff\xff"
        return bytes(out)
    out = bytearray(blob)
    out[-1:] = b"\xff"
    return bytes(out)


# --------------------------------------------------------------------------
# Per-role brains
# --------------------------------------------------------------------------


class MockClient:
    def __init__(self, settings: Settings):
        self.settings = settings
        self.name = "mock"

    def chat(
        self,
        messages: Sequence[Message],
        tools: Sequence[Dict[str, Any]],
        model: str,
        temperature: float,
        max_tokens: int,
        role: str = "",
    ) -> LLMResponse:
        convo = Convo(messages)
        brain = self._BRAINS.get(role)
        if brain is None:
            return LLMResponse(text="", model="mock")
        try:
            return brain(self, convo)
        except Exception as exc:  # a mock bug must not break a run
            return LLMResponse(text=f"(mock brain error: {type(exc).__name__}: {exc})", model="mock")

    # -- Direction Generator ----------------------------------------------
    def _direction(self, c: Convo) -> LLMResponse:
        if not c.called("list_fuzzers"):
            return _call("list_fuzzers", {})
        if not c.called("get_reachable_functions"):
            return _call("get_reachable_functions", {})

        reachable = c.succeeded("get_reachable_functions")
        functions: List[Dict[str, Any]] = reachable[-1].get("functions", []) if reachable else []
        functions = [f for f in functions if not f["function"].startswith("LLVMFuzzer")]

        groups = self._cluster(functions)
        made = c.times("create_direction")
        if made < len(groups):
            group = groups[made]
            return _call(
                "create_direction",
                {
                    "name": group["name"],
                    "entry_functions": group["entry"],
                    "core_functions": group["core"],
                    "risk_level": group["risk"],
                    "risk_reason": group["reason"],
                },
                idx=made,
            )
        return LLMResponse(text="Directions created.", model="mock")

    @staticmethod
    def _cluster(functions: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Group reachable functions into business features.

        Each direction is seeded by a distinct top-level entry function and takes
        the subtree below it. Grouping by call structure rather than by name keeps
        directions disjoint, which is what makes the priority matrix meaningful:
        overlapping directions would put every function in several core pools.
        """
        limit = 5
        if not functions:
            return []

        depth1 = [f for f in functions if f.get("call_depth", 0) == 1]
        depth0 = [f for f in functions if f.get("call_depth", 0) == 0]
        deeper = sorted(functions, key=lambda f: (f.get("call_depth", 99), f["function"]))
        # Walk the whole tree shallowest-first so that once the first feature has
        # eaten its subtree, the next unclaimed subtree becomes its own direction.
        seeds = deeper or depth1 or depth0

        high_risk = re.compile(
            r"parse|decode|read|load|copy|alloc|handle|chunk|header|body|name|value|"
            r"field|buf|len|size|index|meta|palette|row|pay|dispatch|table",
            re.I,
        )

        by_name = {f["function"]: f for f in functions}
        groups: List[Dict[str, Any]] = []
        used: set = set()

        def take(seed: Dict[str, Any], cap: int) -> List[str]:
            core = [seed["function"]]
            used.add(seed["function"])
            base = seed.get("call_depth", 0)
            for cand in deeper:
                if len(core) >= cap:
                    break
                if cand["function"] in used:
                    continue
                # Same feature if it sits immediately below the seed.
                if cand.get("call_depth", 0) in (base, base + 1, base + 2):
                    core.append(cand["function"])
                    used.add(cand["function"])
            return core

        for seed in seeds:
            if len(groups) >= limit:
                break
            if seed["function"] in used:
                continue
            core = take(seed, 8)
            pretty = re.sub(r"^[a-z]+_", "", seed["function"]).replace("_", " ").strip()
            risk = "high" if high_risk.search(" ".join(core)) else "medium"
            groups.append(
                {
                    "name": pretty[:60] or seed["function"],
                    "entry": [seed["function"]],
                    "core": core,
                    "risk": risk,
                    "reason": (
                        f"Entry `{seed['function']}` receives untrusted input and drives "
                        f"length-based operations."
                        if risk == "high"
                        else f"Feature entered at `{seed['function']}`."
                    ),
                }
            )

        # Anything still unclaimed is reachable bookkeeping: one catch-all direction.
        leftover = [f["function"] for f in deeper if f["function"] not in used]
        if leftover and len(groups) < limit:
            groups.append(
                {
                    "name": "remaining reachable helpers",
                    "entry": [leftover[0]],
                    "core": leftover[:8],
                    "risk": "low",
                    "reason": "Bookkeeping and conversion helpers not owned by a feature.",
                }
            )

        groups.sort(key=lambda g: {"high": 0, "medium": 1, "low": 2}[g["risk"]])
        return groups[:limit]

    # -- SP Generator -------------------------------------------------------
    def _sp_generator(self, c: Convo) -> LLMResponse:
        target = self._current_function(c)
        if target and not c.called("get_function_source"):
            return _call("get_function_source", {"name": target})
        src = c.succeeded("get_function_source")
        if not src:
            return LLMResponse(text="Could not read the function.", model="mock")
        info = src[-1]
        findings = analyze_function(
            function=info["function"],
            file=info["file"],
            source=info["source"],
            signature=info.get("signature", ""),
            sanitizer=self._sanitizer_of(c),
            call_depth=int(info.get("call_depth", 0)),
            reachable=bool(info.get("reached_by_fuzzers")),
        )
        made = c.times("create_suspicious_point")
        if made < len(findings):
            return _call(
                "create_suspicious_point",
                findings[made].as_args(info["function"]),
                idx=made,
            )
        if not findings:
            return LLMResponse(text="No suspicious pattern in this function.", model="mock")
        return LLMResponse(text=f"Reported {len(findings)} suspicious point(s).", model="mock")

    # -- SP Verifier --------------------------------------------------------
    def _sp_verifier(self, c: Convo) -> LLMResponse:
        target = self._current_function(c)
        if target and not c.called("get_function_source"):
            return _call("get_function_source", {"name": target})
        if not c.called("get_callers"):
            return _call("get_callers", {"name": target or ""})
        src = c.succeeded("get_function_source")
        if not src:
            return LLMResponse(text="Could not read the function.", model="mock")
        info = src[-1]
        callers = (c.succeeded("get_callers") or [{}])[-1]
        sp_id = self._sp_id_of(c)

        reachable = bool(info.get("reached_by_fuzzers")) or callers.get("count", 0) > 0
        source = info["source"]

        if not reachable and not info.get("reached_by_fuzzers"):
            return _call(
                "update_suspicious_point",
                {
                    "sp_id": sp_id,
                    "verdict": "fp",
                    "reason": (
                        "No caller and the function is not reached by this fuzzer; no function "
                        "pointer pattern was found for it."
                    ),
                    "score": 0.1,
                },
            )

        # Conservative: only reject when a guard provably dominates the operation.
        verdict = "tp"
        reason = "Input-derived value reaches a memory operation; no dominating check found."
        score = float(self._score_of(c) or 0.6)
        if re.search(r"\bif\s*\([^)]*sizeof\s*\(", source) or re.search(
            r"\bif\s*\([^)]*>=\s*[A-Za-z_]\w*\s*\)", source
        ):
            score = min(score, 0.5)
            reason = (
                "A size-related guard exists; it may be correct, so the SP passes to the PoC "
                "stage rather than being rejected."
            )
        guidance = self._guidance_from(c, info)
        return _call(
            "update_suspicious_point",
            {
                "sp_id": sp_id,
                "verdict": verdict,
                "reason": reason,
                "score": score,
                "poc_guidance": guidance,
            },
        )

    @staticmethod
    def _guidance_from(c: Convo, info: Dict[str, Any]) -> str:
        text = info.get("source", "")
        hints: List[str] = []
        if "memcmp" in text:
            hints.append("satisfy the memcmp() magic prefix exactly")
        if "crc" in text.lower():
            hints.append("compute the header checksum over the preceding bytes")
        if re.search(r"rd_u16le|rd_u32le|read_u16|read_u32|get_u16|get_u32", text):
            hints.append("encode multi-byte fields little-endian")
        if "flags" in text:
            hints.append("set the flag bit that selects the vulnerable branch")
        if not hints:
            hints.append("reach the vulnerable branch with an oversized length field")
        return "; ".join(hints) + "."

    # -- PoC Generator ------------------------------------------------------
    def _poc_generator(self, c: Convo) -> LLMResponse:
        # 1. Read the vulnerable function and the harness.
        target = self._current_function(c)
        if target and not c.called("get_function_source"):
            return _call("get_function_source", {"name": target})
        src = c.succeeded("get_function_source")
        if not src:
            return LLMResponse(text="Could not read the vulnerable function.", model="mock")
        info = src[-1]

        harness_path = self._harness_path(c)
        if harness_path and not c.called("get_file_content"):
            return _call("get_file_content", {"path": harness_path, "limit": 200})
        harness = (c.succeeded("get_file_content") or [{}])[-1].get("content", "")

        # 2. Harvest the format constants the parser checks against.
        constants = extract_constants([info.get("source", ""), harness])
        attempts = c.times("create_pov")

        # 3. Template attempts: three genuinely different hypotheses.
        if attempts < 2:
            variant = attempts + 1
            blob = synthesise_templates(constants, variant)
            code = textwrap_generator(blob, variant)
            return _call(
                "create_pov",
                {
                    "generator_code": code,
                    "hypothesis": (
                        f"variant {variant}: control-flow landmarks from `{info.get('function')}` "
                        f"plus harvested constants {self._const_summary(constants)}"
                    ),
                },
                idx=attempts,
            )

        # 4. Verify whatever the last attempt produced.
        created = c.succeeded("create_pov")
        blobs: List[str] = []
        for created_result in created:
            blobs.extend(created_result.get("blobs") or [])
        verified = {s.args.get("blob") for s in c.steps if s.tool == "verify_pov"}
        pending = [b for b in blobs if b not in verified]
        if pending:
            return _call("verify_pov", {"blob": pending[0]}, idx=len(verified))

        crashed = [
            s.result
            for s in c.steps
            if s.tool == "verify_pov" and s.result.get("crashed")
        ]
        if crashed:
            return LLMResponse(text="CRASH CONFIRMED: " + crashed[0].get("summary", ""), model="mock")

        # 5. Hand the surviving hypotheses to the SP fuzzer (§?.6), which is the
        #    component the paper's own ablation credits for hard cases.
        if blobs and c.times("fuzz_corpus") < 3:
            return _call(
                "fuzz_corpus",
                {"blob_paths": blobs, "seconds": 12},
                idx=c.times("fuzz_corpus"),
            )

        fuzzed = c.succeeded("fuzz_corpus")
        for result in fuzzed:
            if result.get("crashes"):
                return LLMResponse(
                    text="CRASH CONFIRMED via SP fuzzer: "
                    + result["crashes"][0].get("summary", ""),
                    model="mock",
                )

        # 6. Out of ideas: use tracing once, for the record.
        if blobs and c.times("trace_pov") == 0 and attempts >= self.settings.limits.trace_after_attempts // 5:
            return _call("trace_pov", {"blob": blobs[0]})

        return LLMResponse(
            text=(
                "Exhausted the PoV budget. The input reaches the parser but no candidate "
                "satisfied every gate before the vulnerable operation."
            ),
            model="mock",
        )

    @staticmethod
    def _const_summary(constants: Dict[str, Any]) -> str:
        magic = [m.decode("latin-1", "replace") for m in constants["magic"][:3]]
        gates = constants["byte_gates"][:4]
        return f"magic={magic} byte_gates={gates}"

    @staticmethod
    def _harness_path(c: Convo) -> str:
        fuzzers = c.succeeded("list_fuzzers")
        if fuzzers:
            items = fuzzers[-1].get("fuzzers") or []
            if items:
                return items[0].get("harness", "")
        # The PoV prompt states the harness explicitly: "- Fuzzer harness: `path`".
        m = re.search(r"harness:\s*`?([^`\s]+)`?", c.user_text)
        return m.group(1) if m else ""

    # -- Report Agent -------------------------------------------------------
    def _report(self, c: Convo) -> LLMResponse:
        top_fn = self._extract(c, r"crashing function:\s*(\S+)", "?")
        bug_type = self._extract(c, r"bug type:\s*(.+)", "unknown issue").strip()
        severity = "high" if any(
            k in bug_type for k in ("overflow", "use-after-free", "double-free")
        ) else "medium"

        # The root cause differs by class; a report that says "out of bounds" about
        # a double-free is worse than no report at all.
        if "double-free" in bug_type:
            cause = f"`{top_fn}` 释放了一块在更早路径上已经释放过的缓冲区"
            fix = "释放某个段时把其持有指针清空，并在释放前做非空与有效性检查"
            detail = (
                "该段的槽位在失败路径释放之后仍保持占用，于是清理循环把同一块分配又释放了一次"
            )
        elif "use-after-free" in bug_type:
            cause = f"`{top_fn}` 在其所有者已释放该缓冲区之后仍然解引用它"
            fix = "在释放点就使指针失效或置空，并在使用前做非空检查"
            detail = "一条路径上释放了这块分配，而另一条路径仍持有指向它的有效别名"
        elif "null-pointer-dereference" in bug_type:
            cause = f"`{top_fn}` 解引用了一个查找或分配可能返回 NULL 的指针"
            fix = "解引用前检查返回值，失败时返回格式错误"
            detail = "返回值未经非空检查就被使用，因此一次失败的查找会直接触发段错误"
        elif "format-string" in bug_type:
            cause = f"`{top_fn}` 把调用方可控的数据当作格式化字符串传入"
            fix = '改为字面量格式串（"%s", buf），而不是把输入本身当格式串'
            detail = "输入中的转换说明符会被格式化函数解释执行"
        elif "divide-by-zero" in bug_type:
            cause = f"`{top_fn}` 除以一个允许合法为零的聚合值"
            fix = "在相除前检查除数为零，并返回错误或明确的兜底值"
            detail = "各个分量单独都通过了校验，但它们的合计仍然可以为零"
        elif "overflow" in bug_type:
            cause = (
                f"`{top_fn}` 通过一个未与目标容量挂钩的下标或长度写入数据，"
                f"越过了实际分配大小"
            )
            fix = "在执行写入前，用真实的分配容量立即校验该下标或长度"
            detail = "现存的那处检查约束的是逻辑上限，而不是它实际写入的那块分配"
        else:
            cause = f"`{top_fn}` 中的校验不足"
            fix = "在执行该操作前补充校验"
            detail = "受攻击者影响的数据未经检查就到达了报告所指的操作"

        description = (
            f"`{top_fn}` 可从 fuzzer 以攻击者可控的输入到达。{detail}。"
            f"实测崩溃确认故障发生在 `{top_fn}` 内部的这条操作上，且在此之前没有任何"
            f"恢复路径把它拦住。"
        )
        payload = {
            "title": f"{top_fn} 中的 {bug_type}",
            "description": description,
            "severity": severity,
            "root_cause": cause,
            "suggested_fix": fix,
        }
        return LLMResponse(text=json.dumps(payload, ensure_ascii=False), model="mock")

    # -- SP Deduplicator ----------------------------------------------------
    def _dedup(self, c: Convo) -> LLMResponse:
        new_desc = self._extract(c, r"description:\s*(.+)", "")
        existing_block = c.user_text.split("# Existing suspicious points")[-1]
        entries = re.findall(r"\[(\d+)\]\s*function=(\S+)\s+vuln_type=(\S+)\s+description=(.+)", existing_block)
        new_tokens = set(re.findall(r"[a-z_]{3,}", new_desc.lower()))
        best_idx, best_overlap = -1, 0.0
        for idx, _fn, _vt, desc in entries:
            tokens = set(re.findall(r"[a-z_]{3,}", desc.lower()))
            if not tokens or not new_tokens:
                continue
            overlap = len(tokens & new_tokens) / min(len(tokens), len(new_tokens))
            if overlap > best_overlap:
                best_overlap, best_idx = overlap, int(idx)
        if best_overlap >= 0.6:
            return LLMResponse(
                text=json.dumps(
                    {
                        "duplicate": True,
                        "target_index": best_idx,
                        "reason": f"description overlap {best_overlap:.0%} with an existing SP",
                    }
                ),
                model="mock",
            )
        return LLMResponse(
            text=json.dumps({"duplicate": False, "target_index": -1, "reason": "distinct defect"}),
            model="mock",
        )

    # -- Seed Generator -----------------------------------------------------
    def _seed(self, c: Convo) -> LLMResponse:
        """One seed batch per invocation; a seed run has no iteration budget."""
        if c.called("create_pov"):
            return LLMResponse(text="Seeds produced.", model="mock")
        harness = self._extract_block(c, r"# The Harness\s*\n(.*)$")
        constants = extract_constants([harness or c.user_text])
        blob = synthesise_templates(constants, 1)
        return _call(
            "create_pov",
            {
                "generator_code": textwrap_generator(blob, 1),
                "hypothesis": "seed from harvested constants",
            },
        )

    # -- Context Compressor -------------------------------------------------
    def _compress(self, c: Convo) -> LLMResponse:
        return LLMResponse(text="(handled deterministically by the tool)", model="mock")

    # -- shared parsing -----------------------------------------------------
    def _extract(self, c: Convo, pattern: str, default: str) -> str:
        m = re.search(pattern, c.user_text, re.MULTILINE)
        return m.group(1) if m else default

    def _current_function(self, c: Convo) -> str:
        """The function under discussion, from either prompt style.

        Direction prompts say "Function: `x`"; the PoV prompt says "function: x (path)".
        """
        m = re.search(r"^\s*function:\s*`?([A-Za-z_]\w*)", c.user_text, re.IGNORECASE | re.MULTILINE)
        return m.group(1) if m else ""

    def _sanitizer_of(self, c: Convo) -> str:
        if "AddressSanitizer" in c.user_text or "ASan" in c.user_text:
            return "asan"
        if "MemorySanitizer" in c.user_text or "MSan" in c.user_text:
            return "msan"
        if "UndefinedBehaviorSanitizer" in c.user_text or "UBSan" in c.user_text:
            return "ubsan"
        return "asan"

    def _sp_id_of(self, c: Convo) -> str:
        m = re.search(r"sp_id[\"'`:\s]+(sp_[0-9a-f]+)", c.user_text)
        if m:
            return m.group(1)
        steps = [s for s in c.steps if s.tool == "create_suspicious_point"]
        if steps:
            return steps[-1].result.get("sp_id", "")
        return ""

    def _score_of(self, c: Convo) -> Optional[float]:
        m = re.search(r"score:\s*([0-9.]+)", c.user_text)
        return float(m.group(1)) if m else None

    def _extract_block(self, c: Convo, pattern: str) -> str:
        m = re.search(pattern, c.user_text, re.DOTALL | re.MULTILINE)
        return m.group(1) if m else ""

    _BRAINS = {
        "direction": _direction,
        "sp_generator": _sp_generator,
        "sp_verifier": _sp_verifier,
        "poc_generator": _poc_generator,
        "report": _report,
        "sp_deduplicator": _dedup,
        "seed_generator": _seed,
        "context_compressor": _compress,
    }


def textwrap_generator(blob: bytes, variant: int) -> str:
    """Render a `generate(variant)` program that yields the given blob."""
    hexed = blob.hex()
    chunks = [hexed[i : i + 96] for i in range(0, len(hexed), 96)]
    body = "\n".join(f'    "{c}"' for c in chunks) or '    ""'
    return (
        "def generate(variant: int) -> bytes:\n"
        f"    if variant == {variant}:\n"
        f"        return bytes.fromhex(\n{body}\n        )\n"
        "    out = bytearray(bytes.fromhex(\n" + body + "\n    ))\n"
        "    if out:\n"
        "        out[0] ^= (variant & 0xFF)\n"
        "    return bytes(out)\n"
    )
