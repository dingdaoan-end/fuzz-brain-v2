"""Central configuration: model tiers, agent limits, sanitizer taxonomy.

Everything the paper pins down (Table 1 tiers, Appendix A limits, §5.1 budgets)
lives here as a single dataclass so an experiment can be described by a diff of
one object rather than by scattered constants.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field, replace
from typing import Dict, List, Optional

# --------------------------------------------------------------------------
# Sanitizers (§2.1)
# --------------------------------------------------------------------------

SANITIZERS: Dict[str, Dict[str, object]] = {
    "asan": {
        "name": "AddressSanitizer",
        "short": "ASan",
        "flag": "-fsanitize=address",
        "libfuzzer_flag": "-fsanitize=fuzzer,address",
        # §3.4.3: the SP Generator is sanitizer-aware; this is the pattern list it
        # is told to care about.
        "bug_classes": [
            "heap-buffer-overflow",
            "stack-buffer-overflow",
            "global-buffer-overflow",
            "use-after-free",
            "double-free",
            "null-pointer-dereference",
            "format-string",
            "memory-leak",
        ],
        "description": "buffer overflow, out-of-bounds, use-after-free, double-free",
    },
    "ubsan": {
        "name": "UndefinedBehaviorSanitizer",
        "short": "UBSan",
        # `bounds` and `object-size` are disabled on purpose. They fire on the same
        # out-of-bounds index that AddressSanitizer exists to detect, so leaving them
        # on makes the UBSan worker claim memory bugs that belong to the ASan worker
        # and destroys the (fuzzer, sanitizer) separation of §3.3.2.
        "flag": "-fsanitize=undefined -fno-sanitize=bounds,object-size",
        "libfuzzer_flag": "-fsanitize=fuzzer,undefined",
        "bug_classes": [
            "integer-overflow",
            "shift-out-of-bounds",
            "divide-by-zero",
            "null-pointer-dereference",
            "misaligned-access",
        ],
        "description": "integer overflow, null deref, division by zero, bad shifts",
    },
    "msan": {
        "name": "MemorySanitizer",
        "short": "MSan",
        "flag": "-fsanitize=memory",
        "libfuzzer_flag": "-fsanitize=fuzzer,memory",
        "bug_classes": ["uninitialized-read"],
        "description": "uninitialized memory reads",
    },
}

DEFAULT_SANITIZER = "asan"


# --------------------------------------------------------------------------
# Model tiers (Table 1)
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class TierConfig:
    """One tier of the three-tier model configuration in Table 1.

    `models` is an ordered fallback chain: §4 says a failing primary model is
    retried with alternatives in the same tier.
    """

    name: str
    models: List[str]
    purpose: str

    def chain(self) -> List[str]:
        return list(self.models) if self.models else ["mock"]


@dataclass(frozen=True)
class Tiers:
    t1: TierConfig = field(
        default_factory=lambda: TierConfig(
            "T1",
            ["claude-opus-4-5", "gpt-5.2-pro", "o3"],
            "complex reasoning, strategic planning",
        )
    )
    t2: TierConfig = field(
        default_factory=lambda: TierConfig(
            "T2",
            ["claude-sonnet-4-5", "gpt-5.2", "gemini-3-pro"],
            "code analysis, core agent work",
        )
    )
    t3: TierConfig = field(
        default_factory=lambda: TierConfig(
            "T3",
            ["claude-haiku-4-5", "gpt-5-mini", "gemini-3-flash"],
            "context compression",
        )
    )

    def get(self, tier: str) -> TierConfig:
        tier = tier.upper()
        if tier == "T1":
            return self.t1
        if tier == "T2":
            return self.t2
        if tier == "T3":
            return self.t3
        raise ValueError(f"unknown tier {tier!r}")


# Agent -> tier assignment, verbatim from Table 1.
AGENT_TIERS: Dict[str, str] = {
    "direction": "T1",
    "sp_generator": "T2",
    "sp_deduplicator": "T3",
    "sp_verifier": "T1",
    "poc_generator": "T2",
    "report": "T2",
    "seed_generator": "T2",
    "context_compressor": "T3",
}


# --------------------------------------------------------------------------
# Limits (Appendix A + §5.1)
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class Limits:
    # §3.4.1 "at most 5 directions per worker"
    max_directions_per_worker: int = 5
    # Appendix A, PoC Generator: "Max 40 create_pov calls. Each attempt generates
    # 3 variants. trace_pov available after 15 attempts."
    max_poc_calls: int = 40
    poc_variants_per_attempt: int = 3
    trace_after_attempts: int = 15
    # Appendix A: SP Generator confidence bands.
    min_sp_score: float = 0.30
    # Guards the paper does not state but that its own pathology demands: the
    # sd1-fu-05 challenge produced 487 SPs and timed out (§5.2).
    max_sps_per_worker: int = 400
    max_sps_per_function: int = 8
    # Tool-call budget per agent invocation; the paper's agents are bounded in
    # practice by their API budget, this makes it explicit.
    max_tool_calls_per_agent: int = 60
    max_agent_turns: int = 40

    # §5.1 experiment budgets
    delta_budget_minutes: int = 120
    delta_budget_usd: float = 150.0
    full_budget_minutes: int = 240
    full_budget_usd: float = 400.0

    # Fuzzing
    global_fuzz_seconds: int = 20
    sp_fuzz_round_seconds: int = 10
    max_pov_bytes: int = 65536
    run_timeout_seconds: int = 20


# --------------------------------------------------------------------------
# Ablation switches (RQ3)
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class Ablation:
    """RQ3 configuration switches. `Ablation.full()` is the complete system."""

    name: str = "full"
    use_dast: bool = True
    use_verifier: bool = True
    use_direction: bool = True
    use_global_fuzzer: bool = True
    use_sp_fuzzer: bool = True

    @staticmethod
    def full() -> "Ablation":
        return Ablation()

    @staticmethod
    def named(name: str) -> "Ablation":
        """The six configurations in §5.4 / Table 4."""
        key = name.strip().lower()
        if key in ("full", "fuzzingbrain-v2", "fuzzingbrain_v2"):
            return Ablation()
        if key in ("w/o dast", "wo-dast", "no-dast", "without-dast"):
            return Ablation(name="w/o DAST", use_dast=False)
        if key in ("w/o verifier", "wo-verifier", "no-verifier", "without-verifier"):
            return Ablation(name="w/o Verifier", use_verifier=False)
        if key in ("w/o direction", "wo-direction", "no-direction", "without-direction"):
            return Ablation(name="w/o Direction", use_direction=False)
        if key in ("w/o global fuzzer", "wo-global", "no-global", "without-global"):
            return Ablation(name="w/o Global Fuzzer", use_global_fuzzer=False)
        if key in ("w/o sp fuzzer", "wo-sp", "no-sp", "without-sp"):
            return Ablation(name="w/o SP Fuzzer", use_sp_fuzzer=False)
        raise ValueError(f"unknown ablation {name!r}")

    ALL = (
        "full",
        "w/o DAST",
        "w/o Verifier",
        "w/o Direction",
        "w/o Global Fuzzer",
        "w/o SP Fuzzer",
    )


# --------------------------------------------------------------------------
# Runtime configuration
# --------------------------------------------------------------------------


@dataclass
class Settings:
    """Everything a run needs that is not a paper constant."""

    # LLM
    llm_provider: str = "mock"  # mock | anthropic | openai
    llm_model_override: Optional[str] = None
    llm_api_key: Optional[str] = None
    llm_base_url: Optional[str] = None
    llm_timeout_seconds: float = 120.0
    temperature: float = 0.1  # §4: "Temperature is set to 0.1"
    llm_max_tokens: int = 4096
    seed: int = 0xC0FFEE

    # Execution backend
    backend: str = "wsl"  # wsl | local | docker
    wsl_distro: str = "Ubuntu"
    cc: str = "gcc"
    optimizer: str = "-O1"
    extra_cflags: List[str] = field(default_factory=list)
    work_root: Optional[str] = None  # build/output dir; temp dir when None

    # Fuzz engine
    fuzz_engine: str = "auto"  # auto | builtin | libfuzzer | none

    # Storage
    db_path: Optional[str] = None

    # Tiers / limits / ablation
    tiers: Tiers = field(default_factory=Tiers)
    limits: Limits = field(default_factory=Limits)
    ablation: Ablation = field(default_factory=Ablation)

    # Reporting
    verbose: bool = False

    def with_ablation(self, name: str) -> "Settings":
        return replace(self, ablation=Ablation.named(name))

    @classmethod
    def from_env(cls) -> "Settings":
        s = cls()
        s.llm_provider = os.environ.get("FB2_LLM_PROVIDER", s.llm_provider).lower()
        s.llm_api_key = (
            os.environ.get("FB2_LLM_API_KEY")
            or os.environ.get("ANTHROPIC_API_KEY")
            or os.environ.get("OPENAI_API_KEY")
            or os.environ.get("DEEPSEEK_API_KEY")
        )
        s.llm_base_url = os.environ.get("FB2_LLM_BASE_URL")
        s.llm_model_override = os.environ.get("FB2_LLM_MODEL")
        if os.environ.get("FB2_BACKEND"):
            s.backend = os.environ["FB2_BACKEND"].lower()
        if os.environ.get("FB2_WSL_DISTRO"):
            s.wsl_distro = os.environ["FB2_WSL_DISTRO"]
        if os.environ.get("FB2_DB"):
            s.db_path = os.environ["FB2_DB"]
        if os.environ.get("FB2_FUZZ_ENGINE"):
            s.fuzz_engine = os.environ["FB2_FUZZ_ENGINE"].lower()
        if os.environ.get("FB2_SEED"):
            s.seed = int(os.environ["FB2_SEED"], 0)
        if s.llm_provider == "mock" and s.llm_api_key and os.environ.get(
            "FB2_LLM_PROVIDER"
        ) is None:
            # Convenience: a key present with no explicit provider means "use it".
            s.llm_provider = "anthropic" if s.llm_api_key.startswith("sk-ant") else "openai"
        return s


#: Different tools name the same defect differently. Sanitizer reports, ground-truth
#: manifests and the SP schema all have to agree on one spelling.
VULN_TYPE_ALIASES = {
    "integer-divide-by-zero": "divide-by-zero",
    "integer-div-by-zero": "divide-by-zero",
    "division-by-zero": "divide-by-zero",
    "div-by-zero": "divide-by-zero",
    "heap-use-after-free": "use-after-free",
    "stack-use-after-free": "use-after-free",
    "heap-double-free": "double-free",
    "attempting-double-free": "double-free",
    "null-dereference": "null-pointer-dereference",
    "null-pointer-deref": "null-pointer-dereference",
    "npd": "null-pointer-dereference",
    "integer_overflow": "integer-overflow",
    "signed-integer-overflow": "integer-overflow",
    "unsigned-integer-overflow": "integer-overflow",
    "out-of-bounds-index": "out-of-bounds-index",
    "buffer-overflow": "heap-buffer-overflow",
    "format-string-vulnerability": "format-string",
    "uninitialized-read": "uninitialized-read",
    "uninit-read": "uninitialized-read",
}


def normalise_vuln_type(name: str) -> str:
    """Fold a bug-class spelling into the canonical one used by the SP schema."""
    key = (name or "").strip().lower()
    return VULN_TYPE_ALIASES.get(key, key)


def sanitizer_info(key: str) -> Dict[str, object]:
    try:
        return SANITIZERS[key]
    except KeyError:
        raise ValueError(
            f"unknown sanitizer {key!r}; known: {sorted(SANITIZERS)}"
        ) from None
