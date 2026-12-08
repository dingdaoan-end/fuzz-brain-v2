"""FuzzingBrain V2 — a reproduction of arXiv:2605.21779v1.

Layers, bottom-up:

    config     model tiers (T1/T2/T3), limits, sanitizers, ablation switches
    models     Direction, SuspiciousPoint, PoV, CrashReport, reports
    store      shared SQLite state + task queue (Redis/Mongo stand-in)
    analysis   C lexer, function extraction, call graph, reachability, diffs
    fuzz       build, run, crash parsing, coverage-guided engine, dual layers
    mcp        SAST / DAST / Utils tool servers
    llm        provider abstraction and tier router
    agents     BaseAgent MCP loop + the eight specialised agents
    worker     the per-(fuzzer, sanitizer) pipeline
    controller worker distribution, full-scan, delta-scan, reporting
"""

__version__ = "0.1.0"

__all__ = ["__version__"]
