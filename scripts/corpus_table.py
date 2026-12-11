#!/usr/bin/env python3
"""从各 target 的 manifest 直接渲染 AFC-L 语料表。

文档会与数据漂移，所以 `docs/RESULTS.md` 里的语料表是生成的、不是手写的：
`python scripts/corpus_table.py` 打印表格，`--check` 在已提交的副本与 manifest
不一致时返回失败。

    python scripts/corpus_table.py            # 打印表格
    python scripts/corpus_table.py --check    # 若 RESULTS.md 已过期则退出码 1
"""
from __future__ import annotations

import argparse
import os
import sys

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO_ROOT)

from fb2.fuzz import discover_projects  # noqa: E402

BEGIN = "<!-- BEGIN CORPUS TABLE -->"
END = "<!-- END CORPUS TABLE -->"


def render(bench_root: str) -> str:
    projects = discover_projects(bench_root, exclude=("ossfuzz",))
    lines = [
        BEGIN,
        "",
        "| 目标 | 类型 | 缺陷 | Sanitizer | 调用深度 | 困难 |",
        "|---|---|---|---|---|---|",
    ]
    total_bugs = 0
    hard = 0
    for project in projects:
        for bug in project.bugs:
            total_bugs += 1
            if bug.hard:
                hard += 1
            lines.append(
                f"| `{project.name}` | {project.kind} | `{bug.vuln_type}` "
                f"(`{bug.function}`) | {bug.sanitizer} | {bug.depth} | "
                f"{'**是**' if bug.hard else ''} |"
            )
    lines.append("")
    lines.append(
        f"共 {len(projects)} 个目标、{total_bugs} 处预置缺陷，其中 {hard} 处按"
        f"「困难」难度设计。本表由 `scripts/corpus_table.py` 从各 target 的 manifest "
        f"生成，不再手工维护。"
    )
    lines.append(END)
    return "\n".join(lines)


def main(argv: list) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--bench-root", default=os.path.join(REPO_ROOT, "benchmarks"))
    parser.add_argument("--check", action="store_true")
    parser.add_argument(
        "--doc", default=os.path.join(REPO_ROOT, "docs", "RESULTS.md")
    )
    args = parser.parse_args(argv)

    table = render(args.bench_root)
    if not args.check:
        print(table)
        return 0

    with open(args.doc, "r", encoding="utf-8") as f:
        text = f.read()
    if BEGIN not in text or END not in text:
        print(f"{args.doc}：缺少 {BEGIN} / {END} 标记", file=sys.stderr)
        return 1
    start = text.index(BEGIN)
    end = text.index(END) + len(END)
    current = text[start:end]
    if current.strip() != table.strip():
        print("语料表已过期，请重新运行 scripts/corpus_table.py", file=sys.stderr)
        return 1
    print("语料表与 manifest 一致")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
