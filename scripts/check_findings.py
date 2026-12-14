#!/usr/bin/env python3
"""核对发现文件:必填字段与章节是否齐全,缺陷链引用的代码是否真实存在。

用法: python3 check_findings.py <发现文件或目录> --repo <repo>
退出码: 0 通过(可能有警告);1 有错误
"""
import argparse
import re
import sys
from pathlib import Path

from _common import inside

FIELDS = ["id", "title", "status", "severity", "cwe", "commit"]
ALWAYS = ["摘要", "攻击者与前置条件", "缺陷链", "根因", "发现过程", "影响", "修复建议", "证伪记录"]
CONFIRMED = ["复现步骤", "反向对照"]
ADVISED = ["回归测试", "变体排查"]
STEP = re.compile(r"^\s*\d+\.\s*\[(?P<role>[^\]]+)\]\s*`(?P<path>[^`]+):(?P<line>\d+)`\s*(?:—|--|-)\s*(?P<tick>`+)\s?(?P<code>.+?)\s?(?P=tick)\s*$")


def parse(text):
    meta, body = {}, text
    m = re.match(r"\A---\s*\n(.*?)\n---\s*\n", text, re.S)
    if m:
        body = text[m.end():]
        for line in m.group(1).splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                meta[k.strip()] = v.strip()
    sections, current, fenced = {}, None, False
    for line in body.splitlines():
        if line.lstrip().startswith("```"):
            fenced = not fenced
        h = None if fenced else re.match(r"^##\s+(.+?)\s*$", line)
        if h:
            current = h.group(1)
            sections[current] = []
        elif current:
            sections[current].append(line)
    return meta, {k: re.sub(r"<!--.*?-->", "", "\n".join(v), flags=re.S).strip() for k, v in sections.items()}


def check(path, repo):
    errors, warns = [], []
    meta, sec = parse(path.read_text(encoding="utf-8", errors="replace"))
    for f in FIELDS:
        if not meta.get(f) or meta[f].startswith("<"):
            errors.append(f"缺少字段 {f}")
    status = meta.get("status", "")
    if status not in ("confirmed", "likely", "needs-review"):
        errors.append("status 须为 confirmed / likely / needs-review")
    if meta.get("severity") not in ("critical", "high", "medium", "low"):
        errors.append("severity 须为 critical / high / medium / low")
    for s in ALWAYS + (CONFIRMED if status == "confirmed" else []):
        if not sec.get(s):
            errors.append(f"缺少章节或内容为空: {s}")
    for s in ADVISED:
        if not sec.get(s):
            warns.append(f"建议补充: {s}")
    if status == "confirmed" and sec.get("复现步骤") and "```" not in sec["复现步骤"]:
        errors.append("confirmed 的复现步骤需包含可复制的代码块")

    roles = []
    for line in sec.get("缺陷链", "").splitlines():
        if not re.match(r"^\s*\d+\.\s*\[", line):
            continue
        m = STEP.match(line)
        if not m:
            errors.append(f"缺陷链格式无法解析: {line.strip()[:80]}")
            continue
        roles.append(m["role"])
        target = repo / m["path"]
        ref = f"{m['path']}:{m['line']}"
        if not inside(target, repo) or not target.is_file():
            errors.append(f"文件不存在或在仓库外: {m['path']}")
            continue
        lines = target.read_text(encoding="utf-8", errors="replace").split("\n")
        n, code = int(m["line"]), m["code"].strip()
        if 0 < n <= len(lines) and code in lines[n - 1]:
            continue
        found = [i for i, s in enumerate(lines, 1) if code in s]
        errors.append(f"{ref} 与所引代码不符" + (f"(实际在第 {found[:5]} 行)" if found else "(文件中找不到该代码)"))
    for need in ("入口", "触发点"):
        if need not in roles:
            errors.append(f"缺陷链缺少 [{need}]")
    return errors, warns


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("findings")
    ap.add_argument("--repo", required=True)
    a = ap.parse_args()
    repo, target = Path(a.repo).resolve(), Path(a.findings)
    files = [target] if target.is_file() else sorted(target.glob("*.md"))
    if not repo.is_dir():
        sys.exit(f"仓库目录不存在: {repo}")
    if not files:
        print("没有发现文件")
        return
    bad = 0
    for f in files:
        errors, warns = check(f, repo)
        print(f"{'FAIL' if errors else 'OK  '} {f.name}")
        for e in errors:
            print(f"  错误: {e}")
        for w in warns:
            print(f"  警告: {w}")
        bad += bool(errors)
    print(f"{len(files)} 个文件,{bad} 个未通过")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
