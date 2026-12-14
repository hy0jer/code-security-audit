"""脚本公共函数。只读取文件,不导入、不执行目标仓库中的任何内容。"""
import os
import re
from pathlib import Path

SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "vendor", "third_party", "dist",
    "build", "target", "out", ".venv", "venv", "__pycache__", ".tox",
    ".mypy_cache", ".next", ".nuxt", "coverage", ".gradle", "Pods", "obj",
}
LANG_BY_EXT = {
    ".py": "py", ".js": "js", ".jsx": "js", ".ts": "js", ".tsx": "js",
    ".mjs": "js", ".cjs": "js", ".vue": "js", ".svelte": "js",
    ".java": "java", ".kt": "java", ".kts": "java", ".scala": "java",
    ".go": "go", ".php": "php", ".rb": "rb", ".erb": "rb", ".cs": "cs",
    ".cshtml": "cs", ".rs": "rust", ".c": "c", ".h": "c", ".cc": "c",
    ".cpp": "c", ".cxx": "c", ".hpp": "c", ".swift": "swift", ".sol": "sol",
    ".sh": "sh", ".ps1": "ps", ".yml": "yaml", ".yaml": "yaml",
    ".xml": "xml", ".tf": "tf", ".html": "html",
}
MAX_BYTES = 1_500_000
TEST_RE = re.compile(
    r"(^|/)(tests?|__tests__|specs?|testdata|fixtures|examples?|samples?|mocks?|docs?)(/|$)"
    r"|(_test\.go|\.(test|spec)\.[jt]sx?|(^|/)test_[^/]+\.py|_test\.py|_spec\.rb|Tests?\.(java|kt|cs|php))$"
)


def is_test_path(rel):
    return bool(TEST_RE.search(rel))


def lang_of(rel):
    name = os.path.basename(rel)
    if name.startswith("Dockerfile") or name.endswith(".Dockerfile"):
        return "docker"
    return LANG_BY_EXT.get(os.path.splitext(name)[1].lower())


def clean(s, limit=200):
    """仓库内容不可信:压成单行、去控制字符、去反引号后再写入报告。"""
    s = "".join(c if c.isprintable() else " " for c in s).replace("`", "'").strip()
    return s[:limit] + ("…" if len(s) > limit else "")


def walk(root, stats=None):
    """产出 (相对路径, Path)。不跟随符号链接。stats 记录被跳过的内容。"""
    root = Path(root).resolve()
    stats = stats if stats is not None else {}
    stats.setdefault("skipped_dirs", set())
    stats.setdefault("symlinks", [])
    stats.setdefault("large_files", [])
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        keep = []
        for d in sorted(dirnames):
            p = Path(dirpath, d)
            rel = p.relative_to(root).as_posix()
            if p.is_symlink():
                stats["symlinks"].append(rel)
            elif d in SKIP_DIRS:
                if d != ".git":
                    stats["skipped_dirs"].add(rel)
            else:
                keep.append(d)
        dirnames[:] = keep
        for f in sorted(filenames):
            p = Path(dirpath, f)
            rel = p.relative_to(root).as_posix()
            if p.is_symlink():
                stats["symlinks"].append(rel)
                continue
            if not p.is_file():
                continue
            if p.stat().st_size > MAX_BYTES:
                stats["large_files"].append(rel)
                continue
            yield rel, p


def read_text(path):
    try:
        data = path.read_bytes()
    except OSError:
        return None
    if b"\0" in data[:4096]:
        return None
    return data.decode("utf-8", errors="replace")


def inside(child, parent):
    child, parent = Path(child).resolve(), Path(parent).resolve()
    return child == parent or parent in child.parents
