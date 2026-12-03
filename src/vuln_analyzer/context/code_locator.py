"""Context Locator (deterministic layer): is a vulnerable package actually
imported and used by the target repo?

This is deliberately grep/regex-level static matching, not a full import/call
graph (see ARCHITECTURE.md section 2 - "MVP 先用最簡單能動的方法"). It only has
to be good enough to hand the LLM a real usage snippet; it never decides
whether a CVE exists.
"""

import re
from pathlib import Path

from vuln_analyzer.models import ContextInfo

SOURCE_EXTENSIONS = {".py", ".js", ".jsx", ".ts", ".tsx"}

_PY_IMPORT_RE = re.compile(r"^\s*import\s+(?P<pkg>[\w.]+)(?:\s+as\s+(?P<alias>\w+))?\s*$")
_PY_FROM_RE = re.compile(r"^\s*from\s+(?P<pkg>[\w.]+)\s+import\s+(?P<names>.+)$")
_JS_REQUIRE_RE = re.compile(
    r"(?:const|let|var)\s+(?P<alias>\w+)\s*=\s*require\(\s*['\"](?P<pkg>[\w.\-/]+)['\"]\s*\)"
)
_JS_IMPORT_DEFAULT_RE = re.compile(r"import\s+(?P<alias>\w+)\s+from\s+['\"](?P<pkg>[\w.\-/]+)['\"]")
_JS_IMPORT_NAMED_RE = re.compile(r"import\s*\{(?P<names>[^}]+)\}\s*from\s*['\"](?P<pkg>[\w.\-/]+)['\"]")


def _top_level_package(module_path: str) -> str:
    """"flask.helpers" -> "flask"; "requests" -> "requests"."""
    return module_path.split(".")[0].split("/")[0]


def _aliases_from_name_list(names: str) -> list[str]:
    """Parse "Flask, request as req" into their bound local names ["Flask", "req"]."""
    aliases = []
    for item in names.split(","):
        item = item.strip()
        if not item:
            continue
        parts = item.split(" as ")
        aliases.append(parts[1].strip() if len(parts) > 1 else parts[0].strip())
    return aliases


def _candidates_from_python_line(line: str, package: str) -> list[str]:
    candidates = []
    if m := _PY_IMPORT_RE.match(line):
        if _top_level_package(m["pkg"]) == package:
            candidates.append(m["alias"] or _top_level_package(m["pkg"]))
    if m := _PY_FROM_RE.match(line):
        if _top_level_package(m["pkg"]) == package:
            candidates.extend(_aliases_from_name_list(m["names"]))
    return candidates


def _candidates_from_js_line(line: str, package: str) -> list[str]:
    candidates = []
    for regex in (_JS_REQUIRE_RE, _JS_IMPORT_DEFAULT_RE):
        if (m := regex.search(line)) and _top_level_package(m["pkg"]) == package:
            candidates.append(m["alias"])
    if (m := _JS_IMPORT_NAMED_RE.search(line)) and _top_level_package(m["pkg"]) == package:
        candidates.extend(_aliases_from_name_list(m["names"]))
    return candidates


def _import_candidates(line: str, package: str, suffix: str) -> list[str]:
    if suffix == ".py":
        return _candidates_from_python_line(line, package)
    return _candidates_from_js_line(line, package)


def locate_usage(repo_path: str, package: str) -> ContextInfo:
    """Scan every source file under repo_path for imports of `package` and,
    for each one found, whether the bound name is subsequently used."""
    root = Path(repo_path)
    is_imported = False
    is_called = False
    snippets: list[str] = []

    for path in sorted(root.rglob("*")):
        if not path.is_file() or path.suffix not in SOURCE_EXTENSIONS:
            continue
        lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()

        candidates: set[str] = set()
        import_line_numbers: set[int] = set()
        for i, line in enumerate(lines):
            found = _import_candidates(line, package, path.suffix)
            if found:
                is_imported = True
                import_line_numbers.add(i)
                candidates.update(found)
                snippets.append(f"{path.name}:{i + 1}: {line.strip()}")

        if not candidates:
            continue

        usage_re = re.compile(r"\b(" + "|".join(re.escape(c) for c in candidates) + r")\s*[.(]")
        for i, line in enumerate(lines):
            if i in import_line_numbers:
                continue
            if usage_re.search(line):
                is_called = True
                snippets.append(f"{path.name}:{i + 1}: {line.strip()}")

    return ContextInfo(is_imported=is_imported, is_called=is_called, snippets=snippets)
