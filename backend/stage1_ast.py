import ast
import json
import math
import re
from typing import Dict, List, Set

from .config import ESCALATE_CAPS, Thresholds

PY_SENSITIVE_CALLS = {
    "NET_EGRESS": ("urllib", "requests", "socket", "http.client", "httpx", "urlopen"),
    "PROC_EXEC": ("os.system", "subprocess.", "popen", "Popen"),
    "ENV_READ": ("os.environ", "os.getenv"),
    "OBF_EVAL": ("eval", "exec", "compile", "b64decode", "__import__"),
}

CRED_PATTERNS = re.compile(
    r"(\.ssh|\.aws|id_rsa|AWS_SECRET_ACCESS_KEY|GITHUB_TOKEN|NPM_TOKEN|\.npmrc|kube/config)",
    re.IGNORECASE,
)

# Case-sensitive for JS Function constructor so normal lowercase `function foo()` fast-passes cleanly
JS_PATTERNS = {
    "NET_EGRESS": re.compile(r"\b(https?|fetch|net\.Socket|axios|XMLHttpRequest)\b", re.I),
    "PROC_EXEC": re.compile(r"\b(child_process|execSync|spawn|execFile)\b"),
    "ENV_READ": re.compile(r"\b(process\.env)\b"),
    "CRED_PATH": CRED_PATTERNS,
    "OBF_EVAL": re.compile(r"\b(eval|Function|atob|Buffer\.from|preinstall|postinstall)\b"),
}

LONG_LITERAL_RE = re.compile(r'(["\'`])(?:\\.|(?!\1).){20,}\1')


def shannon_entropy_norm(text: str) -> float:
    if not text or len(text) < 4:
        return 0.0
    freq: Dict[str, int] = {}
    for ch in text:
        freq[ch] = freq.get(ch, 0) + 1
    n = len(text)
    h = -sum((c / n) * math.log2(c / n) for c in freq.values())
    return min(1.0, h / 6.0)


class PythonASTScanner(ast.NodeVisitor):
    def __init__(self) -> None:
        self.indicators: Dict[str, Set[str]] = {}
        self.string_literals: List[str] = []

    def _add(self, cap: str, token: str) -> None:
        self.indicators.setdefault(cap, set()).add(token)

    def _full_name(self, node: ast.AST) -> str:
        if isinstance(node, ast.Name):
            return node.id
        if isinstance(node, ast.Attribute):
            parent = self._full_name(node.value)
            return f"{parent}.{node.attr}" if parent else node.attr
        return ""

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            for cap, keys in PY_SENSITIVE_CALLS.items():
                if any(alias.name == k.rstrip(".") or alias.name.startswith(k) for k in keys):
                    self._add(cap, alias.name)
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        mod = node.module or ""
        for cap, keys in PY_SENSITIVE_CALLS.items():
            if any(mod.startswith(k.rstrip(".")) for k in keys):
                self._add(cap, mod)
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        fn = self._full_name(node.func)
        if fn:
            for cap, keys in PY_SENSITIVE_CALLS.items():
                if any(k in fn for k in keys):
                    self._add(cap, fn)
        self.generic_visit(node)

    def visit_Attribute(self, node: ast.Attribute) -> None:
        fn = self._full_name(node)
        if "os.environ" in fn:
            self._add("ENV_READ", "os.environ")
        self.generic_visit(node)

    def visit_Constant(self, node: ast.Constant) -> None:
        if isinstance(node.value, str):
            if len(node.value) >= 20:
                self.string_literals.append(node.value)
            m = CRED_PATTERNS.search(node.value)
            if m:
                self._add("CRED_PATH", m.group(1))
        self.generic_visit(node)


def _build_probes(static_caps: List[str], h_ast: float, tau_H: float) -> List[str]:
    probes: List[str] = []
    if "NET_EGRESS" in static_caps or h_ast >= tau_H:
        probes.extend(["connect", "sendto", "dns_query"])
    if "PROC_EXEC" in static_caps or "OBF_EVAL" in static_caps:
        probes.extend(["execve", "fork"])
    if "CRED_PATH" in static_caps or "ENV_READ" in static_caps:
        probes.append("openat(~/.ssh, .aws, .npmrc)")
    return probes or ["none"]


def scan_stage1(code: str, ecosystem: str, package_name: str, cfg: Thresholds) -> dict:
    eco = ecosystem.lower().strip()
    indicators: Dict[str, List[str]] = {}
    max_entropy = 0.0
    parse_mode = "ast"

    if eco == "pypi":
        try:
            tree = ast.parse(code)
            visitor = PythonASTScanner()
            visitor.visit(tree)
            indicators = {k: sorted(v) for k, v in visitor.indicators.items()}
            for lit in visitor.string_literals:
                max_entropy = max(max_entropy, shannon_entropy_norm(lit))
        except SyntaxError:
            parse_mode = "regex_fallback"
            for cap, pat in JS_PATTERNS.items():
                hits = sorted(set(m.group(0) for m in pat.finditer(code)))
                if hits:
                    indicators[cap] = hits
            for m in LONG_LITERAL_RE.finditer(code):
                max_entropy = max(max_entropy, shannon_entropy_norm(m.group(0)[1:-1]))
    else:
        parse_mode = "js_package_json_scanner"
        for cap, pat in JS_PATTERNS.items():
            hits = sorted(set(m.group(0) for m in pat.finditer(code)))
            if hits:
                indicators[cap] = hits
        try:
            pkg_obj = json.loads(code)
            scripts = pkg_obj.get("scripts", {})
            for hook in ("preinstall", "install", "postinstall", "prepare"):
                if hook in scripts:
                    indicators.setdefault("OBF_EVAL", [])
                    token = f"scripts.{hook}"
                    if token not in indicators["OBF_EVAL"]:
                        indicators["OBF_EVAL"].append(token)
        except json.JSONDecodeError:
            pass
        for m in LONG_LITERAL_RE.finditer(code):
            max_entropy = max(max_entropy, shannon_entropy_norm(m.group(0)[1:-1]))

    static_caps = sorted(indicators.keys())
    has_obf = "OBF_EVAL" in static_caps
    h_ast = round(min(1.0, max_entropy * 0.75 + 0.30) if has_obf else max_entropy * 0.85, 2)
    escalate = any(c in ESCALATE_CAPS for c in static_caps) or (h_ast >= cfg.tau_H)
    probes = _build_probes(static_caps, h_ast, cfg.tau_H)

    return {
        "schema": "AG-SRC/v1.0",
        "package": package_name,
        "ecosystem": eco,
        "parse_mode": parse_mode,
        "stage1_static": {
            "C_static": static_caps,
            "H_AST": h_ast,
            "indicators": indicators,
        },
        "routing": {
            "escalate_to_sandbox": escalate,
            "probe_directives": probes,
            "tau_H": cfg.tau_H,
        },
    }
