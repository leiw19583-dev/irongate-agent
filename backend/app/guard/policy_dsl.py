"""Policy-as-Code YAML store and zero-eval Safe Python AST expression evaluator.

Security invariants:
1. NEVER calls Python `eval()`, `exec()`, or `compile()`.
2. Parses `when` predicates via `ast.parse(..., mode="eval")` and traverses ONLY an
   explicit allowlist of safe AST node types (boolean ops, comparisons, literals,
   safe dict attribute/key lookups).
3. Explicitly rejects function calls (`ast.Call`), lambdas, comprehensions,
   imports, and ANY identifier or attribute starting with `_` (blocking dunder
   sandbox escapes such as `().__class__.__subclasses__` or `__import__`).
4. Automatically hot-reloads YAML rules when file `st_mtime_ns` changes.
"""

from __future__ import annotations

import ast
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

MAX_EXPR_LENGTH = 512
MAX_AST_NODES = 64
VALID_EFFECTS = frozenset({"ALLOW", "DENY", "REQUIRE_APPROVAL"})

_ALLOWED_AST_TYPES = (
    ast.Expression,
    ast.BoolOp,
    ast.And,
    ast.Or,
    ast.UnaryOp,
    ast.Not,
    ast.UAdd,
    ast.USub,
    ast.Compare,
    ast.Eq,
    ast.NotEq,
    ast.Lt,
    ast.LtE,
    ast.Gt,
    ast.GtE,
    ast.In,
    ast.NotIn,
    ast.Name,
    ast.Load,
    ast.Attribute,
    ast.Subscript,
    ast.Constant,
    ast.List,
    ast.Tuple,
    ast.Set,
)


class PolicySyntaxError(ValueError):
    """Raised when a policy YAML file or `when` expression violates syntax/security rules."""


@dataclass(frozen=True)
class PolicyRule:
    rule_id: str
    priority: int
    tools: tuple[str, ...]
    when: str
    effect: str
    reason: str
    compiled_ast: ast.Expression

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "id": self.rule_id,
            "priority": self.priority,
            "tools": list(self.tools),
            "when": self.when,
            "effect": self.effect,
            "reason": self.reason,
        }


@dataclass(frozen=True)
class PolicyMatch:
    rule_id: str
    priority: int
    effect: str
    reason: str
    when: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "matched": True,
            "rule_id": self.rule_id,
            "priority": self.priority,
            "effect": self.effect,
            "reason": self.reason,
            "when": self.when,
        }


def compile_safe_expression(expr: str) -> ast.Expression:
    """Parse and strictly validate a boolean policy predicate against the AST allowlist."""
    cleaned = expr.strip()
    if not cleaned:
        raise PolicySyntaxError("Policy 'when' expression must not be empty.")
    if len(cleaned) > MAX_EXPR_LENGTH:
        raise PolicySyntaxError(f"Policy expression exceeds max length ({MAX_EXPR_LENGTH}).")

    try:
        tree = ast.parse(cleaned, mode="eval")
    except SyntaxError as exc:
        raise PolicySyntaxError(f"Invalid policy expression syntax: {exc.msg}") from exc

    node_count = 0
    for node in ast.walk(tree):
        node_count += 1
        if node_count > MAX_AST_NODES:
            raise PolicySyntaxError(f"Policy expression exceeds max AST nodes ({MAX_AST_NODES}).")
        if not isinstance(node, _ALLOWED_AST_TYPES):
            raise PolicySyntaxError(
                f"Disallowed AST node '{type(node).__name__}' in policy expression."
            )
        if isinstance(node, ast.Name) and node.id.startswith("_"):
            raise PolicySyntaxError(f"Disallowed private/dunder identifier '{node.id}'.")
        if isinstance(node, ast.Attribute) and node.attr.startswith("_"):
            raise PolicySyntaxError(f"Disallowed private/dunder attribute '{node.attr}'.")
        if isinstance(node, ast.Constant) and not isinstance(
            node.value, (str, int, float, bool, type(None))
        ):
            raise PolicySyntaxError(f"Disallowed literal type '{type(node.value).__name__}'.")

    return tree


def _safe_compare(op: ast.cmpop, left: Any, right: Any) -> bool:
    if isinstance(op, ast.Eq):
        return bool(left == right)
    if isinstance(op, ast.NotEq):
        return bool(left != right)
    if isinstance(op, ast.In):
        if isinstance(right, (list, tuple, set, str, dict)):
            return left in right
        return False
    if isinstance(op, ast.NotIn):
        if isinstance(right, (list, tuple, set, str, dict)):
            return left not in right
        return True
    # Ordering comparisons are null-safe (missing optional args evaluate to False instead of crash)
    if left is None or right is None:
        return False
    if isinstance(left, bool) or isinstance(right, bool):
        return False
    if not isinstance(left, (int, float, str)) or type(left) is not type(right):
        if not (isinstance(left, (int, float)) and isinstance(right, (int, float))):
            return False
    if isinstance(op, ast.Lt):
        return bool(left < right)
    if isinstance(op, ast.LtE):
        return bool(left <= right)
    if isinstance(op, ast.Gt):
        return bool(left > right)
    if isinstance(op, ast.GtE):
        return bool(left >= right)
    raise PolicySyntaxError(f"Unsupported comparison operator '{type(op).__name__}'.")


def _eval_node(node: ast.AST, context: dict[str, Any]) -> Any:
    if isinstance(node, ast.Expression):
        return _eval_node(node.body, context)
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, ast.Name):
        return context.get(node.id)
    if isinstance(node, ast.List):
        return [_eval_node(elt, context) for elt in node.elts]
    if isinstance(node, ast.Tuple):
        return tuple(_eval_node(elt, context) for elt in node.elts)
    if isinstance(node, ast.Set):
        return {_eval_node(elt, context) for elt in node.elts}
    if isinstance(node, ast.UnaryOp):
        operand = _eval_node(node.operand, context)
        if isinstance(node.op, ast.Not):
            return not bool(operand)
        if isinstance(node.op, ast.USub) and isinstance(operand, (int, float)):
            return -operand
        if isinstance(node.op, ast.UAdd) and isinstance(operand, (int, float)):
            return +operand
        return False
    if isinstance(node, ast.BoolOp):
        if isinstance(node.op, ast.And):
            return all(bool(_eval_node(v, context)) for v in node.values)
        if isinstance(node.op, ast.Or):
            return any(bool(_eval_node(v, context)) for v in node.values)
    if isinstance(node, ast.Compare):
        left = _eval_node(node.left, context)
        for op, comparator in zip(node.ops, node.comparators, strict=True):
            right = _eval_node(comparator, context)
            if not _safe_compare(op, left, right):
                return False
            left = right
        return True
    if isinstance(node, ast.Attribute):
        # Strictly lookup dictionary keys ONLY — never call getattr() on Python objects!
        target = _eval_node(node.value, context)
        if isinstance(target, dict):
            return target.get(node.attr)
        return None
    if isinstance(node, ast.Subscript):
        target = _eval_node(node.value, context)
        key = _eval_node(node.slice, context)
        if isinstance(target, dict):
            return target.get(key)
        if isinstance(target, (list, tuple, str)) and isinstance(key, int):
            return target[key] if -len(target) <= key < len(target) else None
        return None
    raise PolicySyntaxError(f"Unsupported AST node during evaluation: '{type(node).__name__}'.")


def evaluate_safe_expression(expr: str, context: dict[str, Any]) -> bool:
    """Compile and evaluate a single policy predicate safely without `eval()`."""
    tree = compile_safe_expression(expr)
    return bool(_eval_node(tree, context))


def _compile_rules(parsed: Any) -> tuple[str, str, list[PolicyRule]]:
    """Validate a parsed YAML mapping and compile all rules deterministically."""
    if not isinstance(parsed, dict):
        raise PolicySyntaxError("Policy YAML root must be a mapping.")

    raw_rules = parsed.get("rules", [])
    if not isinstance(raw_rules, list):
        raise PolicySyntaxError("Policy YAML 'rules' must be a list.")

    compiled_rules: list[PolicyRule] = []
    for idx, item in enumerate(raw_rules):
        if not isinstance(item, dict):
            raise PolicySyntaxError(f"Rule #{idx} must be a mapping.")
        rule_id = str(item.get("id", "")).strip()
        if not rule_id:
            raise PolicySyntaxError(f"Rule #{idx} is missing a non-empty 'id'.")
        effect = str(item.get("effect", "")).strip().upper()
        if effect not in VALID_EFFECTS:
            raise PolicySyntaxError(
                f"Rule '{rule_id}' has invalid effect '{effect}' (allowed: {VALID_EFFECTS})."
            )
        priority_raw = item.get("priority", 100)
        try:
            priority = int(priority_raw)
        except (TypeError, ValueError) as exc:
            raise PolicySyntaxError(
                f"Rule '{rule_id}' has non-integer priority '{priority_raw}'."
            ) from exc
        match = item.get("match") or {}
        if not isinstance(match, dict):
            raise PolicySyntaxError(f"Rule '{rule_id}' match must be a mapping.")
        tools_raw = match.get("tools", ["*"])
        if isinstance(tools_raw, str):
            tools = (tools_raw,)
        elif isinstance(tools_raw, list) and tools_raw:
            tools = tuple(str(t) for t in tools_raw)
        else:
            raise PolicySyntaxError(f"Rule '{rule_id}' must specify non-empty match.tools.")
        when_expr = str(match.get("when", "True")).strip()
        compiled_ast = compile_safe_expression(when_expr)
        reason = str(item.get("reason", f"Matched policy rule '{rule_id}'.")).strip()
        compiled_rules.append(
            PolicyRule(
                rule_id=rule_id,
                priority=priority,
                tools=tools,
                when=when_expr,
                effect=effect,
                reason=reason,
                compiled_ast=compiled_ast,
            )
        )

    compiled_rules.sort(key=lambda r: (r.priority, r.rule_id))
    version = str(parsed.get("version", "1.0"))
    description = str(parsed.get("description", "")).strip()
    return version, description, compiled_rules


class PolicyStore:
    """Thread-safe, hot-reloading declarative Policy-as-Code store backed by YAML.

    Hot-reload resilience: if an operator saves a syntactically invalid YAML
    file at runtime, the store retains the last known good compiled ruleset
    (never failing open to an empty ruleset) and exposes `last_error` for
    observability. Constructor loading is strict and raises on invalid files.
    """

    def __init__(self, policy_path: Path | str) -> None:
        self.policy_path = Path(policy_path)
        self.version: str = "1.0"
        self.description: str = ""
        self.last_error: str | None = None
        self._mtime_ns: int = -1
        self._rules: list[PolicyRule] = []
        self._lock = threading.RLock()
        self.reload(force=True, strict=True)

    def reload(self, *, force: bool = False, strict: bool = False) -> bool:
        """Reload YAML rules when file mtime changed (or force=True).

        Returns True only when a new ruleset was compiled and installed. On parse
        or validation errors, keeps the previous ruleset, records `last_error`,
        and raises only when `strict=True` (initial load).
        """
        with self._lock:
            if not self.policy_path.exists():
                if force:
                    self._rules = []
                    self._mtime_ns = -1
                    self.last_error = f"Policy file not found: {self.policy_path}"
                return False

            try:
                stat_mtime = self.policy_path.stat().st_mtime_ns
                if not force and stat_mtime == self._mtime_ns:
                    return False
                raw_text = self.policy_path.read_text(encoding="utf-8")
                try:
                    parsed = yaml.safe_load(raw_text) or {}
                except yaml.YAMLError as exc:
                    raise PolicySyntaxError(
                        f"Invalid YAML syntax in {self.policy_path}: {exc}"
                    ) from exc
                version, description, compiled_rules = _compile_rules(parsed)
            except PolicySyntaxError as exc:
                self.last_error = str(exc)
                if strict:
                    raise
                return False
            except OSError as exc:
                self.last_error = f"Failed to read policy file {self.policy_path}: {exc}"
                if strict:
                    raise PolicySyntaxError(self.last_error) from exc
                return False

            # Atomic swap of the compiled snapshot; previous rules stay active on failure.
            self.version = version
            self.description = description
            self._rules = compiled_rules
            self._mtime_ns = stat_mtime
            self.last_error = None
            return True

    def list_rules(self, *, auto_reload: bool = True) -> list[PolicyRule]:
        if auto_reload:
            self.reload(force=False)
        with self._lock:
            return list(self._rules)

    @property
    def mtime_ns(self) -> int:
        with self._lock:
            return self._mtime_ns

    def evaluate(
        self,
        *,
        role: str,
        zone_scope: str,
        tool_name: str,
        tool_args: dict[str, Any],
        has_approval_token: bool = False,
        taint_detected: bool = False,
    ) -> PolicyMatch | None:
        """Evaluate rules in ascending priority order; first matching rule wins."""
        self.reload(force=False)
        rules = self.list_rules(auto_reload=False)
        context: dict[str, Any] = {
            "role": role,
            "zone": zone_scope,
            "zone_scope": zone_scope,
            "tool": tool_name,
            "args": dict(tool_args),
            "has_approval_token": bool(has_approval_token),
            "taint_detected": bool(taint_detected),
        }
        for rule in rules:
            if "*" not in rule.tools and tool_name not in rule.tools:
                continue
            if bool(_eval_node(rule.compiled_ast, context)):
                return PolicyMatch(
                    rule_id=rule.rule_id,
                    priority=rule.priority,
                    effect=rule.effect,
                    reason=rule.reason,
                    when=rule.when,
                )
        return None
