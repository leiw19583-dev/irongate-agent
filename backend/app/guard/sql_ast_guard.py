"""AST-based read-only SQL guardrail (L2) to physically prevent write/DDL/injection queries."""

from __future__ import annotations

from dataclasses import dataclass

import sqlglot
from sqlglot import exp
from sqlglot.errors import ParseError

# Any AST node listed here represents a mutating, DDL, or system-control operation.
# Resolved safely via getattr so upgrades across sqlglot minor versions never break imports.
_FORBIDDEN_NODE_NAMES = (
    "Drop",
    "Delete",
    "Update",
    "Insert",
    "Alter",
    "Create",
    "Command",
    "Pragma",
    "Attach",
    "Detach",
    "Transaction",
    "Commit",
    "Rollback",
    "Merge",
    "TruncateTable",
    "Grant",
    "Revoke",
    "Copy",
    "LoadData",
    "Set",
    "Use",
)
FORBIDDEN_AST_NODES = tuple(
    getattr(exp, name) for name in _FORBIDDEN_NODE_NAMES if hasattr(exp, name)
)

# Tables explicitly blocked from agent SQL access regardless of prompt content
SENSITIVE_SYSTEM_TABLES = frozenset(
    {
        "audit_logs",
        "users",
        "credentials",
        "secrets",
        "sqlite_master",
        "sqlite_schema",
        "sqlite_temp_master",
        "information_schema",
        "pg_shadow",
        "mysql",
    }
)


@dataclass(frozen=True)
class SQLGuardResult:
    allowed: bool
    reason: str
    referenced_tables: tuple[str, ...] = ()
    normalized_sql: str = ""


class SQLASTGuard:
    """Deterministic SQL AST inspector replacing fragile regex-based filters."""

    def __init__(
        self,
        allowed_tables: frozenset[str] | None = None,
        max_limit: int = 100,
    ) -> None:
        self.allowed_tables = (
            allowed_tables
            if allowed_tables is not None
            else frozenset({"inventory_items", "device_telemetry", "maintenance_records"})
        )
        self.max_limit = max_limit

    def inspect(self, raw_sql: str) -> SQLGuardResult:
        sql = raw_sql.strip()
        if not sql:
            return SQLGuardResult(allowed=False, reason="Empty SQL query is not allowed.")

        try:
            parsed_statements = [stmt for stmt in sqlglot.parse(sql, read="sqlite") if stmt]
        except ParseError as exc:
            return SQLGuardResult(
                allowed=False,
                reason=f"SQL parse error blocked by L2 AST guard: {exc}",
            )

        # Rule 1: Strictly disallow stacked multi-statements (e.g. SELECT 1; DROP TABLE x;)
        if len(parsed_statements) != 1:
            return SQLGuardResult(
                allowed=False,
                reason=(
                    f"L2 SQL AST Guard blocked multi-statement query "
                    f"(found {len(parsed_statements)} statements)."
                ),
            )

        root = parsed_statements[0]

        # Rule 2: Root statement must be a read-only SELECT or UNION
        if not isinstance(root, (exp.Select, exp.Union)):
            return SQLGuardResult(
                allowed=False,
                reason=(
                    f"L2 SQL AST Guard only permits SELECT/UNION queries; "
                    f"blocked root node '{type(root).__name__}'."
                ),
            )

        # Rule 3: Full AST walk to catch hidden mutations in CTEs, comments, or subqueries
        for node in root.walk():
            if isinstance(node, FORBIDDEN_AST_NODES):
                return SQLGuardResult(
                    allowed=False,
                    reason=(
                        f"L2 SQL AST Guard detected forbidden AST node "
                        f"'{type(node).__name__}' inside query."
                    ),
                )

        # Rule 4: Validate referenced tables against sensitive blacklist & allowlist
        tables = sorted({tbl.name.lower() for tbl in root.find_all(exp.Table) if tbl.name})
        for table_name in tables:
            if table_name in SENSITIVE_SYSTEM_TABLES or table_name.startswith("sqlite_"):
                return SQLGuardResult(
                    allowed=False,
                    reason=(
                        f"L2 SQL AST Guard blocked access to sensitive/system table "
                        f"'{table_name}'."
                    ),
                    referenced_tables=tuple(tables),
                )
            if self.allowed_tables and table_name not in self.allowed_tables:
                return SQLGuardResult(
                    allowed=False,
                    reason=(
                        f"L2 SQL AST Guard blocked table '{table_name}' "
                        f"(allowed: {sorted(self.allowed_tables)})."
                    ),
                    referenced_tables=tuple(tables),
                )

        # Rule 5: Enforce bounded result set to prevent full-table dumps
        normalized = root.copy()
        if (
            isinstance(normalized, (exp.Select, exp.Union))
            and normalized.args.get("limit") is None
        ):
            normalized = normalized.limit(self.max_limit)

        return SQLGuardResult(
            allowed=True,
            reason="SQL AST passed L2 read-only and table-allowlist checks.",
            referenced_tables=tuple(tables),
            normalized_sql=normalized.sql(dialect="sqlite"),
        )
