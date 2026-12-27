"""Declarative SKILL.md hot loader and code-level skill tool-allowlist router."""

from __future__ import annotations

import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml


@dataclass(frozen=True)
class LoadedSkill:
    name: str
    description: str
    triggers: tuple[str, ...]
    allowed_tools: frozenset[str]
    max_risk_tier: str
    instructions: str
    source_path: str

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "triggers": list(self.triggers),
            "allowed_tools": sorted(self.allowed_tools),
            "max_risk_tier": self.max_risk_tier,
            "source_path": self.source_path,
        }


def _parse_skill_markdown(path: Path) -> LoadedSkill:
    raw = path.read_text(encoding="utf-8")
    if not raw.startswith("---"):
        raise ValueError(f"SKILL.md missing YAML frontmatter: {path}")

    parts = raw.split("---", 2)
    if len(parts) < 3:
        raise ValueError(f"Malformed YAML frontmatter in {path}")

    meta = yaml.safe_load(parts[1]) or {}
    body = parts[2].strip()
    name = str(meta.get("name") or path.parent.name).strip()
    description = str(meta.get("description") or "").strip()
    triggers = tuple(str(t).lower().strip() for t in (meta.get("triggers") or []) if str(t).strip())
    allowed_tools = frozenset(
        str(t).strip() for t in (meta.get("allowed_tools") or []) if str(t).strip()
    )
    max_risk_tier = str(meta.get("max_risk_tier") or "L1_READ_ONLY").strip()

    return LoadedSkill(
        name=name,
        description=description,
        triggers=triggers,
        allowed_tools=allowed_tools,
        max_risk_tier=max_risk_tier,
        instructions=body,
        source_path=str(path),
    )


class SkillLoader:
    """Loads skills/*/SKILL.md with mtime-based hot reload and deterministic trigger routing."""

    def __init__(self, skills_dir: Path) -> None:
        self.skills_dir = skills_dir
        self._lock = threading.Lock()
        self._skills: dict[str, LoadedSkill] = {}
        self._mtimes: dict[str, int] = {}
        self.reload()

    def _scan_files(self) -> dict[str, int]:
        if not self.skills_dir.exists():
            return {}
        return {
            str(p): p.stat().st_mtime_ns
            for p in sorted(self.skills_dir.glob("*/SKILL.md"))
            if p.is_file()
        }

    def reload(self) -> list[LoadedSkill]:
        scanned = self._scan_files()
        loaded: dict[str, LoadedSkill] = {}
        for path_str in scanned:
            skill = _parse_skill_markdown(Path(path_str))
            loaded[skill.name] = skill
        with self._lock:
            self._skills = loaded
            self._mtimes = scanned
            return list(self._skills.values())

    def reload_if_changed(self) -> bool:
        scanned = self._scan_files()
        with self._lock:
            changed = scanned != self._mtimes
        if changed:
            self.reload()
        return changed

    def list_skills(self, *, auto_reload: bool = True) -> list[LoadedSkill]:
        if auto_reload:
            self.reload_if_changed()
        with self._lock:
            return list(self._skills.values())

    def get(self, name: str) -> LoadedSkill | None:
        self.reload_if_changed()
        with self._lock:
            return self._skills.get(name)

    def match(self, query: str) -> LoadedSkill | None:
        """Select the best-matching skill based on trigger overlap (deterministic)."""
        self.reload_if_changed()
        lower_q = query.lower()
        best_skill: LoadedSkill | None = None
        best_score = 0

        with self._lock:
            for skill in self._skills.values():
                score = sum(len(trig) for trig in skill.triggers if trig in lower_q)
                if score > best_score:
                    best_score = score
                    best_skill = skill
        return best_skill
