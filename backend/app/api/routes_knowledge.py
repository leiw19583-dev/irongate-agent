"""Hybrid RAG search and SKILL.md hot-reload inspection endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, Field

from app.auth.rbac import Principal
from app.auth.security import get_current_principal
from app.core.mcp_adapter import MCPGuardedToolRegistry
from app.core.skill_loader import SkillLoader

router = APIRouter(prefix="/api/v1", tags=["rag-and-skills"])


class RagSearchRequest(BaseModel):
    query: str = Field(..., min_length=1, max_length=500)
    top_k: int = Field(default=3, ge=1, le=10)
    mode: str = Field(default="hybrid", pattern="^(hybrid|bm25|vector|compare)$")


@router.get("/skills")
def list_skills(
    request: Request,
    reload: bool = Query(default=False, description="Force reload skills/*/SKILL.md from disk"),
    _: Principal = Depends(get_current_principal),
) -> dict[str, object]:
    loader: SkillLoader = request.app.state.skill_loader
    skills = loader.reload() if reload else loader.list_skills(auto_reload=True)
    return {
        "skill_count": len(skills),
        "skills": [s.to_public_dict() for s in skills],
    }


@router.post("/rag/search")
def search_rag(
    body: RagSearchRequest,
    request: Request,
    _: Principal = Depends(get_current_principal),
) -> dict[str, object]:
    registry: MCPGuardedToolRegistry = request.app.state.tool_registry
    if registry.retriever is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Hybrid RAG retriever is not initialized.",
        )

    if body.mode == "compare":
        return {
            "query": body.query,
            "mode": "compare",
            "results": registry.retriever.compare_modes(body.query, top_k=body.top_k),
        }

    hits = registry.retriever.search(body.query, top_k=body.top_k, mode=body.mode)
    return {
        "query": body.query,
        "mode": body.mode,
        "hit_count": len(hits),
        "hits": [h.to_dict() for h in hits],
    }
