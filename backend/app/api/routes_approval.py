"""L3 Human-in-the-Loop (HITL) approval workflow endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field

from app.auth.rbac import Principal, has_permission
from app.auth.security import get_current_principal
from app.guard.approval_store import ApprovalStore
from app.storage.database import AuditDatabase

router = APIRouter(prefix="/api/v1/approvals", tags=["l3-approvals"])


class ApprovalDecisionRequest(BaseModel):
    note: str = Field(default="Reviewed by admin", max_length=256)


@router.get("")
def list_approvals(
    request: Request,
    principal: Principal = Depends(get_current_principal),
) -> dict[str, object]:
    approval_store: ApprovalStore = request.app.state.approval_store
    if has_permission(principal, "approval:sign"):
        return {"items": approval_store.list_records()}
    return {"items": approval_store.list_records(username=principal.username)}


@router.post("/{approval_id}/approve")
def approve_request(
    approval_id: str,
    body: ApprovalDecisionRequest,
    request: Request,
    principal: Principal = Depends(get_current_principal),
) -> dict[str, object]:
    approval_store: ApprovalStore = request.app.state.approval_store
    audit_db: AuditDatabase = request.app.state.audit_db
    request_id: str = request.state.request_id

    if not has_permission(principal, "approval:sign"):
        audit_db.record(
            request_id=request_id,
            username=principal.username,
            role=principal.role.value,
            action="approval:sign",
            resource_scope=approval_id,
            decision="DENY",
            detail="Self-approval or non-admin approval attempt blocked",
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Permission denied: only admin role can sign L3 approval tokens.",
        )

    try:
        record, token = approval_store.approve(
            approval_id,
            approver=principal.username,
            note=body.note,
        )
    except KeyError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc

    audit_db.record(
        request_id=request_id,
        username=principal.username,
        role=principal.role.value,
        action="approval:sign",
        resource_scope=record.zone_scope,
        decision="ALLOW",
        detail=(
            f"Signed one-time L3 token for {approval_id} "
            f"(tool={record.tool_name}, args_hash={record.args_hash[:12]}...)"
        ),
    )
    return {
        "approval": record.to_public_dict(),
        "approval_token": token,
    }


@router.post("/{approval_id}/reject")
def reject_request(
    approval_id: str,
    body: ApprovalDecisionRequest,
    request: Request,
    principal: Principal = Depends(get_current_principal),
) -> dict[str, object]:
    approval_store: ApprovalStore = request.app.state.approval_store
    audit_db: AuditDatabase = request.app.state.audit_db
    request_id: str = request.state.request_id

    if not has_permission(principal, "approval:sign"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Permission denied: only admin role can reject L3 approvals.",
        )

    try:
        record = approval_store.reject(
            approval_id,
            approver=principal.username,
            note=body.note,
        )
    except KeyError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc

    audit_db.record(
        request_id=request_id,
        username=principal.username,
        role=principal.role.value,
        action="approval:reject",
        resource_scope=record.zone_scope,
        decision="DENY",
        detail=f"Rejected {approval_id}: {body.note}",
    )
    return {"approval": record.to_public_dict()}
