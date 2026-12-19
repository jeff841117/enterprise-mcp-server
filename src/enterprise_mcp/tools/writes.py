"""寫入工具：create_issue、update_kb_page、update_order_status。

稽核、權限、fail-closed 與寫入逾時都在攔截器；這裡只處理業務規則的失敗（AdapterError）。
"""

from typing import Annotated, Any

from mcp.server.mcpserver import Context
from pydantic import Field

from ..adapters.base import AdapterError
from ..schemas.issues import CreateIssueResponse, IssuePriority
from ..schemas.knowledge import KbUpdateMode, UpdateKbPageResponse
from ..schemas.operations import OrderId, OrderStatus, UpdateOrderStatusResponse
from ..security.scope import current_scope
from ._common import ActorIdParam, RoleParam, app_from, failure, ok_fields

LabelParam = Annotated[str, Field(min_length=1, max_length=50)]


async def create_issue(
    title: Annotated[str, Field(min_length=3, max_length=200)],
    actor_id: ActorIdParam,
    role: RoleParam,
    ctx: Context[Any, Any],
    description: Annotated[str, Field(max_length=10_000)] = "",
    priority: IssuePriority = IssuePriority.MEDIUM,
    labels: Annotated[list[LabelParam] | None, Field(max_length=20)] = None,
    project_key: Annotated[str, Field(pattern=r"^[A-Z][A-Z0-9]{1,9}$")] = "OPS",
) -> CreateIssueResponse:
    """Create a ticket in the issue tracker. Requires issues:write (operator or admin).

    The reporter is the verified caller. Every call is written to the audit log.
    """
    scope = current_scope()
    try:
        issue = await app_from(ctx).adapters.issue_tracker.create_issue(
            project_key=project_key,
            title=title,
            description=description,
            priority=priority,
            labels=list(labels or []),
            reporter=scope.identity.actor_id,
        )
    except AdapterError as exc:
        return failure(CreateIssueResponse, scope, exc.to_tool_error())
    return CreateIssueResponse(**ok_fields(scope), issue=issue)


async def update_kb_page(
    page_id: Annotated[str, Field(min_length=1, max_length=64)],
    content: Annotated[
        str,
        Field(
            min_length=1,
            max_length=50_000,
            description="Markdown: '## ' headings, '- ' bullets, other lines become paragraphs.",
        ),
    ],
    actor_id: ActorIdParam,
    role: RoleParam,
    ctx: Context[Any, Any],
    mode: KbUpdateMode = KbUpdateMode.REPLACE,
    expected_version: Annotated[
        int | None,
        Field(ge=1, description="Optimistic lock: fail with CONFLICT if the page moved on."),
    ] = None,
) -> UpdateKbPageResponse:
    """Replace or append the content of a knowledge-base page. Requires kb:write.

    Every call is written to the audit log (long content is stored as length + sha256 only).
    """
    scope = current_scope()
    try:
        page = await app_from(ctx).adapters.knowledge_base.update_page(
            page_id=page_id,
            content=content,
            mode=mode,
            expected_version=expected_version,
            editor=scope.identity.actor_id,
        )
    except AdapterError as exc:
        return failure(UpdateKbPageResponse, scope, exc.to_tool_error())
    return UpdateKbPageResponse(**ok_fields(scope), page=page)


async def update_order_status(
    order_id: OrderId,
    new_status: OrderStatus,
    reason: Annotated[
        str,
        Field(
            min_length=3,
            max_length=500,
            description="Why the status changes; kept in the audit log.",
        ),
    ],
    actor_id: ActorIdParam,
    role: RoleParam,
    ctx: Context[Any, Any],
    expected_current_status: Annotated[
        OrderStatus | None,
        Field(description="Optimistic lock: fail with CONFLICT if the order is in another state."),
    ] = None,
) -> UpdateOrderStatusResponse:
    """Move an order to a new status. Requires ops:write (admin only).

    Only legal transitions are accepted (pending→paid|cancelled, paid→shipped|cancelled|refunded,
    shipped→delivered, delivered→refunded); anything else returns CONFLICT without writing.
    """
    scope = current_scope()
    try:
        order, previous = await app_from(ctx).adapters.operational_db.update_order_status(
            order_id=order_id,
            new_status=new_status,
            expected_current_status=expected_current_status,
        )
    except AdapterError as exc:
        return failure(UpdateOrderStatusResponse, scope, exc.to_tool_error())
    return UpdateOrderStatusResponse(**ok_fields(scope), order=order, previous_status=previous)
