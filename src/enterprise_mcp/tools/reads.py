"""單一來源的讀取工具：query_operational_db、get_audit_logs。"""

from typing import Annotated, Any

from mcp.server.mcpserver import Context
from pydantic import AwareDatetime, Field

from ..adapters.base import AdapterError
from ..schemas.audit import AuditOutcome, GetAuditLogsResponse
from ..schemas.common import ErrorCode, ToolError
from ..schemas.operations import (
    CustomerId,
    OpsEntity,
    OrderId,
    OrderStatus,
    QueryOperationalDbResponse,
)
from ..security.audit import AuditUnavailableError
from ..security.scope import current_scope
from ._common import ActorIdParam, RoleParam, app_from, failure, ok_fields


async def query_operational_db(
    entity: OpsEntity,
    actor_id: ActorIdParam,
    role: RoleParam,
    ctx: Context[Any, Any],
    customer_id: CustomerId | None = None,
    order_id: OrderId | None = None,
    status: OrderStatus | None = None,
    name_contains: Annotated[
        str | None, Field(min_length=1, max_length=100, description="Customers only.")
    ] = None,
    limit: Annotated[int, Field(ge=1, le=100)] = 20,
) -> QueryOperationalDbResponse:
    """Look up customers or orders with structured filters (no free-form SQL).

    entity=customer accepts customer_id and name_contains; entity=order accepts customer_id,
    order_id and status. Customer emails are masked unless the caller is an admin.
    """
    scope = current_scope()
    try:
        found = await app_from(ctx).adapters.operational_db.query(
            entity=entity,
            customer_id=customer_id,
            order_id=order_id,
            status=status,
            name_contains=name_contains,
            limit=limit,
            permissions=scope.permissions,
        )
    except AdapterError as exc:
        return failure(QueryOperationalDbResponse, scope, exc.to_tool_error())
    return QueryOperationalDbResponse(
        **ok_fields(scope),
        entity=entity,
        customers=found.customers,
        orders=found.orders,
        truncated=found.truncated,
    )


async def get_audit_logs(
    actor_id: ActorIdParam,
    role: RoleParam,
    ctx: Context[Any, Any],
    filter_actor_id: Annotated[str | None, Field(max_length=128)] = None,
    tool_name: Annotated[str | None, Field(max_length=64)] = None,
    outcome: AuditOutcome | None = None,
    since: AwareDatetime | None = None,
    until: AwareDatetime | None = None,
    after_seq: Annotated[
        int | None, Field(ge=0, description="Pagination cursor: next_cursor of the previous page.")
    ] = None,
    limit: Annotated[int, Field(ge=1, le=500)] = 50,
    verify_chain: Annotated[
        bool, Field(description="Recompute the hash chain over the whole log.")
    ] = False,
) -> GetAuditLogsResponse:
    """Read the append-only audit log (admin only). Reading it is itself audited."""
    scope = current_scope()
    audit = app_from(ctx).security.audit
    try:
        page = await audit.query(
            actor_id=filter_actor_id,
            tool_name=tool_name,
            outcome=outcome,
            since=since,
            until=until,
            after_seq=after_seq,
            limit=limit,
        )
        chain = await audit.verify_chain() if verify_chain else None
    except AuditUnavailableError:
        return failure(
            GetAuditLogsResponse,
            scope,
            ToolError(
                code=ErrorCode.AUDIT_UNAVAILABLE,
                message="audit store is unavailable",
                retryable=True,
            ),
        )
    return GetAuditLogsResponse(
        **ok_fields(scope), records=page.records, next_cursor=page.next_cursor, chain=chain
    )
