"""search_enterprise_context：跨三個來源的聚合查詢。"""

from typing import Annotated, Any

from mcp.server.mcpserver import Context
from pydantic import Field

from ..schemas.common import SourceName
from ..schemas.context import SearchEnterpriseContextResponse
from ..security.scope import current_scope
from ..services.context_search import search_sources
from ._common import ActorIdParam, RoleParam, app_from


async def search_enterprise_context(
    query: Annotated[
        str,
        Field(
            min_length=1,
            max_length=500,
            description="Keywords, ids or names, e.g. 'ORD-1001' or 'Northwind refund'.",
        ),
    ],
    actor_id: ActorIdParam,
    role: RoleParam,
    ctx: Context[Any, Any],
    sources: Annotated[
        list[SourceName] | None,
        Field(min_length=1, description="Sources to query; omit to query all three."),
    ] = None,
    limit_per_source: Annotated[int, Field(ge=1, le=20)] = 5,
) -> SearchEnterpriseContextResponse:
    """Search the issue tracker, the knowledge base and the operational DB at once.

    Every source has its own timeout, so one slow or failing source never blocks the others.
    status is "ok" when every requested source answered, "partial_degraded" when some failed
    (see degraded_sources for error_code and retry_after_sec) and "failed" when all failed.
    Results from all sources are merged and ranked by a normalised 0..1 score.
    """
    scope = current_scope()
    app = app_from(ctx)
    requested = list(dict.fromkeys(sources or list(SourceName)))
    outcome = await search_sources(
        app.adapters.by_name(),
        query=query,
        sources=requested,
        limit_per_source=limit_per_source,
        permissions=scope.permissions,
        timeout_sec=app.settings.source_timeout_sec,
    )
    return SearchEnterpriseContextResponse(
        request_id=scope.request_id,
        tool_name=scope.tool,
        status=outcome.status,
        error=outcome.error,
        elapsed_ms=scope.elapsed_ms(),
        query=query,
        sources_requested=requested,
        results=outcome.results,
        degraded_sources=outcome.degraded,
        source_stats=outcome.stats,
    )
