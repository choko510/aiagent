"""Owner-scoped HTTP routes for Intelligence Foundation (/v1/intelligence/*).

Inherits the API's bearer/session + CSRF auth dependency. Never accepts tenant/owner
scope from request payloads and fails closed when disabled or unattested in production.
"""

import threading
import uuid
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, Literal

from aiagent_connectors.x_v2.contracts import XErrorCode, XExecutionContext, XProviderError, XProviderId
from aiagent_connectors.x_v2.port import XProviderRouter
from aiagent_domain import uuid7
from aiagent_intelligence import (
    CanonicalEvidenceResolver,
    DiscoveryPlan,
    DiscoverySlot,
    FxRateEvidence,
    IntelligenceError,
    IntelligenceService,
    PostgresIntelligenceStore,
    PriceComponent,
    Principal,
    SearchFetchRadarAdapter,
    SourceRecord,
    intelligence_availability_decision,
)
from aiagent_intelligence.x_research import (
    XDeepResearchPipeline,
    XExternalVerificationSource,
    XResearchBudget,
)
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field
from starlette.concurrency import run_in_threadpool


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class AnalyzeRequest(_Strict):
    records: list[dict[str, Any]] = Field(min_length=1, max_length=50)
    target_currency: str = Field(default="JPY", alias="targetCurrency", min_length=3, max_length=3)
    min_profit_minor: int | None = Field(default=None, alias="minProfitMinor")
    extra_buy_components: list[dict[str, Any]] = Field(default_factory=list, alias="extraBuyComponents", max_length=20)
    extra_sell_components: list[dict[str, Any]] = Field(
        default_factory=list, alias="extraSellComponents", max_length=20
    )
    fx_rates: list[dict[str, Any]] = Field(default_factory=list, alias="fxRates", max_length=10)
    trend_metric: Literal[
        "post_count",
        "price",
        "buyback_price",
        "availability",
        "site_change_count",
        "verified_announcement_count",
    ] = Field(default="price", alias="trendMetric")


class MappingOverrideRequest(_Strict):
    expected_revision: int = Field(alias="expectedRevision", ge=1)
    action: Literal["MATCH", "REJECT", "SPLIT"]
    reason: str = Field(min_length=1, max_length=512)
    second_confirmation: bool = Field(default=False, alias="secondConfirmation")


class RadarSlotInput(_Strict):
    provider_id: str = Field(alias="providerId", min_length=1, max_length=128)
    strategy: Literal["category", "deal_feed", "search_expansion", "changed_collection"] = "search_expansion"
    query: str = Field(min_length=1, max_length=512)
    region: str = Field(default="JP", min_length=1, max_length=32)
    category: str = Field(default="general", min_length=1, max_length=128)
    entity_kind: Literal[
        "product",
        "hotel_property",
        "hotel_rate",
        "organization",
        "retailer_storefront",
        "public_person",
        "service",
        "topic",
    ] = Field(default="product", alias="entityKind")
    is_exploration: bool = Field(default=False, alias="isExploration")
    admission: Literal["ALLOWED", "PENDING_REVIEW", "BLOCKED", "EXPIRED", "UNKNOWN"] = "ALLOWED"


class AutonomousRadarRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    goal_id: str | None = Field(default=None, max_length=128)
    plan_id: str | None = Field(default=None, max_length=128)
    goal_revision: int | None = Field(default=None, ge=1)
    objective: str = Field(min_length=1, max_length=2000)
    seed_queries: list[str] = Field(default_factory=list, max_length=20)
    regions: list[str] = Field(default_factory=lambda: ["JP"], min_length=1, max_length=16)
    allowed_providers: list[str] = Field(default_factory=list, max_length=32)
    allowed_domains: list[str] = Field(default_factory=list, max_length=64)
    excluded_sources: list[str] = Field(default_factory=list, max_length=64)
    excluded_categories: list[str] = Field(default_factory=list, max_length=64)
    target_currency: str = Field(default="JPY", min_length=3, max_length=3)
    budget_micro_usd: int = Field(default=500_000, ge=0, le=100_000_000_000)
    max_requests: int = Field(default=10, ge=1, le=50)
    max_candidates: int = Field(default=50, ge=1, le=200)
    deadline_seconds: int = Field(default=120, ge=10, le=3600)


class RadarPlanRequest(_Strict):
    plan_id: str | None = Field(default=None, alias="planId", max_length=128)
    goal_revision: int = Field(default=1, alias="goalRevision", ge=1)
    target_classes: list[
        Literal[
            "product",
            "hotel_property",
            "hotel_rate",
            "organization",
            "retailer_storefront",
            "public_person",
            "service",
            "topic",
        ]
    ] = Field(default=["product"], alias="targetClasses", min_length=1, max_length=8)
    regions: list[str] = Field(default_factory=lambda: ["JP"], min_length=1, max_length=16)
    excluded_sources: list[str] = Field(default_factory=list, alias="excludedSources", max_length=32)
    excluded_categories: list[str] = Field(default_factory=list, alias="excludedCategories", max_length=32)
    slots: list[RadarSlotInput] = Field(min_length=1, max_length=50)
    max_requests: int = Field(default=20, alias="maxRequests", ge=1, le=200)
    max_candidates: int = Field(default=100, alias="maxCandidates", ge=1, le=500)
    max_exploration_slots: int = Field(default=10, alias="maxExplorationSlots", ge=0, le=50)
    target_currency: str = Field(default="JPY", alias="targetCurrency", min_length=3, max_length=3)
    min_profit_minor: int | None = Field(default=None, alias="minProfitMinor")
    deadline_seconds: int = Field(default=60, alias="deadlineSeconds", ge=5, le=600)
    records_by_query: dict[str, list[dict[str, Any]]] = Field(default_factory=dict, alias="recordsByQuery")
    search_payloads: dict[str, dict[str, Any]] = Field(default_factory=dict, alias="searchPayloads")
    fetch_payloads: dict[str, dict[str, Any]] = Field(default_factory=dict, alias="fetchPayloads")
    reference_records: list[dict[str, Any]] = Field(default_factory=list, alias="referenceRecords", max_length=50)


class XResearchExternalSourceInput(_Strict):
    source_id: str = Field(alias="sourceId", min_length=1, max_length=128)
    url: str = Field(min_length=1, max_length=2048)
    title: str = Field(min_length=1, max_length=512)
    excerpt: str = ""
    keywords: list[str] = Field(default_factory=list, max_length=32)
    corroborates_post_ids: list[str] = Field(default_factory=list, alias="corroboratesPostIds", max_length=64)
    published_at: str | None = Field(default=None, alias="publishedAt")


class XResearchRequest(_Strict):
    topic: str = Field(min_length=1, max_length=512)
    sub_queries: list[str] = Field(default_factory=list, alias="subQueries", max_length=12)
    max_queries: int = Field(default=4, alias="maxQueries", ge=1, le=12)
    max_total_posts: int = Field(default=100, alias="maxTotalPosts", ge=1, le=500)
    preferred_provider: XProviderId | None = Field(default=None, alias="preferredProvider")
    start_time: str | None = Field(default=None, alias="startTime")
    end_time: str | None = Field(default=None, alias="endTime")
    expand_replies: bool = Field(default=False, alias="expandReplies")
    expand_quotes: bool = Field(default=False, alias="expandQuotes")
    written_permission_attested: bool = Field(default=False, alias="writtenPermissionAttested")
    user_consent_attested: bool = Field(default=False, alias="userConsentAttested")
    credential_ref: str | None = Field(default=None, alias="credentialRef", max_length=256)
    external_sources: list[XResearchExternalSourceInput] = Field(
        default_factory=list, alias="externalSources", max_length=32
    )


def _x_error_to_http(exc: XProviderError) -> HTTPException:
    status_map = {
        XErrorCode.BLOCKED_POLICY: 403,
        XErrorCode.FORBIDDEN: 403,
        XErrorCode.LOGIN_REQUIRED: 401,
        XErrorCode.AUTH_EXPIRED: 401,
        XErrorCode.NEEDS_REAUTH: 401,
        XErrorCode.RATE_LIMITED: 429,
        XErrorCode.BUDGET_EXCEEDED: 429,
        XErrorCode.UNSUPPORTED_CAPABILITY: 501,
        XErrorCode.UNSUPPORTED_TRANSPORT: 501,
    }
    code = status_map.get(exc.code, exc.http_status or 502)
    return HTTPException(code, detail={"error": exc.code.value, "message": exc.message})


def _to_http(exc: IntelligenceError) -> HTTPException:
    return HTTPException(exc.http_status, detail={"error": exc.code, "message": exc.detail})


def _bind_records(
    raw_list: list[dict[str, Any]],
    principal: Principal,
    *,
    evidence_resolver: CanonicalEvidenceResolver | None = None,
    now: datetime | None = None,
) -> list[SourceRecord]:
    resolver = evidence_resolver or CanonicalEvidenceResolver()
    try:
        return resolver.resolve_records(principal, raw_list, now=now)
    except IntelligenceError as exc:
        raise _to_http(exc) from None
    except Exception as exc:
        raise HTTPException(422, detail={"error": "INVALID_SOURCE_RECORD", "message": str(exc)}) from None


def build_intelligence_router(
    get_db: Callable[[], Any],
    auth_scope: Callable[..., Any],
    *,
    profile: str = "test",
    service_factory: Callable[[], IntelligenceService] | None = None,
    web_artifact_store: Any = None,
    mmi_store: Any = None,
    x_router: XProviderRouter | None = None,
    radar_adapter: Any | None = None,
    radar_search_fn: Callable[..., Any] | None = None,
    radar_fetch_fn: Callable[..., Any] | None = None,
    radar_allowed_providers: frozenset[str] | None = None,
    radar_allowed_domains: frozenset[str] | None = None,
) -> APIRouter:
    router = APIRouter(prefix="/v1/intelligence", tags=["intelligence"])
    lock = threading.Lock()
    holder: dict[str, IntelligenceService] = {}

    def _service() -> IntelligenceService:
        allowed, reason = intelligence_availability_decision(profile=profile)
        if not allowed:
            raise HTTPException(503, detail={"error": reason})
        if service_factory is not None:
            return service_factory()
        with lock:
            if "svc" not in holder:
                holder["svc"] = IntelligenceService(
                    store=PostgresIntelligenceStore(get_db()),
                    radar_adapter=radar_adapter,
                )
            return holder["svc"]

    def _evidence_resolver() -> CanonicalEvidenceResolver:
        db = get_db()
        return CanonicalEvidenceResolver(
            db=db,
            wex_store=web_artifact_store,
            mmi_store=mmi_store,
            profile=profile,
        )

    async def _principal(s: Annotated[Any, Depends(auth_scope)]) -> Principal:
        return Principal(
            tenant_id=str(s.tenant_id),
            owner_user_id=str(s.user_id),
            workspace_id=str(s.workspace_id),
        )

    P = Annotated[Principal, Depends(_principal)]

    @router.get("/status")
    async def status(_p: P) -> dict[str, Any]:
        allowed, reason = intelligence_availability_decision(profile=profile)
        return {
            "enabled": allowed,
            "reason": reason,
            "profile": profile,
            "productionReady": False,
            "autoPurchaseEnabled": False,
            "autoNotifyEnabled": False,
            "autoWatchEnabled": False,
        }

    @router.post("/analyze")
    async def analyze(body: AnalyzeRequest, principal: P) -> dict[str, Any]:
        svc = _service()
        resolver = _evidence_resolver()
        records = await run_in_threadpool(_bind_records, body.records, principal, evidence_resolver=resolver)
        try:
            extra_buy = [PriceComponent.model_validate(c) for c in body.extra_buy_components]
            extra_sell = [PriceComponent.model_validate(c) for c in body.extra_sell_components]
            fx_rates = [FxRateEvidence.model_validate(f) for f in body.fx_rates]
            return await run_in_threadpool(
                svc.analyze_records,
                principal,
                records,
                target_currency=body.target_currency,
                min_profit_minor=body.min_profit_minor,
                extra_buy_components=extra_buy,
                extra_sell_components=extra_sell,
                fx_rates=fx_rates,
                trend_metric=body.trend_metric,
            )
        except IntelligenceError as exc:
            raise _to_http(exc) from None
        except Exception as exc:
            raise HTTPException(422, detail={"error": "INVALID_ANALYZE_INPUT", "message": str(exc)}) from None

    @router.get("/analyses/{analysis_id}")
    async def get_analysis(analysis_id: str, principal: P) -> dict[str, Any]:
        svc = _service()
        try:
            return await run_in_threadpool(svc.get_analysis, principal, analysis_id)
        except IntelligenceError as exc:
            raise _to_http(exc) from None

    @router.get("/mappings")
    async def list_mappings(principal: P) -> dict[str, Any]:
        svc = _service()
        rows = await run_in_threadpool(svc.list_mappings, principal)
        return {"mappings": [m.model_dump(mode="json") for m in rows]}

    @router.post("/mappings/{mapping_id}/override")
    async def override_mapping(mapping_id: str, body: MappingOverrideRequest, principal: P) -> dict[str, Any]:
        svc = _service()
        try:
            return await run_in_threadpool(
                svc.override_mapping,
                principal,
                mapping_id=mapping_id,
                expected_revision=body.expected_revision,
                action=body.action,
                reason=body.reason,
                second_confirmation=body.second_confirmation,
            )
        except IntelligenceError as exc:
            raise _to_http(exc) from None

    @router.get("/reliability")
    async def reliability_summary(principal: P) -> dict[str, Any]:
        svc = _service()
        profiles = await run_in_threadpool(svc.get_reliability_summary, principal)
        return {"profiles": profiles}

    @router.post("/radar/plan")
    async def run_radar_plan(body: RadarPlanRequest, principal: P) -> dict[str, Any]:
        svc = _service()
        resolver = _evidence_resolver()
        now = datetime.now(UTC)
        plan = DiscoveryPlan(
            plan_id=body.plan_id or f"plan:{uuid7()}",
            tenant_id=principal.tenant_id,
            owner_user_id=principal.owner_user_id,
            workspace_id=principal.workspace_id,
            goal_revision=body.goal_revision,
            target_classes=tuple(body.target_classes),
            regions=tuple(body.regions),
            excluded_sources=tuple(body.excluded_sources),
            excluded_categories=tuple(body.excluded_categories),
            slots=tuple(
                DiscoverySlot(
                    provider_id=s.provider_id,
                    strategy=s.strategy,
                    query=s.query,
                    region=s.region,
                    category=s.category,
                    entity_kind=s.entity_kind,
                    is_exploration=s.is_exploration,
                    admission=s.admission,
                )
                for s in body.slots
            ),
            max_requests=body.max_requests,
            max_candidates=body.max_candidates,
            max_exploration_slots=body.max_exploration_slots,
            target_currency=body.target_currency,
            min_profit_minor=body.min_profit_minor,
            deadline_at=now + timedelta(seconds=body.deadline_seconds),
        )
        records_by_query = {
            q: await run_in_threadpool(_bind_records, raw_list, principal, evidence_resolver=resolver, now=now)
            for q, raw_list in body.records_by_query.items()
        }
        ref_records = await run_in_threadpool(
            _bind_records, body.reference_records, principal, evidence_resolver=resolver, now=now
        )
        adapter = SearchFetchRadarAdapter(
            search_payloads=body.search_payloads,
            fetch_payloads=body.fetch_payloads,
            records_by_slot_query=records_by_query,
        )
        try:
            return await run_in_threadpool(
                svc.run_radar,
                principal,
                plan,
                adapter=adapter,
                reference_records=ref_records,
                now=now,
            )
        except IntelligenceError as exc:
            raise _to_http(exc) from None

    @router.get("/radar/frontiers")
    async def list_radar_frontiers(
        principal: P,
        goal_id: str,
        limit: int = 20,
    ) -> dict[str, Any]:
        try:
            uuid.UUID(goal_id)
        except ValueError:
            raise HTTPException(status_code=422, detail="INVALID_GOAL_ID") from None
        svc = _service()
        rows = await run_in_threadpool(
            svc.frontier_store.list_frontiers_for_goal,
            principal,
            goal_id,
            limit=max(1, min(limit, 100)),
        )
        return {"frontiers": [r.to_dict() for r in rows]}

    @router.get("/radar/{plan_id}")
    async def get_radar(plan_id: str, principal: P) -> dict[str, Any]:
        svc = _service()
        try:
            return await run_in_threadpool(svc.get_radar, principal, plan_id)
        except IntelligenceError as exc:
            raise _to_http(exc) from None

    @router.post("/x-research")
    async def run_x_research(body: XResearchRequest, principal: P) -> dict[str, Any]:
        svc = _service()
        if x_router is None:
            raise HTTPException(503, detail={"error": "X_RESEARCH_ROUTER_UNCONFIGURED"})
        x_ctx = XExecutionContext(
            tenant_id=principal.tenant_id,
            owner_id=principal.owner_user_id,
            workspace_id=principal.workspace_id,
            written_permission_attested=False,  # X-P03: ignore caller boolean; enforced by XPermissionAuthority
            user_consent_attested=body.user_consent_attested,
            read_scope_granted=True,
            write_scope_granted=False,
            credential_ref=body.credential_ref,
        )
        budget = XResearchBudget(
            max_queries=body.max_queries,
            max_total_posts=body.max_total_posts,
            max_posts_per_query=body.max_total_posts,
        )
        ext_sources = [
            XExternalVerificationSource(
                source_id=s.source_id,
                url=s.url,
                title=s.title,
                excerpt=s.excerpt,
                keywords=tuple(s.keywords),
                corroborates_post_ids=tuple(s.corroborates_post_ids),
                published_at=s.published_at,
            )
            for s in body.external_sources
        ]
        pipeline = XDeepResearchPipeline(x_router, intelligence_service=svc)
        try:
            report = await pipeline.run(
                body.topic,
                x_ctx,
                budget=budget,
                sub_queries=body.sub_queries or None,
                external_sources=ext_sources or None,
                start_time=body.start_time,
                end_time=body.end_time,
                expand_replies=body.expand_replies,
                expand_quotes=body.expand_quotes,
                preferred_provider=body.preferred_provider,
            )
        except XProviderError as exc:
            raise _x_error_to_http(exc) from None
        except IntelligenceError as exc:
            raise _to_http(exc) from None
        return report.model_dump(mode="json")

    @router.post("/radar/autonomous")
    async def run_autonomous_radar(
        body: AutonomousRadarRequest,
        principal: P,
        request: Request,
    ) -> dict[str, Any]:
        svc = _service()
        wired_adapter = (
            radar_adapter
            if radar_adapter is not None
            else (
                getattr(request.app.state, "radar_adapter", None)
                if getattr(request.app.state, "radar_adapter", None) is not None
                else getattr(svc, "radar_adapter", None)
            )
        )
        if wired_adapter is None and radar_search_fn is None and radar_fetch_fn is None:
            raise HTTPException(
                status_code=503,
                detail={
                    "error": "RADAR_COMPOSITION_UNWIRED",
                    "message": "live radar composition is not wired",
                },
            )
        if wired_adapter is not None and getattr(wired_adapter, "provider_credentials_missing", False):
            raise HTTPException(
                status_code=503,
                detail={
                    "error": "RADAR_PROVIDER_CREDENTIALS_MISSING",
                    "message": "radar search provider credentials are not configured",
                },
            )

        raw_server_providers = (
            radar_allowed_providers
            if radar_allowed_providers is not None
            else getattr(wired_adapter, "allowed_providers", None)
        )
        raw_server_domains = (
            radar_allowed_domains
            if radar_allowed_domains is not None
            else getattr(wired_adapter, "allowed_domains", None)
        )
        server_providers = frozenset(p.strip().lower() for p in (raw_server_providers or ()) if p.strip())
        server_domains = frozenset(d.strip().lower().rstrip(".") for d in (raw_server_domains or ()) if d.strip())
        # R16-01: Server-side Allowlist Authority — never trust client-supplied allowlists when server allowlist is unset/empty.
        if not server_providers or not server_domains:
            raise HTTPException(
                status_code=503,
                detail={
                    "error": "RADAR_SERVER_ALLOWLIST_UNCONFIGURED",
                    "message": "server-side radar allowed_providers and allowed_domains must be configured",
                },
            )

        req_providers = frozenset(p.strip().lower() for p in body.allowed_providers if p.strip())
        eff_providers = (req_providers & server_providers) if req_providers else server_providers
        if not eff_providers:
            raise HTTPException(
                status_code=403,
                detail={
                    "error": "PROVIDER_NOT_ALLOWED",
                    "message": "requested providers are not in server allowlist",
                },
            )
        req_domains = frozenset(d.strip().lower().rstrip(".") for d in body.allowed_domains if d.strip())
        eff_domains = (req_domains & server_domains) if req_domains else server_domains
        if not eff_domains:
            raise HTTPException(
                status_code=403,
                detail={
                    "error": "DOMAIN_NOT_ALLOWED",
                    "message": "requested domains are not in server allowlist",
                },
            )

        validated_goal_id: str | None = None
        if body.goal_id is not None:
            try:
                validated_goal_id = str(uuid.UUID(body.goal_id))
            except ValueError:
                raise HTTPException(status_code=422, detail="INVALID_GOAL_ID") from None

        from aiagent_intelligence.opportunity_radar import LiveToolGatewayRadarAdapter

        if wired_adapter is not None and hasattr(wired_adapter, "with_request_scope"):
            adapter = wired_adapter.with_request_scope(
                allowed_providers=eff_providers,
                allowed_domains=eff_domains,
                budget_micro_usd=body.budget_micro_usd,
                max_requests=body.max_requests,
                budget_authority=svc.budget_authority,
                goal_id=validated_goal_id,
            )
        elif wired_adapter is not None:
            adapter = wired_adapter
        else:
            adapter = LiveToolGatewayRadarAdapter(
                search_fn=radar_search_fn,
                fetch_fn=radar_fetch_fn,
                allowed_providers=eff_providers,
                allowed_domains=eff_domains,
                budget_micro_usd=body.budget_micro_usd,
                max_requests=body.max_requests,
                budget_authority=svc.budget_authority,
                goal_id=validated_goal_id,
            )

        try:
            result = await run_in_threadpool(
                svc.run_autonomous_radar,
                principal,
                plan_id=body.plan_id or f"auto:{uuid7()}",
                goal_id=validated_goal_id,
                goal_revision=body.goal_revision,
                adapter=adapter,
                seed_queries=tuple(body.seed_queries) or (body.objective,),
                providers=tuple(sorted(eff_providers)),
                regions=tuple(body.regions),
                target_currency=body.target_currency,
                max_requests=body.max_requests,
                max_candidates=body.max_candidates,
                deadline_at=datetime.now(UTC) + timedelta(seconds=body.deadline_seconds),
                excluded_sources=tuple(body.excluded_sources),
                excluded_categories=tuple(body.excluded_categories),
            )
        except IntelligenceError as exc:
            raise _to_http(exc) from None
        return dict(result)

    return router
