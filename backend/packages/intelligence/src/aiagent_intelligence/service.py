"""End-to-end Intelligence Foundation orchestration service (owner-scoped, fail-closed)."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from aiagent_domain import uuid7

from .autonomous_radar import (
    AuthorizedEventWakeEnvelope,
    AutonomousDiscoveryCycleResult,
    AutonomousDiscoveryPlanner,
    DiscoveryFrontierStore,
    EventOrderingGuard,
    FeedbackPort,
    InMemoryDiscoveryFrontierStore,
    PostgresDiscoveryFrontierStore,
    PostgresFeedbackPort,
)
from .contracts import (
    EntityKind,
    EntityMapping,
    FxRateEvidence,
    IntelligenceError,
    Principal,
    ResolutionDecision,
    SourceRecord,
    input_digest_of,
)
from .decision_risk import PriceComponent, ScenarioInput, evaluate_decision_risk
from .entity_resolution import ResolutionPolicy, resolve_batch
from .opportunity_radar import (
    DiscoveryOutcome,
    DiscoveryPlan,
    DiscoverySlot,
    LiveToolGatewayRadarAdapter,
    RadarProviderAdapter,
    SearchFetchRadarAdapter,
    execute_discovery_plan,
)
from .reliability import ReliabilityTracker, SourceAttemptReceipt, SourceKey
from .store import (
    InMemoryIntelligenceStore,
    IntelligenceStore,
    PostgresGoalBudgetAuthority,
    PostgresIntelligenceStore,
    RadarBudgetAuthority,
)
from .trend_fusion import TrendMetric, evaluate_trend, points_from_source_records


def _base_listing_pair(left_key: str, right_key: str) -> tuple[str, str]:
    def _base(k: str) -> str:
        parts = k.rsplit(":", 1)
        return parts[0] if len(parts) == 2 else k

    a, b = sorted((_base(left_key), _base(right_key)))
    return (a, b)


class IntelligenceService:
    """Coordinates Entity Resolution, Source Reliability, Trend Fusion, Decision Risk, and Opportunity Radar."""

    def __init__(
        self,
        store: IntelligenceStore | None = None,
        *,
        min_independent_clusters: int = 30,
        frontier_store: DiscoveryFrontierStore | None = None,
        feedback_port: FeedbackPort | None = None,
        radar_adapter: RadarProviderAdapter | None = None,
        budget_authority: RadarBudgetAuthority | None = None,
    ) -> None:
        self.store: IntelligenceStore = store or InMemoryIntelligenceStore()
        self.min_independent_clusters = min_independent_clusters
        self.radar_adapter: RadarProviderAdapter | None = radar_adapter

        self.discovery_planner = AutonomousDiscoveryPlanner()
        self.event_ordering = EventOrderingGuard()
        if frontier_store is not None:
            self.frontier_store: DiscoveryFrontierStore = frontier_store
        elif isinstance(self.store, PostgresIntelligenceStore):
            self.frontier_store = PostgresDiscoveryFrontierStore(self.store.db)
        else:
            self.frontier_store = InMemoryDiscoveryFrontierStore()
        if feedback_port is not None:
            self.feedback_port: FeedbackPort | None = feedback_port
        elif isinstance(self.store, PostgresIntelligenceStore):
            self.feedback_port = PostgresFeedbackPort(self.store.db)
        else:
            self.feedback_port = None
        if budget_authority is not None:
            self.budget_authority: RadarBudgetAuthority | None = budget_authority
        elif isinstance(self.store, PostgresIntelligenceStore):
            self.budget_authority = PostgresGoalBudgetAuthority(self.store.db)
        else:
            self.budget_authority = None

    def _build_tracker(self, principal: Principal) -> ReliabilityTracker:
        tracker = ReliabilityTracker(min_independent_clusters=self.min_independent_clusters)
        for receipt in self.store.list_reliability_receipts(principal):
            tracker.record_attempt(receipt)
        return tracker

    def record_source_records(self, principal: Principal, records: Sequence[SourceRecord]) -> list[SourceKey]:
        keys: dict[str, SourceKey] = {}
        for rec in records:
            rec.assert_principal(principal)
            self.store.upsert_source_record(principal, rec)
            skey = SourceKey(
                provider_id=rec.source_id,
                method="http" if rec.evidence_ref.source_url_sanitized else "api",
                endpoint_class=rec.entity_kind,
                domain=rec.source_id,
                field_name="price" if rec.price_minor is not None else "record",
                region=(rec.region or "global").lower(),
            )
            # INF-02: Only server-verified acquisition records contribute receipts to reliability metrics.
            # User-provided / unverified JSON inputs must never inflate or poison availability rates.
            if rec.provenance == "VERIFIED_ACQUISITION":
                receipt = SourceAttemptReceipt(
                    tenant_id=principal.tenant_id,
                    owner_user_id=principal.owner_user_id,
                    workspace_id=principal.workspace_id,
                    source_key=skey,
                    attempt_id=f"{rec.listing_id}:{rec.extractor_revision}:{rec.fetched_at.isoformat()}",
                    outcome=rec.acquisition_outcome
                    if rec.acquisition_outcome
                    in {
                        "SUCCESS",
                        "NO_DATA",
                        "HTTP_429",
                        "HTTP_403",
                        "TIMEOUT",
                        "PARSER_ERROR",
                        "REVOKED",
                        "UNKNOWN",
                    }
                    else "UNKNOWN",  # type: ignore[arg-type]
                    fetched_at=rec.fetched_at,
                    observed_at=rec.observed_at,
                    source_published_at=rec.source_published_at,
                    upstream_cluster_id=rec.upstream_origin_id,
                    evidence_ids=(rec.evidence_ref.evidence_id,),
                )
                self.store.save_reliability_receipt(principal, receipt)
            keys[skey.digest()] = skey
        return list(keys.values())

    def _reconcile_mappings(
        self,
        principal: Principal,
        comparisons: list[Any],
        raw_mappings: list[EntityMapping],
        *,
        eval_now: datetime,
    ) -> list[EntityMapping]:
        all_existing = self.store.list_mappings(principal)
        active_by_pair: dict[str, EntityMapping] = {}
        max_rev_by_pair: dict[str, int] = {}
        latest_by_pair: dict[str, EntityMapping] = {}
        active_by_base: dict[tuple[str, str], list[EntityMapping]] = defaultdict(list)

        for ex in all_existing:
            if ex.revision > max_rev_by_pair.get(ex.pair_key, 0):
                max_rev_by_pair[ex.pair_key] = ex.revision
                latest_by_pair[ex.pair_key] = ex
            if ex.status == "ACTIVE":
                active_by_pair[ex.pair_key] = ex
                if len(ex.member_record_keys) >= 2:
                    active_by_base[_base_listing_pair(ex.member_record_keys[0], ex.member_record_keys[1])].append(ex)

        persisted: list[EntityMapping] = []
        for cmp, m in zip(comparisons, raw_mappings, strict=True):
            # Mark any older-revision ACTIVE mapping for the same base listing pair STALE if revision/decision changed.
            if len(m.member_record_keys) >= 2:
                bpair = _base_listing_pair(m.member_record_keys[0], m.member_record_keys[1])
                for old_base in active_by_base.get(bpair, ()):
                    if old_base.pair_key != m.pair_key and (
                        old_base.decision != cmp.decision or old_base.veto_codes != cmp.veto_codes
                    ):
                        superseded = m.model_copy(
                            update={
                                "mapping_id": str(uuid7()),
                                "revision": old_base.revision + 1,
                                "supersedes_mapping_id": old_base.mapping_id,
                                "reason_codes": tuple(dict.fromkeys((*cmp.reasons, "SUPERSEDED_BY_NEW_REVISION"))),
                                "created_at": eval_now,
                            }
                        )
                        try:
                            self.store.update_mapping_cas(
                                principal,
                                mapping_id=old_base.mapping_id,
                                expected_revision=old_base.revision,
                                new_mapping=superseded,
                                mark_old_status="STALE",
                            )
                            self.store.invalidate_assessments_for_entity(
                                principal,
                                entity_id=old_base.canonical_entity_id,
                                stale_reason=f"SOURCE_REVISION_RECHECK:rev{superseded.revision}",
                            )
                        except IntelligenceError:
                            pass

            active_existing = active_by_pair.get(m.pair_key)
            latest_prior = latest_by_pair.get(m.pair_key)
            max_rev = max_rev_by_pair.get(m.pair_key, 0)

            if active_existing is not None:
                is_manual = active_existing.created_by != "rule:er.v1"
                counter_evidence = bool(cmp.veto_codes and active_existing.decision == "MATCH")
                auto_changed = (not is_manual) and (
                    cmp.decision != active_existing.decision or cmp.veto_codes != active_existing.veto_codes
                )
                if counter_evidence or auto_changed:
                    new_decision: ResolutionDecision = "REVIEW" if (is_manual and counter_evidence) else cmp.decision
                    rechecked = EntityMapping(
                        mapping_id=str(uuid7()),
                        tenant_id=principal.tenant_id,
                        owner_user_id=principal.owner_user_id,
                        workspace_id=principal.workspace_id,
                        canonical_entity_id=active_existing.canonical_entity_id,
                        entity_kind=active_existing.entity_kind,
                        pair_key=active_existing.pair_key,
                        revision=active_existing.revision + 1,
                        status="ACTIVE",
                        decision=new_decision,
                        member_record_keys=active_existing.member_record_keys,
                        reason_codes=tuple(dict.fromkeys((*cmp.reasons, "RECHECKED_COUNTER_EVIDENCE"))),
                        veto_codes=cmp.veto_codes,
                        created_by="rule:er.v1",
                        created_at=eval_now,
                        supersedes_mapping_id=active_existing.mapping_id,
                    )
                    updated = self.store.update_mapping_cas(
                        principal,
                        mapping_id=active_existing.mapping_id,
                        expected_revision=active_existing.revision,
                        new_mapping=rechecked,
                        mark_old_status="STALE",
                    )
                    self.store.invalidate_assessments_for_entity(
                        principal,
                        entity_id=active_existing.canonical_entity_id,
                        stale_reason=f"RECHECK_COUNTER_EVIDENCE:rev{updated.revision}",
                    )
                    persisted.append(updated)
                else:
                    persisted.append(active_existing)
            elif latest_prior is not None and latest_prior.status == "SPLIT":
                persisted.append(latest_prior)
            else:
                next_rev = max_rev + 1
                to_save = m.model_copy(
                    update={
                        "revision": next_rev,
                        "supersedes_mapping_id": latest_prior.mapping_id if latest_prior is not None else None,
                    }
                )
                persisted.append(self.store.save_mapping(principal, to_save))
        return persisted

    def _evaluate_pair_risk(
        self,
        principal: Principal,
        *,
        left_rec: SourceRecord,
        right_rec: SourceRecord,
        mapping: EntityMapping,
        target_currency: str,
        min_profit_minor: int | None,
        extra_buy_components: Sequence[PriceComponent],
        extra_sell_components: Sequence[PriceComponent],
        fx_rates: Sequence[FxRateEvidence],
        has_explicit_costs: bool,
        has_explicit_tax: bool,
        eval_now: datetime,
    ) -> dict[str, Any]:
        pair = (left_rec, right_rec)
        buy_rec: SourceRecord | None = next((r for r in pair if r.price_role == "purchase_offer"), None)
        sell_rec: SourceRecord | None = next(
            (r for r in pair if r.price_role in {"buyback_quote", "net_payout"} and r is not buy_rec),
            None,
        )
        explicit_trade_pair = buy_rec is not None and sell_rec is not None

        if not explicit_trade_pair:
            ref_buy = left_rec
            ref_sell = right_rec
            if (
                left_rec.price_minor is not None
                and right_rec.price_minor is not None
                and left_rec.currency == right_rec.currency
                and left_rec.price_minor > right_rec.price_minor
            ):
                ref_buy, ref_sell = right_rec, left_rec
            buy_q: Literal["CONFIRMED", "CONDITIONAL", "ESTIMATE", "UNKNOWN"] = (
                "ESTIMATE"
                if (ref_buy.money() is not None and ref_buy.provenance == "VERIFIED_ACQUISITION")
                else "UNKNOWN"
            )
            buy_comps: list[PriceComponent] = [
                PriceComponent(
                    component_id=f"buy:{ref_buy.record_key()}",
                    kind="purchase",
                    direction="COST",
                    amount=ref_buy.money(),
                    quality=buy_q,
                    valid_until=ref_buy.valid_until,
                    evidence_ref=ref_buy.evidence_ref,
                    note=f"unverified_or_non_trade_role:{ref_buy.price_role}",
                ),
                *extra_buy_components,
            ]
            sell_comps: list[PriceComponent] = [
                PriceComponent(
                    component_id=f"sell_ref:{ref_sell.record_key()}",
                    kind="resale",
                    direction="REVENUE",
                    amount=None,
                    quality="UNKNOWN",
                    valid_until=ref_sell.valid_until,
                    evidence_ref=ref_sell.evidence_ref,
                    note="Retail reference price is not verified resale or buyback revenue",
                ),
                *extra_sell_components,
            ]
            stock_avail = ref_buy.stock_available
            cond_verif = ref_sell.condition_verified
        else:
            assert buy_rec is not None and sell_rec is not None
            buy_confirmed = buy_rec.money() is not None and buy_rec.provenance == "VERIFIED_ACQUISITION"
            sell_confirmed = sell_rec.money() is not None and sell_rec.provenance == "VERIFIED_ACQUISITION"
            tax_inc_attr = buy_rec.attributes.get("tax_included")
            tax_included_flag: bool | None = tax_inc_attr if isinstance(tax_inc_attr, bool) else None

            buy_comps = [
                PriceComponent(
                    component_id=f"buy:{buy_rec.record_key()}",
                    kind="purchase",
                    direction="COST",
                    amount=buy_rec.money(),
                    quality="CONFIRMED"
                    if buy_confirmed
                    else ("ESTIMATE" if buy_rec.money() is not None else "UNKNOWN"),
                    tax_included=tax_included_flag,
                    valid_until=buy_rec.valid_until,
                    evidence_ref=buy_rec.evidence_ref,
                ),
                *extra_buy_components,
            ]
            if not has_explicit_costs and sell_rec.price_role != "net_payout":
                buy_comps.append(
                    PriceComponent(
                        component_id=f"unspecified_costs:{buy_rec.record_key()}",
                        kind="shipping",
                        direction="COST",
                        amount=None,
                        quality="UNKNOWN",
                        note="Explicit shipping/fees required before confirming profit",
                    )
                )
            if (
                tax_included_flag is False or buy_rec.attributes.get("tax_mode") == "excluded"
            ) and not has_explicit_tax:
                buy_comps.append(
                    PriceComponent(
                        component_id=f"unspecified_tax:{buy_rec.record_key()}",
                        kind="tax",
                        direction="COST",
                        amount=None,
                        quality="UNKNOWN",
                        note="Tax excluded but tax amount not verified",
                    )
                )
            if buy_rec.attributes.get("expiry_unknown") is True or sell_rec.attributes.get("expiry_unknown") is True:
                buy_comps.append(
                    PriceComponent(
                        component_id=f"unspecified_expiry:{buy_rec.record_key()}",
                        kind="other",
                        direction="COST",
                        amount=None,
                        quality="UNKNOWN",
                        note="Quote expiry window unconfirmed",
                    )
                )
            sell_comps = [
                PriceComponent(
                    component_id=f"sell:{sell_rec.record_key()}",
                    kind="resale",
                    direction="REVENUE",
                    amount=sell_rec.money(),
                    quality="CONFIRMED"
                    if sell_confirmed
                    else ("ESTIMATE" if sell_rec.money() is not None else "UNKNOWN"),
                    valid_until=sell_rec.valid_until,
                    evidence_ref=sell_rec.evidence_ref,
                ),
                *extra_sell_components,
            ]
            stock_avail = buy_rec.stock_available
            if (
                buy_rec.attributes.get("quantity_verified") is False
                or sell_rec.attributes.get("quantity_verified") is False
            ):
                stock_avail = None
            cond_verif = sell_rec.condition_verified
            if sell_rec.attributes.get("grading_verified") is False or sell_rec.attributes.get("grading_status") in {
                "unknown",
                "pending",
                "unverified",
            }:
                cond_verif = None

        risk = evaluate_decision_risk(
            ScenarioInput(
                tenant_id=principal.tenant_id,
                owner_user_id=principal.owner_user_id,
                workspace_id=principal.workspace_id,
                scenario_id=f"scn:{mapping.canonical_entity_id}:{left_rec.listing_id}:{right_rec.listing_id}",
                revision=mapping.revision,
                target_currency=target_currency,
                quantity=1,
                entity_id=mapping.canonical_entity_id,
                entity_mapping_revision=mapping.revision,
                identity_decision=mapping.decision,
                mapping_stale=(mapping.status == "STALE"),
                stock_available=stock_avail,
                buyback_condition_verified=cond_verif,
                buy_components=tuple(buy_comps),
                sell_components=tuple(sell_comps),
                fx_rates=tuple(fx_rates),
                min_profit_minor=min_profit_minor,
                evaluated_at=eval_now,
            ),
            principal=principal,
            now=eval_now,
        )
        return risk.to_dict()

    def analyze_records(
        self,
        principal: Principal,
        records: Sequence[SourceRecord],
        *,
        target_currency: str = "JPY",
        min_profit_minor: int | None = None,
        extra_buy_components: Sequence[PriceComponent] = (),
        extra_sell_components: Sequence[PriceComponent] = (),
        fx_rates: Sequence[FxRateEvidence] = (),
        trend_metric: TrendMetric = "price",
        resolution_policy: ResolutionPolicy | None = None,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """Run ER -> Reliability -> Trend Fusion -> Decision Risk end-to-end and persist owner-scoped receipts."""
        if not records:
            raise IntelligenceError("NO_RECORDS", "at least one SourceRecord is required", http_status=422)
        eval_now = now or datetime.now(UTC)
        eff_policy = resolution_policy or ResolutionPolicy()
        source_keys = self.record_source_records(principal, records)
        tracker = self._build_tracker(principal)
        reliability_profiles = [
            tracker.profile_for(
                tenant_id=principal.tenant_id,
                owner_user_id=principal.owner_user_id,
                workspace_id=principal.workspace_id,
                source_key=sk,
            ).to_dict()
            for sk in source_keys
        ]

        comparisons, raw_mappings, too_broad = resolve_batch(records, principal=principal, policy=eff_policy)
        persisted_mappings = self._reconcile_mappings(
            principal,
            comparisons,
            raw_mappings,
            eval_now=eval_now,
        )

        by_key = {r.record_key(): r for r in records}
        decision_results: list[dict[str, Any]] = []
        has_explicit_costs = any(
            c.kind in {"shipping", "payment_fee", "selling_fee", "tax"}
            for c in (*extra_buy_components, *extra_sell_components)
        )
        has_explicit_tax = any(c.kind == "tax" for c in (*extra_buy_components, *extra_sell_components))

        evaluated_pairs: set[tuple[str, str]] = set()
        for m in persisted_mappings:
            left_rec = by_key.get(m.member_record_keys[0])
            right_rec = by_key.get(m.member_record_keys[1]) if len(m.member_record_keys) > 1 else None
            if left_rec is None or right_rec is None:
                continue
            evaluated_pairs.add((left_rec.record_key(), right_rec.record_key()))
            evaluated_pairs.add((right_rec.record_key(), left_rec.record_key()))
            decision_results.append(
                self._evaluate_pair_risk(
                    principal,
                    left_rec=left_rec,
                    right_rec=right_rec,
                    mapping=m,
                    target_currency=target_currency,
                    min_profit_minor=min_profit_minor,
                    extra_buy_components=extra_buy_components,
                    extra_sell_components=extra_sell_components,
                    fx_rates=fx_rates,
                    has_explicit_costs=has_explicit_costs,
                    has_explicit_tax=has_explicit_tax,
                    eval_now=eval_now,
                )
            )

        # Build connected-component entity clusters across MATCH mappings for multi-record pair selection & trends.
        parent: dict[str, str] = {r.record_key(): r.record_key() for r in records}

        def _find(x: str) -> str:
            while parent[x] != x:
                parent[x] = parent[parent[x]]
                x = parent[x]
            return x

        def _union(a: str, b: str) -> None:
            ra, rb = _find(a), _find(b)
            if ra != rb:
                if ra < rb:
                    parent[rb] = ra
                else:
                    parent[ra] = rb

        cluster_mapping: dict[str, EntityMapping] = {}
        for m in persisted_mappings:
            if m.decision == "MATCH" and m.status == "ACTIVE" and len(m.member_record_keys) >= 2:
                k0, k1 = m.member_record_keys[0], m.member_record_keys[1]
                if k0 in parent and k1 in parent:
                    _union(k0, k1)
                    cluster_mapping.setdefault(_find(k0), m)

        clusters: dict[str, list[SourceRecord]] = defaultdict(list)
        for r in records:
            clusters[_find(r.record_key())].append(r)

        # Multi-record trade pair selection beyond [0..1] for clusters with >= 3 records.
        for root_key, cluster_recs in clusters.items():
            if len(cluster_recs) < 3 or root_key not in cluster_mapping:
                continue
            rep_mapping = cluster_mapping[root_key]
            buys = [r for r in cluster_recs if r.price_role == "purchase_offer" and r.price_minor is not None]
            sells = [
                r for r in cluster_recs if r.price_role in {"buyback_quote", "net_payout"} and r.price_minor is not None
            ]
            for b_rec in buys:
                for s_rec in sells:
                    if b_rec.record_key() == s_rec.record_key():
                        continue
                    if (b_rec.record_key(), s_rec.record_key()) in evaluated_pairs:
                        continue
                    evaluated_pairs.add((b_rec.record_key(), s_rec.record_key()))
                    decision_results.append(
                        self._evaluate_pair_risk(
                            principal,
                            left_rec=b_rec,
                            right_rec=s_rec,
                            mapping=rep_mapping,
                            target_currency=target_currency,
                            min_profit_minor=min_profit_minor,
                            extra_buy_components=extra_buy_components,
                            extra_sell_components=extra_sell_components,
                            fx_rates=fx_rates,
                            has_explicit_costs=has_explicit_costs,
                            has_explicit_tax=has_explicit_tax,
                            eval_now=eval_now,
                        )
                    )

        # Prioritize actionable ELIGIBLE/CONDITIONAL scenarios over non-trade retail pairs.
        status_rank = {
            "ELIGIBLE": 0,
            "CONDITIONAL": 1,
            "INSUFFICIENT_DATA": 2,
            "UNCOMPARABLE": 3,
            "STALE": 4,
            "INELIGIBLE": 5,
        }
        decision_results.sort(key=lambda d: status_rank.get(str(d.get("status")), 9))

        # Trend evaluation across ALL records in each MATCHed entity cluster (beyond index [0..1]).
        trend_assessments: list[dict[str, Any]] = []
        trend_windows: list[tuple[str, str]] = []
        seen_scopes: set[str] = set()
        for root_key, cluster_recs in clusters.items():
            if root_key in cluster_mapping:
                rep_m = cluster_mapping[root_key]
                entity_id = rep_m.canonical_entity_id
                map_rev = rep_m.revision
            elif len(cluster_recs) == 1 and not persisted_mappings:
                entity_id = f"ent:{cluster_recs[0].entity_kind}:{cluster_recs[0].listing_id}"
                map_rev = 1
            else:
                continue
            pts = points_from_source_records(
                cluster_recs,
                entity_id=entity_id,
                entity_mapping_revision=map_rev,
                metric=trend_metric,
            )
            pts_by_scope: dict[str, list[Any]] = defaultdict(list)
            for p in pts:
                pts_by_scope[p.scope_key()].append(p)
            for skey, s_pts in pts_by_scope.items():
                if skey in seen_scopes:
                    continue
                seen_scopes.add(skey)
                times = [p.source_at or p.observed_at or p.fetched_at for p in s_pts]
                ws = min(times) - timedelta(hours=1)
                we = max(times) + timedelta(hours=1)
                trend_windows.append((ws.isoformat(), we.isoformat()))
                try:
                    ta = evaluate_trend(
                        s_pts,
                        principal=principal,
                        window_start=ws,
                        window_end=we,
                        bucket_seconds=3600,
                        now=eval_now,
                    )
                    trend_assessments.append(ta.to_dict())
                except IntelligenceError:
                    pass

        analysis_id = str(uuid7())
        unverified_input = any(r.provenance != "VERIFIED_ACQUISITION" for r in records)
        payload = {
            "comparisons": [c.to_dict() for c in comparisons],
            "tooBroad": too_broad,
            "mappings": [m.model_dump(mode="json") for m in persisted_mappings],
            "reliabilityProfiles": reliability_profiles,
            "trendAssessments": trend_assessments,
            "decisionRisks": decision_results,
            "verifiedAcquisition": not unverified_input,
            "unverifiedInput": unverified_input,
            "autoActionsExecuted": False,
        }
        primary_entity = persisted_mappings[0].canonical_entity_id if persisted_mappings else records[0].record_key()
        primary_rev = persisted_mappings[0].revision if persisted_mappings else 1

        expired_flags = {
            "records": [r.record_key() for r in records if r.valid_until is not None and r.valid_until < eval_now],
            "evidence": [
                r.evidence_ref.evidence_id
                for r in records
                if r.evidence_ref.valid_until is not None and r.evidence_ref.valid_until < eval_now
            ],
            "fx": [
                fx.evidence_ref.evidence_id
                for fx in fx_rates
                if fx.valid_until is not None and fx.valid_until < eval_now
            ],
            "components": [
                c.component_id
                for c in (*extra_buy_components, *extra_sell_components)
                if c.valid_until is not None and c.valid_until < eval_now
            ],
        }

        digest = input_digest_of(
            {
                "records": [
                    {
                        "key": r.record_key(),
                        "entityKind": r.entity_kind,
                        "title": r.title,
                        "currency": r.currency,
                        "priceMinor": r.price_minor,
                        "priceExponent": r.price_exponent,
                        "priceRole": r.price_role,
                        "provenance": r.provenance,
                        "stockAvailable": r.stock_available,
                        "conditionVerified": r.condition_verified,
                        "condition": r.condition,
                        "bundleCount": r.bundle_count,
                        "region": r.region,
                        "attributes": r.attributes,
                        "fetchedAt": r.fetched_at.isoformat(),
                        "observedAt": r.observed_at.isoformat() if r.observed_at else None,
                        "sourcePublishedAt": r.source_published_at.isoformat() if r.source_published_at else None,
                        "validUntil": r.valid_until.isoformat() if r.valid_until else None,
                        "upstreamOriginId": r.upstream_origin_id,
                        "acquisitionOutcome": r.acquisition_outcome,
                        "evidenceRef": r.evidence_ref.model_dump(mode="json"),
                    }
                    for r in records
                ],
                "targetCurrency": target_currency,
                "minProfit": min_profit_minor,
                "extraBuy": [c.model_dump(mode="json") for c in extra_buy_components],
                "extraSell": [c.model_dump(mode="json") for c in extra_sell_components],
                "fxRates": [
                    {
                        "baseCurrency": fx.base_currency,
                        "quoteCurrency": fx.quote_currency,
                        "rateDecimal": str(fx.rate_decimal),
                        "quotedAt": fx.quoted_at.isoformat(),
                        "validUntil": fx.valid_until.isoformat() if fx.valid_until else None,
                        "feeBps": fx.fee_bps,
                        "evidenceRef": fx.evidence_ref.model_dump(mode="json"),
                    }
                    for fx in fx_rates
                ],
                "trendMetric": trend_metric,
                "trendWindows": sorted(trend_windows),
                "resolutionPolicy": {
                    "allowDeterministicAutoMatch": eff_policy.allow_deterministic_auto_match,
                    "calibratedModelVersion": eff_policy.calibrated_model_version,
                    "maxCandidatesPerInput": eff_policy.max_candidates_per_input,
                },
                "mappings": [(m.mapping_id, m.revision, m.decision, m.status) for m in persisted_mappings],
                "expiredFlags": expired_flags,
                "evaluatedAt": now.isoformat() if now is not None else None,
            }
        )

        saved = self.store.save_assessment(
            principal,
            assessment_id=analysis_id,
            kind="analysis",
            entity_id=primary_entity,
            mapping_revision=primary_rev,
            input_digest=digest,
            status="COMPLETED",
            payload=payload,
        )
        return saved

    def get_analysis(self, principal: Principal, analysis_id: str) -> dict[str, Any]:
        row = self.store.get_assessment(principal, analysis_id)
        if row is None:
            raise IntelligenceError("ANALYSIS_NOT_FOUND", "analysis not found", http_status=404)
        return row

    def list_mappings(self, principal: Principal) -> list[EntityMapping]:
        return self.store.list_mappings(principal)

    def override_mapping(
        self,
        principal: Principal,
        *,
        mapping_id: str,
        expected_revision: int,
        action: Literal["MATCH", "REJECT", "SPLIT"],
        reason: str,
        second_confirmation: bool = False,
    ) -> dict[str, Any]:
        """Manual override or split with CAS revision fencing and downstream STALE invalidation."""
        cur = self.store.get_mapping(principal, mapping_id)
        if cur is None:
            raise IntelligenceError("MAPPING_NOT_FOUND", "mapping not found", http_status=404)
        if action == "MATCH" and (cur.veto_codes or cur.decision == "REVIEW") and not second_confirmation:
            raise IntelligenceError(
                "SECOND_CONFIRMATION_REQUIRED",
                "forcing MATCH over review or hard-veto requires second_confirmation=True",
                http_status=422,
            )

        now = datetime.now(UTC)
        new_id = str(uuid7())
        if action == "SPLIT":
            new_canonical = f"ent:{cur.entity_kind}:split:{new_id[:12]}"
            new_mapping = EntityMapping(
                mapping_id=new_id,
                tenant_id=cur.tenant_id,
                owner_user_id=cur.owner_user_id,
                workspace_id=cur.workspace_id,
                canonical_entity_id=new_canonical,
                entity_kind=cur.entity_kind,
                pair_key=cur.pair_key,
                revision=cur.revision + 1,
                status="ACTIVE",
                decision="REJECT",
                member_record_keys=cur.member_record_keys,
                reason_codes=(*cur.reason_codes, f"MANUAL_SPLIT:{reason}"),
                veto_codes=cur.veto_codes,
                created_by=principal.owner_user_id,
                created_at=now,
                supersedes_mapping_id=cur.mapping_id,
                note=reason[:512],
            )
            old_mark = "SPLIT"
        else:
            new_mapping = EntityMapping(
                mapping_id=new_id,
                tenant_id=cur.tenant_id,
                owner_user_id=cur.owner_user_id,
                workspace_id=cur.workspace_id,
                canonical_entity_id=cur.canonical_entity_id,
                entity_kind=cur.entity_kind,
                pair_key=cur.pair_key,
                revision=cur.revision + 1,
                status="ACTIVE",
                decision=action,
                member_record_keys=cur.member_record_keys,
                reason_codes=(*cur.reason_codes, f"MANUAL_OVERRIDE_{action}:{reason}"),
                veto_codes=() if action == "MATCH" else cur.veto_codes,
                created_by=principal.owner_user_id,
                created_at=now,
                supersedes_mapping_id=cur.mapping_id,
                note=reason[:512],
            )
            old_mark = "STALE"

        updated = self.store.update_mapping_cas(
            principal,
            mapping_id=mapping_id,
            expected_revision=expected_revision,
            new_mapping=new_mapping,
            mark_old_status=old_mark,
        )
        invalidated_ids = self.store.invalidate_assessments_for_entity(
            principal,
            entity_id=cur.canonical_entity_id,
            stale_reason=f"MAPPING_{action}:rev{updated.revision}",
        )
        return {
            "mapping": updated.model_dump(mode="json"),
            "invalidatedAssessmentIds": invalidated_ids,
        }

    def get_reliability_summary(self, principal: Principal) -> list[dict[str, Any]]:
        receipts = self.store.list_reliability_receipts(principal)
        tracker = self._build_tracker(principal)
        seen_keys: dict[str, SourceKey] = {}
        for r in receipts:
            seen_keys[r.source_key.digest()] = r.source_key
        return [
            tracker.profile_for(
                tenant_id=principal.tenant_id,
                owner_user_id=principal.owner_user_id,
                workspace_id=principal.workspace_id,
                source_key=sk,
            ).to_dict()
            for sk in seen_keys.values()
        ]

    def run_radar(
        self,
        principal: Principal,
        plan: DiscoveryPlan,
        *,
        adapter: RadarProviderAdapter | None = None,
        reference_records: Sequence[SourceRecord] = (),
        cancelled: bool = False,
        current_goal_revision: int | None = None,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        store_db = getattr(self.store, "_db", None) or getattr(self.store, "db", None)
        event_key = f"{plan.plan_id}:r{plan.goal_revision}"
        dur_auth: Any | None = None
        dur_claim: Any | None = None
        if store_db is not None and hasattr(store_db, "tx"):
            from .autonomous_radar import PostgresEventOrderingAuthority

            dur_auth = PostgresEventOrderingAuthority(store_db)
            ord_ok, ord_reason, dur_claim = dur_auth.claim_ordered_with_token(
                tenant_id=principal.tenant_id,
                owner_user_id=principal.owner_user_id,
                workspace_id=principal.workspace_id,
                stream_kind="radar_plan",
                stream_key=plan.plan_id,
                event_key=event_key,
                revision=int(plan.goal_revision),
                goal_id=getattr(plan, "goal_id", None),
                expected_goal_revision=current_goal_revision,
                plan_id=plan.plan_id,
                claimed_by="intelligence-service-run-radar",
                now=now,
            )
        else:
            ord_ok = self.event_ordering.accept(
                stream_id=plan.plan_id,
                event_id=event_key,
                sequence=int(plan.goal_revision),
                scope_key=(principal.tenant_id, principal.owner_user_id, principal.workspace_id),
            )
            ord_reason = "ACCEPTED" if ord_ok else "OUT_OF_ORDER_OR_DUPLICATE"
        if not ord_ok:
            raise IntelligenceError(
                "STALE_OR_DUPLICATE_RADAR_REVISION",
                f"radar execution rejected by durable ordering authority: {ord_reason}",
                http_status=409,
            )

        if (
            dur_auth is not None
            and dur_claim is not None
            and not dur_auth.mark_in_flight(
                tenant_id=principal.tenant_id,
                stream_kind=dur_claim.stream_kind,
                stream_key=dur_claim.stream_key,
                event_key=dur_claim.event_key,
                claim=dur_claim,
                now=now,
            )
        ):
            raise IntelligenceError(
                "RADAR_CLAIM_OR_AUTHORITY_LOST",
                "radar IN_FLIGHT CAS transition rejected by durable ordering authority",
                http_status=409,
            )

        eff_adapter = adapter or SearchFetchRadarAdapter()
        held_before = int(getattr(eff_adapter, "held_unknown_cost_micro_usd", 0) or 0)
        try:
            outcome: DiscoveryOutcome = execute_discovery_plan(
                plan,
                principal=principal,
                adapter=eff_adapter,
                reference_records=reference_records,
                cancelled=cancelled,
                current_goal_revision=current_goal_revision,
                now=now,
            )
        except Exception:
            if dur_auth is not None and dur_claim is not None:
                accrued_held = max(0, int(getattr(eff_adapter, "held_unknown_cost_micro_usd", 0) or 0) - held_before)
                try:
                    if accrued_held > 0:
                        dur_auth.mark_unknown(
                            tenant_id=principal.tenant_id,
                            stream_kind=dur_claim.stream_kind,
                            stream_key=dur_claim.stream_key,
                            event_key=dur_claim.event_key,
                            claim=dur_claim,
                            now=now,
                        )
                    else:
                        dur_auth.mark_retryable_failure(
                            tenant_id=principal.tenant_id,
                            stream_kind=dur_claim.stream_kind,
                            stream_key=dur_claim.stream_key,
                            event_key=dur_claim.event_key,
                            claim=dur_claim,
                            now=now,
                        )
                except Exception:
                    pass
            raise

        try:
            saved = self.store.save_radar_outcome(
                principal,
                plan_id=plan.plan_id,
                goal_revision=plan.goal_revision,
                status=outcome.status,
                plan_payload=plan.model_dump(mode="json"),
                outcome_payload=outcome.to_dict(),
            )
        except Exception:
            if dur_auth is not None and dur_claim is not None:
                try:
                    dur_auth.mark_unknown(
                        tenant_id=principal.tenant_id,
                        stream_kind=dur_claim.stream_kind,
                        stream_key=dur_claim.stream_key,
                        event_key=dur_claim.event_key,
                        claim=dur_claim,
                        now=now,
                    )
                except Exception:
                    pass
            raise

        if dur_auth is not None and dur_claim is not None:
            if int(getattr(outcome, "held_unknown_cost_micro_usd", 0) or 0) > 0:
                dur_auth.mark_unknown(
                    tenant_id=principal.tenant_id,
                    stream_kind=dur_claim.stream_kind,
                    stream_key=dur_claim.stream_key,
                    event_key=dur_claim.event_key,
                    claim=dur_claim,
                    now=now,
                )
            else:
                dur_auth.mark_succeeded(
                    tenant_id=principal.tenant_id,
                    stream_kind=dur_claim.stream_kind,
                    stream_key=dur_claim.stream_key,
                    event_key=dur_claim.event_key,
                    claim=dur_claim,
                    now=now,
                )
        return saved

    def get_radar(self, principal: Principal, plan_id: str) -> dict[str, Any]:
        row = self.store.get_radar_outcome(principal, plan_id)
        if row is None:
            raise IntelligenceError("RADAR_PLAN_NOT_FOUND", "radar plan not found", http_status=404)
        return row

    def run_autonomous_discovery(
        self,
        principal: Principal,
        *,
        plan_id: str,
        goal_id: str | None = None,
        goal_revision: int | None = None,
        adapter: RadarProviderAdapter | None = None,
        seed_queries: Sequence[str] = (),
        initial_slots: Sequence[DiscoverySlot] = (),
        providers: Sequence[str] = (),
        regions: tuple[str, ...] = ("JP",),
        target_classes: tuple[EntityKind, ...] = ("product",),
        categories: tuple[str, ...] = ("general",),
        expansion_queries: Sequence[str] = (),
        reference_records: Sequence[SourceRecord] = (),
        max_requests: int = 20,
        max_candidates: int = 100,
        max_exploration_slots: int = 10,
        target_currency: str = "JPY",
        min_profit_minor: int | None = None,
        deadline_at: datetime | None = None,
        population_known: bool = False,
        max_quote_age_seconds: int = 86_400,
        wake_envelope: AuthorizedEventWakeEnvelope | None = None,
        excluded_sources: Sequence[str] = (),
        excluded_categories: Sequence[str] = (),
        frontier_store: DiscoveryFrontierStore | None = None,
        feedback_port: FeedbackPort | None = None,
        now: datetime | None = None,
        claim_ttl_seconds: int = 300,
    ) -> dict[str, Any]:
        """Run one autonomous multi-cycle discovery iteration backed by durable frontiers & authorized gateway."""
        # R16-01: Verify bound persistent_goal exists, belongs to (tenant, owner, workspace),
        # is active, and matches goal_revision (if provided) before dispatching any search/fetch.
        goal_snapshot = (
            self.store.verify_persistent_goal(principal, goal_id, expected_revision=goal_revision)
            if goal_id is not None
            else None
        )
        eff_goal_revision = (
            goal_revision if goal_revision is not None else (goal_snapshot.revision if goal_snapshot is not None else 1)
        )

        eff_adapter: RadarProviderAdapter | None = adapter if adapter is not None else self.radar_adapter
        if eff_adapter is None:
            raise IntelligenceError(
                "RADAR_COMPOSITION_UNWIRED",
                "no live radar adapter configured for autonomous discovery",
                http_status=503,
            )

        # Always clone the shared singleton adapter via with_request_scope when adapter is None (even if
        # goal_id is None) so concurrent calls never mutate shared counters, and bind CAMP-A durable goal
        # budget authority when goal_id is present so spend & holds settle in PG.
        if isinstance(eff_adapter, LiveToolGatewayRadarAdapter):
            if adapter is None:
                eff_adapter = eff_adapter.with_request_scope(
                    allowed_providers=eff_adapter.allowed_providers,
                    allowed_domains=eff_adapter.allowed_domains,
                    budget_authority=(
                        (eff_adapter.budget_authority or self.budget_authority)
                        if goal_id is not None
                        else eff_adapter.budget_authority
                    ),
                    goal_id=goal_id,
                )
            elif goal_id is not None:
                if eff_adapter.budget_authority is None and self.budget_authority is not None:
                    eff_adapter.budget_authority = self.budget_authority
                if eff_adapter.goal_id is None:
                    eff_adapter.goal_id = goal_id

        eff_frontier_store = frontier_store or self.frontier_store
        eff_feedback_port = feedback_port if feedback_port is not None else self.feedback_port
        loop = self.discovery_planner.create_loop(
            frontier_store=eff_frontier_store,
            adapter=eff_adapter,
            feedback_port=eff_feedback_port,
            event_ordering=self.event_ordering,
        )
        cycle_result: AutonomousDiscoveryCycleResult = loop.run_cycle(
            principal=principal,
            goal_id=goal_id,
            plan_id=plan_id,
            goal_revision=eff_goal_revision,
            seed_queries=seed_queries,
            initial_slots=initial_slots,
            providers=providers,
            regions=regions,
            target_classes=target_classes,
            categories=categories,
            expansion_queries=expansion_queries,
            reference_records=reference_records,
            max_requests=max_requests,
            max_candidates=max_candidates,
            max_exploration_slots=max_exploration_slots,
            target_currency=target_currency,
            min_profit_minor=min_profit_minor,
            deadline_at=deadline_at,
            population_known=population_known,
            max_quote_age_seconds=max_quote_age_seconds,
            wake_envelope=wake_envelope,
            excluded_sources=excluded_sources,
            excluded_categories=excluded_categories,
            now=now,
            claim_ttl_seconds=claim_ttl_seconds,
        )
        radar_record: dict[str, Any] | None = None
        if cycle_result.plan is not None and cycle_result.outcome is not None:
            radar_record = self.store.save_radar_outcome(
                principal,
                plan_id=cycle_result.plan.plan_id,
                goal_revision=cycle_result.plan.goal_revision,
                status=cycle_result.outcome.status,
                plan_payload=cycle_result.plan.model_dump(mode="json"),
                outcome_payload=cycle_result.outcome.to_dict(),
            )
        result_dict = cycle_result.to_dict()
        result_dict["radarRecord"] = radar_record
        return result_dict

    def run_autonomous_radar(
        self,
        principal: Principal,
        *,
        plan_id: str,
        goal_id: str | None = None,
        goal_revision: int | None = None,
        adapter: RadarProviderAdapter | None = None,
        seed_queries: Sequence[str] = (),
        initial_slots: Sequence[DiscoverySlot] = (),
        providers: Sequence[str] = (),
        regions: tuple[str, ...] = ("JP",),
        target_classes: tuple[EntityKind, ...] = ("product",),
        categories: tuple[str, ...] = ("general",),
        expansion_queries: Sequence[str] = (),
        reference_records: Sequence[SourceRecord] = (),
        max_requests: int = 20,
        max_candidates: int = 100,
        max_exploration_slots: int = 10,
        target_currency: str = "JPY",
        min_profit_minor: int | None = None,
        deadline_at: datetime | None = None,
        population_known: bool = False,
        max_quote_age_seconds: int = 86_400,
        wake_envelope: AuthorizedEventWakeEnvelope | None = None,
        excluded_sources: Sequence[str] = (),
        excluded_categories: Sequence[str] = (),
        frontier_store: DiscoveryFrontierStore | None = None,
        feedback_port: FeedbackPort | None = None,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """Alias for `run_autonomous_discovery` matching the HTTP route contract."""
        return self.run_autonomous_discovery(
            principal,
            plan_id=plan_id,
            goal_id=goal_id,
            goal_revision=goal_revision,
            adapter=adapter,
            seed_queries=seed_queries,
            initial_slots=initial_slots,
            providers=providers,
            regions=regions,
            target_classes=target_classes,
            categories=categories,
            expansion_queries=expansion_queries,
            reference_records=reference_records,
            max_requests=max_requests,
            max_candidates=max_candidates,
            max_exploration_slots=max_exploration_slots,
            target_currency=target_currency,
            min_profit_minor=min_profit_minor,
            deadline_at=deadline_at,
            population_known=population_known,
            max_quote_age_seconds=max_quote_age_seconds,
            wake_envelope=wake_envelope,
            excluded_sources=excluded_sources,
            excluded_categories=excluded_categories,
            frontier_store=frontier_store,
            feedback_port=feedback_port,
            now=now,
        )
