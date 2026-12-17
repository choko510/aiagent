"""aiagent-intelligence: generic Entity Resolution, Reliability, Trend Fusion, Decision Risk, and Opportunity Radar."""

from __future__ import annotations

import importlib
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from .adapters import (
        from_observation,
        from_search_results,
        from_web_fetch,
    )
    from .contracts import (
        ConditionClass,
        EntityKind,
        EntityMapping,
        EvidenceRef,
        FxRateEvidence,
        IntelligenceError,
        MappingStatus,
        Money,
        Principal,
        ResolutionDecision,
        SourceRecord,
        ValueQuality,
        intelligence_availability_decision,
        parse_money,
        sanitize_source_url,
    )
    from .decision_risk import (
        DecisionRiskResult,
        PriceComponent,
        ScenarioInput,
        evaluate_decision_risk,
    )
    from .entity_resolution import (
        ResolutionComparison,
        ResolutionPolicy,
        blocking_keys,
        compare_records,
        normalize_capacity,
        normalize_mpn,
        normalize_text,
        resolve_batch,
        validate_gtin,
    )
    from .evidence_resolver import CanonicalEvidenceResolver
    from .opportunity_radar import (
        DiscoveryOutcome,
        DiscoveryPlan,
        DiscoverySlot,
        RadarProviderAdapter,
        SearchFetchRadarAdapter,
        execute_discovery_plan,
    )
    from .reliability import (
        AdmissionStatus,
        AttemptOutcome,
        ClaimValidationRecord,
        ReliabilityTracker,
        SourceAttemptReceipt,
        SourceKey,
        SourceReliabilityProfile,
    )
    from .service import IntelligenceService
    from .store import (
        InMemoryIntelligenceStore,
        IntelligenceStore,
        PostgresIntelligenceStore,
    )
    from .trend_fusion import (
        TrendAssessment,
        TrendBucket,
        TrendPoint,
        evaluate_trend,
        points_from_source_records,
    )

_LAZY_EXPORTS: dict[str, tuple[str, str]] = {
    "from_observation": (".adapters", "from_observation"),
    "from_search_results": (".adapters", "from_search_results"),
    "from_web_fetch": (".adapters", "from_web_fetch"),
    "ConditionClass": (".contracts", "ConditionClass"),
    "EntityKind": (".contracts", "EntityKind"),
    "EntityMapping": (".contracts", "EntityMapping"),
    "EvidenceRef": (".contracts", "EvidenceRef"),
    "FxRateEvidence": (".contracts", "FxRateEvidence"),
    "IntelligenceError": (".contracts", "IntelligenceError"),
    "MappingStatus": (".contracts", "MappingStatus"),
    "Money": (".contracts", "Money"),
    "Principal": (".contracts", "Principal"),
    "ResolutionDecision": (".contracts", "ResolutionDecision"),
    "SourceRecord": (".contracts", "SourceRecord"),
    "ValueQuality": (".contracts", "ValueQuality"),
    "intelligence_availability_decision": (".contracts", "intelligence_availability_decision"),
    "parse_money": (".contracts", "parse_money"),
    "sanitize_source_url": (".contracts", "sanitize_source_url"),
    "DecisionRiskResult": (".decision_risk", "DecisionRiskResult"),
    "PriceComponent": (".decision_risk", "PriceComponent"),
    "ScenarioInput": (".decision_risk", "ScenarioInput"),
    "evaluate_decision_risk": (".decision_risk", "evaluate_decision_risk"),
    "ResolutionComparison": (".entity_resolution", "ResolutionComparison"),
    "ResolutionPolicy": (".entity_resolution", "ResolutionPolicy"),
    "blocking_keys": (".entity_resolution", "blocking_keys"),
    "compare_records": (".entity_resolution", "compare_records"),
    "normalize_capacity": (".entity_resolution", "normalize_capacity"),
    "normalize_mpn": (".entity_resolution", "normalize_mpn"),
    "normalize_text": (".entity_resolution", "normalize_text"),
    "resolve_batch": (".entity_resolution", "resolve_batch"),
    "validate_gtin": (".entity_resolution", "validate_gtin"),
    "CanonicalEvidenceResolver": (".evidence_resolver", "CanonicalEvidenceResolver"),
    "DiscoveryOutcome": (".opportunity_radar", "DiscoveryOutcome"),
    "DiscoveryPlan": (".opportunity_radar", "DiscoveryPlan"),
    "DiscoverySlot": (".opportunity_radar", "DiscoverySlot"),
    "RadarProviderAdapter": (".opportunity_radar", "RadarProviderAdapter"),
    "SearchFetchRadarAdapter": (".opportunity_radar", "SearchFetchRadarAdapter"),
    "execute_discovery_plan": (".opportunity_radar", "execute_discovery_plan"),
    "AdmissionStatus": (".reliability", "AdmissionStatus"),
    "AttemptOutcome": (".reliability", "AttemptOutcome"),
    "ClaimValidationRecord": (".reliability", "ClaimValidationRecord"),
    "ReliabilityTracker": (".reliability", "ReliabilityTracker"),
    "SourceAttemptReceipt": (".reliability", "SourceAttemptReceipt"),
    "SourceKey": (".reliability", "SourceKey"),
    "SourceReliabilityProfile": (".reliability", "SourceReliabilityProfile"),
    "IntelligenceService": (".service", "IntelligenceService"),
    "InMemoryIntelligenceStore": (".store", "InMemoryIntelligenceStore"),
    "IntelligenceStore": (".store", "IntelligenceStore"),
    "PostgresIntelligenceStore": (".store", "PostgresIntelligenceStore"),
    "TrendAssessment": (".trend_fusion", "TrendAssessment"),
    "TrendBucket": (".trend_fusion", "TrendBucket"),
    "TrendPoint": (".trend_fusion", "TrendPoint"),
    "evaluate_trend": (".trend_fusion", "evaluate_trend"),
    "points_from_source_records": (".trend_fusion", "points_from_source_records"),
}


def __getattr__(name: str) -> Any:
    target = _LAZY_EXPORTS.get(name)
    if target is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    module_name, attr_name = target
    value = getattr(importlib.import_module(module_name, __name__), attr_name)
    globals()[name] = value
    return value


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(__all__))


__all__ = [
    "AdmissionStatus",
    "AttemptOutcome",
    "CanonicalEvidenceResolver",
    "ClaimValidationRecord",
    "ConditionClass",
    "DecisionRiskResult",
    "DiscoveryOutcome",
    "DiscoveryPlan",
    "DiscoverySlot",
    "EntityKind",
    "EntityMapping",
    "EvidenceRef",
    "FxRateEvidence",
    "InMemoryIntelligenceStore",
    "IntelligenceError",
    "IntelligenceService",
    "IntelligenceStore",
    "MappingStatus",
    "Money",
    "PostgresIntelligenceStore",
    "PriceComponent",
    "Principal",
    "RadarProviderAdapter",
    "ReliabilityTracker",
    "ResolutionComparison",
    "ResolutionDecision",
    "ResolutionPolicy",
    "ScenarioInput",
    "SearchFetchRadarAdapter",
    "SourceAttemptReceipt",
    "SourceKey",
    "SourceRecord",
    "SourceReliabilityProfile",
    "TrendAssessment",
    "TrendBucket",
    "TrendPoint",
    "ValueQuality",
    "blocking_keys",
    "compare_records",
    "evaluate_decision_risk",
    "evaluate_trend",
    "execute_discovery_plan",
    "from_observation",
    "from_search_results",
    "from_web_fetch",
    "intelligence_availability_decision",
    "normalize_capacity",
    "normalize_mpn",
    "normalize_text",
    "parse_money",
    "points_from_source_records",
    "resolve_batch",
    "sanitize_source_url",
    "validate_gtin",
]
