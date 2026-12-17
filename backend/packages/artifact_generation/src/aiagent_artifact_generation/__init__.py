"""AI-02 Artifact Generation package."""

from __future__ import annotations

import importlib
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from .contracts import (
        MIME_TYPES,
        ArtifactFormat,
        ArtifactGenError,
        ArtifactManifestV1,
        GenerationLimits,
        GenerationRequestV1,
        InspectionReportV1,
        RevisionRequestV1,
        artgen_availability_decision,
        sanitize_filename,
        sanitize_spreadsheet_text,
        validate_plan,
    )
    from .inspector import inspect_artifact
    from .renderers import (
        DeckCraftSlotRenderer,
        DeckRenderer,
        PythonPptxDeckRenderer,
        deck_backend_status,
    )
    from .service import (
        ArtifactGenerationService,
        artifact_ref_dict,
    )
    from .storage_port import (
        BackupInventoryReport,
        ScopedArtifactReadPort,
        ScopedArtifactRef,
        VerifiedLocator,
    )
    from .store import (
        AdmittedImageResolver,
        ArtifactGenBlobStore,
        ArtifactGenStore,
        CompositeAdmittedImageResolver,
        GeneratedArtifactRecord,
        GenerationJobRecord,
        InMemoryAdmittedImageResolver,
        InMemoryArtifactGenStore,
        PostgresArtifactGenStore,
        Principal,
        load_artgen_key_ring_from_env,
    )
    from .worker import (
        ArtifactWorker,
        SubprocessArtifactWorker,
        WorkerResult,
    )

_LAZY_EXPORTS: dict[str, tuple[str, str]] = {
    "MIME_TYPES": (".contracts", "MIME_TYPES"),
    "ArtifactFormat": (".contracts", "ArtifactFormat"),
    "ArtifactGenError": (".contracts", "ArtifactGenError"),
    "ArtifactManifestV1": (".contracts", "ArtifactManifestV1"),
    "GenerationLimits": (".contracts", "GenerationLimits"),
    "GenerationRequestV1": (".contracts", "GenerationRequestV1"),
    "InspectionReportV1": (".contracts", "InspectionReportV1"),
    "RevisionRequestV1": (".contracts", "RevisionRequestV1"),
    "artgen_availability_decision": (".contracts", "artgen_availability_decision"),
    "sanitize_filename": (".contracts", "sanitize_filename"),
    "sanitize_spreadsheet_text": (".contracts", "sanitize_spreadsheet_text"),
    "validate_plan": (".contracts", "validate_plan"),
    "inspect_artifact": (".inspector", "inspect_artifact"),
    "DeckCraftSlotRenderer": (".renderers", "DeckCraftSlotRenderer"),
    "DeckRenderer": (".renderers", "DeckRenderer"),
    "PythonPptxDeckRenderer": (".renderers", "PythonPptxDeckRenderer"),
    "deck_backend_status": (".renderers", "deck_backend_status"),
    "ArtifactGenerationService": (".service", "ArtifactGenerationService"),
    "artifact_ref_dict": (".service", "artifact_ref_dict"),
    "BackupInventoryReport": (".storage_port", "BackupInventoryReport"),
    "ScopedArtifactReadPort": (".storage_port", "ScopedArtifactReadPort"),
    "ScopedArtifactRef": (".storage_port", "ScopedArtifactRef"),
    "VerifiedLocator": (".storage_port", "VerifiedLocator"),
    "AdmittedImageResolver": (".store", "AdmittedImageResolver"),
    "ArtifactGenBlobStore": (".store", "ArtifactGenBlobStore"),
    "ArtifactGenStore": (".store", "ArtifactGenStore"),
    "CompositeAdmittedImageResolver": (".store", "CompositeAdmittedImageResolver"),
    "GeneratedArtifactRecord": (".store", "GeneratedArtifactRecord"),
    "GenerationJobRecord": (".store", "GenerationJobRecord"),
    "InMemoryAdmittedImageResolver": (".store", "InMemoryAdmittedImageResolver"),
    "InMemoryArtifactGenStore": (".store", "InMemoryArtifactGenStore"),
    "PostgresArtifactGenStore": (".store", "PostgresArtifactGenStore"),
    "Principal": (".store", "Principal"),
    "load_artgen_key_ring_from_env": (".store", "load_artgen_key_ring_from_env"),
    "ArtifactWorker": (".worker", "ArtifactWorker"),
    "SubprocessArtifactWorker": (".worker", "SubprocessArtifactWorker"),
    "WorkerResult": (".worker", "WorkerResult"),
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
    "MIME_TYPES",
    "AdmittedImageResolver",
    "ArtifactFormat",
    "ArtifactGenBlobStore",
    "ArtifactGenError",
    "ArtifactGenStore",
    "ArtifactGenerationService",
    "ArtifactManifestV1",
    "ArtifactWorker",
    "BackupInventoryReport",
    "CompositeAdmittedImageResolver",
    "DeckCraftSlotRenderer",
    "DeckRenderer",
    "GeneratedArtifactRecord",
    "GenerationJobRecord",
    "GenerationLimits",
    "GenerationRequestV1",
    "InMemoryAdmittedImageResolver",
    "InMemoryArtifactGenStore",
    "InspectionReportV1",
    "PostgresArtifactGenStore",
    "Principal",
    "PythonPptxDeckRenderer",
    "RevisionRequestV1",
    "ScopedArtifactReadPort",
    "ScopedArtifactRef",
    "SubprocessArtifactWorker",
    "VerifiedLocator",
    "WorkerResult",
    "artgen_availability_decision",
    "artifact_ref_dict",
    "deck_backend_status",
    "inspect_artifact",
    "load_artgen_key_ring_from_env",
    "sanitize_filename",
    "sanitize_spreadsheet_text",
    "validate_plan",
]
