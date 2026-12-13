# R16-02 External Vision Product Wiring, Consent & Cost Guard

## 1. End-to-End Composition Path
External Vision fallback is wired through the production composition path without bypasses:

1. **Composition Root (`aiagent_api.app` / `aiagent_api.multimodal_api`)** configures `MultimodalService` with a `ModelGatewayVisionAdapter` bound to the Model Gateway HTTP endpoint and shared `AtomicVisionCostGuard`.
2. **`MultimodalService` -> `MultimodalPipeline`** runs local deterministic extraction (PDF text, DOCX/XLSX structure, Tesseract OCR) first and only invokes external vision when local extraction is below confidence threshold and explicit cryptographically signed `VisionConsent` is present.
3. **`VisionConsent` Cryptographic Binding**:
   - HMAC-signed consent token binding `user_id`, `tenant_id`, `workspace_id`, `artifact_id`, `provider_id`, `scope`, and `expires_at`.
   - Revocation registry checked before every dispatch; expired, mismatched, unsigned, or revoked consents fail closed.
4. **Sanitization & Residual PII Disclosure**:
   - EXIF and GPS metadata are stripped from image crops prior to outbound transmission.
   - Residual visual PII risk (pixels inside cropped regions) is explicitly surfaced in consent metadata and audit events.
5. **`AtomicVisionCostGuard` (Retry-Safe Metering)**:
   - Hard ceiling: `<= 3` image crops per artifact/run and `<= $0.20` USD per budget window.
   - Remediated per `R16-B-01`: removed zero-cost retry reuse in `AtomicVisionCostGuard.reserve()`; every outbound provider dispatch atomically consumes a budget slice against `$0.20`.
6. **Independent Verification & Canonical Evidence**:
   - External vision outputs enter `CanonicalEvidenceStore` as `unverified` (`source_artifact_kind="vision_fallback"`) and cannot be promoted to `verified` without an explicit non-empty `verifier_authority`.

## 2. Real Local HTTP ModelGateway Fixture E2E
Verified in `backend/tests/test_r16_vision_and_evidence_integrity.py` and `backend/tests/test_camp_g_vision_audio_video.py`:
- Real local HTTP server simulating Model Gateway Vision endpoint.
- Signed consent accepted; tampered/expired/revoked/cross-tenant consent rejected.
- EXIF/GPS tags verified stripped from transmitted JPEG/PNG payloads.
- Budget ceiling (`<= 3` crops, `<= $0.20`) enforced across retries and concurrent dispatches.

## 3. External Gate Status
- **`EXT-VISION-01` (OPEN)**: Live external Vision Provider API credentials are not provisioned in the sandbox/CI environment. All product wiring, consent cryptography, EXIF/GPS stripping, cost guard, and HTTP adapter behavior are verified against the real local HTTP ModelGateway fixture.
