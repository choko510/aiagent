# Parallel Development DAG & Wave Schedule (`parallel-development-dag.md`)

- **Max Parallel Campaigns per Wave**: 3
- **Acyclic Dependency Guarantee**: Verified programmatically (0 cycles).

```mermaid
graph TD
    CAMP_K["CAMP-K: Security, Prod Gates & Observability (Wave 1)"]
    CAMP_A["CAMP-A: Agent Runtime Integration (Wave 2)"]
    CAMP_D["CAMP-D: Web, Search & Browser Takeover (Wave 2)"]
    CAMP_G["CAMP-G: Artifact Inspection & Multimodal (Wave 2)"]
    CAMP_B["CAMP-B: Self-Improving Skills & Hooks (Wave 3)"]
    CAMP_C["CAMP-C: Autonomous Discovery & Goals (Wave 3)"]
    CAMP_F["CAMP-F: Commerce & Travel Connectors (Wave 3)"]
    CAMP_H["CAMP-H: Channels, Events & PR #172 X Connector (Wave 4)"]
    CAMP_E["CAMP-E: Software Factory DEV-13..19 (Wave 4)"]
    CAMP_J["CAMP-J: Device Client & Docker Web Bundle (Wave 4)"]
    CAMP_I["CAMP-I: Rust Client Parity & Customization 2.0 (Wave 5)"]

    CAMP_K --> CAMP_A
    CAMP_K --> CAMP_D
    CAMP_K --> CAMP_G
    CAMP_K --> CAMP_F
    CAMP_K --> CAMP_J
    CAMP_A --> CAMP_B
    CAMP_A --> CAMP_C
    CAMP_D --> CAMP_C
    CAMP_A --> CAMP_E
    CAMP_C --> CAMP_H
    CAMP_F --> CAMP_H
    CAMP_D --> CAMP_I
    CAMP_G --> CAMP_I
    CAMP_H --> CAMP_I
    CAMP_J --> CAMP_I
```

## Wave Execution Plan (Max 3 Parallel)

| Wave | Parallel Campaigns | Coordination Focus |
|---|---|---|
| **Wave 1** | `CAMP-K` (1) | Unblocks P0 kill-switch removal & `*_PRODUCTION_DISABLED` refactor before feature campaigns start; coordinate `APP_SCHEMA_VERSION=67` with PR #172 first. |
| **Wave 2** | `CAMP-A`, `CAMP-D`, `CAMP-G` (3) | Disjoint backend packages (`runtime/sandbox`, `browser/web_extraction`, `artifact_generation/multimodal`). |
| **Wave 3** | `CAMP-B`, `CAMP-C`, `CAMP-F` (3) | Disjoint packages (`skills/memory`, `automation/intelligence`, `connectors`). |
| **Wave 4** | `CAMP-H`, `CAMP-E`, `CAMP-J` (3) | `CAMP-H` merges PR #172 + event pollers; `CAMP-E` owns `development`; `CAMP-J` owns `device-client` + Docker web bundle (coordinated with PR #173). |
| **Wave 5** | `CAMP-I` (1) | Final Rust client UI/Mobile/Customization 2.0 parity & hardware/Xcode/signing external gate sign-off. |
