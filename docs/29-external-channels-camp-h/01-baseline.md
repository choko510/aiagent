# CAMP-H Baseline & Scope (R0)

- **Campaign**: CAMP-H — External Channels, Event Worker & Notification Product Closure (Wave 4 Session H)
- **Branch**: `integration/external-channels-event-closure` (Draft PR, unmerged; no `main` merge)
- **Integration-Owner Pinned Wave 4 Baseline**: `3931af88c080f41b1b244a11d3a5df08ca23b42c` (`integration/wave4-unified-product-closure`, Draft PR `#192`)
- **Observed `main`**: `939026be3ad265c5b7b3915d6ca2ad15d8c75241` (`APP_SCHEMA_VERSION = 77`)
- **Audit `#174` Source**: `audit/spec-to-product-exhaustive` @ `8dacdc11a69049af098524333dccd3bba6a4b715`
  - 9 primary findings: `SPEC-GAP-0004`, `0051`, `0052`, `0053`, `0057`, `0058`, `0059`, `0061`, `0064`
  - Worker semantics handoff to CAMP-J: `SPEC-GAP-0098`
- **Merged PR `#172` (X Connector 2.0)**: `41e8dd577b4d3b40d69c5c318bf35d24c4fb278c` (reconciled in place; no second X Connector created)
- **Schema Governance**: `0001..0077` untouched (immutable); provisional migration `0078_camp_h_external_channels_closure.{up,down}.sql` (`APP_SCHEMA_VERSION = 78`), final numbering assigned by Wave 4 integrator.
