# Planned ongoing history retention and fresh-install boundary (v0.1.6)

This design is planned for v0.1.6. The current draft implements a bounded authenticated history index, compatible migration and retained archive observation; it does **not** implement or accept ongoing archive retirement, native prune, or fresh history-mode initialization.

## Intended invariants

- Preserve permanent authenticated request-alias and token identity, typed terminal outcome, exact native queue/birth/token binding, and no-replay protection. A historical numeric ID is not current execution authority.
- Keep unresolved, active, ambiguous or unverified work in the active history. Classify terminal success/failure and verified no-start/abort outcomes using exact existing authority; never fabricate a successful payload receipt from native Done.
- Bound normal admission and scheduler observations by the active set; preserve admission fairness, dependency and highest-native-ID invariants, class/exclusive rules and telemetry meaning. Do not discard relevant recent measurements merely to reach a smaller active set.
- Under the existing manager exclusion use a bounded durable retirement transaction: archive and verify exact original evidence before its permanent authenticated tombstone and retirement of active records. Any uncertain/partial operation remains held; no automatic replay or duplicate native add/remove.
- Native physical pruning, where eligible, must use the exact existing native endpoint; require non-tail terminal identity, no inbound dependencies, durable archive/tombstone, peer equality and persistent native-state durability. Preserve the actual maximum native identity; no unrelated queue deletion or automatic reuse.
- A fresh installation must establish the new authenticated history mode explicitly, with fresh authority and epoch; old completed display/history need not be imported where that route is selected. Existing incomplete work, retired stable request IDs, observer numeric-epoch boundaries, rollback authority and private recovery evidence must be resolved safely before any controlled cutover. This is not a generic permission to delete user history or reset a live queue. Supported compatible v0.1.5→v0.1.6 migration remains a separate acceptance contract.

## Required evidence before enabling or release

Reviewed exact schema and journal transitions; real-file failure/corruption/byte-cap/ownership controls; genuine native terminal, dependency and no-start cases; clean-init and retired-epoch denial; sustained archive/retirement and exact no-replay tests; scheduler younger-count and telemetry window/cutoff/rollback parity; authentic native absence after any authorized prune and no peer changes; actual current and aged scale, hard 15s intake / 8s dispatcher and separate headroom, repeat comparable observations, native package compatibility, full applicable CI and privacy/cleanup. The [risk-based testing policy](../risk-based-release-testing.md) selects representative cases without waiving these initial obligations.
