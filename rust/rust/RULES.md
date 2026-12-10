# Port rules

Behavior the port must keep exactly, learned from corrections. Every agent prompt rust-anything writes includes these rules. Edit them by hand, or add one with `rust-anything rules --add`.

- No incidental telemetry (ADR-019): never reproduce upstream dependencies' background telemetry, analytics, usage reporting or monitoring unless user-facing functionality needs it; record each dropped behaviour in ADR-019 and the crate README. Keep authentication, diagnostics and user-configurable logging (they are features).
