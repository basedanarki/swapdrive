---
name: telemetry-consent
description: "Formally verify SwapDrive's telemetry consent, disclosure gating, concurrent 24h rate limiting, and ephemeral-sandbox anti-spam rules using everystate (TLA+). Use whenever modifying src/telemetry.rs or telemetry hooks in src/main.rs."
---

# Telemetry consent and rate-limit formal verification

Checks the consent, disclosure, and anti-spam invariants of SwapDrive's daily anonymous telemetry handoff using `everystate` (v0.4.6+, native Rust TLC-compatible TLA+ model checker).

## Coverage record

- **Sync commit:** `c4a958770d9e9e2a0e11877f6c43f2c89386cd23`
- **Model files:**
  - `.agents/skills/telemetry-consent/spec/TelemetryConsent.tla`
  - `.agents/skills/telemetry-consent/spec/TelemetryConsent.cfg`
- **Covered Rust code:**
  - `src/telemetry.rs`: `GlobalConfig::load`, `disabled_by_env_reason`, `maybe_show_one_time_notice`, `mark_notice_disclosed`, `maybe_fire_and_forget_ping`, `run_internal_emit`, `reset_install_id`
  - `src/onboard.rs`: `run_onboard` (`telemetry_disclosure` + `mark_notice_disclosed`)
  - `src/main.rs`: telemetry notice and detached emit hooks
- **Verified status:** `6 passed, 0 failed` across 483 distinct states (< 0.1s), covering `NeverPingWhenDisabled`, `NeverPingBeforeNotice`, `NeverPingOnNoticeRun`, `AtMostOnePingPerDay`, and `NoEphemeralBootSpam`.

Check whether covered code changed before merging:

```sh
git diff --name-only c4a958770d9e9e2a0e11877f6c43f2c89386cd23 -- src/telemetry.rs src/main.rs
```

## Properties checked

1. **NeverPingWhenDisabled:** Zero pings are sent whenever `telemetry = false`, `DO_NOT_TRACK=1`, `SWAPDRIVE_NO_TELEMETRY=1`, `SWAPDRIVE_TELEMETRY=0`, or `CI=true`.
2. **NeverPingBeforeNotice:** Zero pings are sent until `notice_shown = true` (shown once on interactive TTY stderr or disclosed during `onboard`).
3. **AtMostOnePingPerDay:** Even with concurrent agent CLI invocations racing on the same instant, exclusive locking on `telemetry.lock` ensures at most one ping per 24-hour window.
4. **NoEphemeralBootSpam:** Fresh ephemeral containers without persisted state never fire cold-boot pings.

## Run the check

```sh
.agents/skills/telemetry-consent/scripts/check.sh
```

Read every result with the pstack `/statechart` skill when diagnosing counterexamples or reviewing state transitions.

## Bounds and scope

- **Bounds:** Two concurrent CLI processes (`p1`, `p2`) across two UTC days (`{1, 2}`), all combinations of initial config enabled, env opt-out, and ephemeral container boot.
- **Not covered:** Server-side Worker rate limits, TLS transport errors, or payload serialization schema (tested directly in Rust unit and integration tests).
