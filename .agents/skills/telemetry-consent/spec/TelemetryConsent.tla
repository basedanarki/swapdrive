------------------------- MODULE TelemetryConsent -------------------------
(*
  Formal state-machine model of SwapDrive's telemetry consent, disclosure,
  fail-closed config, concurrent 24h rate-limiting, detached child re-check,
  and ephemeral-sandbox anti-spam protocol (post-adversarial hardening).

  Code coverage:
    - src/telemetry.rs: GlobalConfig::load (fail-closed on parse error),
                        disabled_by_env_reason, maybe_show_one_time_notice,
                        mark_notice_disclosed, set_telemetry_enabled (locked),
                        maybe_fire_and_forget_ping (flock on telemetry.lock),
                        run_internal_emit (re-checks opt-out before POST),
                        reset_install_id (locked)
    - src/main.rs:      CLI dispatch notice/ping hooks (never ping on notice run,
                        onboard, insights, feedback, or telemetry commands)

  Bounds:
    - Two concurrent CLI invocations: Procs = {"p1", "p2"}.
    - Two UTC days: Days = {1, 2}.
    - User can toggle telemetry off AT ANY TIME (even while a detached `_emit`
      is about to POST) or have a malformed config file (`cfg_malformed = TRUE`).
*)

EXTENDS Integers

Procs == {"p1", "p2"}
Days == {1, 2}

VARIABLES
    cfg_enabled,             \* Boolean: telemetry = true|false in config.toml
    cfg_malformed,           \* Boolean: config.toml exists and failed TOML parsing (fails closed)
    env_opt_out,             \* Boolean: DO_NOT_TRACK / SWAPDRIVE_NO_TELEMETRY / CI
    notice_shown,            \* Boolean: disclosure already persisted before this run
    noticed_this_run,        \* [Procs -> BOOLEAN] whether this process just showed the notice
    ephemeral_fresh,         \* Boolean: fresh ephemeral sandbox with no prior persisted state
    day,                     \* Current UTC day (1 or 2)
    last_ping_day,           \* Persisted day of last claimed ping (0, 1, or 2)
    lock_holder,             \* "none" \cup Procs holding exclusive telemetry.lock
    pc,                      \* [Procs -> {"idle", "locked", "sending", "done"}]
    proc_day,                \* [Procs -> 0..2] day captured when claiming slot
    pings_on_day,            \* [Days -> 0..3] count of HTTP POSTs sent per day
    pinged_when_disabled,    \* Safety latch: ping fired while disabled/malformed/opted-out
    pinged_before_notice,    \* Safety latch: ping fired before notice_shown
    pinged_on_notice_run,    \* Safety latch: ping fired in the exact same run that showed notice
    pinged_ephemeral_boot    \* Safety latch: fresh ephemeral sandbox spammed on boot

vars == <<cfg_enabled, cfg_malformed, env_opt_out, notice_shown, noticed_this_run,
          ephemeral_fresh, day, last_ping_day, lock_holder, pc, proc_day,
          pings_on_day, pinged_when_disabled, pinged_before_notice,
          pinged_on_notice_run, pinged_ephemeral_boot>>

TypeOK ==
    /\ cfg_enabled \in BOOLEAN
    /\ cfg_malformed \in BOOLEAN
    /\ env_opt_out \in BOOLEAN
    /\ notice_shown \in BOOLEAN
    /\ noticed_this_run \in [Procs -> BOOLEAN]
    /\ ephemeral_fresh \in BOOLEAN
    /\ day \in Days
    /\ last_ping_day \in 0..2
    /\ lock_holder \in (Procs \cup {"none"})
    /\ pc \in [Procs -> {"idle", "locked", "sending", "done"}]
    /\ proc_day \in [Procs -> 0..2]
    /\ pings_on_day \in [Days -> 0..3]
    /\ pinged_when_disabled \in BOOLEAN
    /\ pinged_before_notice \in BOOLEAN
    /\ pinged_on_notice_run \in BOOLEAN
    /\ pinged_ephemeral_boot \in BOOLEAN

Init ==
    /\ cfg_enabled \in BOOLEAN
    /\ cfg_malformed \in BOOLEAN
    /\ env_opt_out \in BOOLEAN
    /\ notice_shown = FALSE
    /\ noticed_this_run = [p \in Procs |-> FALSE]
    /\ ephemeral_fresh \in BOOLEAN
    /\ day = 1
    /\ last_ping_day = 0
    /\ lock_holder = "none"
    /\ pc = [p \in Procs |-> "idle"]
    /\ proc_day = [p \in Procs |-> 0]
    /\ pings_on_day = [d \in Days |-> 0]
    /\ pinged_when_disabled = FALSE
    /\ pinged_before_notice = FALSE
    /\ pinged_on_notice_run = FALSE
    /\ pinged_ephemeral_boot = FALSE

\* User disables telemetry (`swapdrive telemetry disable`) even while another proc is in "sending".
\* Serialized with telemetry.lock when lock_holder = "none".
UserDisable ==
    /\ cfg_enabled = TRUE
    /\ lock_holder = "none"
    /\ cfg_enabled' = FALSE
    /\ cfg_malformed' = FALSE
    /\ UNCHANGED <<env_opt_out, notice_shown, noticed_this_run, ephemeral_fresh, day,
                   last_ping_day, lock_holder, pc, proc_day, pings_on_day,
                   pinged_when_disabled, pinged_before_notice, pinged_on_notice_run,
                   pinged_ephemeral_boot>>

\* Process p delivers the one-time notice under telemetry.lock (never on malformed/disabled/ephemeral)
\* and marks noticed_this_run[p] = TRUE so THIS run cannot ping.
DeliverNotice(p) ==
    /\ pc[p] = "idle"
    /\ lock_holder = "none"
    /\ cfg_enabled = TRUE
    /\ cfg_malformed = FALSE
    /\ env_opt_out = FALSE
    /\ notice_shown = FALSE
    /\ ~ephemeral_fresh
    /\ notice_shown' = TRUE
    /\ noticed_this_run' = [noticed_this_run EXCEPT ![p] = TRUE]
    /\ UNCHANGED <<cfg_enabled, cfg_malformed, env_opt_out, ephemeral_fresh, day,
                   last_ping_day, lock_holder, pc, proc_day, pings_on_day,
                   pinged_when_disabled, pinged_before_notice, pinged_on_notice_run,
                   pinged_ephemeral_boot>>

\* Process tries non-blocking exclusive lock on telemetry.lock (FileLock::try_exclusive).
\* Skips before touching lock/state if notice was shown in THIS run or config is disabled/malformed.
TryAcquireLock(p) ==
    /\ pc[p] = "idle"
    /\ lock_holder = "none"
    /\ ~noticed_this_run[p]
    /\ lock_holder' = p
    /\ pc' = [pc EXCEPT ![p] = "locked"]
    /\ UNCHANGED <<cfg_enabled, cfg_malformed, env_opt_out, notice_shown, noticed_this_run,
                   ephemeral_fresh, day, last_ping_day, proc_day, pings_on_day,
                   pinged_when_disabled, pinged_before_notice, pinged_on_notice_run,
                   pinged_ephemeral_boot>>

\* Process that just delivered notice finishes without pinging.
FinishNoticeRun(p) ==
    /\ pc[p] = "idle"
    /\ noticed_this_run[p]
    /\ pc' = [pc EXCEPT ![p] = "done"]
    /\ UNCHANGED <<cfg_enabled, cfg_malformed, env_opt_out, notice_shown, noticed_this_run,
                   ephemeral_fresh, day, last_ping_day, lock_holder, proc_day, pings_on_day,
                   pinged_when_disabled, pinged_before_notice, pinged_on_notice_run,
                   pinged_ephemeral_boot>>

\* Under telemetry.lock, re-load config and check ALL consent & rate-limit gates before claiming slot.
CheckGateAndClaimSlot(p) ==
    /\ pc[p] = "locked"
    /\ lock_holder = p
    /\ IF cfg_enabled /\ ~cfg_malformed /\ ~env_opt_out /\ notice_shown /\ ~noticed_this_run[p] /\ ~ephemeral_fresh /\ last_ping_day < day
       THEN /\ last_ping_day' = day
            /\ proc_day' = [proc_day EXCEPT ![p] = day]
            /\ pc' = [pc EXCEPT ![p] = "sending"]
            /\ lock_holder' = "none"
       ELSE /\ pc' = [pc EXCEPT ![p] = "done"]
            /\ lock_holder' = "none"
            /\ UNCHANGED <<last_ping_day, proc_day>>
    /\ UNCHANGED <<cfg_enabled, cfg_malformed, env_opt_out, notice_shown, noticed_this_run,
                   ephemeral_fresh, day, pings_on_day, pinged_when_disabled,
                   pinged_before_notice, pinged_on_notice_run, pinged_ephemeral_boot>>

\* Detached background child (`_emit`) re-checks opt-out & malformed config RIGHT BEFORE posting!
SendBackgroundPing(p) ==
    /\ pc[p] = "sending"
    /\ IF cfg_enabled /\ ~cfg_malformed /\ ~env_opt_out /\ notice_shown
       THEN LET d == proc_day[p] IN
            /\ pings_on_day' = [pings_on_day EXCEPT ![d] = pings_on_day[d] + 1]
            /\ pinged_when_disabled' = (pinged_when_disabled \/ ~cfg_enabled \/ cfg_malformed \/ env_opt_out)
            /\ pinged_before_notice' = (pinged_before_notice \/ ~notice_shown)
            /\ pinged_on_notice_run' = (pinged_on_notice_run \/ noticed_this_run[p])
            /\ pinged_ephemeral_boot' = (pinged_ephemeral_boot \/ ephemeral_fresh)
            /\ pc' = [pc EXCEPT ![p] = "done"]
       ELSE /\ pc' = [pc EXCEPT ![p] = "done"]
            /\ UNCHANGED <<pings_on_day, pinged_when_disabled, pinged_before_notice,
                           pinged_on_notice_run, pinged_ephemeral_boot>>
    /\ UNCHANGED <<cfg_enabled, cfg_malformed, env_opt_out, notice_shown, noticed_this_run,
                   ephemeral_fresh, day, last_ping_day, lock_holder, proc_day>>

\* Advance from day 1 to day 2 once in-flight commands settle, allowing fresh daily runs.
AdvanceDay ==
    /\ day = 1
    /\ lock_holder = "none"
    /\ \A p \in Procs : pc[p] \in {"idle", "done"}
    /\ day' = 2
    /\ pc' = [p \in Procs |-> "idle"]
    /\ noticed_this_run' = [p \in Procs |-> FALSE]
    /\ UNCHANGED <<cfg_enabled, cfg_malformed, env_opt_out, notice_shown, ephemeral_fresh,
                   last_ping_day, lock_holder, proc_day, pings_on_day,
                   pinged_when_disabled, pinged_before_notice, pinged_on_notice_run,
                   pinged_ephemeral_boot>>

Terminated ==
    /\ day = 2
    /\ lock_holder = "none"
    /\ \A p \in Procs : pc[p] = "done"
    /\ UNCHANGED vars

Next ==
    \/ UserDisable
    \/ \E p \in Procs : DeliverNotice(p)
    \/ \E p \in Procs : FinishNoticeRun(p)
    \/ \E p \in Procs : TryAcquireLock(p)
    \/ \E p \in Procs : CheckGateAndClaimSlot(p)
    \/ \E p \in Procs : SendBackgroundPing(p)
    \/ AdvanceDay
    \/ Terminated

Spec == Init /\ [][Next]_vars

(* -----------------------------------------------------------------------
   Safety invariants
   ----------------------------------------------------------------------- *)

NeverPingWhenDisabled ==
    ~pinged_when_disabled

NeverPingBeforeNotice ==
    ~pinged_before_notice

NeverPingOnNoticeRun ==
    ~pinged_on_notice_run

AtMostOnePingPerDay ==
    \A d \in Days : pings_on_day[d] <= 1

NoEphemeralBootSpam ==
    ~pinged_ephemeral_boot

=============================================================================
