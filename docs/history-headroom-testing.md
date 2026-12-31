# Current-history native headroom tests (proposed)

The existing history acceptance uses the actual private installed **candidate
manager** CLI and native daemon. The intake wall includes its local process
startup, verified route and receipt; keyed dispatch wall includes its actual
service-tick call. It does not include payload runtime or the outer old-version
managed submission of the acceptance fixture itself. Never report an outer
v0.1.5 intake as v0.1.6 performance.

The default native history scenarios, order, old fixture seed, deadlines,
receipt checks and extended routes remain in place. Each completed ordinary
route (13 with the extended matrix) now has its existing intake `seconds` and `dispatch_seconds` (null for
direct), and a threshold report with exact measured monotonic decisions made
before display rounding. A single run is **single-trial evidence**, not a
distribution. The separate extended fake-only CloudRef positive retains its
original four-field proof (prior_rows, seconds, group, keyed); it does not
claim new dispatcher or headroom measurements, nor call a real provider.
Drift/denial/cross-class records also retain their distinct existing shapes.
A timing failure is still a failed native gate; record finite outer elapsed
even if the CLI raises before returning, without a successful sample, retry
or raw exception data in the timing record. A completed
hard-deadline pass can separately fail the performance headroom goal.

- v0.1.6 R6 hard bounds: protected producer budget 20 s, dispatcher <8 s. Observe the outer CLI intake for at most 30 s; the <15 s outer performance target and headroom remain separate. Do not replay a timed-out intake.
- Intake headroom: median ≤10 s (≤8 s preferred), observed max ≤12 s.
- Dispatcher headroom: median ≤4 s, observed max ≤6 s.
- 13–14 s intake is not adequate headroom even though it may satisfy the hard
  deadline. Investigate actual measured stages. Do not infer speed from
  synthetic counts, Linux tests, aged history or a previous product version.

## Bounded opt-in repeat gate

Only with explicit `--only current --current-rows 103` (or `128`, `200`), add
`--repeat-headroom 3`, `4` or `5` to the existing artifact-pinned private
native harness. Omit the option to retain the original work count. The option
runs after the original route matrix and selected extended observations, before
the existing final raw-response-loss case. It alternates new actual direct
deploy dummy jobs and new actual keyed unit dummy jobs, 6–10 additional jobs
at most. Each has a unique work mode; the keyed one has a distinct fixed
request identity and exact same-ID pre/post-terminal recall checks. A direct
job is never replayed. All use the same private daemon and real terminal
receipt, actual one execution marker, exact peer state and no extra native
rows. No Apple, cloud SDK, model, production, external provider or user data.

Each repeat checks actual release/lease/Guard rules in the existing path and
takes a fixed resource-guard sample outside the measured intervals (free
space, memory pressure, 1/5/15 load and warning state; no raw logs). Execute
only while existing resource rules allow. Proof includes ordinal, route,
actual prior-native-row count and per-route sample/summary median and observed
maximum; no p95 with three to five samples. Output records only bounded timing,
count and fixed categories, not task IDs, paths, argv or custody bytes.
A conservative total-row cap reserves room for the existing final maintenance
case. Native history grows during sequential repeats. These are same-artifact,
same-daemon, nearby **growing-history** observations, not repeated exact N103
or N128/N200 snapshots. Compare actual before-row counts and host samples; warnings
or different load/pressure limit comparability. If fixed-N replication is
required, start separate fully reseeded fixtures; do not delete old native
history or artificially hold its size constant.

## Current N128 first large gate; N200 setup and evidence boundary

The proposed first large current-HOT run is N128: it exceeds the formerly
planned N103 and exercises a representative larger current-history workload, without combining two
expensive duplicate large seeding trials. Run the existing N7 sanity first
in the same managed acceptance job, then a fresh `--current-rows 128 --only
current --extended --repeat-headroom 3`. The old setup creates 124 genuine
seed rows (122 started, two native dependency failures), plus the four
unchanged controls. N128 has an explicit 2,400 s *setup subprocess* budget
only, reserved for genuine old-history construction and its growing verification cost. This estimate is not a
measured N128 result. Old setup status polling is now 250 ms instead of 50 ms,
still requiring actual Done result, actual payload receipt when started and
unchanged native peers; the old per-row Gate 30 s/terminal 40 s limits, and
all candidate intake/dispatcher/maintenance polling and hard deadlines,
remain unchanged. Do not resume an interrupted seed. N7, N103 and N200
retain the 1,800 s setup budget pending separate evidence for N200. Aged
N103/N200 remain separate unrun gates; no aged N128 option or clock shortcut.


Use fresh `--current-rows 200 --only current --extended`, with or without
explicit repeat option if capacity and separate review allow. Existing seed
creates 196 genuine old protected native rows (194 actual started, two native
dependency failures) plus four genuine original controls. Each old transition
and payload terminal proof stays intact. Aged N200 is a separate fresh
fixture and logical +15-day observation seam; no native timestamp edits.
The prior-package maintenance control is now performed after the first
genuine old keyed terminal, with one existing row, before the large authentic
seed. It still calls the exact official old installed no-op policy/worker,
requires a distinct raw native Done/Success row and the single dummy marker,
and verifies that control and its policy bytes are unchanged after seeding
and the two subsequent high-history old keyed parked controls. The two parks
remain at old native counts N-2 and N-1, retaining the original newest
protected tail, total counts, dependencies and HOT/COLD proof. Old full
history telemetry and compatible migration/probes stay at full size.
The earlier old-version fixed-maintenance attempt at about N100 exceeded
its 35 s fixture wait and failed; moving that old baseline control is
**not** a fix or a pass of the old high-history maintenance path. The new
candidate still must execute fixed maintenance at genuine full current N103/N128/N200
and the final raw-response-loss negative. Stage-specific old fixture
progress and finite wall times distinguish old setup/compatibility failure
from new-product performance; no local IDs or raw commands appear.
Existing old seed outer 1,800 s budget stays unchanged for N200. N103 seed elapsed
does not establish the N200 slope. If actual observed setup cannot finish
within the fixture setup budget, measure real old per-row stages and seek
approval for a bounded test-only setup budget/protocol (e.g. 3,600 s only if
empirical evidence supports it, separate CI total budget). No changed old
Gate/terminal per-row limits, fabricated rows/receipts, partial resumed seed
or changed 15/8 candidate deadlines. An insufficient runner budget remains
NOT RUN/FAIL as appropriate, not proof of successful N200.

`tools/test_history_headroom_metrics.py` exercises only synthetic finite
timing, output shape, route order/argv, optional CLI/cap and unique repeat
selection. Actual Darwin/current-HOT N103/N128/N200 and aged N103/N200 metrics and performance
acceptance are **NOT RUN** until a separately reviewed native trial.
