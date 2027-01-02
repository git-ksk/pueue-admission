# Reusing a private performance dataset

For everyday index changes use the fast synthetic check under the normal
scheduler. It builds authenticated file-backed indexes with 128 and 200
archived identities plus 32 hot entries each, without launching workers.
It checks bounded reads, duplicates, missing IDs and corruption. It cannot
measure installed intake or satisfy R6.

```sh
python3 -B -m unittest test_history_continuous_scale.ContinuousHistoryScale.test_quick_synthetic_history
```

Reserve the full native seed for the final candidate. Run the test driver as an unprivileged user on an isolated Mac through the
normal resource scheduler. Use the exact candidate archive, revision and
external checksum with reviewed Pueue 4.0.5 executables. Never supply an
operational manager or share its files. The dataset includes private test keys.

```sh
driver=(/opt/homebrew/bin/python3 -B tools/native-pueue-history-performance.py
  --pueue "$client" --pueued "$daemon" --artifact "$artifact"
  --sha256 "$sha256" --revision "$revision")
"${driver[@]}" --cache-dir "$private_parent/r6" --seed-count 128 --repeat-headroom 3
```

Use a canonical absolute path under an existing private directory, outside
the dataset. The first run creates the directory, seeds once and measures
128–133. Repeat the same command to measure 134–139 with six new executions.
The driver locks the directory and atomically rotates the private receipt
after success. Preserve both directories. An existing directory without a
valid receipt, concurrent access, a different seed size or a changed build
stops the run. Never delete a receipt to retry. Inspect failures separately.
For smoke tests use a separate cache with `--seed-count 3` and no repeat flag.
After the synchronous comparison use the same cache with
`--measure-durable` in place of `--repeat-headroom 3`. This appends one
keyed unit, times the durable response and the combined registration and
dispatch invocation separately, then checks the single execution and exit
receipt. It also times verified MATCH and NOT_FOUND responses from
`--durable-request` with an unchanged native queue. These times exclude
the independent queue comparison. This sample cannot satisfy the synchronous scale gate.
For manual receipt custody the equivalent two steps are `--create 128` and
`--reuse "$dataset" --dataset-sha256 "$dataset_sha256" --repeat-headroom 3`.

A three-row smoke fixture exercises restart and measurement with no scale
claim. Use `--create 3` then omit the repeat option. A 128-row measurement
uses genuine terminal jobs from the fresh installed CLI. The timer stays
disabled so the accumulated history is retained. The test takes its own
private daemon offline before issuing a receipt. Keep the directory in place.

Run `"${driver[@]}" --exercise-retirement` separately to check capacity recovery.
This creates an independent queue, enables retirement with a nine-job HOT cap,
checks admission refusal at the cap and runs three archive/remove/refill cycles.
It calls the installed tick explicitly and does not load a LaunchAgent.

Reuse checks the external digest, fixture format, endpoint path and inode,
package and executable digests, owner and file inventory before daemon startup.
It consumes the old receipt, starts only that fixture, checks native row parity,
repins its supervised PID and authenticates the history index and bindings.
Measurements append fresh jobs. They represent sequential growing history,
not independent fixed-size samples. Each successful run emits a new receipt.
A failed or interrupted measurement cannot be retried with the old receipt.
Investigate the failure before creating a separate dataset. Regenerate on
format, executable, package or identity mismatch. Never repair evidence or
substitute production history. Report measured intake and dispatch durations,
headroom and the exact starting row count independently of smoke results.

The v0.1.6 protected producer budget is 20 seconds. It does not include
CLI startup or gate acquisition. R6 requires the installed CLI to complete
successfully with an exact receipt, within a separate 30-second outer intake
observation ceiling. Measure the dispatcher wall strictly below 8 seconds.
Report whether the outer CLI intake also met the 15-second performance
target (strictly below) and the stricter headroom targets separately.
A timeout, HOLD, or missing receipt fails R6 and does not authorize replay.

For a separate diagnostic run on a fresh or otherwise independently valid
dataset receipt, add `--profile-stages` to `--reuse`. It measures fixed intake
stages and selected method call counts and durations inside the test's
installed-manager subprocess only, including the actual timed producer
scope after gate acquisition. Operation totals overlap (for example,
a HOT read includes its envelope scan) and are not to be added to one
another or to the outer CLI wall. The profile excludes identifiers, native
rows and payloads; it does not change release, receipt or retry semantics.
Use uninstrumented runs for a release timing claim or before/after comparison.

## Synchronous baseline for the v0.1.7 comparison

Use the same verified driver arguments above with `"${driver[@]}" --baseline-keyed`.
This creates an empty disposable installation and submits one keyed unit.
It checks the numeric acknowledgement, triggers one immediate service tick,
verifies terminal and cleanup evidence, then checks same-ID deduplication and
read-only MATCH and NOT_FOUND results. The repeated submit happens only
after proven completion inside the isolated fixture. Never repeat a timed-out
submission. This mode cannot reuse a dataset or qualify for the scale gate.

The result reports submit-to-ID (`seconds`), manual tick duration
(`dispatch_seconds`), MATCH and miss latency and three monotonic intervals.
The probe runs inside a Python payload, after interpreter startup.
`submit_to_tick_seconds` includes native state validation and
`tick_to_probe_seconds` ends at the first payload timestamp, which can
precede tick completion. Use `submit_to_probe_seconds` for the combined
interval. Never add the entire tick duration to it. There is no periodic
timer wait here. A single sample cannot establish a percentile or a target.

## v0.1.8 candidate sampling plan

For final installed measurements use three sequential durable invocations
per size. Report median and nearest-rank p95 (the maximum for three),
all holds and failures, and actual starting rows. Preserve each sample
even when it misses a target. Keep the numeric R6 thresholds per sample.
Use a separate three-row cache for small measurements. After the 128-row
numeric run above, reuse the same sealed dataset at 134, 135 and 136 rows.
Then extend it in place once and sample at 200, 201 and 202 rows.

```sh
cache=(--cache-dir "$private_parent/r6" --seed-count 128)
for i in 1 2 3; do "${driver[@]}" "${cache[@]}" --measure-durable || break; done
# Continue only after verifying all three results and the sealed receipt.
"${driver[@]}" "${cache[@]}" --grow-to 200
# Repeat the durable loop after successful growth.
```

Growth appends real native work. Retain the original seed argument.
Do not repair a failed run by editing the receipt. Synthetic 10,000-key
checks with one active row exclude process startup and native transport.

For a small numeric comparison use a separate fresh cache with
`--seed-count 3 --small-series`. This runs exactly three deploy/unit
pairs and never qualifies for R6. For separate phase timings combine
`--profile-stages` with `--measure-durable` on an isolated cache. Controller
wait, selection, registration and dispatch are separate intervals. Release
includes enqueue and both are part of dispatch. The outer wall clock also
includes startup and exit. Keep profiles out of uninstrumented comparisons.

### Evidence and interrupted runs

Numeric repeats and durable measurements create an owner-private
`trials-<digest>-<nonce>.jsonl` beside the cache receipt or beside the dataset for
explicit reuse. Keep the file private. Each STARTED event must have a
matching VERIFIED result. A missing or truncated completion leaves the effect
unknown. Preserve the evidence and consumed receipt. Never replace a failed
sample. Fewer than three verified trials per route leaves the comparison
incomplete. Instrumented gate wait and hold measurements are separate.

The optional `--exercise-wake` modes `notification`, `timer` and `combined`
require permission to load and remove a disposable GUI LaunchAgent. Each
uses a synthetic login and an isolated daemon. Only the timer case removes
WatchPaths. Only the notification case removes StartInterval. Measure child
start from the probe and distinguish it from a successful service exit.
`--exercise-pressure` seeds 110 new terminal jobs and tests restoration
and cancellation separately under default policy. Neither test consumes R6.
