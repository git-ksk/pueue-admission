# Reusing a private performance dataset

Run the test driver as an unprivileged user on an isolated Mac through the
normal resource scheduler. Use the exact candidate archive, revision and
external checksum with reviewed Pueue 4.0.5 executables. Never supply an
operational manager or share its files. The dataset includes private test keys.

```sh
driver=(/opt/homebrew/bin/python3 -B tools/native-pueue-history-performance.py
  --pueue "$client" --pueued "$daemon" --artifact "$artifact"
  --sha256 "$sha256" --revision "$revision")
"${driver[@]}" --create 128
# Keep the resulting dataset path and digest separately.
"${driver[@]}" --reuse "$dataset" --dataset-sha256 "$dataset_sha256" --repeat-headroom 3
```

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
