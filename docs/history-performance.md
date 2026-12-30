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
