# Validated local configuration

The repository is a development snapshot. The configuration described here is
for a private rehearsal or a separately approved installation. It is not an
installer, a way to change a running daemon's groups, or production approval.
See the [staged migration and rollback checklist](migration-acceptance.md).

## Location and default behavior

The optional JSON file is `$HOME/.config/pueue-admission/config.json`. The
home and both configuration directories must be owned by the current user,
not group- or other-writable, and not symlinks. The file must be a regular
file owned by that user, with exactly one link and mode `0600` or `0400`;
the UTF-8 file is limited to 16 KiB. Do not store passwords, tokens, API
keys, or command-line fragments in it. There is no alternate config
file flag or environment setting, and the tool does not read config from
a submitted job's workspace or choose a policy based on its label.

If the file or a configuration directory is reliably absent beneath the
validated, owner-controlled home and existing configuration directories,
the tool uses the repository defaults. An unsafe or inaccessible home or
configuration ancestor is **not** an absent file, even if the final name
cannot be found. An existing configuration that cannot be safely opened or
validated also stops authorization; resolve the problem out of band before
admitting new work. The JSON is a versioned object, with an explicit
`"version": 1`. Optional fields that are omitted retain their defaults.
Unknown fields, duplicate keys, wrong types, invalid values, and inconsistent
policy combinations are not silently corrected. These are local admission
controls, not a sandbox or security boundary against the owner of a host.

For example, a private rehearsal can lower the local build cap:

```json
{
  "version": 1,
  "policy": {
    "class_caps": {
      "build": 1
    }
  }
}
```

This does not reconfigure Pueue's native groups or move jobs between them.

## Settings

| Section | Fields | Meaning |
| --- | --- | --- |
| `paths` | `bin_dir`, `pueue`, `audit_log`, `disk_volume` | Tool/helper directory, native client executable, audit log, and an additional volume for free-space checks. Use normalized absolute POSIX paths. The client executable setting does **not** configure the daemon, socket or queue endpoint. |
| `policy.class_caps` | workload class keys | Local per-class admission limits. Review and unit accept 1–4, build 1–2, and other classes 1. This is not the daemon's native group configuration. |
| `policy.disk_mib`, `policy.free_floor_gib` | workload class keys | Per-job projected disk allocation in MiB and minimum free disk in GiB. Explicit values impose per-class floors and can only strengthen them. Disk estimates are integers up to 102,400 MiB; free-space floors are numbers up to 9,999 GiB. Individual jobs can request stricter values. |
| `policy.thresholds` | disk/free, projected reserve, load and swap-window fields below | Policy limits applied to observations from the macOS adapter. Lower ceilings and higher reserves tighten policy; weakening or impossible combinations are errors. |
| `policy.review_profile` | `enabled`, `model`, `reasoning_effort` | Fields for the existing `astra-readonly` profile; no shell fragments or arbitrary command flags. The model uses 1–64 ASCII letters/digits with `.`, `_`, and `-` allowed after the first character. Effort is `low`, `medium`, `high`, `xhigh` or `max`. Selecting a model does not enable overlap or waive its separate marker and resource checks. |

Workload class keys are `review`, `unit`, `build`, `heavy`, `emulator`,
`simulator`, and `deploy`. The rollback path can send a new build through the
compatible heavy group, but it is still a build for workload accounting.
Compatibility and exclusivity checks still apply before launching a payload.

Threshold fields below use GiB for space, MiB for swap growth, and seconds
for time. “Raise” and “lower” describe the accepted direction from each
default, not an instruction to change the default.

| Fields | Defaults in field order | Tighten by |
| --- | --- | --- |
| `critical_free_gib`, `local_free_gib` | 5, 10 | Raise |
| `review_reserve_gib`, `shared_reserve_gib` | 5, 10 | Raise |
| `second_build_reserve_gib`, `extra_unit_reserve_gib`, `overlap_reserve_gib`, `extra_review_reserve_gib` | 20, 15, 20, 10 | Raise |
| `local_load_max`, `expansion_load_max` | 20, 10 | Lower |
| `swap_min_samples`, `swap_min_span_seconds` | 6, 180 | Raise |
| `swap_max_gap_seconds`, `swap_max_age_seconds`, `swap_rise_limit_mib` | 45, 60, 512 | Lower |

The swap history keeps its existing bounded sample window: the minimum
count is at most 31 and the minimum span is at most 330 seconds. The span
must fit within 30 maximum gaps. Critical free space cannot exceed the
local headroom floor; the review reserve cannot exceed the shared
reserve; the expansion load ceiling cannot exceed the local load ceiling.

Default paths retain the established tool and log layout under the user's
home, the Apple Silicon Homebrew path for Pueue, and the macOS Data volume.
An audit-log override must remain beneath `$HOME/Library/Logs`. The
helper directory and Pueue executable cannot overlap the state,
configuration, or log trees. `disk_volume` may be `/` when that is an
additional volume to measure. An override cannot bypass the protected
macOS Data volume: the policy uses the lower free-space reading, and
cannot infer headroom from a failed required measurement. This is a free
space probe of the filesystem reachable at that path, not a mount identity
check; an existing empty mountpoint can refer to its underlying filesystem.
Validate any required mount separately. Config validation does not install
or attest to an executable; select only the client and tools prepared for
this environment.

The lease, lock, marker and other cooperative authority paths remain under
that HOME's `.local/state` and cannot be relocated through this config.
An alternate HOME is a separate isolated authority, not another way to
attach to a shared daemon or move live state.

With a config selected, the audit writer opens the owner-controlled log
without following symlinks and only appends to the selected regular file.
It refuses an existing log above 256 KiB rather than rotating a configured
target; preserve and rotate it through an authorized offline procedure.
This applies even when a config selects the default log filename. With no
config selected, the historical audit path and rotation behavior remain.

| Class | Default disk estimate (MiB) | Default minimum free disk (GiB) |
| --- | ---: | ---: |
| review | 128 | 5 |
| unit | 512 | 10 |
| build | 3,072 | 15 |
| heavy | 3,072 | 15 |
| emulator | 2,048 | 10 |
| simulator | 3,072 | 15 |
| deploy | 1,024 | 10 |

Those are managed submission defaults. Explicit park registration has
historically defaulted to a 10 GiB minimum. With no explicit settings for
a class, existing per-job estimate and floor arguments retain their
admission checks. The pre-existing profile uses a placeholder model at
`medium` effort; its placeholder model is `example-readonly-model`.
Eligibility and overlap remain separately controlled. A
configuration never declares a workload healthy or authorizes deployment;
unknown telemetry, missing approval, conflicting workspaces, and unresolved
launch or recovery evidence still block the affected action.

## Changes, queued requests, and cutover

The helpful time to configure paths is **before** starting an isolated
namespace. Do not switch the native client path, tool path, HOME or authority
while old producers, a dispatcher, or possibly launched/queued jobs still
reference the original state, locks, or saved worker commands. Changing the
state root requires a separate offline migration, not this file. A local
configuration change does not rewrite a native task's command, authorization,
lease or receipt, and does not prove that a previous payload never ran.

Opting in, even with a version-only file, binds newly registered managed
workers to the effective settings selected at registration. Native argv
contains only the binding digest, not the configuration document. The worker
checks the binding and native identity under the existing admission gate and
again before launch. A changed or missing policy, or an older unbound worker
facing the newly selected policy, must not launch based on a stale
authorization. With no selected file, historical unbound requests retain
their existing format and checks. A digest matches settings; it is not
a substitute for owner approval or native launch evidence. A mismatch
fences the request before any native registration or enqueue. If the
mismatch is detected after durable preparation, restore the prior
authorization or intent only when no native call can have started and
the rollback itself is durably recorded. A native call with an unknown
outcome, or an uncertain rollback, leaves the request held. Do not
automatically re-enroll it. An already selected direct worker can exit
75 without starting its payload; it is not transparently requeued, and
this does not grant replay permission. These checks do not authorize
editing settings concurrently with admission.

Treat a change to the effective configured policy as a scoped migration.
Record the original identity and intended policy privately; pause each
affected producer at source and establish the original queue and state
namespace. Allow original work to drain under its original owner. Preserve
manual stashes and unrelated tasks. Unknown registration/launch state, a live
or unresolved process lease, or incomplete evidence is a hold. Never start
a new job to replace one that may have launched, and do not rewrite task
arguments or registry history to cross a configuration boundary. Reopen only
the approved scope after a private canary and reviewed rollback evidence. For
an approved installation, binary downgrade, installed-service restart, and
host reboot need their own validation.

## Tested platform and boundaries

The macOS adapter keeps volume, memory-pressure, load, swap and other native
observations separate from their admission thresholds. Probe errors or
unrecognized readings do not authorize an otherwise protected launch. The
regression suite uses owned fixtures; native CI uses Python 3.14 on the hosted
`macos-15` runner and pins arm64 Pueue **4.0.5** for a private daemon. This is the
verified target, not a claim about Intel, every macOS release, or an installed
deployment. The scripts keep the Apple Silicon Homebrew Python entrypoint;
the client executable setting does not install Python or select an
interpreter.
