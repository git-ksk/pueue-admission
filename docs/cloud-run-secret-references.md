# Cloud Run secret references (opt-in, development snapshot)

Do not install this snapshot over a live queue. Use the `deploy` workload
class only after the normal deployment authorization; it remains exclusive.
The typed mode does not grant an IAM role, create or read a Secret Manager
secret, access its value locally, or change normal resource admission.

For a same-project service, create the private directory
`~/.local/state/resource-cloud-run-refs` (mode 0700) and a regular, single-link
file `PROJECT.REGION.SERVICE.json` inside it (mode 0600 or 0400, current owner,
no symlink). For example, `example-project.us-central1.example-service.json`:

```json
{
  "env": [
    {"name":"SERVICE_API_KEY","secret":"example-api-reference","version":"4"},
    {"name":"SERVICE_TOKEN","secret":"example-token-reference","version":"latest"}
  ]
}
```

This file is **only for Secret Manager identifiers**, not credentials.
`secret` is a same-project secret name; `version` is a positive version
number as a string, or `latest`. Do not paste the secret value into this
file, shell arguments, labels, or environment variables. The Cloud Run
service identity must already have the necessary Secret Manager access.

From the source checkout, an example invocation for an authorized deployment
is:

```sh
resource-submit deploy --label example-release --cloud-run-secret-refs -- \
  gcloud run deploy example-service --project example-project \
  --region us-central1 --source . --no-traffic
```

Use trusted `gcloud` from PATH. The mode requires direct `gcloud run deploy`
argv and explicit project/region, plus either `--source .` or `--image`.
`--no-traffic` is optional; no other gcloud options are accepted in this
first slice. In particular, shell wrappers, inline environment/secret flags,
flag files, cross-project secret IDs, and secret-volume mounts are not
supported. The option adds bindings via `--update-secrets`; it does not
reset the service's other bindings. The existing option set without
`--cloud-run-secret-refs` is unchanged.

The queue's native command contains the ordinary deploy arguments and a
digest of the exact manifest bytes, not the manifest, its bindings, or any
secret values. Submission and execution retain the existing environment
allowlist. Before launch the worker verifies the working directory and
native command, and refuses a missing, changed, or invalid manifest.
The worker supplies the typed references to gcloud as one argv item without
a shell. The child gets no interactive input. Its raw stdout and stderr are
discarded at spawn, never recorded in the queue log. For this invocation
only, the worker also sets Cloud SDK properties to disable prompts, file
logging, and HTTP logging; it does not change saved SDK settings or
authentication. The queue still reports the normal admission/supervisor
status and the child exit code, but has no SDK diagnostic transcript.
A failed deployment may need an authorized check of the resulting service
state or provider-side records rather than automatic replay.

References are **metadata** visible to gcloud, the provider, and potentially
to local process observers; do not put credentials in reference names.
This does not scrub prior queue, SDK, or shell history, modify provider
audit logs, prevent other tools from logging arguments, or turn Pueue into
a security sandbox. Deployment and real-daemon rollout are separate from repository tests.

CI also exercises the real submit, worker and audit entry points with an
isolated Pueue 4.0.5 daemon and a fake local SDK. It checks the serialized
native state before and after execution, native task log files, and the
audit record. Fixture-only references and child output stay out of those
files; exact native exit results are preserved. No Cloud Run service, live
SDK, credentials, or default daemon is used.

Google Cloud references: [Configure Cloud Run service secrets](https://docs.cloud.google.com/run/docs/configuring/services/secrets),
[Cloud SDK properties](https://docs.cloud.google.com/sdk/docs/properties), and
[Cloud SDK logging/prompt settings](https://docs.cloud.google.com/sdk/gcloud/reference/topic/configurations#AVAILABLE-PROPERTIES).
