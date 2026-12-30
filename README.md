# Local index bridge

Code-only, first review stage. Contains a scoped request planner, an owner-local Unix-socket listener, explicit route dispatch and an append-only incremental planner and private stage coordinator. The coordinator journals upload and parse intent before asking a separately scoped native adapter to write; after uncertainty it verifies exact identity and bytes rather than repeating a request. It never deletes or publishes a generation. Python 3.11+ standard library only.

Run the synthetic suite: `python3 -B -m unittest discover -s tests -v`.

This repository contains neither an index nor an installer. Host deployment primitives can verify exact private evidence, render a disabled local launch preview and roll back a candidate selector on failed readback; their tests use synthetic receipts and never install or start a service. It cannot start, replace or register the production reader. There are no deployment secrets, source documents, live requests or evidence exports here. Integration of the local runtime and its activation and rollback checks are separate from this component review. No GitHub Deployment target is configured; the intended application target is the existing owner-local reader on the Mac, not GitHub hosting.

### Shadow reader route preflight (no activation)

`python3 -m ragbridge.route_preflight --control FILE SHA256 --candidate FILE SHA256 --old-receipt FILE SHA256 --new-receipt FILE SHA256`
checks exact private input bytes and separate owner-only socket identities. It does not connect
to the sockets, modify a selector, or register/start a service. Supply independently pinned
actual native readbacks for both exact routes: two distinct exact citation fingerprints and a
wrong-scope refusal, each bound to the reader, dataset, generation and socket identity.
A receipt declares evidence; its provenance must be checked by the caller. A plan is not
activation authority. The rollback digest refers to the exact incumbent selector bytes,
which the caller must preserve and independently verify before any authorized change.
This preflight expects an explicit read-only selector binding; it does not claim a legacy
hard-coded socket can be promoted without a separate adapter.

`ragbridge.reader_route` reuses the private Unix listener for a separately
named shadow socket. Existing installations can keep their original hard-pinned
legacy callback until a controller explicitly supplies a pinned old/new binding
pair and private selector. The selector adapter fails closed if an established
pointer disappears, selects neither approved route, or the selected reader fails.
The promotion library requires an independently approved plan and native post-switch
validation callback; failed validation restores exact old bytes under the same
controller lock unless an out-of-band writer changed the pointer. No activation CLI
or existing MCP registration change is included.

#### Explicit recovery when the incumbent refuses source drift

The existing healthy promotion still requires two healthy live-read receipts.
For deliberate recovery only, also supply `--archive-old`,
`--preserved-launcher`, and `--preserved-manifest` (file and independently
verified SHA-256 per argument). In this mode `--old-receipt` must attest a current
native `source_drift` refusal on the still-owned exact incumbent socket and
pin the preserved files and historic accepted receipt. A generic transport
error or an archival pass cannot establish this specific current refusal.
The candidate still needs both exact native citations and scope refusal.
The output explicitly says the rollback route is unavailable because of
source drift. For an authorized controller `recover_degraded` is separate
from normal promotion, with its own affirmative approval callback and a live
post-switch validation callback. Failure restores the exact previous selector
bytes, not a claim of restored query service. It never automatically falls back.

For a restarted incumbent whose historical socket identity is unprovable,
`registration_recovery` provides a narrower, owner-driven recovery contract for
the exact local RAGFlow registration command. Archived citations explicitly make
no historical socket claim. Fresh source-drift, current private socket ownership,
and a separately pinned candidate citation/scope receipt are independent gates.
Only the command value can change; unrelated TOML bytes are not rewritten.
Use independently preserved launcher and binding files and a private controller
lock directory. The lock serializes cooperating writers only: the owner must
exclude concurrent registry editors for the short CAS transaction. Failed
native readback restores exact previous bytes, not query availability; an
observed outside edit is never overwritten. No activation CLI is included.

The boot-reader helper renders a generation-specific owner launchd profile
without registering or starting it. The staged default does not run at load
or restart on its own. Even an independently approved start only stages a
listener: the caller must require a new per-instance challenge, independently
verified current native citations and wrong-scope rejection, the exact frozen
generation and current socket identity before using the reader. A stale or
unverified listener stays unavailable; existing registrations and datasets
are not changed by this helper.

## Opt-in native ARM64 empty startup smoke

The separate manually dispatched public Linux ARM64 Actions workflow runs one isolated, throwaway RAGFlow stack, including all five supporting services. It checks their unauthenticated native health response and then removes only the fixture's own resources. It pulls exact public registry digests, uses fresh temporary backend credentials and mounts no source data. No live notes, retained data, production credentials, deployment or rollback is tested. The job fails closed if capacity, image identity, isolation or native readiness is not established.

### Owner-local staging policy boundary

`ragbridge.staging_broker` is a local policy component, not an installed service
or a transport. It only accepts a separately authenticated owner attestation,
a fixed private-dataset creation name, an excluded incumbent set, the pin for
exactly 22 source digests, and a bounded local growth allowance. Creation and
each seed upload have a durable intent before native mutation. An unknown
response holds the session and is never retried across restart. A seed row is
only accepted after its original bytes are independently read back and its
native parser reports a positive chunk count. No delete, prune, selector, or
general-purpose HTTP capability is exposed. The protected native provider and
production operator binding are separate; passing synthetic tests or deploying
this policy alone does not register a broker or authorize a production write.

`staging_native_provider` and `staging_owner_exec` are typed adapters for an
independently authenticated owner process, not an owner process themselves.
The latter accepts only the approved private instance snapshot (full container
ID, last start, internal network and no published ports), the exact owner UID,
and per-operation receipts including the body hash. After create, any native
dataset suffix also needs an independent receipt for the new returned UUID.
Use the already approved same-container Docker exec adapter in the owning
process; do not place the owner capability in process args, env, stdout or the
caller's memory. If a compatible owner-side capability resolver is not already
available, leave the transport unbound. An archived create intent, a fixture
callback, a new generic API key, and an existing read-only launcher are not
substitutes for that binding.

### In-place refresh of an existing formal dataset

The existing owner process can share one `formal_owner.EmbeddingGate` between
its protected model-ingress handler, its ordinary query handler, and its
single-source append controller. This is a code integration, not a capability
issuer, installer, listener or command for enabling writes.

- For ordinary search, call `query` with the query and the already reviewed
  exact query/model/body predicate, not a permissive predicate. For a queued
  model request, run `admit` when the approved relay accepts the body and
  keep its returned closure in the local process. Execute it on the existing
  worker only; a pending request from a closed scope must not be carried
  forward. Reject when no invocation was admitted or a grant expired.
- For native refresh, pass the original and current canonical digests, the
  independently ordered events, the last accepted stored graph, and a live
  full-generation check. The injected owner capability must attest the
  existing instance, dataset, distinct reader/write-relay, full and
  selected generation fingerprints, exact document predecessor, and new
  source digest. It must grant a live exclusive lease covering only that
  operation through the current private native transport. No caller-created
  receipt or historic seed receipt authorizes a write.
- The owner lease exposes `binding`, `valid(binding)`, `load_source(path)`,
  `arm_source(source, digest, sealed_name, question)` and scoped `native`
  adapters. Reuse the audited strict parse scope; arbitrary embedding content
  is not acceptable. The native adapters privately resolve authorized access,
  verify caller and provider identity, and offer the existing single-source
  journaled append and parse. Setup, resolution, attestation and activation
  belong to the already trusted local controller, not to an environment
  setting, a presented prompt, or a pasted credential.
- Keep the originally published selector while staging. Re-read the
  original bytes and positive parser status and verify the scoped native
  citation for each candidate. After all required events complete, apply the
  generation/catalog and independent before/after citation checks, then switch
  the same registered reader with exact rollback bytes and post-switch proof.
  Scheduled reconciliation must not continue to treat every stored document
  as active. Superseded IDs may remain stored but must never appear in the
  current allowlist. Do not retry an ambiguous write, delete old originals,
  enable the legacy pruner, or turn a generic socket error into a source-drift
  receipt.

### Same-owner read-only maintenance window

The formal maintenance runner is private controller code, not another MCP
tool, URL, listener, dataset or alternate user-facing edition. The ordinary
launcher must keep its existing query schema, socket custody checks, and
canonical source guard. Never turn old maintenance citations into ordinary
current-search results.

1. Prepare a reviewed maintenance executable and a separately bootable read
   rollback against *already running* stock. No bootstrap seed, stopped-App
   requirement, or archive-only citation counts as a rollback recipe. Obtain
   the existing local owner's fingerprints for launch label, current
   registered command, endpoint, dataset, app and dependencies, and old 22
   manifest. Both alternates must keep the exact same label, private endpoint,
   runtime, dataset and old manifest. A direct connector able only to read
   document originals cannot establish two fresh native citations.
2. In the existing owner supervisor, independently verify the rollback recipe,
   then call `same_owner_maintenance_plan` with the exact incumbent and
   temporary read launcher bindings. No side effects are performed by
   planning. If the deployed process only accepts ordinary MCP queries or its
   original launcher is not bootable again, prepare the supported owner-local
   CAS boot/backout operator before replacing it. Don't hot-patch a pinned
   launcher, issue a new access grant, or call the historic seed.
3. The authorized supervisor executes `run_same_owner_maintenance` with its
   same-label CAS boot action, a live one-time authorization for the exact
   plan, and a short bound (maximum 120 seconds). `reattach` invokes the
   authenticated `attach_running_reader` on the preserved 22, verifying both
   original bytes and two fresh same-endpoint citation witnesses. The
   maintenance action receives a bounded query function only. It can never
   append, parse, change permissions or start/stop the stock application and
   its dependencies. The supervisor must itself hold the rollback watchdog
   through process exit or lost connectivity; a Python callback's time or
   exceptions do not replace a production watchdog.
4. On return or failure, replace only the exact temporary registration with
   the independently bootable same-endpoint read rollback, then verify
   its real readback. Refuse to overwrite an externally changed registration.
   The one-shot formal write grant remains separate and out of this mode.


### Same-owner restart-specific read-only review (not activation)

The existing one-shot stopped-cohort release must not adopt new running
instances, and the existing degraded registration recovery is not a generic
transport-failure fallback. For a separately reviewed read-only candidate over
the already running exact cohort, `ragbridge.restart_registration_review`
checks the currently published three registration receipts (SHA and inode),
the immutable seven-role cohort and independently observed current instances,
the precise active/retained catalog and durable intent-journal pin, no incumbent
listener/writer or unresolved intent, and a new isolated candidate identity.
The independent owner admission check precedes every native read, including
collection of the citation evidence. It invokes only existing caller-supplied authenticated inventory and exact
original read callbacks through the existing generation projection verifier.
No unlisted document is retrieved; the original bytes never leave this process.
Only a current private candidate with two distinct fresh source-bound citations,
wrong-scope refusal and independent provenance verification can produce a
review summary. Current stock and candidate custody are rechecked around the
readbacks and independently verified proof.

The controller must supply real current authority and independently pinned
evidence; fixture assertions and historical receipts cannot provide it.
This review is not a service, installer, activation command, grant, or registry
edit. Its result explicitly grants neither activation nor write permission.
Production candidate staging, registration activation, exact native readback
and backout require separate approval and owner-supervisor review. An
unavailable or changed predecessor remains held rather than falling back.


`ragbridge.restart_owner_attachment` is the executable owner-supervised
read-only evidence adapter for that review. It binds an independently approved
current principal/host/resolver/permission to the existing app instance and
exact candidate, and refuses before calling a resolver unless the live
owner's separately authorized attestation is authenticated. The resolver
returns an existing restricted, context-managed owner read session, not a
credential or generic transport. The adapter reuses the original projection
and native citation verifier and requires the candidate's existing private
prepublication challenge route. All native inputs follow admission, every read
is current-scoped, and the session closes even on refusal. Unknown adapter
errors have a closed message rather than leaking transport details. There is
no credential lookup, launch or registration function; the real trusted
supervisor must provide the authorized existing capability and prove actual
candidate and stock identity. Synthetic test sessions are not production
authority. Successful review does not publish, activate or grant writes.

### Explicit daily on-demand append (code-only)

This independent execution mode is not the former 600-second automatic
schedule and has no timer, launch command, native credential resolver,
registration, or grant of its own. A reviewed controller must independently
read the successful canonical update receipt, obtain the complete exact
current digest manifest for the existing 22 source paths, and prepare
`CuratedScheduler.plan_on_demand(..., max_seconds=...)`. The immutable plan
binds the receipt, manifest, same dataset/standing policy, current generation,
active graph, retained archive and admission time limit. Missing or changed
sources refuse; a zero delta is not inferred from a missing manifest.

Only the existing live owner wiring with independently current native and
registered readiness may call `run_on_demand` with a **separate, exact
on-demand approval and durable exclusive owner claim**. The existing automatic
scope is not that approval. The native authenticator and provider are unchanged:
this source-only interface does not install, authenticate, start containers,
or assume previous approval is still live. A future controller must provide
the independently verified new scope before enabling this route.

The one-shot runner uses the same event scheduler, per-item authority, durable
exclusive journal, native verification and ordinary-reader priority; it
checks the sealed manifest in the actual tick and checks the additional
one-time authorization before native permit/dispatch and promotion. It has a
bounded admission deadline; it does not cancel an already dispatched native
transaction or resend ambiguous work. It stops at explicit hold, cancellation,
or verified completion, not an idle 600-second loop. Existing historical
ambiguous paths remain held; separately approved historical repair or retry
is never implicitly enabled. On a fully current graph, final native archive
and citation readback is independently checked, including preservation of
every initially retained original. Existing source versions may be reused
without writing; a new verified version uses the original append-only
journal. An interrupted run must use the actual retained journal and fresh
owner-bound scope; it cannot infer permission to repeat a prior native send.
