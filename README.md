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
