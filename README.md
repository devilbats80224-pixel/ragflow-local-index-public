# Local index bridge

Code-only, first review stage. Contains a scoped request planner, an owner-local Unix-socket listener, explicit route dispatch and an append-only incremental planner and private stage coordinator. The coordinator journals upload and parse intent before asking a separately scoped native adapter to write; after uncertainty it verifies exact identity and bytes rather than repeating a request. It never deletes or publishes a generation. Python 3.11+ standard library only.

Run the synthetic suite: `python3 -B -m unittest discover -s tests -v`.

This repository contains neither an index nor an installer. Host deployment primitives can verify exact private evidence, render a disabled local launch preview and roll back a candidate selector on failed readback; their tests use synthetic receipts and never install or start a service. It cannot start, replace or register the production reader. There are no deployment secrets, source documents, live requests or evidence exports here. Integration of the local runtime and its activation and rollback checks are separate from this component review. No GitHub Deployment target is configured; the intended application target is the existing owner-local reader on the Mac, not GitHub hosting.
