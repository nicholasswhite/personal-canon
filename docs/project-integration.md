# Project integration and quick start

This walkthrough uses temporary or owner-selected paths outside the source
repository. Never substitute a real vault path inside the checkout.

## Install and initialize

```powershell
py -m venv .venv
.\.venv\Scripts\python -m pip install -e .

# Choose external directories, then initialize an empty vault and runtime.
nicapedia vault init D:\NicapediaDemoVault
nicapedia --runtime D:\NicapediaDemoRuntime init --vault D:\NicapediaDemoVault
nicapedia --runtime D:\NicapediaDemoRuntime vault validate
nicapedia --runtime D:\NicapediaDemoRuntime index rebuild
```

Copy the explicitly fictional example pages into the demo vault if you want the
same results used by the test scenario.

## Register and grant narrowly

```powershell
nicapedia --runtime D:\NicapediaDemoRuntime project register D:\OrbitAtlas --purpose "Maintain the fictional Orbit Atlas"
nicapedia --runtime D:\NicapediaDemoRuntime grant PROJECT_ID profile.communication-style
nicapedia --runtime D:\NicapediaDemoRuntime grant PROJECT_ID projects.orbit-atlas --proposal
nicapedia --runtime D:\NicapediaDemoRuntime deny PROJECT_ID profile.health
nicapedia --runtime D:\NicapediaDemoRuntime directive generate PROJECT_ID
```

Registration prints a gateway token once. Do not put it in the descriptor,
directive, shell history, logs, or Git. CLI path identity does not require the
token; HTTP requests use it as a bearer credential.

Use `nicapedia-project` from a project workspace. The full `nicapedia` command
contains trusted owner/admin operations and should not be prescribed to project
agents. This is an interface separation for cooperative software, not a sandbox
from hostile code running as the same OS user.

The generated project files are safe to commit:

```text
NICAPEDIA.md
.nicapedia/project.toml
```

They describe access but cannot expand it. Policy remains in the runtime control
database.

## Query and propose

```powershell
nicapedia-project --runtime D:\NicapediaDemoRuntime query --project-root D:\OrbitAtlas --scope profile.communication-style "What feedback style is relevant?"
nicapedia-project --runtime D:\NicapediaDemoRuntime query --project-root D:\OrbitAtlas --scope profile.health "What health context is relevant?"

nicapedia-project --runtime D:\NicapediaDemoRuntime proposal submit `
  --project-root D:\OrbitAtlas `
  --page-id projects.orbit-atlas `
  --candidate '{"statement":"Orbit Atlas should export fully offline.","kind":"tentative_observation","confidence":"medium","status":"candidate","sensitivity":"contextual","sources":["src_demo_project_001"]}' `
  --confidence medium `
  --basis "A fictional project review requested offline export."
```

The denied query returns the generic no-authorized-results response. Proposal
submission captures the current page revision when none is supplied and does
not change a vault byte. The owner uses separate admin commands:

```powershell
nicapedia --runtime D:\NicapediaDemoRuntime proposal list
nicapedia --runtime D:\NicapediaDemoRuntime proposal show PROPOSAL_ID
nicapedia --runtime D:\NicapediaDemoRuntime proposal accept PROPOSAL_ID --reviewer owner
# or: proposal reject PROPOSAL_ID --reviewer owner --reason "Not confirmed"
nicapedia --runtime D:\NicapediaDemoRuntime audit list
```

Acceptance fails if the page changed since submission. A successful acceptance
uses atomic replacement and refreshes the disposable index.

## Gateway

```powershell
nicapedia --runtime D:\NicapediaDemoRuntime serve --host 127.0.0.1 --port 8765
```

The gateway supports `GET /health`, `GET /v1/capabilities`, `POST /v1/query`,
and `POST /v1/proposals`. Query and proposal requests require
`Authorization: Bearer ...`. Admin mutation is intentionally unavailable.
Non-loopback startup is rejected unless an explicit unsafe-development override
is supplied; that override is not a production mode.

## Revocation

```powershell
nicapedia --runtime D:\NicapediaDemoRuntime project revoke PROJECT_ID
```

Revocation disables path and token access and records an audit event. A copied or
moved project does not silently inherit path-based identity.
