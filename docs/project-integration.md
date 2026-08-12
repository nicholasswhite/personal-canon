# Project integration and quick start

This walkthrough uses temporary or owner-selected paths outside the source
repository. Never substitute a real vault path inside the checkout.

## Install and initialize

```powershell
py -m venv .venv
.\.venv\Scripts\python -m pip install -e .

# Create disposable, external directories for the complete fictional walkthrough.
$DemoRoot = Join-Path ([IO.Path]::GetTempPath()) `
  ("personal-canon-demo-" + [guid]::NewGuid().ToString("N"))
$Vault = Join-Path $DemoRoot "vault"
$Runtime = Join-Path $DemoRoot "runtime"
$Project = Join-Path $DemoRoot "orbit-atlas-project"
New-Item -ItemType Directory -Path $Vault, $Project | Out-Null
Copy-Item -Path "examples\fictional-vault\*" -Destination $Vault -Recurse

$OwnerCli = (Resolve-Path ".\.venv\Scripts\personal-canon.exe").Path
$ProjectCli = (Resolve-Path ".\.venv\Scripts\personal-canon-project.exe").Path
& $OwnerCli --runtime $Runtime init --vault $Vault --force
& $OwnerCli --runtime $Runtime vault validate
& $OwnerCli --runtime $Runtime index status
```

These commands copy the explicitly fictional example vault required by the
remaining query and proposal examples. For an empty vault instead, use
`personal-canon vault init PATH` and omit the copy step.

## Register and grant narrowly

```powershell
& $OwnerCli --runtime $Runtime project register $Project `
  --purpose "Maintain the fictional Orbit Atlas"
& $OwnerCli --runtime $Runtime grant PROJECT_ID profile.communication-style
& $OwnerCli --runtime $Runtime grant PROJECT_ID projects.orbit-atlas --proposal
& $OwnerCli --runtime $Runtime deny PROJECT_ID profile.health
& $OwnerCli --runtime $Runtime directive generate PROJECT_ID
```

Registration prints a gateway token once. Do not put it in the descriptor,
directive, shell history, logs, or Git. CLI path identity does not require the
token; HTTP requests use it as a bearer credential. Replace `PROJECT_ID` below
with `registration.project.project_id` from the registration response.

Use `personal-canon-project` from a project workspace. The full `personal-canon` command
contains trusted owner/admin operations and should not be prescribed to project
agents. This is an interface separation for cooperative software, not a sandbox
from hostile code running as the same OS user.

The generated project files are safe to commit:

```text
PERSONAL_CANON.md
.personal-canon/project.toml
```

They describe access but cannot expand it. Policy remains in the runtime control
database.

## Query and propose

```powershell
& $ProjectCli --runtime $Runtime query --project-root $Project `
  --scope profile.communication-style "What feedback style is relevant?"
& $ProjectCli --runtime $Runtime query --project-root $Project `
  --scope profile.health "What health context is relevant?"

& $ProjectCli --runtime $Runtime proposal submit `
  --project-root $Project `
  --page-id projects.orbit-atlas `
  --candidate '{"statement":"Orbit Atlas should export fully offline.","kind":"tentative_observation","confidence":"medium","status":"candidate","sensitivity":"contextual","sources":["src_demo_project_001"]}' `
  --confidence medium `
  --basis "A fictional project review requested offline export."
```

The denied query returns the generic no-authorized-results response. Proposal
submission captures the current page revision when none is supplied and does
not change a vault byte. The owner uses separate admin commands:

```powershell
& $OwnerCli --runtime $Runtime proposal list
& $OwnerCli --runtime $Runtime proposal show PROPOSAL_ID
& $OwnerCli --runtime $Runtime proposal accept PROPOSAL_ID --reviewed-by owner
# Or reject a different pending proposal:
& $OwnerCli --runtime $Runtime proposal reject PROPOSAL_ID `
  --reviewed-by owner --note "Not confirmed"
& $OwnerCli --runtime $Runtime audit list
```

Acceptance fails if the page changed since submission. A successful acceptance
uses atomic replacement and refreshes the disposable index.

## Gateway

```powershell
& $OwnerCli --runtime $Runtime serve --host 127.0.0.1 --port 8765
```

The gateway supports `GET /health`, `GET /v1/capabilities`, `POST /v1/query`,
and `POST /v1/proposals`. Query and proposal requests require
`Authorization: Bearer ...`. Admin mutation is intentionally unavailable.
Non-loopback startup is rejected unless an explicit unsafe-development override
is supplied; that override is not a production mode.

## Revocation

```powershell
& $OwnerCli --runtime $Runtime project revoke PROJECT_ID
```

Revocation disables path and token access and records an audit event. A copied or
moved project does not silently inherit path-based identity.

## Pre-release identity transition

Version 0.1 uses a clean product identity. Runtime databases and gateway tokens
created by earlier development snapshots are intentionally unsupported. Create
a new runtime, re-register projects, and issue new policies and tokens; do not
point this release at earlier development control state.
