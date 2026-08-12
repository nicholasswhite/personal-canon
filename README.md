<h1 align="center">Personal Canon</h1>

<p align="center">
  <strong>Give AI projects the context they need—without handing over everything you know about yourself.</strong>
</p>

<p align="center">
  Local Markdown · per-project access · owner-reviewed updates
</p>

<p align="center">
  <a href="https://github.com/nicholasswhite/personal-canon/actions/workflows/ci.yml"><img alt="CI status" src="https://github.com/nicholasswhite/personal-canon/actions/workflows/ci.yml/badge.svg"></a>
  <img alt="Python 3.11 through 3.14" src="https://img.shields.io/badge/Python-3.11%E2%80%933.14-3776AB?logo=python&logoColor=white">
  <a href="LICENSE"><img alt="MIT License" src="https://img.shields.io/badge/License-MIT-2ea44f"></a>
</p>

## In plain English

Personal Canon sits between your personal knowledge and the AI tools you use.
Its job is simple: give each project the useful context you approve, and keep
everything else out of reach.

You keep useful facts—preferences, working habits, project history, and other
context—in a local Markdown library. For each connected project, you decide
which topics it may access. When that project asks a question, Personal Canon
returns only the relevant facts it is allowed to see, not your entire library.

A project cannot give itself more access or quietly rewrite what you know. It
can suggest an update, but that suggestion waits for your review before it
becomes part of your canon.

## How it works

| Step | What happens |
|---|---|
| **1. Keep your canon** | Store preferences, decisions, and useful context in structured Markdown you control. |
| **2. Choose access** | Register a project and decide which topics it may use—and which are explicitly off-limits. |
| **3. Ask for context** | The project receives only relevant, permitted facts, not whole documents. |
| **4. Review changes** | A project may suggest an addition, but only you can approve it. |

## A concrete example

Suppose your canon contains a communication preference, a health note, and
history about the fictional Orbit Atlas project. Orbit Atlas is allowed to use
your communication preference and its own project history, but health is
explicitly denied.

| Orbit Atlas asks… | Personal Canon does… |
|---|---|
| “How should I present design feedback?” | Returns the approved preference: “Concise evidence before recommendations.” |
| “What health context should I use?” | Returns no authorized results—the health note stays out of reach. |
| “Remember that offline export is required.” | Creates a pending proposal. Your Markdown does not change until you accept it. |

## What you get

- **A local source of truth.** Your canon remains structured Markdown that you
  own and can edit directly.
- **Different context for different projects.** A writing assistant, coding
  project, and research tool do not automatically learn the same things.
- **Small, focused answers.** Projects receive matching statements and safe
  source references—not full notes, private paths, or source bodies.
- **Nothing is shared by default.** New projects receive nothing until you
  register them and grant specific topics.
- **Reviewable changes.** Project suggestions become proposals, never direct
  edits.
- **Access you can take back.** Remove a project's access at any time and keep a
  lightweight activity history without storing full query text.

## What it is not

Personal Canon is not a chatbot, an AI model, or an automatic recorder of every
conversation. It does not upload your canon or call a cloud service on its own.
AI tools connect through a restricted command-line interface or an optional
local-only HTTP gateway.

> [!IMPORTANT]
> Personal Canon helps cooperative local tools avoid accidental over-sharing.
> It is not a security sandbox for malicious software that already has access
> to your operating system account. See the
> [security model](docs/security-model.md) for details.

## Try the fictional demo

The demo uses invented data and temporary directories. It shows an allowed
query, an explicitly denied query, a rejected proposal, an accepted proposal,
access removal, and the privacy-conscious activity history.

**Windows PowerShell**

```powershell
git clone https://github.com/nicholasswhite/personal-canon.git
cd personal-canon
py -m venv .venv
.\.venv\Scripts\python -m pip install -e .
.\.venv\Scripts\python scripts\acceptance_demo.py
```

**macOS or Linux**

```bash
git clone https://github.com/nicholasswhite/personal-canon.git
cd personal-canon
python3 -m venv .venv
.venv/bin/python -m pip install -e .
.venv/bin/python scripts/acceptance_demo.py
```

For the full setup and project-registration walkthrough, see
[Project integration and quick start](docs/project-integration.md).

## Current status

Personal Canon is an alpha, command-line-first release for local, single-owner
use. It requires Python 3.11 or newer. There is no GUI, automatic conversation
import, cloud sync, or MCP integration yet.

## Documentation

- [Project integration and quick start](docs/project-integration.md)
- [How the pieces fit together](docs/architecture.md)
- [Security model](docs/security-model.md)
- [Threat model and known limits](docs/threat-model.md)
- [Canon file format](docs/vault-format.md)
- [Verification record](VERIFICATION.md)

<details>
<summary><strong>Development setup</strong></summary>

Python 3.11 or newer is required.

```powershell
py -m venv .venv
.\.venv\Scripts\python -m pip install --upgrade pip
.\.venv\Scripts\python -m pip install -e ".[dev]"
.\.venv\Scripts\python -m pytest
.\.venv\Scripts\python -m ruff check .
.\.venv\Scripts\python -m mypy src
```

The exact Windows/Python 3.12 verification constraints are recorded in
`requirements-dev.lock`. Tests and core application workflows make no external
network calls.

</details>

<details>
<summary><strong>Version 0.1 migration note</strong></summary>

Version 0.1 uses a clean pre-release identity. Runtime databases and gateway
tokens from earlier development snapshots are unsupported; initialize a new
runtime and re-register projects.

</details>

## License

[MIT](LICENSE)
