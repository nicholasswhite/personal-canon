"""Argparse command-line interface for owner and local-project workflows."""

from __future__ import annotations

import argparse
import json
import platform
import sqlite3
import sys
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Literal, TextIO, cast

from personal_canon.config import Settings, default_runtime_dir, load_settings
from personal_canon.control import SCHEMA_VERSION as CONTROL_SCHEMA_VERSION
from personal_canon.control import ControlPlane
from personal_canon.directive import generate_directive
from personal_canon.index import calculate_vault_digest, read_index_metadata, rebuild_index
from personal_canon.paths import canonical_path, discover_engine_root, require_separate
from personal_canon.policy import Policy
from personal_canon.projects import normalize_project_root
from personal_canon.serialization import to_jsonable
from personal_canon.service import PersonalCanonService, ReviewStatus
from personal_canon.util import atomic_write_text
from personal_canon.vault import load_vault, parse_page

EMPTY_INDEX_PAGE = """---
schema_version: 1
page_id: index
title: Knowledge Index
classification: general
claims: []
---

# Knowledge Index

Canonical knowledge pages may be organized in nested directories.
"""

EMPTY_SOURCE_CATALOG = """schema_version: 1
sources: []
"""

_MAX_RECOVERY_METADATA_BYTES = 65_536


@dataclass(frozen=True, slots=True)
class CommandResult:
    payload: object
    exit_code: int = 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="personal-canon",
        description="Local-first, policy-scoped personal context gateway.",
    )
    parser.add_argument(
        "--runtime",
        type=Path,
        help="External runtime/control directory (defaults to the platform data directory).",
    )
    commands = parser.add_subparsers(dest="command", required=True)

    init = commands.add_parser("init", help="Initialize configuration, vault, and runtime.")
    init.add_argument("--vault", type=Path, required=True)
    init.add_argument(
        "--force",
        action="store_true",
        help="Replace configuration or use a nonempty directory; never overwrite vault files.",
    )
    init.set_defaults(handler=_cmd_init)

    vault = commands.add_parser("vault", help="Initialize or validate canonical knowledge.")
    vault_commands = vault.add_subparsers(dest="vault_command", required=True)
    vault_init = vault_commands.add_parser("init", help="Create an empty external vault.")
    vault_init.add_argument("path", type=Path)
    vault_init.add_argument(
        "--force",
        action="store_true",
        help="Allow a nonempty directory, without overwriting either canonical seed file.",
    )
    vault_init.set_defaults(handler=_cmd_vault_init)
    vault_validate = vault_commands.add_parser("validate", help="Validate an entire vault.")
    vault_validate.add_argument("path", type=Path, nargs="?")
    vault_validate.set_defaults(handler=_cmd_vault_validate)

    index = commands.add_parser("index", help="Manage the disposable search index.")
    index_commands = index.add_subparsers(dest="index_command", required=True)
    index_rebuild = index_commands.add_parser("rebuild", help="Rebuild from canonical Markdown.")
    index_rebuild.set_defaults(handler=_cmd_index_rebuild)
    index_status = index_commands.add_parser("status", help="Show index schema and build metadata.")
    index_status.set_defaults(handler=_cmd_index_status)

    project = commands.add_parser("project", help="Manage registered local projects.")
    project_commands = project.add_subparsers(dest="project_command", required=True)
    project_register = project_commands.add_parser("register")
    project_register.add_argument("root", type=Path)
    project_register.add_argument(
        "--purpose", default="Registered local Personal Canon project."
    )
    project_register.add_argument("--name", dest="display_name")
    project_register.set_defaults(handler=_cmd_project_register)
    project_list = project_commands.add_parser("list")
    project_list.add_argument("--include-revoked", action="store_true")
    project_list.set_defaults(handler=_cmd_project_list)
    project_show = project_commands.add_parser("show")
    project_show.add_argument("project_id")
    project_show.set_defaults(handler=_cmd_project_show)
    project_revoke = project_commands.add_parser("revoke")
    project_revoke.add_argument("project_id")
    project_revoke.add_argument("--actor", default="admin")
    project_revoke.set_defaults(handler=_cmd_project_revoke)
    project_rotate = project_commands.add_parser("rotate-token")
    project_rotate.add_argument("project_id")
    project_rotate.add_argument("--actor", default="admin")
    project_rotate.set_defaults(handler=_cmd_project_rotate_token)

    grant = commands.add_parser("grant", help="Add a read or proposal grant.")
    _add_policy_update_arguments(grant, proposal=True)
    grant.set_defaults(handler=_cmd_grant)
    deny = commands.add_parser("deny", help="Add an explicit deny rule.")
    _add_policy_update_arguments(deny, proposal=False)
    deny.set_defaults(handler=_cmd_deny)

    directive = commands.add_parser("directive", help="Generate a commit-safe project bridge.")
    directive_commands = directive.add_subparsers(dest="directive_command", required=True)
    directive_generate = directive_commands.add_parser("generate")
    directive_generate.add_argument("project_id")
    directive_generate.add_argument("--project-root", type=Path)
    directive_generate.add_argument("--endpoint", default="http://127.0.0.1:8765")
    directive_generate.set_defaults(handler=_cmd_directive_generate)

    query = commands.add_parser("query", help="Run a minimized policy-filtered query.")
    query.add_argument("question")
    query.add_argument("--project-root", type=Path, required=True)
    query.add_argument("--scope")
    query.add_argument("--max-results", type=_positive_int, default=10)
    query.set_defaults(handler=_cmd_query)

    proposal = commands.add_parser("proposal", help="Submit and review immutable proposals.")
    proposal_commands = proposal.add_subparsers(dest="proposal_command", required=True)
    proposal_submit = proposal_commands.add_parser("submit")
    proposal_submit.add_argument("--project-root", type=Path, required=True)
    proposal_submit.add_argument(
        "--operation",
        default="add_claim",
        choices=("add_claim",),
    )
    proposal_submit.add_argument("--page-id")
    proposal_submit.add_argument("--base-revision")
    proposal_submit.add_argument(
        "--candidate",
        required=True,
        help="Candidate JSON object, or @PATH to a UTF-8 JSON file.",
    )
    proposal_submit.add_argument("--basis", required=True)
    proposal_submit.add_argument(
        "--confidence", required=True, choices=("low", "medium", "high", "confirmed")
    )
    proposal_submit.add_argument("--source-ref", action="append")
    proposal_submit.set_defaults(handler=_cmd_proposal_submit)
    proposal_list = proposal_commands.add_parser("list")
    proposal_list.add_argument("--project-id")
    proposal_list.add_argument(
        "--status", choices=("pending_review", "deferred", "accepted", "rejected")
    )
    proposal_list.add_argument("--limit", type=_positive_int, default=100)
    proposal_list.set_defaults(handler=_cmd_proposal_list)
    proposal_show = proposal_commands.add_parser("show")
    proposal_show.add_argument("proposal_id")
    proposal_show.set_defaults(handler=_cmd_proposal_show)
    for status in ("accept", "reject", "defer"):
        review = proposal_commands.add_parser(status)
        review.add_argument("proposal_id")
        review.add_argument("--reviewed-by", default="owner")
        review.add_argument("--note")
        review.add_argument("--expected-status", choices=("pending_review", "deferred"))
        review.set_defaults(handler=_cmd_proposal_review, review_status=status)

    audit = commands.add_parser("audit", help="Inspect minimized append-only events.")
    audit_commands = audit.add_subparsers(dest="audit_command", required=True)
    audit_list = audit_commands.add_parser("list")
    audit_list.add_argument("--project-id")
    audit_list.add_argument("--event-type")
    audit_list.add_argument("--limit", type=_positive_int, default=100)
    audit_list.set_defaults(handler=_cmd_audit_list)

    doctor = commands.add_parser("doctor", help="Diagnose configuration and local data stores.")
    doctor.set_defaults(handler=_cmd_doctor)

    serve = commands.add_parser("serve", help="Run the loopback-only project gateway.")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=_port, default=8765)
    serve.add_argument("--unsafe-development", action="store_true")
    serve.set_defaults(handler=_cmd_serve)
    return parser


def _add_policy_update_arguments(parser: argparse.ArgumentParser, *, proposal: bool) -> None:
    parser.add_argument("project_id")
    parser.add_argument("scope")
    if proposal:
        parser.add_argument(
            "--proposal", action="store_true", help="Grant proposal submission, not reads."
        )
        parser.add_argument(
            "--sensitivity", choices=("general", "contextual", "sensitive")
        )
    parser.add_argument("--maximum-results", type=_positive_int)
    parser.add_argument("--purpose")
    parser.add_argument(
        "--include-provenance",
        action=argparse.BooleanOptionalAction,
        default=None,
    )
    parser.add_argument("--expires-at")
    parser.add_argument("--clear-expiry", action="store_true")
    parser.add_argument("--actor", default="admin")


def _positive_int(value: str) -> int:
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be a positive integer") from exc
    if parsed < 1:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return parsed


def _port(value: str) -> int:
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be a port between 0 and 65535") from exc
    if not 0 <= parsed <= 65_535:
        raise argparse.ArgumentTypeError("must be a port between 0 and 65535")
    return parsed


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    arguments = parser.parse_args(argv)
    handler = cast(Callable[[argparse.Namespace], object], arguments.handler)
    try:
        result = handler(arguments)
        command_result = result if isinstance(result, CommandResult) else CommandResult(result)
        _write_json(command_result.payload, stream=sys.stdout)
        return command_result.exit_code
    except KeyboardInterrupt:
        _write_json(
            {"error": {"code": "interrupted", "message": "Operation interrupted."}},
            stream=sys.stderr,
        )
        return 130
    except Exception as exc:
        _write_json(
            {
                "error": {
                    "code": _error_code(exc),
                    "message": str(exc) or "Operation failed.",
                }
            },
            stream=sys.stderr,
        )
        return 1


def _write_json(value: object, *, stream: TextIO) -> None:
    json.dump(
        to_jsonable(value),
        stream,
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    )
    stream.write("\n")
    stream.flush()


def _error_code(error: Exception) -> str:
    name = type(error).__name__
    result: list[str] = []
    for index, character in enumerate(name):
        if character.isupper() and index:
            result.append("_")
        result.append(character.casefold())
    return "".join(result)


def _runtime_path(arguments: argparse.Namespace) -> Path:
    supplied = cast(Path | None, arguments.runtime)
    return canonical_path(supplied or default_runtime_dir())


def _settings(arguments: argparse.Namespace) -> Settings:
    return load_settings(_runtime_path(arguments))


def _control(settings: Settings) -> ControlPlane:
    return ControlPlane(settings.control_db)


def _create_empty_vault(
    path: Path,
    *,
    force: bool,
    accept_initialized: bool,
) -> tuple[Path, bool]:
    root = canonical_path(path)
    engine_root = discover_engine_root()
    if engine_root is not None:
        require_separate(root, engine_root, label="Vault")
    if root.exists() and not root.is_dir():
        raise ValueError(f"Vault path is not a directory: {root}")
    root.mkdir(parents=True, exist_ok=True)
    index_page = root / "index.md"
    source_catalog = root / "sources.yaml"
    targets = (index_page, source_catalog)
    existing_targets = tuple(target for target in targets if target.exists())
    if existing_targets:
        if accept_initialized and len(existing_targets) == len(targets):
            load_vault(root)
            return root, False
        names = ", ".join(target.name for target in existing_targets)
        raise FileExistsError(f"refusing to overwrite existing vault files: {names}")
    entries = tuple(root.iterdir())
    if entries and not force:
        raise FileExistsError(
            "vault directory is not empty; pass --force to add seed files without overwriting"
        )
    atomic_write_text(index_page, EMPTY_INDEX_PAGE)
    atomic_write_text(source_catalog, EMPTY_SOURCE_CATALOG)
    load_vault(root)
    return root, True


def _cmd_init(arguments: argparse.Namespace) -> object:
    runtime = _runtime_path(arguments)
    vault_path = cast(Path, arguments.vault)
    force = bool(arguments.force)
    config_file = runtime / "config.toml"
    if config_file.exists() and not force:
        raise FileExistsError(
            f"Personal Canon is already initialized at {runtime}; pass --force to reconfigure"
        )
    if config_file.exists():
        existing = load_settings(runtime)
        requested = canonical_path(vault_path)
        if existing.vault_path != requested:
            raise PermissionError(
                "refusing to attach existing project policy to a different vault; "
                "choose a new runtime directory"
            )
    vault, created = _create_empty_vault(
        vault_path, force=force, accept_initialized=True
    )
    settings = Settings(vault_path=vault, runtime_path=runtime)
    settings.save(engine_root=discover_engine_root())
    control = _control(settings)
    index_result = rebuild_index(settings.vault_path, settings.index_db)
    _audit_index_rebuild(control, claim_count=index_result.claim_count)
    return {
        "action": "initialized",
        "vault_created": created,
        "vault_path": settings.vault_path,
        "runtime_path": settings.runtime_path,
        "control_schema_version": control.schema_version,
        "index": index_result,
    }


def _cmd_vault_init(arguments: argparse.Namespace) -> object:
    root, created = _create_empty_vault(
        cast(Path, arguments.path),
        force=bool(arguments.force),
        accept_initialized=False,
    )
    return {"action": "vault_initialized", "created": created, "vault_path": root}


def _cmd_vault_validate(arguments: argparse.Namespace) -> object:
    supplied = cast(Path | None, arguments.path)
    root = supplied if supplied is not None else _settings(arguments).vault_path
    snapshot = load_vault(root)
    return {
        "action": "vault_validated",
        "vault_path": snapshot.root,
        "page_count": len(snapshot.pages),
        "claim_count": len(snapshot.claims),
        "source_count": len(snapshot.sources),
        "page_revisions": {
            page.page_id: page.revision
            for page in sorted(snapshot.pages, key=lambda item: item.page_id)
        },
    }


def _cmd_index_rebuild(arguments: argparse.Namespace) -> object:
    settings = _settings(arguments)
    result = rebuild_index(settings.vault_path, settings.index_db)
    _audit_index_rebuild(_control(settings), claim_count=result.claim_count)
    return {
        "action": "index_rebuilt",
        "index": result,
    }


def _audit_index_rebuild(control: ControlPlane, *, claim_count: int) -> None:
    control.record_audit_event(
        event_type="index_rebuild",
        actor_type="admin",
        decision="completed",
        result_count=claim_count,
        reason_code="full_rebuild",
    )


def _cmd_index_status(arguments: argparse.Namespace) -> object:
    settings = _settings(arguments)
    if not settings.index_db.is_file():
        return {"action": "index_status", "exists": False, "current": False}
    metadata = read_index_metadata(settings.index_db)
    current = metadata.get("vault_digest") == calculate_vault_digest(
        settings.vault_path
    )
    return {
        "action": "index_status",
        "exists": True,
        "current": current,
        "index_path": settings.index_db,
        "metadata": metadata,
    }


def _cmd_project_register(arguments: argparse.Namespace) -> object:
    control = _control(_settings(arguments))
    registration = control.register_project(
        cast(Path, arguments.root),
        purpose=cast(str, arguments.purpose),
        display_name=cast(str | None, arguments.display_name),
    )
    return {"action": "project_registered", "registration": registration}


def _cmd_project_list(arguments: argparse.Namespace) -> object:
    control = _control(_settings(arguments))
    projects = control.list_projects(include_revoked=bool(arguments.include_revoked))
    return {"action": "project_list", "projects": projects}


def _cmd_project_show(arguments: argparse.Namespace) -> object:
    control = _control(_settings(arguments))
    project_id = cast(str, arguments.project_id)
    return {
        "action": "project_show",
        "project": control.get_project(project_id),
        "policy": control.get_policy(project_id),
    }


def _cmd_project_revoke(arguments: argparse.Namespace) -> object:
    project = _control(_settings(arguments)).revoke_project(
        cast(str, arguments.project_id), actor=cast(str, arguments.actor)
    )
    return {"action": "project_revoked", "project": project}


def _cmd_project_rotate_token(arguments: argparse.Namespace) -> object:
    project_id = cast(str, arguments.project_id)
    token = _control(_settings(arguments)).rotate_gateway_token(
        project_id, actor=cast(str, arguments.actor)
    )
    return {
        "action": "project_token_rotated",
        "project_id": project_id,
        "gateway_token": token,
    }


def _updated_policy(
    control: ControlPlane,
    project_id: str,
    *,
    scope: str,
    rule_kind: str,
    sensitivity: str | None,
    maximum_results: int | None,
    purpose: str | None,
    include_provenance: bool | None,
    expires_at: str | None,
    clear_expiry: bool,
    actor: str,
) -> Policy:
    project = control.get_project(project_id)
    current = control.get_policy(project_id)
    allows = set(current.allow_scopes if current is not None else ())
    denies = set(current.deny_scopes if current is not None else ())
    proposals = set(current.proposal_scopes if current is not None else ())
    if rule_kind == "allow":
        allows.add(scope)
    elif rule_kind == "deny":
        denies.add(scope)
    elif rule_kind == "proposal":
        proposals.add(scope)
    else:  # pragma: no cover - internal invariant
        raise ValueError("unsupported policy rule kind")

    sensitivities = set(
        current.allowed_sensitivities if current is not None else ("general",)
    )
    if sensitivity is not None:
        sensitivities.add(sensitivity)
    expiry = None if clear_expiry else (expires_at or (current.expires_at if current else None))
    return control.set_policy(
        project_id,
        purpose=purpose or (current.purpose if current is not None else project.purpose),
        allow_scopes=allows,
        deny_scopes=denies,
        proposal_scopes=proposals,
        allowed_sensitivities=sensitivities,
        maximum_results=maximum_results
        if maximum_results is not None
        else (current.maximum_results if current is not None else 8),
        include_provenance=include_provenance
        if include_provenance is not None
        else (current.include_provenance if current is not None else True),
        expires_at=expiry,
        enabled=current.enabled if current is not None else True,
        expected_revision=current.revision if current is not None else 0,
        actor=actor,
    )


def _cmd_grant(arguments: argparse.Namespace) -> object:
    control = _control(_settings(arguments))
    proposal_only = bool(arguments.proposal)
    sensitivity = cast(str | None, arguments.sensitivity)
    if proposal_only and sensitivity is not None:
        raise ValueError("--sensitivity cannot be combined with --proposal")
    policy = _updated_policy(
        control,
        cast(str, arguments.project_id),
        scope=cast(str, arguments.scope),
        rule_kind="proposal" if proposal_only else "allow",
        sensitivity=sensitivity,
        maximum_results=cast(int | None, arguments.maximum_results),
        purpose=cast(str | None, arguments.purpose),
        include_provenance=cast(bool | None, arguments.include_provenance),
        expires_at=cast(str | None, arguments.expires_at),
        clear_expiry=bool(arguments.clear_expiry),
        actor=cast(str, arguments.actor),
    )
    return {"action": "policy_granted", "policy": policy}


def _cmd_deny(arguments: argparse.Namespace) -> object:
    control = _control(_settings(arguments))
    policy = _updated_policy(
        control,
        cast(str, arguments.project_id),
        scope=cast(str, arguments.scope),
        rule_kind="deny",
        sensitivity=None,
        maximum_results=cast(int | None, arguments.maximum_results),
        purpose=cast(str | None, arguments.purpose),
        include_provenance=cast(bool | None, arguments.include_provenance),
        expires_at=cast(str | None, arguments.expires_at),
        clear_expiry=bool(arguments.clear_expiry),
        actor=cast(str, arguments.actor),
    )
    return {"action": "policy_denied", "policy": policy}


def _cmd_directive_generate(arguments: argparse.Namespace) -> object:
    control = _control(_settings(arguments))
    project_id = cast(str, arguments.project_id)
    project = control.get_project(project_id)
    policy = control.get_policy(project_id)
    supplied_root = cast(Path | None, arguments.project_root)
    if supplied_root is not None:
        normalized = normalize_project_root(supplied_root)
        if normalized != project.canonical_root:
            raise PermissionError(
                "directive destination must be the project's registered canonical root"
            )
    root = supplied_root or Path(project.canonical_root)
    result = generate_directive(
        project_id=project_id,
        project_root=root,
        purpose=project.purpose,
        allow_scopes=policy.allow_scopes if policy else (),
        deny_scopes=policy.deny_scopes if policy else (),
        proposal_scopes=policy.proposal_scopes if policy else (),
        endpoint=cast(str, arguments.endpoint),
    )
    return {"action": "directive_generated", "result": result}


def _cmd_query(arguments: argparse.Namespace) -> object:
    settings = _settings(arguments)
    return PersonalCanonService(settings).query(
        question=cast(str, arguments.question),
        project_root=cast(Path, arguments.project_root),
        scope=cast(str | None, arguments.scope),
        max_results=cast(int, arguments.max_results),
    )


def _strict_json_object(value: str) -> dict[str, object]:
    text = value
    if value.startswith("@"):
        path = Path(value[1:]).expanduser().resolve(strict=True)
        if path.stat().st_size > 131_072:
            raise ValueError("candidate JSON file exceeds 131072 bytes")
        text = path.read_text(encoding="utf-8")

    def reject_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
        result: dict[str, object] = {}
        for key, item in pairs:
            if key in result:
                raise ValueError(f"candidate JSON contains duplicate key {key!r}")
            result[key] = item
        return result

    try:
        parsed = json.loads(
            text,
            object_pairs_hook=reject_duplicates,
            parse_constant=lambda _constant: (_ for _ in ()).throw(
                ValueError("candidate JSON contains a non-finite number")
            ),
        )
    except (json.JSONDecodeError, UnicodeError) as exc:
        raise ValueError("candidate must be a valid JSON object") from exc
    if not isinstance(parsed, dict):
        raise ValueError("candidate must be a JSON object")
    return cast(dict[str, object], parsed)


def _cmd_proposal_submit(arguments: argparse.Namespace) -> object:
    settings = _settings(arguments)
    source_refs = cast(list[str] | None, arguments.source_ref)
    proposal = PersonalCanonService(settings).submit_proposal(
        project_root=cast(Path, arguments.project_root),
        operation=cast(str, arguments.operation),
        page_id=cast(str | None, arguments.page_id),
        base_revision=cast(str | None, arguments.base_revision),
        candidate=_strict_json_object(cast(str, arguments.candidate)),
        basis=cast(str, arguments.basis),
        confidence=cast(str, arguments.confidence),
        source_refs=tuple(source_refs) if source_refs is not None else None,
    )
    return {"action": "proposal_submitted", "proposal": proposal}


def _cmd_proposal_list(arguments: argparse.Namespace) -> object:
    proposals = _control(_settings(arguments)).list_proposals(
        project_id=cast(str | None, arguments.project_id),
        status=cast(str | None, arguments.status),
        limit=cast(int, arguments.limit),
    )
    return {"action": "proposal_list", "proposals": proposals}


def _cmd_proposal_show(arguments: argparse.Namespace) -> object:
    proposal = _control(_settings(arguments)).get_proposal(cast(str, arguments.proposal_id))
    return {"action": "proposal_show", "proposal": proposal}


def _cmd_proposal_review(arguments: argparse.Namespace) -> object:
    settings = _settings(arguments)
    proposal_id = cast(str, arguments.proposal_id)
    status_command = cast(str, arguments.review_status)
    status = cast(
        ReviewStatus,
        {"accept": "accepted", "reject": "rejected", "defer": "deferred"}[
            status_command
        ],
    )
    expected_status = cast(str | None, arguments.expected_status)
    if expected_status is not None:
        current = _control(settings).get_proposal(proposal_id)
        if current.status != expected_status:
            raise ValueError(
                f"expected proposal status {expected_status}, found {current.status}"
            )
    reviewed = PersonalCanonService(settings).review_proposal(
        proposal_id,
        status=status,
        reviewed_by=cast(str, arguments.reviewed_by),
        note=cast(str | None, arguments.note),
    )
    return {"action": f"proposal_{status}", "proposal": reviewed}


def _cmd_audit_list(arguments: argparse.Namespace) -> object:
    events = _control(_settings(arguments)).list_audit_events(
        project_id=cast(str | None, arguments.project_id),
        event_type=cast(str | None, arguments.event_type),
        limit=cast(int, arguments.limit),
    )
    return {"action": "audit_list", "events": events}


def _cmd_doctor(arguments: argparse.Namespace) -> CommandResult:
    checks: list[dict[str, object]] = []

    def run(name: str, operation: Callable[[], object]) -> object | None:
        try:
            detail = operation()
        except Exception as exc:
            checks.append({"name": name, "ok": False, "detail": str(exc)})
            return None
        checks.append({"name": name, "ok": True, "detail": detail})
        return detail

    runtime = _runtime_path(arguments)
    settings_value = run("configuration", lambda: load_settings(runtime))
    settings = settings_value if isinstance(settings_value, Settings) else None
    if settings is not None:
        run("storage_boundaries", lambda: _validated_boundaries(settings))
        run("vault", lambda: _vault_counts(settings.vault_path))
        if settings.control_db.is_file():
            run("control_plane", lambda: _check_control_db(settings.control_db))
            _append_proposal_recovery_check(checks, settings)
        else:
            checks.append(
                {"name": "control_plane", "ok": False, "detail": "control database is missing"}
            )
        if settings.index_db.is_file():
            run("search_index", lambda: _check_search_index(settings))
        else:
            checks.append(
                {"name": "search_index", "ok": False, "detail": "search index is missing"}
            )
    run("sqlite_fts5", _check_fts5)
    healthy = all(bool(check["ok"]) for check in checks)
    return CommandResult(
        {
            "action": "doctor",
            "status": "ok" if healthy else "unhealthy",
            "runtime_path": runtime,
            "python": platform.python_version(),
            "platform": platform.system(),
            "checks": checks,
        },
        exit_code=0 if healthy else 1,
    )


def _validated_boundaries(settings: Settings) -> str:
    settings.validate()
    return "separate"


def _check_search_index(settings: Settings) -> dict[str, str]:
    metadata = read_index_metadata(settings.index_db)
    if metadata.get("vault_digest") != calculate_vault_digest(settings.vault_path):
        raise ValueError("index is stale")
    return metadata


def _vault_counts(path: Path) -> dict[str, int]:
    snapshot = load_vault(path)
    return {
        "pages": len(snapshot.pages),
        "claims": len(snapshot.claims),
        "sources": len(snapshot.sources),
    }


def _check_fts5() -> str:
    with sqlite3.connect(":memory:") as connection:
        connection.execute("CREATE VIRTUAL TABLE fts_check USING fts5(value)")
        connection.execute("INSERT INTO fts_check(value) VALUES ('local')")
        count = connection.execute(
            "SELECT count(*) FROM fts_check WHERE fts_check MATCH 'local'"
        ).fetchone()[0]
    if count != 1:
        raise RuntimeError("SQLite FTS5 self-check failed")
    return "available"


def _check_control_db(path: Path) -> dict[str, object]:
    resolved = path.resolve(strict=True)
    with sqlite3.connect(f"{resolved.as_uri()}?mode=ro", uri=True) as connection:
        version = int(connection.execute("PRAGMA user_version").fetchone()[0])
        if version != CONTROL_SCHEMA_VERSION:
            raise RuntimeError(
                f"control schema {version} is incompatible with {CONTROL_SCHEMA_VERSION}"
            )
        integrity = str(connection.execute("PRAGMA integrity_check").fetchone()[0])
        if integrity != "ok":
            raise RuntimeError("control database integrity check failed")
    return {"schema_version": version, "integrity": integrity}


def _append_proposal_recovery_check(
    checks: list[dict[str, object]], settings: Settings
) -> None:
    """Append a privacy-minimized interrupted-acceptance diagnostic.

    A pending/deferred proposal is flagged only when one complete recovery pair
    proves all of the following: its backup is the proposal's base revision,
    the candidate claim was absent from that backup, and the same claim is now
    present on a differently revised canonical page. This deliberately does
    not flag a retained backup after successful rollback (canonical revision is
    again the base and the claim is absent) or after a committed acceptance.

    The returned detail contains only counts, opaque proposal IDs, and stable
    reason codes. Recovery filenames, canonical paths, claims, and metadata are
    never returned by doctor.
    """

    try:
        detail = _diagnose_proposal_recovery(settings)
    except Exception:
        checks.append(
            {
                "name": "proposal_recovery",
                "ok": False,
                "detail": {
                    "status": "diagnostic_failed",
                    "reason_code": "recovery_state_unreadable",
                },
            }
        )
        return
    healthy = not detail["invalid_records"] and not detail["suspected_acceptances"]
    checks.append(
        {
            "name": "proposal_recovery",
            "ok": healthy,
            "detail": detail,
        }
    )


def _diagnose_proposal_recovery(settings: Settings) -> dict[str, object]:
    recovery = settings.runtime_path / "recovery"
    if not recovery.exists():
        return _recovery_detail()
    if recovery.is_symlink() or not recovery.is_dir():
        return _recovery_detail(invalid_records=1)

    entries = tuple(recovery.iterdir())
    metadata_by_stem = {
        item.stem: item
        for item in entries
        if item.suffix == ".json" and item.is_file() and not item.is_symlink()
    }
    backup_by_stem = {
        item.stem: item
        for item in entries
        if item.suffix == ".md" and item.is_file() and not item.is_symlink()
    }
    recognized = set(metadata_by_stem.values()) | set(backup_by_stem.values())
    invalid_records = len(entries) - len(recognized)
    all_stems = set(metadata_by_stem) | set(backup_by_stem)
    paired_stems = set(metadata_by_stem) & set(backup_by_stem)
    invalid_records += len(all_stems - paired_stems)

    control = ControlPlane(settings.control_db)
    snapshot = load_vault(settings.vault_path)
    pages_by_id = {page.page_id: page for page in snapshot.pages}
    inspected_records = 0
    open_records = 0
    terminal_records = 0
    suspected: list[dict[str, str]] = []

    for stem in sorted(paired_stems):
        metadata_path = metadata_by_stem[stem]
        backup_path = backup_by_stem[stem]
        try:
            if metadata_path.stat().st_size > _MAX_RECOVERY_METADATA_BYTES:
                raise ValueError("recovery metadata is oversized")
            metadata = _strict_recovery_metadata(
                metadata_path.read_text(encoding="utf-8")
            )
            proposal_id = _metadata_text(metadata, "proposal_id")
            page_id = _metadata_text(metadata, "page_id")
            base_revision = _metadata_text(metadata, "base_revision")
            if stem != proposal_id:
                raise ValueError("recovery filename does not match metadata")
            proposal = control.get_proposal(proposal_id)
            if (
                proposal.page_id != page_id
                or proposal.base_revision != base_revision
            ):
                raise ValueError("recovery metadata does not match proposal")
            backup = parse_page(backup_path)
            if backup.page_id != page_id or backup.revision != base_revision:
                raise ValueError("recovery backup is not the proposal base")
        except Exception:
            invalid_records += 1
            continue

        inspected_records += 1
        if proposal.status not in {"pending_review", "deferred"}:
            terminal_records += 1
            continue
        open_records += 1
        current = pages_by_id.get(page_id)
        claim_id = proposal.candidate.get("claim_id")
        if current is None or not isinstance(claim_id, str):
            continue
        if (
            current.revision != base_revision
            and claim_id not in backup.claim_ids
            and claim_id in current.claim_ids
        ):
            suspected.append(
                {
                    "proposal_id": proposal_id,
                    "reason_code": "canonical_claim_applied_without_acceptance",
                }
            )

    return _recovery_detail(
        recovery_records=len(paired_stems),
        inspected_records=inspected_records,
        open_records=open_records,
        terminal_records=terminal_records,
        invalid_records=invalid_records,
        suspected_acceptances=suspected,
    )


def _strict_recovery_metadata(text: str) -> dict[str, object]:
    def reject_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
        result: dict[str, object] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate recovery metadata field")
            result[key] = value
        return result

    value = json.loads(text, object_pairs_hook=reject_duplicates)
    if not isinstance(value, dict):
        raise ValueError("recovery metadata must be an object")
    return cast(dict[str, object], value)


def _metadata_text(metadata: Mapping[str, object], field: str) -> str:
    value = metadata.get(field)
    if not isinstance(value, str) or not value:
        raise ValueError("recovery metadata field is invalid")
    return value


def _recovery_detail(
    *,
    recovery_records: int = 0,
    inspected_records: int = 0,
    open_records: int = 0,
    terminal_records: int = 0,
    invalid_records: int = 0,
    suspected_acceptances: list[dict[str, str]] | None = None,
) -> dict[str, object]:
    suspects = suspected_acceptances or []
    if suspects:
        status = "interrupted_acceptance_suspected"
    elif invalid_records:
        status = "invalid_recovery_state"
    else:
        status = "consistent"
    return {
        "status": status,
        "recovery_records": recovery_records,
        "inspected_records": inspected_records,
        "open_records": open_records,
        "terminal_records": terminal_records,
        "invalid_records": invalid_records,
        "suspected_acceptances": suspects,
        "guidance": (
            "interrupted proposal acceptance detected; restore from recovery "
            "backup before retry"
            if suspects
            else None
        ),
    }


class _GatewayAdapter:
    def __init__(self, service: PersonalCanonService) -> None:
        self.service = service

    def query_by_token(
        self,
        token: str,
        question: str,
        *,
        scope: str | None = None,
        max_results: int | None = None,
    ) -> object:
        return self.service.query(
            question,
            token=token,
            scope=scope,
            max_results=max_results,
        )

    def submit_proposal_by_token(
        self,
        token: str,
        *,
        operation: str,
        page_id: str,
        base_revision: str | None,
        candidate: Mapping[str, object],
        basis: str,
        confidence: str,
        source_refs: Sequence[str],
    ) -> object:
        return self.service.submit_proposal(
            token=token,
            operation=operation,
            page_id=page_id,
            base_revision=base_revision,
            candidate=candidate,
            basis=basis,
            confidence=confidence,
            source_refs=tuple(source_refs),
        )

    def audit_transport_denial(
        self,
        *,
        operation: str,
        reason_code: str,
        token: str | None = None,
    ) -> None:
        if operation not in {"query", "proposal"}:
            return
        self.service.audit_transport_denial(
            operation=cast(Literal["query", "proposal"], operation),
            reason_code=reason_code,
            token=token,
        )


def _cmd_serve(arguments: argparse.Namespace) -> object:
    # Lazy import keeps ordinary CLI startup independent of the HTTP adapter.
    from personal_canon.gateway import create_gateway_server

    settings = _settings(arguments)
    adapter = _GatewayAdapter(PersonalCanonService(settings))
    server = create_gateway_server(
        adapter,
        host=cast(str, arguments.host),
        port=cast(int, arguments.port),
        unsafe_development=bool(arguments.unsafe_development),
    )
    host, port = server.server_address[:2]
    _write_json(
        {"action": "serve", "status": "listening", "host": host, "port": port},
        stream=sys.stdout,
    )
    try:
        server.serve_forever()
    finally:
        server.server_close()
    return {"action": "serve", "status": "stopped"}


if __name__ == "__main__":  # pragma: no cover - module execution adapter
    raise SystemExit(main())
