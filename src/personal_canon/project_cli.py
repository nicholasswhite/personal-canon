"""Restricted project-facing CLI with no owner/admin command surface."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import NoReturn, TextIO, cast

from personal_canon.config import default_runtime_dir, load_settings
from personal_canon.errors import PersonalCanonError
from personal_canon.paths import canonical_path
from personal_canon.serialization import to_jsonable
from personal_canon.service import (
    PersonalCanonService,
    ProjectAuthenticationError,
    ProposalPermissionError,
    ProposalValidationError,
)

MAX_CANDIDATE_BYTES = 131_072


class _UsageExit(SystemExit):
    """A parser rejection that ``main`` can render without echoing arguments."""


class _RestrictedArgumentParser(argparse.ArgumentParser):
    def error(self, _message: str) -> NoReturn:
        # argparse messages can repeat an untrusted argument verbatim. The
        # restricted executable never includes that text in its error output.
        raise _UsageExit(2)


def build_parser() -> argparse.ArgumentParser:
    parser = _RestrictedArgumentParser(
        prog="personal-canon-project",
        description="Restricted project access to scoped queries and proposals.",
    )
    parser.add_argument(
        "--runtime",
        type=Path,
        help="External Personal Canon runtime directory.",
    )
    commands = parser.add_subparsers(dest="command", required=True)

    query = commands.add_parser("query", help="Run one policy-filtered query.")
    query.add_argument("question")
    query.add_argument("--project-root", type=Path)
    query.add_argument("--scope")
    query.add_argument("--max-results", type=_positive_int)
    query.set_defaults(handler=_query)

    proposal = commands.add_parser("proposal", help="Submit a candidate claim.")
    proposal_commands = proposal.add_subparsers(dest="proposal_command", required=True)
    submit = proposal_commands.add_parser("submit", help="Submit an add-claim proposal.")
    submit.add_argument("--project-root", type=Path)
    submit.add_argument("--candidate", required=True, help="JSON object or @PATH.")
    submit.add_argument("--basis", required=True)
    submit.add_argument(
        "--confidence",
        required=True,
        choices=("low", "medium", "high", "confirmed"),
    )
    submit.add_argument("--page-id")
    submit.add_argument("--base-revision")
    submit.add_argument("--source-ref", action="append")
    submit.set_defaults(handler=_proposal_submit)
    return parser


def _positive_int(value: str) -> int:
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("invalid positive integer") from exc
    if parsed < 1:
        raise argparse.ArgumentTypeError("invalid positive integer")
    return parsed


def main(argv: Sequence[str] | None = None) -> int:
    try:
        arguments = build_parser().parse_args(argv)
    except _UsageExit:
        _write_error("invalid_arguments", "The command was not accepted.")
        return 2

    handler = cast(Callable[[argparse.Namespace], object], arguments.handler)
    try:
        result = handler(arguments)
    except (ProjectAuthenticationError, ProposalPermissionError, PermissionError):
        _write_error("access_denied", "Request was not authorized.")
        return 1
    except (ProposalValidationError, ValueError, TypeError, OSError, UnicodeError):
        _write_error("invalid_request", "Request was not accepted.")
        return 1
    except PersonalCanonError:
        _write_error("request_failed", "Request failed.")
        return 1
    except Exception:
        # This boundary intentionally discards exception text: it can contain a
        # vault path, protected content, an index path, or candidate data.
        _write_error("request_failed", "Request failed.")
        return 1

    _write_json(result, stream=sys.stdout)
    return 0


def _service(arguments: argparse.Namespace) -> PersonalCanonService:
    runtime = cast(Path | None, arguments.runtime)
    runtime_path = canonical_path(runtime or default_runtime_dir())
    return PersonalCanonService(load_settings(runtime_path))


def _project_root(arguments: argparse.Namespace) -> Path:
    supplied = cast(Path | None, arguments.project_root)
    return supplied if supplied is not None else Path.cwd()


def _query(arguments: argparse.Namespace) -> object:
    return _service(arguments).query(
        cast(str, arguments.question),
        project_root=_project_root(arguments),
        scope=cast(str | None, arguments.scope),
        max_results=cast(int | None, arguments.max_results),
    )


def _proposal_submit(arguments: argparse.Namespace) -> object:
    source_refs = cast(list[str] | None, arguments.source_ref)
    return _service(arguments).submit_proposal(
        project_root=_project_root(arguments),
        operation="add_claim",
        page_id=cast(str | None, arguments.page_id),
        base_revision=cast(str | None, arguments.base_revision),
        candidate=_candidate_object(cast(str, arguments.candidate)),
        basis=cast(str, arguments.basis),
        confidence=cast(str, arguments.confidence),
        source_refs=tuple(source_refs) if source_refs is not None else None,
    )


def _candidate_object(argument: str) -> dict[str, object]:
    text = argument
    if argument.startswith("@"):
        reference = argument[1:]
        if not reference:
            raise ValueError("missing candidate file")
        path = Path(reference).expanduser().resolve(strict=True)
        if not path.is_file() or path.stat().st_size > MAX_CANDIDATE_BYTES:
            raise ValueError("invalid candidate file")
        raw = path.read_bytes()
        if len(raw) > MAX_CANDIDATE_BYTES:
            raise ValueError("candidate is too large")
        text = raw.decode("utf-8")
    elif len(argument.encode("utf-8")) > MAX_CANDIDATE_BYTES:
        raise ValueError("candidate is too large")

    try:
        value = json.loads(
            text,
            object_pairs_hook=_strict_object,
            parse_constant=_reject_constant,
        )
    except json.JSONDecodeError as exc:
        raise ValueError("candidate is not valid JSON") from exc
    if not isinstance(value, dict):
        raise ValueError("candidate must be a JSON object")
    return cast(dict[str, object], value)


def _strict_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate candidate field")
        result[key] = value
    return result


def _reject_constant(_value: str) -> object:
    raise ValueError("non-finite candidate number")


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


def _write_error(code: str, message: str) -> None:
    _write_json(
        {"error": {"code": code, "message": message}},
        stream=sys.stderr,
    )


if __name__ == "__main__":  # pragma: no cover - module execution adapter
    raise SystemExit(main())


__all__ = ["MAX_CANDIDATE_BYTES", "build_parser", "main"]
