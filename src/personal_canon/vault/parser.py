"""Safe YAML and Markdown parsing for canonical vault files."""

from __future__ import annotations

import hashlib
import os
import unicodedata
from pathlib import Path

import yaml
from yaml.constructor import ConstructorError
from yaml.nodes import MappingNode

from personal_canon.errors import VaultParseError
from personal_canon.models import SourceRecord, VaultPage, VaultSnapshot
from personal_canon.vault.traversal import resolve_vault_path
from personal_canon.vault.validator import (
    DEFAULT_LIMITS,
    ValidationLimits,
    enforce_metadata_limits,
    page_from_mapping,
    source_catalog_from_mapping,
)


class _StrictSafeLoader(yaml.SafeLoader):
    """SafeLoader variant that rejects ambiguous duplicate mapping keys."""

    def construct_mapping(
        self, node: MappingNode, deep: bool = False
    ) -> dict[object, object]:
        if not isinstance(node, MappingNode):
            raise ConstructorError(
                None,
                None,
                f"expected a mapping node, found {node.id}",
                node.start_mark,
            )
        self.flatten_mapping(node)
        mapping: dict[object, object] = {}
        for key_node, value_node in node.value:
            key = self.construct_object(key_node, deep=deep)
            try:
                duplicate = key in mapping
            except TypeError as exc:
                raise ConstructorError(
                    "while constructing a mapping",
                    node.start_mark,
                    "found an unhashable key",
                    key_node.start_mark,
                ) from exc
            if duplicate:
                raise ConstructorError(
                    "while constructing a mapping",
                    node.start_mark,
                    f"found duplicate key {key!r}",
                    key_node.start_mark,
                )
            mapping[key] = self.construct_object(value_node, deep=deep)
        return mapping


_StrictSafeLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
    _StrictSafeLoader.construct_mapping,
)


def normalize_page_text(text: str) -> str:
    """Normalize Unicode, line endings, and terminal newlines for revisions."""

    normalized = unicodedata.normalize("NFC", text.removeprefix("\ufeff"))
    normalized = normalized.replace("\r\n", "\n").replace("\r", "\n")
    return normalized.rstrip("\n") + "\n"


def canonical_page_revision(content: str | bytes) -> str:
    """Return a stable ``sha256:`` revision over normalized UTF-8 bytes."""

    if isinstance(content, bytes):
        try:
            text = content.decode("utf-8-sig")
        except UnicodeDecodeError as exc:
            raise VaultParseError("page is not valid UTF-8") from exc
    elif isinstance(content, str):
        text = content
    else:
        raise TypeError("content must be str or bytes")
    digest = hashlib.sha256(normalize_page_text(text).encode("utf-8")).hexdigest()
    return f"sha256:{digest}"


def _decode(raw: bytes, *, path: Path | None) -> str:
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise VaultParseError("file is not valid UTF-8", path=path) from exc
    if "\x00" in text:
        raise VaultParseError("NUL bytes are not allowed", path=path)
    return text


def _read_file(path: Path, *, limits: ValidationLimits) -> bytes:
    try:
        size = path.stat().st_size
    except OSError as exc:
        raise VaultParseError("cannot inspect file", path=path) from exc
    if size > limits.max_file_bytes:
        raise VaultParseError(
            f"file exceeds {limits.max_file_bytes} bytes", path=path
        )
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise VaultParseError("cannot read file", path=path) from exc
    if len(raw) > limits.max_file_bytes:
        # Covers a file that grew between stat and read.
        raise VaultParseError(
            f"file exceeds {limits.max_file_bytes} bytes", path=path
        )
    return raw


def _split_front_matter(
    text: str, *, path: Path | None, limits: ValidationLimits
) -> tuple[str, str]:
    text = text.removeprefix("\ufeff")
    lines = text.splitlines(keepends=True)
    if not lines or lines[0].rstrip("\r\n") != "---":
        raise VaultParseError(
            "Markdown page must begin with a '---' front-matter delimiter", path=path
        )
    offset = len(lines[0])
    closing_offset: int | None = None
    closing_length = 0
    for line in lines[1:]:
        if line.rstrip("\r\n") == "---":
            closing_offset = offset
            closing_length = len(line)
            break
        offset += len(line)
    if closing_offset is None:
        raise VaultParseError("front matter has no closing '---' delimiter", path=path)
    yaml_text = text[len(lines[0]) : closing_offset]
    if len(yaml_text.encode("utf-8")) > limits.max_front_matter_bytes:
        raise VaultParseError(
            f"front matter exceeds {limits.max_front_matter_bytes} bytes", path=path
        )
    body = text[closing_offset + closing_length :]
    return yaml_text, body


def _safe_yaml_load(text: str, *, path: Path | None, context: str) -> object:
    try:
        # _StrictSafeLoader subclasses SafeLoader, so arbitrary Python object
        # construction remains disabled while duplicate keys also fail closed.
        return yaml.load(text, Loader=_StrictSafeLoader)
    except (yaml.YAMLError, RecursionError, ValueError, OverflowError) as exc:
        raise VaultParseError(f"invalid or unsafe YAML {context}", path=path) from exc


def parse_page_text(
    text: str,
    *,
    path: Path | None = None,
    limits: ValidationLimits = DEFAULT_LIMITS,
) -> VaultPage:
    """Parse and validate one canonical Markdown page from text."""

    if not isinstance(text, str):
        raise TypeError("text must be str")
    path = Path(path) if path is not None else None
    raw_size = len(text.encode("utf-8"))
    if raw_size > limits.max_file_bytes:
        raise VaultParseError(
            f"file exceeds {limits.max_file_bytes} bytes", path=path
        )
    if "\x00" in text:
        raise VaultParseError("NUL bytes are not allowed", path=path)
    text = text.removeprefix("\ufeff").replace("\r\n", "\n").replace("\r", "\n")
    yaml_text, body = _split_front_matter(text, path=path, limits=limits)
    metadata = _safe_yaml_load(yaml_text, path=path, context="front matter")
    enforce_metadata_limits(metadata, limits=limits, path=path)
    return page_from_mapping(
        metadata,
        body=body,
        path=path,
        revision=canonical_page_revision(text),
        limits=limits,
    )


def parse_page(
    path: str | os.PathLike[str],
    *,
    vault_root: str | os.PathLike[str] | None = None,
    limits: ValidationLimits = DEFAULT_LIMITS,
) -> VaultPage:
    """Read, safely parse, and validate a canonical Markdown page."""

    requested = Path(path)
    if vault_root is None:
        try:
            resolved = requested.expanduser().resolve(strict=True)
        except (OSError, RuntimeError) as exc:
            raise VaultParseError("page cannot be resolved", path=requested) from exc
    else:
        resolved = resolve_vault_path(vault_root, requested)
    if not resolved.is_file():
        raise VaultParseError("page is not a regular file", path=resolved)
    if resolved.suffix.casefold() != ".md":
        raise VaultParseError("canonical page must have a .md extension", path=resolved)
    raw = _read_file(resolved, limits=limits)
    text = _decode(raw, path=resolved)
    return parse_page_text(text, path=resolved, limits=limits)


def parse_source_text(
    text: str,
    *,
    path: Path | None = None,
    limits: ValidationLimits = DEFAULT_LIMITS,
) -> tuple[SourceRecord, ...]:
    """Parse and validate a YAML source catalog from text."""

    if not isinstance(text, str):
        raise TypeError("text must be str")
    path = Path(path) if path is not None else None
    if len(text.encode("utf-8")) > limits.max_file_bytes:
        raise VaultParseError(
            f"file exceeds {limits.max_file_bytes} bytes", path=path
        )
    if "\x00" in text:
        raise VaultParseError("NUL bytes are not allowed", path=path)
    metadata = _safe_yaml_load(text, path=path, context="source catalog")
    enforce_metadata_limits(metadata, limits=limits, path=path)
    return source_catalog_from_mapping(metadata, path=path, limits=limits)


def parse_source_file(
    path: str | os.PathLike[str],
    *,
    vault_root: str | os.PathLike[str] | None = None,
    limits: ValidationLimits = DEFAULT_LIMITS,
) -> tuple[SourceRecord, ...]:
    """Read, safely parse, and validate a source catalog."""

    requested = Path(path)
    if vault_root is None:
        try:
            resolved = requested.expanduser().resolve(strict=True)
        except (OSError, RuntimeError) as exc:
            raise VaultParseError("source catalog cannot be resolved", path=requested) from exc
    else:
        resolved = resolve_vault_path(vault_root, requested)
    if not resolved.is_file():
        raise VaultParseError("source catalog is not a regular file", path=resolved)
    raw = _read_file(resolved, limits=limits)
    text = _decode(raw, path=resolved)
    return parse_source_text(text, path=resolved, limits=limits)


# Concise aliases used by callers that already know the file type.
page_revision = canonical_page_revision
parse_sources = parse_source_file


def load_vault(
    root: str | os.PathLike[str],
    *,
    limits: ValidationLimits = DEFAULT_LIMITS,
) -> VaultSnapshot:
    """Load a complete vault with cross-file duplicate/reference validation."""

    from personal_canon.vault.validator import validate_vault

    return validate_vault(Path(root), limits=limits)


__all__ = [
    "canonical_page_revision",
    "load_vault",
    "normalize_page_text",
    "page_revision",
    "parse_page",
    "parse_page_text",
    "parse_source_file",
    "parse_source_text",
    "parse_sources",
]
