"""Safely load and apply small declarative YAML field mappings.

Mappings are data, not executable code. Only field paths, defaults, required
flags, and a small allowlist of type conversions are supported.
"""

from __future__ import annotations

import math
import re
from pathlib import Path
from typing import Any

import yaml

MAPPING_VERSION = 1
SUPPORTED_SOURCES = {"cloudtrail", "vpc_flow"}
SUPPORTED_TYPES = {"string", "integer", "number", "boolean"}
_ALLOWED_TOP_LEVEL_KEYS = {"mapping_version", "source", "fields"}
_ALLOWED_RULE_KEYS = {"path", "default", "required", "type"}
_PATH_PATTERN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*$")
_MISSING = object()


class MappingConfigurationError(ValueError):
    """Raised when a YAML mapping file is malformed or unsupported."""


class MappingExecutionError(ValueError):
    """Raised when a source record cannot be transformed by a valid mapping."""


class _UniqueKeySafeLoader(yaml.SafeLoader):
    """SafeLoader variant that rejects duplicate keys instead of hiding mistakes."""


def _construct_unique_mapping(loader: _UniqueKeySafeLoader, node: yaml.MappingNode) -> dict[Any, Any]:
    """Construct a YAML dictionary while reporting duplicate or invalid keys."""
    mapping: dict[Any, Any] = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=True)
        try:
            duplicate = key in mapping
        except TypeError as error:
            raise yaml.constructor.ConstructorError(
                "while constructing a mapping",
                node.start_mark,
                "mapping keys must be hashable",
                key_node.start_mark,
            ) from error
        if duplicate:
            raise yaml.constructor.ConstructorError(
                "while constructing a mapping",
                node.start_mark,
                f"duplicate key {key!r}",
                key_node.start_mark,
            )
        mapping[key] = loader.construct_object(value_node, deep=True)
    return mapping


_UniqueKeySafeLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
    _construct_unique_mapping,
)


def _is_json_scalar(value: Any) -> bool:
    """Return True only for values that can safely be JSON scalar defaults."""
    if value is None or isinstance(value, (str, bool, int)):
        return True
    return isinstance(value, float) and math.isfinite(value)


def validate_mapping(config: Any, expected_source: str | None = None) -> dict[str, Any]:
    """Validate the mapping document and return it as a plain dictionary."""
    if not isinstance(config, dict):
        raise MappingConfigurationError("Mapping YAML must contain a top-level object")
    if not all(isinstance(key, str) for key in config):
        raise MappingConfigurationError("Top-level mapping keys must be strings")

    unexpected = set(config) - _ALLOWED_TOP_LEVEL_KEYS
    if unexpected:
        raise MappingConfigurationError(
            f"Unsupported top-level mapping keys: {', '.join(sorted(unexpected))}"
        )

    if type(config.get("mapping_version")) is not int or config["mapping_version"] != MAPPING_VERSION:
        raise MappingConfigurationError(
            f"mapping_version must be the integer {MAPPING_VERSION}"
        )

    source = config.get("source")
    if not isinstance(source, str) or source not in SUPPORTED_SOURCES:
        raise MappingConfigurationError(
            f"source must be one of: {', '.join(sorted(SUPPORTED_SOURCES))}"
        )
    if expected_source is not None and source != expected_source:
        raise MappingConfigurationError(
            f"Mapping source '{source}' does not match input source '{expected_source}'"
        )

    fields = config.get("fields")
    if not isinstance(fields, dict) or not fields:
        raise MappingConfigurationError("fields must be a non-empty mapping")

    target_paths: list[str] = []
    for target_path, rule in fields.items():
        if not isinstance(target_path, str) or not _PATH_PATTERN.fullmatch(target_path):
            raise MappingConfigurationError(
                f"Invalid target path {target_path!r}; use dot-separated field names"
            )
        if not isinstance(rule, dict):
            raise MappingConfigurationError(f"Rule for '{target_path}' must be an object")
        if not all(isinstance(key, str) for key in rule):
            raise MappingConfigurationError(f"Rule keys for '{target_path}' must be strings")

        unknown_rule_keys = set(rule) - _ALLOWED_RULE_KEYS
        if unknown_rule_keys:
            raise MappingConfigurationError(
                f"Unsupported keys in rule '{target_path}': "
                f"{', '.join(sorted(unknown_rule_keys))}"
            )

        source_path = rule.get("path")
        if not isinstance(source_path, str) or not _PATH_PATTERN.fullmatch(source_path):
            raise MappingConfigurationError(
                f"Rule '{target_path}' needs a dot-separated source 'path'"
            )

        required = rule.get("required", False)
        if not isinstance(required, bool):
            raise MappingConfigurationError(f"Rule '{target_path}': required must be true or false")

        conversion = rule.get("type")
        if conversion is not None and (
            not isinstance(conversion, str) or conversion not in SUPPORTED_TYPES
        ):
            raise MappingConfigurationError(
                f"Rule '{target_path}': type must be one of "
                f"{', '.join(sorted(SUPPORTED_TYPES))}"
            )

        if "default" in rule and not _is_json_scalar(rule["default"]):
            raise MappingConfigurationError(
                f"Rule '{target_path}': default must be a JSON-compatible scalar"
            )
        target_paths.append(target_path)

    for first in target_paths:
        for second in target_paths:
            if first != second and second.startswith(first + "."):
                raise MappingConfigurationError(
                    f"Target path conflict: '{first}' cannot be both a value and a parent"
                )

    return config


def load_mapping(path: Path, expected_source: str | None = None) -> dict[str, Any]:
    """Safely load a YAML mapping and validate its supported structure."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as error:
        raise MappingConfigurationError(f"Cannot read mapping file '{path}': {error}") from error

    try:
        config = yaml.load(text, Loader=_UniqueKeySafeLoader)
    except yaml.YAMLError as error:
        raise MappingConfigurationError(f"Invalid or unsafe YAML in '{path}': {error}") from error

    return validate_mapping(config, expected_source=expected_source)


def _extract_path(record: dict[str, Any], path: str) -> Any:
    """Return a nested dictionary value, or the private missing sentinel."""
    current: Any = record
    for key in path.split("."):
        if not isinstance(current, dict) or key not in current:
            return _MISSING
        current = current[key]
    return current


def _convert(value: Any, conversion: str | None, target_path: str) -> Any:
    """Apply one allowlisted conversion; never evaluate YAML as code."""
    if conversion is None or value is None:
        return value

    try:
        if conversion == "string":
            if isinstance(value, (dict, list)):
                raise ValueError("objects and arrays cannot be converted to strings")
            return str(value)

        if conversion == "integer":
            if isinstance(value, bool):
                raise ValueError("booleans are not integers for this mapping")
            if isinstance(value, int):
                return value
            if isinstance(value, str):
                return int(value.strip(), 10)
            raise ValueError("expected an integer or integer-formatted string")

        if conversion == "number":
            if isinstance(value, bool) or not isinstance(value, (int, float, str)):
                raise ValueError("expected a number or numeric string")
            number = value if isinstance(value, (int, float)) else float(value.strip())
            if not math.isfinite(number):
                raise ValueError("number must be finite")
            return number

        if conversion == "boolean":
            if isinstance(value, bool):
                return value
            if isinstance(value, str) and value.strip().lower() in {"true", "false"}:
                return value.strip().lower() == "true"
            raise ValueError("expected a boolean or the string 'true'/'false'")
    except (TypeError, ValueError, OverflowError) as error:
        raise MappingExecutionError(
            f"Cannot convert target '{target_path}' to {conversion}: {error}"
        ) from error

    raise MappingExecutionError(f"Unsupported conversion '{conversion}'")


def _set_nested(target: dict[str, Any], path: str, value: Any) -> None:
    """Set a dot-separated target path, creating nested dictionaries safely."""
    keys = path.split(".")
    current = target
    for key in keys[:-1]:
        existing = current.get(key)
        if existing is None:
            current[key] = {}
        elif not isinstance(existing, dict):
            raise MappingExecutionError(f"Target path collision at '{key}'")
        current = current[key]
    current[keys[-1]] = value


def apply_mapping(record: dict[str, Any], config: dict[str, Any]) -> dict[str, Any]:
    """Apply validated field rules to one source record."""
    validate_mapping(config)
    if not isinstance(record, dict):
        raise MappingExecutionError("Each input record must be an object")

    output: dict[str, Any] = {}
    for target_path, rule in config["fields"].items():
        value = _extract_path(record, rule["path"])
        if value is _MISSING:
            if "default" in rule:
                value = rule["default"]
            elif rule.get("required", False):
                raise MappingExecutionError(
                    f"Required source path '{rule['path']}' is missing for '{target_path}'"
                )
            else:
                continue

        if value is None and rule.get("required", False):
            raise MappingExecutionError(
                f"Required source path '{rule['path']}' is null for '{target_path}'"
            )

        converted = _convert(value, rule.get("type"), target_path)
        _set_nested(output, target_path, converted)

    return output
