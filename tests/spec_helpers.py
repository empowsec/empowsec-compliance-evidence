"""Read spec/empowsec-api.yaml: operations and response examples for the offline tests."""

from __future__ import annotations

import copy
import functools
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

SPEC_PATH = Path(__file__).resolve().parent.parent / "spec" / "empowsec-api.yaml"
HTTP_METHODS = ("get", "post", "put", "patch", "delete")


@dataclass(frozen=True)
class SpecOperation:
    operation_id: str
    method: str
    path: str
    raw: dict[str, Any]

    @property
    def scopes(self) -> frozenset[str]:
        return frozenset(
            scope for requirement in self.raw.get("security", []) for scopes in requirement.values() for scope in scopes
        )


@functools.lru_cache(maxsize=1)
def load_spec() -> dict[str, Any]:
    with SPEC_PATH.open(encoding="utf-8") as handle:
        spec: dict[str, Any] = yaml.safe_load(handle)
    return spec


def operations() -> dict[str, SpecOperation]:
    result: dict[str, SpecOperation] = {}
    for path, item in load_spec()["paths"].items():
        for method in HTTP_METHODS:
            if method in item:
                raw = item[method]
                result[raw["operationId"]] = SpecOperation(raw["operationId"], method.upper(), path, raw)
    return result


def resolve(node: Any) -> Any:
    while isinstance(node, dict) and "$ref" in node:
        target: Any = load_spec()
        for part in node["$ref"].lstrip("#/").split("/"):
            target = target[part]
        node = target
    return node


def example(operation_id: str, status: str | None = None) -> Any:
    """A deep copy of the first example of a response (default: the first 2xx response)."""
    responses = operations()[operation_id].raw["responses"]
    code = status or next(code for code in responses if str(code).startswith("2"))
    content = resolve(responses[code])["content"]["application/json"]
    value = next(iter(content["examples"].values()))["value"] if "examples" in content else content["example"]
    return copy.deepcopy(value)


def schema_enum(schema_name: str, field: str) -> list[str]:
    schema = load_spec()["components"]["schemas"][schema_name]
    return list(schema["properties"][field]["enum"])
