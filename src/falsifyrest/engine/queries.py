"""Single QueryCarrier for propagating valid operation query parameters."""
from __future__ import annotations

from typing import Any


class QueryCarrier:
    """Remembers accepted query parameter dictionaries by (operation, actor)."""

    def __init__(self) -> None:
        self._by_op_actor: dict[tuple[str, str], dict[str, Any]] = {}
        self._by_op: dict[str, dict[str, Any]] = {}
        self._by_path_actor: dict[tuple[str, str], dict[str, Any]] = {}
        self._by_path: dict[str, dict[str, Any]] = {}

    def record(self, operation_key: str, actor: str, query: dict[str, Any] | None) -> None:
        if not query:
            return
        clean = {str(k): v for k, v in query.items() if v is not None}
        if not clean:
            return
        self._by_op_actor[(operation_key, actor)] = dict(clean)
        self._by_op.setdefault(operation_key, dict(clean))
        path = operation_key.split(" ", 1)[1] if " " in operation_key else operation_key
        self._by_path_actor[(path, actor)] = dict(clean)
        self._by_path.setdefault(path, dict(clean))

    def queries_for(self, operation_key: str, actor: str) -> dict[str, Any]:
        """Look up valid query parameters in descending specificity order."""
        if (operation_key, actor) in self._by_op_actor:
            return dict(self._by_op_actor[(operation_key, actor)])
        if operation_key in self._by_op:
            return dict(self._by_op[operation_key])
        path = operation_key.split(" ", 1)[1] if " " in operation_key else operation_key
        if (path, actor) in self._by_path_actor:
            return dict(self._by_path_actor[(path, actor)])
        if path in self._by_path:
            return dict(self._by_path[path])
        return {}
