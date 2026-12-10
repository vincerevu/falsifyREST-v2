"""Optional cached LLM proposer restricted to closed-schema experiment proposals.

FIREWALL RULE:
- Only reads OpenAPI operation names/summaries (never live observations or verdicts).
- Every proposal is validated against the parsed OpenAPISpec before returning.
- Responses are cached on disk by content digest for reproducible reruns.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import httpx

from falsifyrest.config import LLMConfig
from falsifyrest.grid.axes import DECLARED_CHANNEL_PREFIX, DeclaredChannel, LifecycleGrantPair
from falsifyrest.priors.naming import NamePriors
from falsifyrest.substrate.openapi import OpenAPISpec


def discover_lifecycle_pairs_from_spec(
    openapi: OpenAPISpec,
    priors: NamePriors | None = None,
) -> dict[str, LifecycleGrantPair]:
    """Deterministically pair POST/DELETE membership routes under an item template (no LLM required).

    Returns a mapping ``{item_operation_path: LifecycleGrantPair}``.
    """
    name_priors = priors or NamePriors(enabled=True)
    pairs: dict[str, LifecycleGrantPair] = {}
    if not name_priors.enabled:
        return pairs

    post_ops = openapi.operations_by_method("POST")
    del_ops = openapi.operations_by_method("DELETE")

    for post_op in post_ops:
        if not name_priors.is_membership_path(post_op.path):
            continue
        # Expect pattern like /api/docs/{id}/members
        parts = [p for p in post_op.path.strip("/").split("/") if p]
        if len(parts) < 3 or not parts[-2].startswith("{"):
            continue
        item_op_path = "/" + "/".join(parts[:-1])
        if openapi.get("GET", item_op_path) is None:
            continue

        # Find matching DELETE /api/docs/{id}/members/{userId}
        prefix = post_op.path.rstrip("/") + "/"
        matching_del = [
            d for d in del_ops if d.path.startswith(prefix) and "/" not in d.path[len(prefix) :].strip("/")
        ]
        if len(matching_del) != 1:
            continue

        member_field = "userId"
        if isinstance(post_op.request_schema, dict):
            props = post_op.request_schema.get("properties")
            if isinstance(props, dict):
                for fname in props:
                    if any(k in fname.lower() for k in ("user", "member", "principal", "email", "account")):
                        member_field = fname
                        break

        pairs[item_op_path] = LifecycleGrantPair(
            grant_method="POST",
            grant_path=post_op.path,
            revoke_method="DELETE",
            revoke_path=matching_del[0].path,
            member_field=member_field,
        )
    return pairs


class LLMProposer:
    """Closed-schema OpenAI-compatible proposer with deterministic disk caching."""

    def __init__(
        self,
        config: LLMConfig,
        *,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.config = config
        self._transport = transport
        self.calls_made = 0
        self.cache_hits = 0

    def _cache_path(self, prompt_key: str) -> Path | None:
        if self.config.cache_dir is None:
            return None
        digest = hashlib.sha256(
            f"{self.config.provider}:{self.config.model}:{prompt_key}".encode("utf-8")
        ).hexdigest()[:24]
        return self.config.cache_dir / f"{digest}.json"

    def _invoke_json(self, system_prompt: str, user_prompt: str) -> dict[str, Any] | None:
        if not self.config.enabled or not self.config.base_url or not self.config.model:
            return None

        cache_file = self._cache_path(f"{system_prompt}\n---\n{user_prompt}")
        if cache_file is not None and cache_file.is_file():
            self.cache_hits += 1
            try:
                return json.loads(cache_file.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                pass

        if self.calls_made >= self.config.max_calls:
            return None
        self.calls_made += 1

        headers = {"Content-Type": "application/json"}
        api_key = self.config.resolve_api_key()
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"

        payload = {
            "model": self.config.model,
            "temperature": 0,
            "response_format": {"type": "json_object"},
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
        url = f"{self.config.base_url.rstrip('/')}/chat/completions"
        try:
            with httpx.Client(transport=self._transport, timeout=20.0) as client:
                resp = client.post(url, headers=headers, json=payload)
            if resp.status_code != 200:
                return None
            content = resp.json()["choices"][0]["message"]["content"]
            parsed = json.loads(content)
            if not isinstance(parsed, dict):
                return None
            if cache_file is not None:
                cache_file.parent.mkdir(parents=True, exist_ok=True)
                cache_file.write_text(json.dumps(parsed, indent=2), encoding="utf-8")
            return parsed
        except Exception:
            return None

    def propose_declared_channels(self, openapi: OpenAPISpec) -> list[DeclaredChannel]:
        """Ask the LLM to propose alternate GET channels that exist verbatim in ``openapi``."""
        if not self.config.enabled:
            return []
        get_ops = [{"path": op.path, "summary": op.summary[:120]} for op in openapi.operations_by_method("GET")]
        if not get_ops:
            return []

        system_prompt = (
            "You suggest alternate read channels from an OpenAPI GET list. "
            "Return JSON: {\"channels\": [{\"name\": \"DECL_...\", \"path_template\": \"...\", \"query\": {}}]}. "
            "Only cite paths present verbatim in the input list."
        )
        raw = self._invoke_json(system_prompt, json.dumps({"get_operations": get_ops}))
        if not raw or not isinstance(raw.get("channels"), list):
            return []

        valid_paths = {op.path for op in openapi.operations_by_method("GET")}
        validated: list[DeclaredChannel] = []
        for idx, item in enumerate(raw["channels"]):
            if not isinstance(item, dict):
                continue
            path_tpl = str(item.get("path_template", "")).strip()
            if path_tpl not in valid_paths:
                continue
            raw_name = str(item.get("name", f"DECL_LLM_{idx}")).strip()
            name = raw_name if raw_name.startswith(DECLARED_CHANNEL_PREFIX) else f"{DECLARED_CHANNEL_PREFIX}{raw_name}"
            query = item.get("query") if isinstance(item.get("query"), dict) else {}
            validated.append(DeclaredChannel(name=name, path_template=path_tpl, query=query))
        return validated
