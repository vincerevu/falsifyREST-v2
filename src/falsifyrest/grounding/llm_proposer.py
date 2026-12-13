"""Optional cached LLM proposer restricted to closed-schema experiment proposals.

FIREWALL RULE:
- Only reads OpenAPI operation names/summaries (never live observations or verdicts).
- Every proposal is validated against the parsed OpenAPISpec before returning.
- Responses are cached on disk by content digest for reproducible reruns.
"""
from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx

from falsifyrest.config import LLMConfig
from falsifyrest.grid.axes import DECLARED_CHANNEL_PREFIX, DeclaredChannel, LifecycleGrantPair
from falsifyrest.grounding.seed_pool import normalize_stem
from falsifyrest.priors.naming import NamePriors
from falsifyrest.substrate.openapi import OpenAPISpec

_NON_CHANNEL_PATH_RE = re.compile(r"(?i)/(health|healthz|ping|status|version|me|self|whoami|login|logout|auth|org)(/|$)")
MAX_DECLARED_CHANNELS = 5


@dataclass(frozen=True)
class ParamProducer:
    """Validated dependency edge linking a producer GET collection to a consumer query/body parameter."""

    consumer_op: str
    param_name: str
    param_in: str  # "query" | "body"
    producer_path: str


@dataclass(frozen=True)
class SpecProposals:
    """Closed-schema structural proposals returned by a single cached LLM graph call."""

    declared_channels: list[DeclaredChannel] = field(default_factory=list)
    param_producers: list[ParamProducer] = field(default_factory=list)
    sample_payloads: dict[str, dict[str, Any]] = field(default_factory=dict)
    value_dictionary: dict[str, Any] = field(default_factory=dict)


def _strip_json_fences(raw_text: str) -> str:
    text = raw_text.strip()
    if text.startswith("```"):
        lines = text.splitlines()
        if len(lines) >= 2 and lines[-1].strip().startswith("```"):
            return "\n".join(lines[1:-1]).strip()
    return text


def _extract_responses_text(data: dict[str, Any]) -> str | None:
    direct = data.get("output_text")
    if isinstance(direct, str) and direct.strip():
        return direct
    output = data.get("output")
    if isinstance(output, list):
        parts: list[str] = []
        for item in output:
            if not isinstance(item, dict):
                continue
            content = item.get("content")
            if isinstance(content, list):
                for block in content:
                    if isinstance(block, dict) and isinstance(block.get("text"), str):
                        parts.append(block["text"])
        if parts:
            return "\n".join(parts)
    return None


def build_structural_graph(
    openapi: OpenAPISpec,
    *,
    seeded_collections: Iterable[str] = (),
    empty_collections: Iterable[str] = (),
    existing_edges: Iterable[dict[str, str]] = (),
) -> dict[str, Any]:
    """Build a compact, zero-live-data structural graph from OpenAPI metadata only."""
    seeded_set = {p.rstrip("/") or "/" for p in seeded_collections}
    empty_set = {p.rstrip("/") or "/" for p in empty_collections}

    get_ops = openapi.operations_by_method("GET")
    get_paths = {op.path.rstrip("/") for op in get_ops}

    collections: list[dict[str, Any]] = []
    read_ops: list[dict[str, Any]] = []
    for op in get_ops:
        norm = op.path.rstrip("/") or "/"
        has_item = (
            not op.path_params
            and any(
                p.startswith(norm + "/") and "{" in p[len(norm) + 1 :] and "/" not in p[len(norm) + 1 :]
                for p in get_paths
            )
        )
        # Keep read_ops compact: include alternate/sub-resource GETs (exclude /health|/me and basic 0-param roots)
        if (
            len(read_ops) < 35
            and not _NON_CHANNEL_PATH_RE.search(op.path)
            and (op.path_params or not has_item)
        ):
            read_ops.append({"path": op.path, "summary": op.summary[:60]})
        if op.path_params:
            continue
        if len(collections) < 40:
            collections.append(
                {
                    "path": op.path,
                    "stem": normalize_stem(op.path),
                    "has_item_route": has_item,
                    "query_params": [str(qp.get("name", "")) for qp in op.query_params if qp.get("name")][:8],
                    "seeded": norm in seeded_set,
                }
            )

    write_ops: list[dict[str, Any]] = []
    for op in openapi.operations_by_method("POST"):
        if not isinstance(op.request_schema, dict):
            continue
        props = op.request_schema.get("properties")
        if not isinstance(props, dict) or not props:
            continue
        required = list(op.request_schema.get("required") or [])
        # Prioritize required fields + FK-like fields so the structural graph stays compact on large specs
        prioritized = [
            (fname, fschema)
            for fname, fschema in props.items()
            if isinstance(fschema, dict)
            and not fschema.get("readOnly")
            and (fname in required or fname.lower().endswith(("_id", "id", "_type", "_date")) or len(props) <= 8)
        ]
        if not prioritized:
            prioritized = [
                (fname, fschema)
                for fname, fschema in list(props.items())[:8]
                if isinstance(fschema, dict) and not fschema.get("readOnly")
            ]
        fields_summary = [
            {"name": fname, "type": str(fschema.get("type", "any"))}
            for fname, fschema in prioritized[:10]
        ]
        if len(write_ops) < 25:
            write_ops.append(
                {
                    "op": op.key,
                    "required": required[:10],
                    "fields": fields_summary,
                }
            )

    seeded_verbatim = [c["path"] for c in collections if c["seeded"]]
    empty_verbatim = [c["path"] for c in collections if (c["path"].rstrip("/") or "/") in empty_set]
    return {
        "collections": collections,
        "write_ops": write_ops,
        "read_ops": read_ops,
        "seeded_collections": seeded_verbatim,
        "empty_collections": empty_verbatim,
        "existing_edges": list(existing_edges)[:20],
    }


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
        self.repair_calls_made = 0
        self.cache_hits = 0
        self.last_error: str | None = None
        self._repair_cache: dict[str, dict[str, Any] | None] = {}

    def _cache_path(self, prompt_key: str) -> Path | None:
        if self.config.cache_dir is None:
            return None
        digest = hashlib.sha256(
            f"{self.config.provider}:{self.config.model}:{prompt_key}".encode()
        ).hexdigest()[:24]
        return self.config.cache_dir / f"{digest}.json"

    def _invoke_json(
        self,
        system_prompt: str,
        user_prompt: str,
        *,
        is_repair: bool = False,
        max_repair_calls: int = 6,
    ) -> dict[str, Any] | None:
        if not self.config.enabled or not self.config.base_url or not self.config.model:
            return None

        cache_file = self._cache_path(f"{system_prompt}\n---\n{user_prompt}")
        if cache_file is not None and cache_file.is_file():
            self.cache_hits += 1
            try:
                return json.loads(cache_file.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                pass

        if is_repair:
            if self.repair_calls_made >= max_repair_calls:
                return None
            self.repair_calls_made += 1
        else:
            if self.calls_made >= self.config.max_calls:
                return None
            self.calls_made += 1

        headers = {"Content-Type": "application/json"}
        api_key = self.config.resolve_api_key()
        if api_key:
            if ".azure.com" in self.config.base_url.lower():
                headers["api-key"] = api_key
            else:
                headers["Authorization"] = f"Bearer {api_key}"

        base = self.config.base_url.rstrip("/")
        use_responses = base.endswith("/responses") or self.config.provider == "openai_responses"
        if use_responses:
            url = base if base.endswith("/responses") else f"{base}/responses"
            # OpenAI /responses with text.format=json_object requires the word 'json' in input.
            user_input = user_prompt if "json" in user_prompt.lower() else f"Respond with valid JSON.\n{user_prompt}"
            payload: dict[str, Any] = {
                "model": self.config.model,
                "instructions": system_prompt,
                "input": user_input,
                "text": {"format": {"type": "json_object"}},
            }
        else:
            url = base if base.endswith("/chat/completions") else f"{base}/chat/completions"
            payload = {
                "model": self.config.model,
                "temperature": 0,
                "response_format": {"type": "json_object"},
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
            }
        try:
            with httpx.Client(transport=self._transport, timeout=120.0) as client:
                resp = client.post(url, headers=headers, json=payload)
            if resp.status_code != 200:
                self.last_error = f"HTTP_{resp.status_code}"
                return None
            resp_json = resp.json()
            if use_responses:
                content = _extract_responses_text(resp_json)
            else:
                content = resp_json["choices"][0]["message"]["content"]
            if not isinstance(content, str) or not content.strip():
                self.last_error = "EMPTY_CONTENT"
                return None
            parsed = json.loads(_strip_json_fences(content))
            if not isinstance(parsed, dict):
                self.last_error = "NON_OBJECT_JSON"
                return None
            self.last_error = None
            if cache_file is not None:
                cache_file.parent.mkdir(parents=True, exist_ok=True)
                cache_file.write_text(json.dumps(parsed, indent=2), encoding="utf-8")
            return parsed
        except Exception as exc:
            self.last_error = f"{type(exc).__name__}:{str(exc)[:120]}"
            return None

    def propose_from_structural_graph(
        self,
        openapi: OpenAPISpec,
        *,
        seeded_collections: Iterable[str] = (),
        empty_collections: Iterable[str] = (),
        existing_edges: Iterable[dict[str, str]] = (),
    ) -> SpecProposals:
        """Issue at most one cached call over the OpenAPI structural graph and validate every item strictly."""
        if not self.config.enabled:
            return SpecProposals()

        graph = build_structural_graph(
            openapi,
            seeded_collections=seeded_collections,
            empty_collections=empty_collections,
            existing_edges=existing_edges,
        )
        if not graph["read_ops"] and not graph["write_ops"]:
            return SpecProposals()

        system_prompt = (
            "You analyze a compact OpenAPI structural graph (zero live user data) to propose test inputs. "
            "Return concise strict JSON with keys: "
            "\"channels\": up to 5 alternate/export/secondary GET read channels [{\"name\": \"DECL_...\", \"path_template\": \"...\", \"query\": {}}], "
            "\"param_producers\": [{\"consumer_op\": \"METHOD /path\", \"param_name\": \"...\", \"param_in\": \"query\"|\"body\", \"producer_path\": \"/path\"}], "
            "\"sample_payloads\": {\"POST /path\": {\"field\": \"value\"}} (valid minimal JSON for POST/PUT ops with required/untyped fields), "
            "\"value_dictionary\": {\"field_name\": \"realistic_value\"} (valid domain values for string/untyped schema fields such as role, visibility, entryType, timezone, color, url, date). "
            "Only cite operations, paths, query parameter names, and body field names present verbatim in the input graph."
        )
        raw = self._invoke_json(system_prompt, json.dumps(graph, ensure_ascii=False))
        if not raw:
            return SpecProposals()

        valid_get_paths = {op.path for op in openapi.operations_by_method("GET")}
        valid_zero_get_by_norm = {
            (op.path.rstrip("/") or "/"): op.path
            for op in openapi.operations_by_method("GET")
            if not op.path_params
        }
        collection_roots_with_item = {
            p
            for p in valid_zero_get_by_norm
            if any(
                gp.rstrip("/").startswith(p + "/")
                and "{" in gp.rstrip("/")[len(p) + 1 :]
                and "/" not in gp.rstrip("/")[len(p) + 1 :]
                for gp in valid_get_paths
            )
        }

        # 1. Validate declared alternate read channels (capped, excluding /health|/me and redundant collection roots)
        channels: list[DeclaredChannel] = []
        if isinstance(raw.get("channels"), list):
            seen_ch: set[str] = set()
            for idx, item in enumerate(raw["channels"]):
                if len(channels) >= MAX_DECLARED_CHANNELS:
                    break
                if not isinstance(item, dict):
                    continue
                path_tpl = str(item.get("path_template", "")).strip()
                if path_tpl not in valid_get_paths or path_tpl in seen_ch:
                    continue
                if _NON_CHANNEL_PATH_RE.search(path_tpl):
                    continue
                norm_tpl = path_tpl.rstrip("/") or "/"
                raw_query = item.get("query")
                query: dict[str, Any] = dict(raw_query) if isinstance(raw_query, dict) else {}
                # Skip plain collection roots with no extra query (already covered by Channel.LISTING)
                if norm_tpl in collection_roots_with_item and not query:
                    continue
                seen_ch.add(path_tpl)
                raw_name = str(item.get("name", f"DECL_LLM_{idx}")).strip()
                name = raw_name if raw_name.startswith(DECLARED_CHANNEL_PREFIX) else f"{DECLARED_CHANNEL_PREFIX}{raw_name}"
                channels.append(DeclaredChannel(name=name, path_template=path_tpl, query=query))

        # 2. Validate parameter producer edges
        producers: list[ParamProducer] = []
        if isinstance(raw.get("param_producers"), list):
            seen_edges: set[tuple[str, str, str, str]] = set()
            for item in raw["param_producers"]:
                if not isinstance(item, dict):
                    continue
                consumer_key = str(item.get("consumer_op", "")).strip()
                param_name = str(item.get("param_name", "")).strip()
                param_in = str(item.get("param_in", "query")).strip().lower()
                producer_path = str(item.get("producer_path", "")).strip()
                if not consumer_key or not param_name or param_in not in ("query", "body"):
                    continue
                producer_norm = producer_path.rstrip("/") or "/"
                if producer_norm not in valid_zero_get_by_norm:
                    continue
                canonical_producer = valid_zero_get_by_norm[producer_norm]
                parts = consumer_key.split(" ", 1)
                if len(parts) != 2:
                    continue
                op = openapi.get(parts[0], parts[1])
                if op is None:
                    continue
                if param_in == "query":
                    valid_qps = {str(qp.get("name", "")) for qp in op.query_params}
                    if param_name not in valid_qps:
                        continue
                else:
                    props = op.request_schema.get("properties") if isinstance(op.request_schema, dict) else None
                    if not isinstance(props, dict) or param_name not in props:
                        continue
                ekey = (op.key, param_name, param_in, canonical_producer)
                if ekey not in seen_edges:
                    seen_edges.add(ekey)
                    producers.append(
                        ParamProducer(
                            consumer_op=op.key,
                            param_name=param_name,
                            param_in=param_in,
                            producer_path=canonical_producer,
                        )
                    )

        # 3. Validate sample payloads against operation request_schema properties
        sample_payloads: dict[str, dict[str, Any]] = {}
        if isinstance(raw.get("sample_payloads"), dict):
            for op_key, body in raw["sample_payloads"].items():
                if not isinstance(op_key, str) or not isinstance(body, dict):
                    continue
                parts = op_key.strip().split(" ", 1)
                if len(parts) != 2 or parts[0].upper() not in ("POST", "PATCH", "PUT"):
                    continue
                op = openapi.get(parts[0], parts[1])
                if op is None or not isinstance(op.request_schema, dict):
                    continue
                props = op.request_schema.get("properties")
                if not isinstance(props, dict):
                    continue
                cleaned = {
                    k: v
                    for k, v in body.items()
                    if k in props and isinstance(v, (str, int, float, bool, list, dict))
                }
                if cleaned:
                    sample_payloads[op.key] = cleaned

        # 4. Validate one-shot LLM value dictionary (DeepREST pattern: scalar domain values only)
        value_dictionary: dict[str, Any] = {}
        if isinstance(raw.get("value_dictionary"), dict):
            for k, v in raw["value_dictionary"].items():
                if isinstance(k, str) and k.strip() and isinstance(v, (str, int, float, bool)):
                    value_dictionary[k.strip()] = v

        return SpecProposals(
            declared_channels=channels,
            param_producers=producers,
            sample_payloads=sample_payloads,
            value_dictionary=value_dictionary,
        )

    def repair_payload_from_422(
        self,
        *,
        op_key: str,
        schema: dict[str, Any] | None,
        rejected_payload: dict[str, Any],
        error_body: Any,
    ) -> dict[str, Any] | None:
        """AutoRestTest-style cached 1-retry LLM schema repair for stubborn 400/422 validation errors."""
        if not self.config.enabled:
            return None
        if op_key in self._repair_cache:
            return self._repair_cache[op_key]
        err_str = json.dumps(error_body, ensure_ascii=False)[:600] if error_body is not None else ""
        schema_props = {}
        if isinstance(schema, dict) and isinstance(schema.get("properties"), dict):
            schema_props = {
                k: {sk: sv for sk, sv in v.items() if sk in ("type", "format", "enum", "default")}
                for k, v in list(schema["properties"].items())[:20]
                if isinstance(v, dict)
            }
        system_prompt = (
            "You fix a rejected REST API JSON request payload using the server's 400/422 validation error and OpenAPI schema. "
            "Return strict JSON: {\"payload\": {<repaired JSON object>}} with valid minimal values satisfying all validation constraints."
        )
        user_prompt = json.dumps(
            {
                "operation": op_key,
                "required": list((schema or {}).get("required") or [])[:15] if isinstance(schema, dict) else [],
                "properties": schema_props,
                "rejected_payload": rejected_payload,
                "validation_error": err_str,
            },
            ensure_ascii=False,
        )
        raw = self._invoke_json(system_prompt, user_prompt, is_repair=True)
        repaired = raw.get("payload") if isinstance(raw, dict) and isinstance(raw.get("payload"), dict) else None
        self._repair_cache[op_key] = repaired
        return repaired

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
            raw_query = item.get("query")
            query: dict[str, Any] = dict(raw_query) if isinstance(raw_query, dict) else {}
            validated.append(DeclaredChannel(name=name, path_template=path_tpl, query=query))
        return validated
