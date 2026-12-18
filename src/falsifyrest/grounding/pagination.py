"""Following a listing past its first page: ``next`` links, ``Link: rel=next`` headers and declared paging parameters."""
from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from falsifyrest.grounding.routes import extract_items, extract_keyed_items, href_path
from falsifyrest.substrate.http_client import HTTPClient, ProtectedOperationError
from falsifyrest.substrate.models import Observation, Operation, Probe

# Pages read after the first one, per listing and actor.
MAX_EXTRA_PAGES = 2
_LINK_NEXT_RE = re.compile(r'<([^>]+)>\s*;[^,]*\brel="?([^",;]*)"?', re.I)
_NEXT_KEYS = ("next", "nextByOffset", "next_page", "nextPage", "next_url", "nextUrl")
_LINK_CONTAINERS = ("_links", "links", "meta", "paging", "pagination")
_CURSOR_BODY_KEYS = ("next_cursor", "nextCursor", "next_page_token", "nextPageToken", "cursor", "next_token")
_PAGE_PARAMS = ("page", "pageNumber", "page_number")
_OFFSET_PARAMS = ("offset", "skip", "start")
_CURSOR_PARAMS = ("cursor", "page_token", "pageToken", "after", "next_token", "starting_after")


def _base_prefix(client: HTTPClient) -> str:
    return urlsplit(client.base_url).path.rstrip("/")


def next_link(obs: Observation, base_prefix: str = "") -> tuple[str, dict[str, str]] | None:
    """The ``next`` page named by the response: ``(path, query)`` from the body or a ``Link`` header."""
    candidates: list[Any] = []
    body = obs.body_json
    if isinstance(body, dict):
        candidates += [body.get(k) for k in _NEXT_KEYS]
        for container in _LINK_CONTAINERS:
            sub = body.get(container)
            if isinstance(sub, dict):
                candidates += [sub.get(k) for k in _NEXT_KEYS]
    header = next((v for k, v in obs.headers.items() if k.lower() == "link"), "")
    for url, rel in _LINK_NEXT_RE.findall(header or ""):
        if rel.strip().lower() == "next":
            candidates.append(url)
    for cand in candidates:
        target = cand.get("href") if isinstance(cand, dict) else cand
        if not isinstance(target, str) or not target.strip():
            continue
        path = href_path(target, base_prefix)
        if path:
            return path, dict(parse_qsl(urlsplit(target).query, keep_blank_values=True))
    return None


def declared_next(
    op: Operation, obs: Observation, query: dict[str, Any], n_items: int
) -> dict[str, Any] | None:
    """The query for the next page when the spec declares a cursor, page or offset parameter."""
    names = {str(qp.get("name", "")) for qp in op.query_params}
    body = obs.body_json if isinstance(obs.body_json, dict) else {}
    for p in _CURSOR_PARAMS:
        if p in names:
            for key in _CURSOR_BODY_KEYS:
                val = body.get(key)
                if isinstance(val, (str, int)) and not isinstance(val, bool) and str(val).strip():
                    return {**query, p: str(val)}
    if n_items <= 0:
        return None
    for p in _OFFSET_PARAMS:
        if p in names:
            return {**query, p: int(query.get(p, 0) or 0) + n_items}
    for p in _PAGE_PARAMS:
        if p in names:
            return {**query, p: int(query.get(p, 1) or 1) + 1}
    return None


def _first_ids(items: list[dict[str, Any]]) -> str:
    return json.dumps(items[:2], sort_keys=True, default=str)


def list_all_pages(
    *,
    client: HTTPClient,
    op: Operation,
    first: Observation,
    actor: str,
    query: dict[str, Any],
    next_probe_id: Any,
    max_extra_pages: int = MAX_EXTRA_PAGES,
) -> list[dict[str, Any]]:
    """Items of ``first`` plus those of up to ``max_extra_pages`` following pages (budgeted, same route only).

    A page that repeats the previous one, is empty or is not JSON ends the walk."""
    items = extract_items(first.body_json) or extract_keyed_items(first.body_json)
    prefix = _base_prefix(client)
    obs, cur_query, seen = first, dict(query), {_first_ids(items)}
    own_path = op.path.split("?", 1)[0]
    for _ in range(max_extra_pages):
        if not items or not client.budget.can_afford(1):
            break
        link = next_link(obs, prefix)
        if link is not None:
            path, q = link
            if client.openapi is not None:
                matched = client.openapi.match_path("GET", path)
                if matched is None or matched.path != own_path:
                    break
            elif path.rstrip("/") != own_path.rstrip("/"):
                break
            req_path, req_query = path, {**cur_query, **q}
        else:
            nxt = declared_next(op, obs, cur_query, len(extract_items(obs.body_json)))
            if nxt is None:
                break
            req_path, req_query = first.probe.path.split("?", 1)[0], nxt
        try:
            obs = client.send(Probe(next_probe_id("page"), actor, "GET", req_path, query=req_query, tag="acquisition"))
        except ProtectedOperationError:
            break
        page = extract_items(obs.body_json) if obs.is_2xx and obs.is_json else []
        if not page or _first_ids(page) in seen:
            break
        seen.add(_first_ids(page))
        items += page
        cur_query = req_query
    return items
