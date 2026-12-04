"""Review static gateway declarations against explicit service ownership in a workspace."""

from __future__ import annotations

import hashlib
import json
import re
from collections import defaultdict
from collections.abc import Collection, Iterator
from fnmatch import fnmatch
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlsplit

import yaml

from aegify.gateway_coordinates import MAX_PATHS, MAX_TOTAL_PATH_BYTES, retained_host, retained_path
from aegify.models import (
    EndpointInfo,
    GatewayConfigReview,
    GatewayHandler,
    GatewayInventory,
    GatewayOwnership,
    GatewayRouteCoordinates,
)
from aegify.scanner.spring_properties import property_entries
from aegify.source_files import read_regular_source

MAX_FILES = 128
MAX_FILE_BYTES = 512 * 1024
MAX_TOTAL_BYTES = 8 * 1024 * 1024
MAX_ROUTES = 4096
SPRING_SCHEMAS = (
    "spring.cloud.gateway.routes",
    "spring.cloud.gateway.mvc.routes",
    "spring.cloud.gateway.server.webflux.routes",
    "spring.cloud.gateway.server.webmvc.routes",
)
_CONFIG = re.compile(
    r"(?:(?:application|bootstrap)(?:-[\w.-]+)?\.(?:ya?ml|properties)|kong\.(?:ya?ml|json))", re.I
)
_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", re.ASCII)
_ROUTE_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}", re.ASCII)


def conventional_config(path: Path) -> bool:
    return _CONFIG.fullmatch(path.name) is not None


def canonical_host(value: object) -> str | None:
    if not isinstance(value, str) or not value.isascii():
        return None
    host = value.lower().removesuffix(".")
    if 0 < len(host) <= 253 and all(_LABEL.fullmatch(label) for label in host.split(".")):
        return host
    return None


class _Loader(yaml.BaseLoader):
    """Bound parsing work before building a tree. Never construct application objects."""

    def __init__(self, stream: bytes) -> None:
        super().__init__(stream)
        self.nodes = 0
        self.depth = 0

    def compose_node(self, parent: Any, index: Any) -> yaml.Node | None:
        self.nodes += 1
        if self.check_event(yaml.AliasEvent) or self.nodes > 20_000 or self.depth >= 40:
            raise ValueError("unsupported_yaml_structure")
        self.depth += 1
        try:
            return super().compose_node(parent, index)
        finally:
            self.depth -= 1


class _Mapping(dict[str, Any]):
    def __init__(self, line: int) -> None:
        super().__init__()
        self.line = line


def _unpack(node: yaml.Node) -> Any:
    if not node.tag.startswith("tag:yaml.org,2002:"):
        raise ValueError("unsupported_tag")
    if isinstance(node, yaml.MappingNode):
        mapping = _Mapping(node.start_mark.line + 1)
        for key, child in node.value:
            if not isinstance(key, yaml.ScalarNode) or key.value in mapping or key.value == "<<":
                raise ValueError("invalid_mapping")
            mapping[key.value] = _unpack(child)
        return mapping
    if isinstance(node, yaml.SequenceNode):
        return [_unpack(item) for item in node.value]
    if isinstance(node, yaml.ScalarNode):
        return node.value
    raise ValueError("invalid_node")


def config_documents(raw: bytes) -> Iterator[Any]:
    for node in yaml.compose_all(raw, Loader=_Loader):
        yield _unpack(node)


def _sections(mapping: _Mapping, dotted: str) -> Iterator[Any]:
    # Spring Boot accepts nested keys, dot-separated keys and mixed forms.
    for key, value in mapping.items():
        if key == dotted:
            yield value
        elif isinstance(value, _Mapping) and dotted.startswith(key + "."):
            yield from _sections(value, dotted[len(key) + 1 :])


def _entities(mapping: _Mapping, key: str) -> list[_Mapping]:
    values = mapping.get(key, [])
    if not isinstance(values, list) or not all(isinstance(value, _Mapping) for value in values):
        raise ValueError("invalid_entity_list")
    return values


def _uri_host(value: object, schemes: set[str]) -> str | None:
    if not isinstance(value, str) or any(c.isspace() or ord(c) < 32 for c in value):
        return None
    try:
        uri = urlsplit(value)
        if uri.scheme not in schemes or not uri.netloc or "\\" in uri.netloc:
            return None
        _ = uri.port  # Reject invalid port syntax before attributing the route.
        return canonical_host(uri.hostname)
    except ValueError:
        return None


def _spring_patterns(value: Any) -> Iterator[object]:
    # Strings in a predicate can contain headers, cookies or arbitrary SpEL. Read Path only.
    if not isinstance(value, list):
        yield None
        return
    for predicate in value:
        if isinstance(predicate, str):
            name, _, args = predicate.partition("=")
            if name.strip() == "Path":
                yield from _path_arguments(args)
            elif not _ROUTE_NAME.fullmatch(name.strip()):
                yield None
        elif isinstance(predicate, dict):
            if predicate.get("name") != "Path":
                if not isinstance(predicate.get("name"), str):
                    yield None
                continue
            mapping_args = predicate.get("args")
            if not isinstance(mapping_args, dict):
                yield None
                continue
            for key, item in mapping_args.items():
                if key == "matchTrailingSlash":
                    continue
                if re.fullmatch(r"(?:patterns(?:\[\d+\])?|_genkey_\d+)", key):
                    if isinstance(item, list):
                        yield from item
                    elif isinstance(item, str):
                        yield from _path_arguments(item)
                    else:
                        yield None
                else:
                    yield None
        else:
            yield None


def _path_arguments(value: str) -> Iterator[object]:
    # Commas inside regexes, expressions, fragments or queries are not path separators.
    if any(marker in value for marker in ("${", "#{", ":", "?", "#", "\\", "%", "@", "=")):
        yield None
        return
    parts = value.split(",")
    if len(parts) > 1 and parts[-1].strip().lower() in {"true", "false"}:
        parts.pop()
    yield from (item.strip() for item in parts)


def _record_property_predicate(route: _Mapping, field: str, value: str) -> None:
    match = re.fullmatch(
        r"predicates\[(\d{1,9})\](?:\.(name|args(?:\.[\w.\[\]-]+|\[[\w.-]+\](?:\[\d+\])?)))?", field
    )
    if not match:
        # An unindexed/dynamic predicate list cannot establish literal paths.
        if field == "predicates":
            route["unbound_predicates"] = True
        return
    predicates = route.setdefault("predicates", {})
    key = int(match[1])
    suffix = match[2]
    if not suffix:
        predicates[key] = value if not isinstance(predicates.get(key), dict) else None
        return
    entry = predicates.setdefault(key, {})
    if not isinstance(entry, dict):
        predicates[key] = None
        return
    if suffix == "name":
        entry["name"] = value
    else:
        name = suffix.removeprefix("args").lstrip(".")
        name = re.sub(r"^\[([\w.-]+)\]", r"\1", name)
        entry.setdefault("args", {})[name] = value


HTTP_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE"})


def _predicates(route: _Mapping, name: str) -> list[str]:
    result: list[str] = []
    predicates = route.get("predicates", [])
    if not isinstance(predicates, list):
        return []
    for entry in predicates:
        if isinstance(entry, str) and entry.partition("=")[0].strip() == name:
            result.extend(item.strip() for item in entry.partition("=")[2].split(","))
        elif (
            isinstance(entry, dict)
            and entry.get("name") == name
            and isinstance(entry.get("args"), dict)
        ):
            for key, value in entry["args"].items():
                if not re.fullmatch(r"(?:methods|patterns)(?:\[\d+\])?|_genkey_\d+", key):
                    return []
                for part in value if isinstance(value, list) else [value]:
                    if not isinstance(part, str):
                        return []
                    result.extend(item.strip() for item in part.split(","))
    return result


def _spring_forward(paths: list[str], filters: Any) -> list[str]:
    if not isinstance(filters, list) or len(filters) > 16:
        return []
    for entry in filters:
        if isinstance(entry, str):
            name, _, raw = entry.partition("=")
            args = [part.strip() for part in raw.split(",")]
        elif isinstance(entry, dict) and isinstance(entry.get("args"), dict):
            if not isinstance(entry.get("name"), str):
                return []
            name, options = entry["name"], entry["args"]
            keys = ("parts",) if name == "StripPrefix" else ("regexp", "replacement")
            args = [options.get(key, options.get(f"_genkey_{i}")) for i, key in enumerate(keys)]
        else:
            return []
        if not all(isinstance(arg, str) for arg in args):
            return []
        if name == "StripPrefix" and len(args) == 1 and re.fullmatch(r"[0-9]|1[0-6]", args[0]):
            parts = int(args[0])
            if any(
                "**" in path.split("/")[1 : parts + 1]
                or "{*" in "/".join(path.split("/")[1 : parts + 1])
                for path in paths
            ):
                return []
            paths = ["/" + "/".join(path.split("/")[1 + parts :]) for path in paths]
        elif name == "RewritePath" and len(args) == 2:
            match = re.fullmatch(
                r"\^?((?:/[A-Za-z0-9_-]+)*/)\(\?<([A-Za-z][A-Za-z0-9]*)>\.\*\)\$?", args[0]
            )
            if not match or not match[1]:
                return []
            prefix, capture = match.groups()
            token = "${" + capture + "}"
            replacement = args[1].replace("$\\{", "${")
            if not replacement.endswith(token):
                return []
            target = replacement[: -len(token)]
            if (
                not target.endswith("/")
                or not retained_path(target, spring=False)
                or any(not path.startswith(prefix) for path in paths)
            ):
                return []
            paths = [target + path[len(prefix) :] for path in paths]
        else:
            return []
    return list(dict.fromkeys(p for p in paths if retained_path(p, spring=True)))


class _Reviewer:
    def __init__(self, owners: dict[str, list[str]], file: GatewayConfigReview) -> None:
        self.owners = owners
        self.file = file
        self.recognized = False

    def route(
        self,
        route: _Mapping,
        schema: str,
        document: int,
        name_key: str,
        host: str | None,
        reason: str = "dynamic_or_unsupported_destination",
        targets: tuple[str, ...] = (),
    ) -> None:
        owners = self.owners.get(host, []) if host else []
        name = route.get(name_key)
        status: Literal["resolved", "unresolved", "ambiguous"] = "unresolved"
        if targets:
            owners = sorted({owner for target in targets for owner in self.owners[target]})
            status, reason = (
                ("resolved", "pool_manifest_owner")
                if len(owners) == 1
                else ("ambiguous", "pool_multiple_owners")
            )
        elif len(owners) > 1:
            status, reason = "ambiguous", "multiple_manifest_owners"
        elif owners:
            status, reason = "resolved", "manifest_service_name"
        elif host:
            reason = "no_manifest_owner"
        elif reason in {
            "ambiguous_service_ref",
            "conflicting_service_ref",
            "conflicting_service_destination",
        }:
            status = "ambiguous"
        safe_host = host if host and retained_host(host) else None
        coordinates = GatewayRouteCoordinates(
            upstream_host=safe_host,
            host_status="unavailable" if host is None else "recorded" if safe_host else "withheld",
        )
        spring = schema.startswith("spring.")
        patterns: Any
        if spring:
            patterns = _spring_patterns(route.get("predicates", []))
        else:
            paths = route.get("paths", [])
            patterns = paths if isinstance(paths, list) else [None]
            if "expression" in route:
                coordinates.withheld_paths += 1
        for pattern in patterns:
            if not isinstance(pattern, str) or not retained_path(pattern, spring=spring):
                coordinates.withheld_paths += 1
            elif pattern not in coordinates.api_paths:
                if len(coordinates.api_paths) < MAX_PATHS:
                    coordinates.api_paths.append(pattern)
                else:
                    coordinates.truncated_paths += 1
        hosts = _predicates(route, "Host") if spring else route.get("hosts", [])
        methods = _predicates(route, "Method") if spring else route.get("methods", [])
        if isinstance(hosts, list):
            coordinates.external_hosts = sorted(
                {h.lower() for h in hosts if isinstance(h, str) and retained_host(h.lower())}
            )[:MAX_PATHS]
        if isinstance(methods, list) and all(
            isinstance(m, str) and m in HTTP_METHODS for m in methods
        ):
            coordinates.methods = sorted(set(methods))
        coordinates.pool_targets = list(targets)
        # Multiple Path predicates are conjunctive. Their union is display evidence only.
        predicates = route.get("predicates")
        path_conditions = (
            sum(
                1
                for item in predicates
                if (
                    isinstance(item, str)
                    and item.partition("=")[0].strip() == "Path"
                    or isinstance(item, dict)
                    and item.get("name") == "Path"
                )
            )
            if isinstance(predicates, list)
            else 0
        )
        if (
            spring
            and path_conditions == 1
            and not coordinates.withheld_paths
            and not coordinates.truncated_paths
        ):
            coordinates.upstream_paths = _spring_forward(
                coordinates.api_paths, route.get("filters", [])
            )
        self.file.routes.append(
            GatewayOwnership(
                schema_path=schema,
                document=document,
                line=route.line,
                route_name=name if isinstance(name, str) and _ROUTE_NAME.fullmatch(name) else None,
                status=status,
                reason=reason,
                repository_ids=owners,
                coordinates=coordinates,
            )
        )

    def review(self, data: _Mapping, document: int) -> None:
        for schema in SPRING_SCHEMAS:
            sections = list(_sections(data, schema))
            if not sections:
                continue
            self.recognized = True
            if len(sections) != 1 or not isinstance(sections[0], list):
                raise ValueError("invalid_route_section")
            default_filters = list(
                _sections(data, schema.removesuffix("routes") + "default-filters")
            )
            for route in sections[0]:
                if not isinstance(route, _Mapping):
                    raise ValueError("invalid_route")
                host = _uri_host(route.get("uri"), {"lb", "http", "https", "ws", "wss"})
                if any(default_filters):
                    route["filters"] = [None]
                self.route(route, schema, document, "id", host)
        if "_format_version" in data:
            self.recognized = True
            version = data["_format_version"]
            if version not in ("1.1", "3.0"):
                self.file.diagnostics.append("unsupported_kong_format")
                return
            self.kong(data, document, "kong." + version)

    def spring_properties(self, raw: bytes) -> None:
        declarations: dict[tuple[int, str, int], _Mapping] = {}
        defaults: set[tuple[int, str]] = set()
        for document, line, key, value in property_entries(raw):
            default_filter = re.match(
                r"(spring\.cloud\.gateway\.[a-z.]*?)default-filters(?:\[|\.|$)", key
            )
            if default_filter:
                defaults.add((document, default_filter[1] + "routes"))
            match = re.fullmatch(r"(spring\.cloud\.gateway\.[a-z.]+)\[([0-9]{1,9})\]\.(.+)", key)
            if not match or match[1] not in SPRING_SCHEMAS:
                continue
            self.recognized = True
            identity = (document, match[1], int(match[2]))
            route = declarations.setdefault(identity, _Mapping(line))
            field = match[3]
            if field in {"id", "uri"}:
                route[field] = value
                if field == "uri":
                    route.line = line
            elif field.startswith("filters"):
                filters = route.setdefault("filter_entries", _Mapping(line))
                _record_property_predicate(
                    filters, field.replace("filters", "predicates", 1), value
                )
                if not re.match(r"filters\[\d+\](?:\.|$)", field):
                    filters["unbound_predicates"] = True
            else:
                _record_property_predicate(route, field, value)
        for (document, schema, _), route in declarations.items():
            indexed = route.get("predicates", {})
            route["predicates"] = [indexed[key] for key in sorted(indexed)]
            if filters := route.get("filter_entries"):
                entries = filters.get("predicates", {})
                route["filters"] = (
                    [entries[key] for key in sorted(entries)]
                    if not filters.get("unbound_predicates")
                    else [None]
                )
            if route.get("unbound_predicates"):
                route["predicates"].append(None)
            if (document, schema) in defaults:
                route["filters"] = [None]
            host = _uri_host(route.get("uri"), {"lb", "http", "https", "ws", "wss"})
            self.route(route, schema, document, "id", host)

    def kong(self, data: _Mapping, document: int, schema: str) -> None:
        pools: dict[str, list[_Mapping]] = defaultdict(list)
        for pool in _entities(data, "upstreams"):
            if name := canonical_host(pool.get("name")):
                pools[name].append(pool)
        by_ref: dict[tuple[str, str], list[_Mapping]] = defaultdict(list)
        # Additional top-level target associations cannot be safely merged with nested pools.
        if data.get("targets"):
            pools = {name: [] for name in pools}
        for service in _entities(data, "services"):
            if data.get("plugins"):
                service["plugins"] = True
            for key in ("name", "id"):
                identifier = service.get(key)
                if isinstance(identifier, str):
                    by_ref[key, identifier].append(service)
            for route in _entities(service, "routes"):
                if "service" in route:
                    self.route(route, schema, document, "name", None, "conflicting_service_ref")
                else:
                    self.kong_route(route, service, pools, document, schema)
        for route in _entities(data, "routes"):
            ref = route.get("service")
            candidates: list[_Mapping] = []
            if isinstance(ref, str):
                candidates = by_ref["name", ref] + by_ref["id", ref]
            elif isinstance(ref, _Mapping) and len(ref) == 1:
                key, value = next(iter(ref.items()))
                if isinstance(value, str):
                    candidates = by_ref[key, value]
            if len(candidates) == 1:
                self.kong_route(route, candidates[0], pools, document, schema)
            else:
                reason = "ambiguous_service_ref" if candidates else "unresolved_service_ref"
                self.route(route, schema, document, "name", None, reason)

    def kong_route(
        self,
        route: _Mapping,
        service: _Mapping,
        pools: dict[str, list[_Mapping]],
        document: int,
        schema: str,
    ) -> None:
        if "url" in service and "host" in service:
            self.route(route, schema, document, "name", None, "conflicting_service_destination")
            return
        if "url" in service:
            host = _uri_host(service["url"], {"http", "https", "ws", "wss", "grpc", "grpcs"})
        else:
            host = canonical_host(service.get("host"))
        previous_count = len(self.file.routes)
        if host and host in pools:
            targets: set[str] = set()
            items = pools[host][0].get("targets") if len(pools[host]) == 1 else None
            if isinstance(items, list) and 0 < len(items) <= MAX_PATHS:
                for item in items:
                    if not isinstance(item, dict):
                        targets.clear()
                        break
                    weight = item.get("weight", "100")
                    if (
                        not isinstance(weight, str)
                        or not re.fullmatch(r"[0-9]{1,5}", weight)
                        or int(weight) > 65535
                    ):
                        targets.clear()
                        break
                    if int(weight) == 0:
                        continue
                    raw = item.get("target")
                    match = (
                        re.fullmatch(r"([A-Za-z0-9.-]+)(?::([0-9]{1,5}))?", raw)
                        if isinstance(raw, str)
                        else None
                    )
                    target = canonical_host(match[1]) if match else None
                    if (
                        not target
                        or not retained_host(target)
                        or target not in self.owners
                        or (match and match[2] and not 0 < int(match[2]) <= 65535)
                    ):
                        targets.clear()
                        break
                    targets.add(target)
            self.route(
                route,
                schema,
                document,
                "name",
                host if targets else None,
                "kong_upstream_pool",
                tuple(sorted(targets)),
            )
        else:
            self.route(route, schema, document, "name", host)
        coordinates = self.file.routes[previous_count].coordinates
        if (
            coordinates is not None
            and not coordinates.withheld_paths
            and not coordinates.truncated_paths
            and not service.get("plugins")
            and not route.get("plugins")
            and route.get("path_handling", "v0") == "v0"
        ):
            # Join the unstripped suffix to the configured service path.
            base = service.get("path", "")
            if "url" in service and isinstance(service["url"], str):
                base = urlsplit(service["url"]).path if host else None
            strip = route.get("strip_path", "true")
            if (
                isinstance(strip, str)
                and strip in {"true", "false"}
                and isinstance(base, str)
                and (not base or retained_path(base, spring=False))
            ):
                candidates = [
                    base.rstrip("/") + ("" if strip == "true" else path.rstrip("/")) + "/**"
                    for path in coordinates.api_paths
                ]
                coordinates.upstream_paths = sorted(
                    {p for p in candidates if retained_path(p, spring=True)}
                )


def attach_gateway_handlers(
    inventory: GatewayInventory | None,
    endpoints: list[EndpointInfo],
    paths: dict[tuple[str, str], str],
) -> None:
    from bisect import bisect_left

    if not inventory:
        return
    index: dict[tuple[str, str], list[tuple[str, str, int]]] = defaultdict(list)
    for ep in endpoints:
        module = paths.get((ep.repository_id, ep.file_path))
        if (
            not module
            or not ep.repository_id
            or ep.line_start < 1
            or ep.method not in HTTP_METHODS
            or not retained_path(ep.path, spring=True)
        ):
            continue
        if len(module) <= 256 and all(
            re.fullmatch(r"[A-Za-z0-9_.$-]+", part) and part not in {".", "..", ".git"}
            for part in module.split("/")
        ):
            index[ep.repository_id, ep.method].append((ep.path, module, ep.line_start))
    for rows in index.values():
        rows.sort()
    remaining = 256 * 1024
    for file in inventory.files:
        for route in file.routes:
            info = route.coordinates
            if not info or route.status != "resolved" or len(route.repository_ids) != 1:
                continue
            for pattern in info.upstream_paths:
                prefix = pattern.endswith("/**")
                key = pattern[:-2] if prefix else pattern
                for method in info.methods:
                    rows = index.get((route.repository_ids[0], method), [])
                    start = bisect_left(rows, (key, "", 0))
                    for path, module, line in rows[start : start + MAX_PATHS]:
                        if not (path.startswith(key) if prefix else path == key):
                            break
                        ref = GatewayHandler(
                            path=path, method=method, module_path=module, line=line
                        )
                        if (
                            ref not in info.handlers
                            and len(info.handlers) < MAX_PATHS
                            and remaining >= (cost := len(path) + len(module) + 80)
                        ):
                            info.handlers.append(ref)
                            remaining -= cost
    inventory.digest = hashlib.sha256(
        json.dumps(
            inventory.model_dump(exclude={"digest"}), sort_keys=True, separators=(",", ":")
        ).encode()
        + inventory.digest.encode()
    ).hexdigest()


# (workspace repository ID, canonical root, repository-relative path, explicit declaration)
type ConfigInput = tuple[str, Path, Path, bool]


def config_inputs(
    repository_id: str,
    root: Path,
    files: list[Path],
    declared: list[str] | None = None,
    excludes: Collection[str] = (),
) -> list[ConfigInput]:
    root_path = root.absolute()
    selected: set[Path] = set()
    for path in files:
        if conventional_config(path) and path.absolute().is_relative_to(root_path):
            selected.add(path.absolute().relative_to(root_path))
    explicit = {Path(path) for path in declared or []}
    canonical = root.resolve()
    return [
        (repository_id, canonical, path, path in explicit)
        for path in sorted(selected | explicit)
        if ".." not in path.parts
        and ".git" not in path.parts
        and not any(fnmatch(path.as_posix(), pattern) for pattern in excludes)
    ]


def review_gateway_configs(
    inputs: list[ConfigInput],
    service_names: dict[str, list[str]],
) -> GatewayInventory | None:
    owners: dict[str, list[str]] = defaultdict(list)
    for repository_id, aliases in sorted(service_names.items()):
        for name in aliases:
            owners[name].append(repository_id)

    inventory = GatewayInventory(omitted_files=max(0, len(inputs) - MAX_FILES))
    remaining_bytes = MAX_TOTAL_BYTES
    remaining_routes = MAX_ROUTES
    remaining_path_bytes = MAX_TOTAL_PATH_BYTES
    remaining_host_bytes = MAX_TOTAL_PATH_BYTES
    # Give manifest-nominated files priority when discovery reaches the file budget.
    prioritized = sorted(inputs, key=lambda item: (not item[3], item[0], item[2]))
    for repository_id, root, path, explicit in prioritized[:MAX_FILES]:
        if remaining_bytes <= 0:
            inventory.omitted_files += 1
            continue
        file = GatewayConfigReview(repository_id=repository_id, path=path.as_posix())
        reviewer = _Reviewer(owners, file)
        try:
            raw = read_regular_source(root, path, min(MAX_FILE_BYTES, remaining_bytes))
        except OSError, ValueError, NotImplementedError:
            file.diagnostics.append("unreadable_or_size_limit")
        else:
            remaining_bytes -= len(raw)
            file.sha256 = hashlib.sha256(raw).hexdigest()
            try:
                if path.suffix.lower() == ".properties":
                    reviewer.spring_properties(raw)
                else:
                    if path.suffix.lower() == ".json":
                        json.loads(raw)  # JSON input must also meet JSON syntax.
                    for document, data in enumerate(config_documents(raw), 1):
                        if isinstance(data, _Mapping):
                            reviewer.review(data, document)
            except ValueError, yaml.YAMLError, RecursionError:
                file.routes.clear()
                file.diagnostics.append("invalid_or_unsupported_configuration")
            if not reviewer.recognized and not file.diagnostics:
                if explicit or path.stem.lower() == "kong":
                    file.diagnostics.append("no_supported_gateway_declarations")
                else:
                    continue
        kept = min(remaining_routes, len(file.routes))
        inventory.omitted_routes += len(file.routes) - kept
        del file.routes[kept:]
        admitted = []
        for route in file.routes:
            if coordinates := route.coordinates:
                host_bytes = sum(map(len, coordinates.external_hosts + coordinates.pool_targets))
                if host_bytes > remaining_host_bytes:
                    inventory.omitted_routes += 1
                    continue
                remaining_host_bytes -= host_bytes
                retained = []
                for pattern in coordinates.api_paths:
                    if len(pattern) <= remaining_path_bytes:
                        retained.append(pattern)
                        remaining_path_bytes -= len(pattern)
                    else:
                        coordinates.truncated_paths += 1
                coordinates.api_paths = retained
                coordinates.upstream_paths = [
                    p for p in coordinates.upstream_paths if len(p) <= remaining_path_bytes
                ]
                for i, path_pattern in enumerate(coordinates.upstream_paths):
                    if len(path_pattern) > remaining_path_bytes:
                        del coordinates.upstream_paths[i:]
                        break
                    remaining_path_bytes -= len(path_pattern)
            admitted.append(route)
        file.routes = admitted
        remaining_routes -= len(admitted)
        inventory.files.append(file)
    if not inventory.files and not inventory.omitted_files:
        return None
    if (
        inventory.omitted_files
        or inventory.omitted_routes
        or any(f.diagnostics for f in inventory.files)
    ):
        inventory.input_status = "partial"
    evidence = {"inventory": inventory.model_dump(exclude={"digest"}), "owners": owners}
    inventory.digest = hashlib.sha256(
        json.dumps(evidence, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    return inventory
