"""Route declarations carry repository-relative evidence and explicit service ownership."""

import hashlib
import json
import shutil
from pathlib import Path

import pytest
from typer.testing import CliRunner

from aegify.cli import app
from aegify.config import AegifyConfig
from aegify.models import GatewayInventory
from aegify.scanner import gateway_inventory as inventory
from aegify.scanner.engine import ScanEngine
from aegify.scanner.workspace import WorkspaceRepository


def _workspace(root: Path) -> Path:
    for name in ("edge", "catalog", "accounts"):
        (root / name).mkdir()
    (root / "catalog" / "app.py").write_text('"""Catalog service."""\n')
    (root / "edge" / "application.yml").write_text(
        "spring:\n"
        "  cloud:\n"
        "    gateway:\n"
        "      routes:\n"
        "        - id: old\n"
        "          uri: https://credential-marker@catalog.svc/path?key=query-marker\n"
        "          predicates: [Path=/catalog/**]\n"
        "          filters: [AddRequestHeader=secret-header-marker]\n"
    )
    (root / "edge" / "application-dev.yml").write_text(
        "spring.cloud.gateway.mvc.routes: [{id: mvc, uri: 'lb://catalog.svc'}]\n"
        "---\n"
        "spring.cloud.gateway.server:\n"
        "  webflux.routes:\n"
        "    - {id: modern, uri: 'lb://shared'}\n"
        "  webmvc.routes:\n"
        "    - {id: placeholder, uri: 'lb://${SERVICE_HOST}'}\n"
        "    - {id: undeclared, uri: 'http://accounts'}\n"
    )
    (root / "edge" / "declarative.json").write_text(
        json.dumps(
            {
                "_format_version": "3.0",
                "services": [
                    {
                        "name": "different-from-host",
                        "id": "svc-id",
                        "host": "catalog.svc",
                        "routes": [
                            {
                                "name": "child",
                                "paths": ["/catalog"],
                                "plugins": [
                                    {"name": "key-auth", "config": {"token": "plugin-marker"}}
                                ],
                            }
                        ],
                    },
                    {"name": "balancer", "url": "https://pool.svc/ignored"},
                ],
                "upstreams": [{"name": "pool.svc", "targets": [{"target": "catalog.svc:8443"}]}],
                "routes": [
                    {"name": "by-name", "service": "different-from-host"},
                    {"name": "by-id", "service": {"id": "svc-id"}},
                    {"name": "pool", "service": {"name": "balancer"}},
                    {"name": "missing", "service": "unlisted"},
                    {"name": "no-service"},
                ],
            },
            indent=2,
        )
    )
    (root / "edge" / "kong.yaml").write_text(
        "_format_version: '1.1'\nservices:\n  - name: svc\n"
        "    url: https://accounts.svc/\n    routes:\n      - name: kong-old\n"
    )
    manifest = root / "workspace.yml"
    manifest.write_text(
        "repositories:\n"
        "  - {id: edge, path: edge, gateway_configs: [declarative.json]}\n"
        "  - {id: accounts, path: accounts, service_names: [accounts.svc, shared, pool.svc]}\n"
        "  - {id: catalog, path: catalog, service_names: [CATALOG.SVC., shared]}\n"
    )
    return manifest


def test_workspace_cli_reports_owned_and_unresolved_declarations(tmp_path: Path) -> None:
    manifest = _workspace(tmp_path)
    reports = []
    for fmt in ("json", "sarif"):
        output = tmp_path / ("report." + fmt)
        result = CliRunner().invoke(
            app, ["scan-workspace", str(manifest), "-o", fmt, "-f", str(output)]
        )
        assert result.exit_code == 0, result.output
        raw = output.read_text()
        assert all(
            secret not in raw
            for secret in (
                "credential-marker",
                "query-marker",
                "secret-header-marker",
                "plugin-marker",
            )
        )
        data = json.loads(raw)
        if fmt == "json":
            reports.append(data["gateway_inventory"])
            # New declarations remain isolated from executable reachability and issue counts.
            assert [route["id"] for route in data["gateway_routes"]] == ["old"]
            assert data["findings"] == []
        else:
            reports.append(data["runs"][0]["properties"]["gatewayInventory"])
    assert reports[0] == reports[1]
    report = GatewayInventory.model_validate(reports[0])
    from aegify.agents.models import AgentRole
    from aegify.agents.pipeline import SecurityAgentPipeline
    from aegify.models import ScanResult

    review = SecurityAgentPipeline().run(ScanResult(gateway_inventory=report))
    stages = {s.role: s.facts for s in review.stages}
    ownership = stages[AgentRole.STATIC]["gatewayOwnership"]
    assert (ownership["resolved"], ownership["ambiguous"], ownership["unresolved"]) == (7, 1, 4)
    assert (
        "Some declared gateway routes lack a unique repository owner."
        in stages[AgentRole.SYNTHESIS]["reviewHandoff"]["gaps"]
    )
    assert report.input_status == "processed"
    routes = {route.route_name: route for file in report.files for route in file.routes}
    assert set(routes) == {
        "old",
        "mvc",
        "modern",
        "placeholder",
        "undeclared",
        "child",
        "by-name",
        "by-id",
        "pool",
        "missing",
        "no-service",
        "kong-old",
    }
    for name in ("old", "mvc", "child", "by-name", "by-id"):
        assert routes[name].status == "resolved"
        assert routes[name].repository_ids == ["catalog"]
    assert (routes["old"].document, routes["old"].line) == (1, 5)
    assert (routes["modern"].document, routes["modern"].line) == (2, 5)
    assert routes["modern"].status == "ambiguous"
    assert routes["modern"].repository_ids == ["accounts", "catalog"]
    assert routes["placeholder"].reason == "dynamic_or_unsupported_destination"
    assert routes["undeclared"].reason == "no_manifest_owner"
    assert routes["pool"].reason == "pool_manifest_owner"
    assert routes["pool"].repository_ids == ["catalog"]
    assert routes["missing"].reason == routes["no-service"].reason == "unresolved_service_ref"
    assert routes["kong-old"].repository_ids == ["accounts"]
    assert routes["kong-old"].schema_path == "kong.1.1"
    assert routes["child"].schema_path == "kong.3.0"
    assert all(file.repository_id == "edge" for file in report.files)
    for file in report.files:
        assert (
            file.sha256 == hashlib.sha256((tmp_path / "edge" / file.path).read_bytes()).hexdigest()
        )
        assert not file.diagnostics


def test_inventory_digest_survives_relocation_and_tracks_aliases_and_bytes(tmp_path: Path) -> None:
    before = tmp_path / "before"
    before.mkdir()
    _workspace(before)
    after = tmp_path / "after"
    shutil.copytree(before, after)
    engine = ScanEngine()

    def digest(folder: Path) -> str:
        review = engine.scan_workspace(folder / "workspace.yml").gateway_inventory
        assert review and review.digest
        return review.digest

    original = digest(before)
    assert digest(after) == original
    path = after / "edge" / "kong.yaml"
    path.write_bytes(path.read_bytes() + b"\n")
    changed_bytes = digest(after)
    assert changed_bytes != original
    manifest = after / "workspace.yml"
    manifest.write_text(manifest.read_text().replace("CATALOG.SVC.", "catalog-backup.svc"))
    assert digest(after) != changed_bytes


def test_selection_and_config_only_inputs(tmp_path: Path) -> None:
    config = AegifyConfig()
    config.scan.exclude.append("ignored/**")
    engine = ScanEngine(config=config)
    path = tmp_path / "kong.yml"
    path.write_text("_format_version: '3.0'\nroutes: [{name: one}]\n")
    spring = tmp_path / "bootstrap-prod.yaml"
    spring.write_text("spring.cloud.gateway.routes: [{id: two, uri: 'lb://catalog'}]\n")
    ignored = tmp_path / "ignored"
    ignored.mkdir()
    (ignored / "kong.yaml").write_bytes(path.read_bytes())
    unrelated = tmp_path / "application.yml"
    unrelated.write_text("spring.application.name: catalog")
    for result, expected in (
        (engine.scan_files(tmp_path, [path]), {"kong.yml"}),
        (engine.scan(spring), {"bootstrap-prod.yaml"}),
        (engine.scan(tmp_path), {"kong.yml", "bootstrap-prod.yaml"}),
    ):
        assert result.files_scanned == 0
        assert result.gateway_inventory
        assert {item.path for item in result.gateway_inventory.files} == expected
    assert engine.scan_files(tmp_path, [unrelated, ignored / "kong.yaml"]).gateway_inventory is None


def test_explicit_invalid_files_have_sanitized_diagnostics(tmp_path: Path) -> None:
    edge = tmp_path / "edge"
    edge.mkdir()
    external = tmp_path / "external.yml"
    external.write_text("_format_version: '3.0'\nroutes: [{name: external}]")
    (edge / "link.yml").symlink_to(external)
    samples = {
        "alias.yml": "id: &id {}\nvalue: *id",
        "duplicate.yml": "_format_version: '3.0'\nroutes: [{name: ok}]\nroutes: []",
        "late-error.yml": "_format_version: '3.0'\nroutes: [{name: discard}]\n---\n[",
        "custom.yaml": "spring.application.name: catalog",
        "bad.json": "_format_version: 3.0",
        "unknown.yml": "_format_version: future\n",
        "ignored.yml": "_format_version: '3.0'\nroutes: [{name: excluded}]",
    }
    for filename, value in samples.items():
        (edge / filename).write_text(value)
    declared = [*samples, "link.yml", "absent.yml"]
    manifest = tmp_path / "workspace.yml"
    manifest.write_text(
        json.dumps(
            {
                "repositories": [
                    {
                        "id": "edge",
                        "path": "edge",
                        "gateway_configs": declared,
                        "exclude": ["ignored.yml"],
                    }
                ]
            }
        )
    )
    report = ScanEngine().scan_workspace(manifest).gateway_inventory
    assert report
    assert report.input_status == "partial"
    files = {file.path: file for file in report.files}
    assert "ignored.yml" not in files
    assert all(not file.routes and file.diagnostics for file in files.values())
    assert files["unknown.yml"].diagnostics == ["unsupported_kong_format"]
    assert files["custom.yaml"].diagnostics == ["no_supported_gateway_declarations"]
    assert files["link.yml"].sha256 is None
    assert files["absent.yml"].sha256 is None


@pytest.mark.parametrize(
    "value", ["../external.yaml", "/abs.json", ".git/file.yml", "not-a-config.py"]
)
def test_manifest_rejects_paths_outside_config_scope(value: str) -> None:
    with pytest.raises(ValueError):
        WorkspaceRepository(id="edge", path=Path("."), gateway_configs=[value])


def test_partial_inventory_limits_are_visible(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    raw = b"_format_version: '3.0'\nroutes: [{name: first}, {name: second}]"
    for name in ("kong.yml", "kong.yaml"):
        (tmp_path / name).write_bytes(raw)
    monkeypatch.setattr(inventory, "MAX_ROUTES", 1)
    monkeypatch.setattr(inventory, "MAX_FILES", 1)
    review = ScanEngine().scan(tmp_path).gateway_inventory
    assert review and review.omitted_files == 1 and review.omitted_routes == 1
    assert review.input_status == "partial"
    assert [r.route_name for r in review.files[0].routes] == ["first"]


def test_conflicting_service_references_never_pick_the_first_match(tmp_path: Path) -> None:
    path = tmp_path / "kong.yml"
    path.write_text(
        "_format_version: '3.0'\nservices:\n"
        "  - {name: duplicated, host: orders}\n"
        "  - {name: duplicated, host: billing}\n"
        "routes: [{name: top, service: {name: duplicated}}]\n"
    )
    report = inventory.review_gateway_configs(
        inventory.config_inputs("edge", tmp_path, [path]),
        {"orders": ["orders"], "billing": ["billing"]},
    )
    assert report
    [route] = report.files[0].routes
    assert (route.status, route.reason, route.repository_ids) == (
        "ambiguous",
        "ambiguous_service_ref",
        [],
    )


def test_spring_indexed_properties_preserve_documents_and_final_uri_lines(tmp_path: Path) -> None:
    edge = tmp_path / "edge"
    edge.mkdir()
    (tmp_path / "orders").mkdir()
    path = edge / "application-prod.properties"
    path.write_bytes(
        b"unrelated.secret=password-marker\r\n"
        b"spring.cloud.gateway.routes[0].id : legacy\r\n"
        b"spring.cloud.gateway.routes[0].uri=lb://stale\r\n"
        b"spring.cloud.gateway.routes[0].uri = lb\\://ord\\\r\n"
        b"    ers\r\n"
        b"#---\r\n"
        b"spring.cloud.gateway.mvc.routes[0].id old-mvc\r\n"
        b"spring.cloud.gateway.mvc.routes[0].uri=lb://orders\r\n"
        b"spring.cloud.gateway.server.webflux.routes[0].id=flux\r\n"
        b"spring.cloud.gateway.server.webflux.routes[0].uri=http://orders/path?secret=hidden-marker\r\n"
        b"spring.cloud.gateway.server.webmvc.routes[0].id=mvc\r\n"
        b"spring.cloud.gateway.server.webmvc.routes[0].uri=lb://\x24{unknown}\r\n"
    )
    custom = edge / "platform.properties"
    custom.write_text(
        "# heading\n#---\n"
        "spring.cloud.gateway.routes\\u005b0\\u005d.id=custom\n"
        "spring.cloud.gateway.routes[0].uri=lb://orders\n"
        "other=wrapped\\\n"
        "spring.cloud.gateway.routes[1].uri=lb://unintended\n"
    )
    manifest = tmp_path / "workspace.yml"
    manifest.write_text(
        "repositories:\n"
        "  - {id: edge, path: edge, gateway_configs: [platform.properties]}\n"
        "  - {id: orders, path: orders, service_names: [orders]}\n"
    )
    report = ScanEngine().scan_workspace(manifest).gateway_inventory
    assert report and report.input_status == "processed"
    assert len(report.files) == 2
    routes = {row.route_name: row for file in report.files for row in file.routes}
    assert set(routes) == {"legacy", "old-mvc", "flux", "mvc", "custom"}
    for name in ("legacy", "old-mvc", "flux", "custom"):
        assert routes[name].repository_ids == ["orders"]
    assert (routes["legacy"].document, routes["legacy"].line) == (1, 4)
    assert (routes["old-mvc"].document, routes["old-mvc"].line) == (2, 8)
    assert routes["custom"].document == 1
    assert routes["mvc"].reason == "dynamic_or_unsupported_destination"
    assert all(
        secret not in report.model_dump_json() for secret in ("password-marker", "hidden-marker")
    )


def test_malformed_spring_properties_do_not_keep_earlier_bindings(tmp_path: Path) -> None:
    path = tmp_path / "bootstrap.properties"
    path.write_bytes(b"spring.cloud.gateway.routes[0].uri=lb://ok\nx=\\uinvalid\n")
    report = ScanEngine().scan(path).gateway_inventory
    assert report and report.input_status == "partial"
    assert report.files[0].routes == []
    assert report.files[0].diagnostics == ["invalid_or_unsupported_configuration"]


def test_workspace_ai_catalog_only_admits_code_sources(tmp_path: Path) -> None:
    manifest = _workspace(tmp_path)
    (tmp_path / "edge" / "application.properties").write_text(
        "spring.cloud.gateway.routes[0].uri=lb://catalog.svc\n"
        "arbitrary.setting=owned-private-config-marker\n"
    )
    engine = ScanEngine(capture_ai_source=True)
    result = engine.scan_workspace(manifest)
    assert result.gateway_inventory and engine.source_catalog
    assert ("catalog", "app.py") in engine.source_catalog.files
    assert not any(
        path.endswith((".properties", ".yaml", ".yml", ".json"))
        for _, path in engine.source_catalog.files
    )
    assert "owned-private-config-marker" not in result.model_dump_json()


def test_gateway_coordinates_round_trip_and_private_values(tmp_path: Path) -> None:
    manifest = _workspace(tmp_path)
    (tmp_path / "edge" / "application-routing.yml").write_text(
        """spring.cloud.gateway.server.webflux.routes:
  - id: static
    uri: https://test-user:test-password@CATALOG.SVC.:8443/private?key=query-only-marker
    predicates:
      - Path=/catalog/{id},/catalog/**,false
      - name: Path
        args:
          patterns: [/summary, '/catalog/{id}']
          matchTrailingSlash: true
      - name: Path
        args: {_genkey_0: /expanded}
      - Header=X-Private,header-only-marker
  - id: mixed
    uri: lb://${BACKEND}
    predicates:
      - Path=/safe/**
      - Path=/with?test=query-only-marker
      - Path=/api/token/path-only-marker
      - 'Path=/${PATH:dynamic-only-marker}'
  - id: unsafe-host
    uri: http://secret-host-only-marker.invalid
"""
    )
    (tmp_path / "edge" / "kong.yaml").write_text(
        """_format_version: '3.0'
services:
  - name: upstream
    url: https://no-userinfo-marker@external.example.test:8080/private#fragment-only-marker
routes:
  - name: kong-paths
    service: upstream
    paths: [/catalog, '/with?query-only-marker', '~/regex-only-marker', /health/]
  - name: expression
    expression: 'expression-only-marker'
"""
    )
    (tmp_path / "edge" / "application-routes.properties").write_text(
        "spring.cloud.gateway.server.webmvc.routes[0].id=properties-path\n"
        "spring.cloud.gateway.server.webmvc.routes[0].uri=lb://catalog.svc\n"
        "spring.cloud.gateway.server.webmvc.routes[0].predicates[1].args.patterns[0]=/reports/{id}\n"
        "spring.cloud.gateway.server.webmvc.routes[0].predicates[1].name=Path\n"
        "spring.cloud.gateway.server.webmvc.routes[0].predicates[0]=Path=/api/v2/**\n"
        "spring.cloud.gateway.server.webmvc.routes[0].predicates[2].name=Header\n"
        "spring.cloud.gateway.server.webmvc.routes[0].predicates[2].args.value=header-only-marker\n"
    )
    artifacts = []
    for format in ("json", "sarif"):
        path = tmp_path / f"output.{format}"
        run = CliRunner().invoke(
            app, ["scan-workspace", str(manifest), "-o", format, "-f", str(path)]
        )
        assert run.exit_code == 0, run.output
        text = path.read_text()
        assert not any(
            marker in text
            for marker in (
                "query-only-marker",
                "header-only-marker",
                "dynamic-only-marker",
                "path-only-marker",
                "userinfo-marker",
                "fragment-only-marker",
                "regex-only-marker",
                "expression-only-marker",
                "secret-host-only-marker",
            )
        )
        raw = json.loads(text)
        artifacts.append(
            raw["gateway_inventory"]
            if format == "json"
            else raw["runs"][0]["properties"]["gatewayInventory"]
        )
    assert artifacts[0] == artifacts[1]
    routes = {r["route_name"]: r for f in artifacts[1]["files"] for r in f["routes"]}
    assert {
        k: v
        for k, v in routes["static"]["coordinates"].items()
        if k in ("upstream_host", "host_status", "api_paths", "withheld_paths", "truncated_paths")
    } == dict(
        upstream_host="catalog.svc",
        host_status="recorded",
        api_paths=["/catalog/{id}", "/catalog/**", "/summary", "/expanded"],
        withheld_paths=0,
        truncated_paths=0,
    )
    assert routes["static"]["repository_ids"] == ["catalog"]
    assert {
        k: v
        for k, v in routes["mixed"]["coordinates"].items()
        if k in ("upstream_host", "host_status", "api_paths", "withheld_paths", "truncated_paths")
    } == dict(
        upstream_host=None,
        host_status="unavailable",
        api_paths=["/safe/**"],
        withheld_paths=3,
        truncated_paths=0,
    )
    assert routes["unsafe-host"]["coordinates"]["host_status"] == "withheld"
    assert {
        k: v
        for k, v in routes["kong-paths"]["coordinates"].items()
        if k in ("upstream_host", "host_status", "api_paths", "withheld_paths", "truncated_paths")
    } == dict(
        upstream_host="external.example.test",
        host_status="recorded",
        api_paths=["/catalog", "/health/"],
        withheld_paths=2,
        truncated_paths=0,
    )
    assert routes["kong-paths"]["repository_ids"] == []
    assert routes["expression"]["coordinates"]["withheld_paths"] == 1
    assert routes["properties-path"]["coordinates"]["api_paths"] == ["/api/v2/**", "/reports/{id}"]
    assert routes["pool"]["coordinates"]["upstream_host"] == "pool.svc"
    assert routes["pool"]["coordinates"]["pool_targets"] == ["catalog.svc"]


def test_gateway_coordinates_counts_omitted_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(inventory, "MAX_TOTAL_PATH_BYTES", len("/one") * 2)
    path = tmp_path / "kong.json"
    path.write_text(
        json.dumps(
            {
                "_format_version": "3.0",
                "services": [
                    {
                        "host": "an.example.test",
                        "routes": [
                            {"paths": ["/one", "/two", "/tri", *[f"/p{i}" for i in range(9)]]},
                        ],
                    }
                ],
            }
        )
    )
    report = ScanEngine().scan(path).gateway_inventory
    assert report
    info = report.files[0].routes[0].coordinates
    assert info and info.api_paths == ["/one", "/two"] and info.truncated_paths == 10


def test_external_route_matches_only_declared_repository_and_method(tmp_path: Path) -> None:
    manifest = _workspace(tmp_path)
    (tmp_path / "edge" / "application.yaml").write_text("""spring.cloud.gateway.routes:
  - id: products
    uri: lb://catalog.svc
    predicates: [Path=/gateway/catalog/**, Method=GET, Host=api.example.test]
    filters:
      - StripPrefix=1
      - 'RewritePath=/catalog/(?<tail>.*), /v1/${tail}'
  - id: unknown-filter
    uri: lb://catalog.svc
    predicates: [Path=/v1/**, Method=GET]
    filters: [CustomRewrite=opaque]
""")
    for repo in ("catalog", "accounts"):
        (tmp_path / repo / "Controller.java").write_text(
            '@RestController\nclass Controller {\n@GetMapping("/v1/items")\n'
            'public String read() {return "";}\n'
            '@PostMapping("/v1/hidden")\npublic String write() {return "";}\n}'
        )
    output = tmp_path / "report.json"
    run = CliRunner().invoke(
        app, ["scan-workspace", str(manifest), "-o", "json", "-f", str(output)]
    )
    assert run.exit_code == 0, run.output
    files = json.loads(output.read_bytes())["gateway_inventory"]["files"]
    routes = {r["route_name"]: r for f in files for r in f["routes"]}
    info = routes["products"]["coordinates"]
    assert info["external_hosts"] == ["api.example.test"]
    assert info["methods"] == ["GET"] and info["upstream_paths"] == ["/v1/**"]
    assert info["handlers"] == [
        {"method": "GET", "path": "/v1/items", "module_path": "Controller.java", "line": 3}
    ]
    assert routes["unknown-filter"]["coordinates"]["handlers"] == []
