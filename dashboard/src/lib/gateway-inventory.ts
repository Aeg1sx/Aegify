/** Passive declaration evidence admitted from the scanner's v1 SARIF extension. */
export const gatewaySummarySelect = {
  inputStatus: true, fileCount: true, resolved: true, ambiguous: true, unresolved: true,
  omittedFiles: true, omittedRoutes: true,
} as const;

export interface GatewaySummary {
  inputStatus: string;
  fileCount: number;
  resolved: number;
  ambiguous: number;
  unresolved: number;
  omittedFiles: number;
  omittedRoutes: number;
}

const maxGatewayRoutes = 4096;
// Each route can refer to every repository in a prepared 32-repository workspace.
const maxOwnerReferences = maxGatewayRoutes * 32;
const maxDetailBytes = 8 * 1024 * 1024;

const schemas = [
  "spring.cloud.gateway.routes", "spring.cloud.gateway.mvc.routes",
  "spring.cloud.gateway.server.webflux.routes", "spring.cloud.gateway.server.webmvc.routes",
  "kong.1.1", "kong.3.0",
] as const;

const reasonStatus = {
  manifest_service_name: "resolved",
  multiple_manifest_owners: "ambiguous",
  conflicting_service_ref: "ambiguous",
  ambiguous_service_ref: "ambiguous",
  conflicting_service_destination: "ambiguous",
  no_manifest_owner: "unresolved",
  dynamic_or_unsupported_destination: "unresolved",
  kong_upstream_pool: "unresolved",
  pool_manifest_owner: "resolved",
  pool_multiple_owners: "ambiguous",
  unresolved_service_ref: "unresolved",
} as const;

const diagnostics = [
  "unreadable_or_size_limit", "unsupported_kong_format", "invalid_or_unsupported_configuration",
  "no_supported_gateway_declarations",
] as const;

export interface GatewayRouteCoordinates {
  externalHosts?: string[];
  methods?: string[];
  upstreamPaths?: string[];
  poolTargets?: string[];
  handlers?: { method: string; path: string; modulePath: string; line: number; endpointId?: string }[];
  upstreamHost: string | null;
  hostStatus: "recorded" | "unavailable" | "withheld";
  apiPaths: string[];
  withheldPaths: number;
  truncatedPaths: number;
}
export interface GatewayRouteReview {
  coordinates?: GatewayRouteCoordinates;
  schema: string;
  document: number;
  line: number;
  name: string | null;
  status: "resolved" | "unresolved" | "ambiguous";
  reason: keyof typeof reasonStatus;
  owners: string[];
}
export interface GatewayFileReview {
  repositoryId: string;
  path: string;
  sha256: string | null;
  diagnostics: string[];
  routes: GatewayRouteReview[];
}
export interface GatewayReview extends GatewaySummary {
  digest: string;
  files: GatewayFileReview[];
}

export function gatewayConnections(files: GatewayFileReview[]) {
  type Declaration = { file: GatewayFileReview; route: GatewayRouteReview };
  const byOwner = new Map<string, Declaration[]>();
  const connections = new Map<GatewayFileReview, Set<string>>();
  const unknown: Declaration[] = [];
  for (const file of files) {
    const targets = new Set<string>();
    connections.set(file, targets);
    for (const route of file.routes) {
      if (route.status !== "resolved" || route.owners.length !== 1) {
        unknown.push({ file, route });
        continue;
      }
      const owner = route.owners[0];
      targets.add(owner);
      if (!byOwner.has(owner)) byOwner.set(owner, []);
      byOwner.get(owner)!.push({ file, route });
    }
  }
  return { byOwner, connections, unknown };
}

export class GatewayInventoryError extends Error {
  constructor() { super("Invalid or unsupported gateway inventory."); }
}

function requireValue(condition: unknown): asserts condition {
  if (!condition) throw new GatewayInventoryError();
}
function record(value: unknown): Record<string, unknown> {
  requireValue(value && typeof value === "object" && !Array.isArray(value));
  return value as Record<string, unknown>;
}
function array(value: unknown, limit: number): unknown[] {
  requireValue(Array.isArray(value) && value.length <= limit);
  return value;
}
function count(value: unknown, minimum = 0): number {
  requireValue(typeof value === "number" && Number.isInteger(value) && value >= minimum && value <= 2_147_483_647);
  return value;
}
function validRepo(value: unknown): value is string {
  return typeof value === "string" && value.length <= 2048 && value.split("/").every(
    (part) => /^[A-Za-z0-9._-]+$/.test(part) && part !== "." && part !== "..",
  );
}
function digest(value: unknown): string {
  requireValue(typeof value === "string" && /^[0-9a-f]{64}$/.test(value));
  return value;
}

function safeLabel(value: string): boolean {
  const sensitive = /(?:^|[-_.])(?:password|passwd|secret|credential|bearer|api[-_]?key|access[-_]?key|(?:refresh[-_]?|access[-_]?|session[-_]?)?token)(?:$|[-_.])|^(?:gh[pousr]_|github_pat_|sk[-_]|a(?:kia|sia)[a-z0-9]{16}$|xox[baprs]-)/i;
  return !sensitive.test(value) && !/^(?:[0-9a-f]{12,}|[0-9a-f]{8}-[0-9a-f-]{20,})$/i.test(value)
    && !(value.length >= 20 && /^[a-z0-9]+$/i.test(value) && /\d/.test(value));
}
function safeHost(value: unknown): value is string {
  return typeof value === "string" && value.length <= 253 && !/[^a-z0-9.-]/.test(value)
    && value.split(".").every((label) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label) && safeLabel(label));
}
function safeApiPath(value: unknown, spring: boolean): value is string {
  if (typeof value !== "string" || value.length > 160 || !value.startsWith("/") || /[^A-Za-z0-9_./{}*-]/.test(value)) return false;
  if (value === "/") return true;
  const path = value.endsWith("/") ? value.slice(0, -1) : value;
  return path.slice(1).split("/").every((part) =>
    (/^[A-Za-z0-9_.-]{1,48}$/.test(part) && part !== "." && part !== ".." && safeLabel(part))
    || (spring && /^(?:\*{1,2}|\{\*?[A-Za-z_][A-Za-z0-9_]{0,31}\})$/.test(part)));
}
function routeCoordinates(value: unknown, schema: string, reason: keyof typeof reasonStatus): GatewayRouteCoordinates | undefined {
  if (value === undefined || value === null) return undefined;
  const data = record(value);
  const hostStatus = data.host_status;
  requireValue(hostStatus === "recorded" || hostStatus === "unavailable" || hostStatus === "withheld");
  const upstreamHost = data.upstream_host;
  requireValue(hostStatus === "recorded" ? safeHost(upstreamHost) : upstreamHost === null);
  const knownHost = reason === "manifest_service_name" || reason === "multiple_manifest_owners" || reason === "no_manifest_owner" || reason === "pool_manifest_owner" || reason === "pool_multiple_owners";
  requireValue(knownHost === (hostStatus !== "unavailable"));
  const apiPaths = array(data.api_paths, 8);
  requireValue(apiPaths.every((item): item is string => safeApiPath(item, schema.startsWith("spring."))) && new Set(apiPaths).size === apiPaths.length);
  const list = (field: string, valid: (item: unknown) => item is string): string[] => {
    const items = array(data[field] === undefined ? [] : data[field], 8);
    requireValue(items.every(valid) && new Set(items).size === items.length);
    return items;
  };
  const httpMethod = (item: unknown): item is string => typeof item === "string" && ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE"].includes(item);
  const methods = list("methods", httpMethod);
  const externalHosts = list("external_hosts", safeHost);
  const poolTargets = list("pool_targets", safeHost);
  requireValue(Boolean(poolTargets.length) === ["pool_manifest_owner", "pool_multiple_owners"].includes(reason));
  const upstreamPaths = list("upstream_paths", (s): s is string => safeApiPath(s, true));
  const handlers = array(data.handlers === undefined ? [] : data.handlers, 8).map(value => {
    const h = record(value);
    requireValue(safeApiPath(h.path, true) && httpMethod(h.method) && methods.includes(h.method)
      && typeof h.module_path === "string" && h.module_path.length <= 256
      && h.module_path.split("/").every(p => /^[A-Za-z0-9_.$-]+$/.test(p) && ![".", "..", ".git"].includes(p)));
    return { method: h.method, path: h.path, modulePath: h.module_path, line: count(h.line, 1) };
  });
  requireValue(!handlers.length || ((reason === "manifest_service_name" || reason === "pool_manifest_owner") &&
    handlers.every(h => upstreamPaths.some(p => p === h.path || (p.endsWith("/**") && h.path.startsWith(p.slice(0, -2)))))));
  return { ...(externalHosts.length && { externalHosts }), ...(methods.length && { methods }),
    ...(poolTargets.length && { poolTargets }), ...(upstreamPaths.length && { upstreamPaths }), ...(handlers.length && { handlers }),
    upstreamHost: upstreamHost as string | null, hostStatus, apiPaths,
    withheldPaths: count(data.withheld_paths), truncatedPaths: count(data.truncated_paths) };
}

function route(value: unknown): GatewayRouteReview {
  const row = record(value);
  const schema = schemas.find((option) => row.schema_path === option);
  requireValue(schema && typeof row.reason === "string" && Object.hasOwn(reasonStatus, row.reason));
  const reason = row.reason as keyof typeof reasonStatus;
  const status = reasonStatus[reason];
  requireValue(row.status === status);
  const name = row.route_name;
  requireValue(name === null || (typeof name === "string" && /^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$/.test(name)));
  const owners = array(row.repository_ids, 4096);
  requireValue(owners.every(validRepo) && new Set(owners).size === owners.length);
  requireValue((reason === "manifest_service_name" || reason === "pool_manifest_owner") ? owners.length === 1
    : (reason === "multiple_manifest_owners" || reason === "pool_multiple_owners") ? owners.length >= 2 : owners.length === 0);
  const coordinates = routeCoordinates(row.coordinates, schema, reason);
  return { ...(coordinates && { coordinates }), schema, name, document: count(row.document, 1), line: count(row.line, 1), status, reason, owners };
}

export function parseGatewayInventory(value: unknown): GatewayReview | null {
  if (value === undefined) return null;
  const input = record(value);
  requireValue(input.version === 1 && (input.input_status === "processed" || input.input_status === "partial"));
  const summary: GatewaySummary = {
    inputStatus: input.input_status, fileCount: 0, resolved: 0, ambiguous: 0, unresolved: 0,
    omittedFiles: count(input.omitted_files), omittedRoutes: count(input.omitted_routes),
  };
  const reportedDigest = digest(input.digest);
  const seenFiles = new Set<string>();
  let routeCount = 0;
  let ownerReferences = 0;
  let ownerCharacters = 0;
  let pathCharacters = 0;
  let hostCharacters = 0;
  const files = array(input.files, 128).map((value): GatewayFileReview => {
    const file = record(value);
    requireValue(file.repository_id === "" || validRepo(file.repository_id));
    const path = file.path;
    requireValue(typeof path === "string" && path.length > 0 && path.length <= 4096
      && !/[\\\x00-\x1f\x7f]/.test(path) && !/^[A-Za-z]:/.test(path)
      && !path.split("/").some((part) => !part || [".", "..", ".git"].includes(part)));
    const key = JSON.stringify([file.repository_id, path]);
    requireValue(!seenFiles.has(key));
    seenFiles.add(key);
    const issues = array(file.diagnostics, 4096).map((issue) => {
      const known = diagnostics.find((item) => item === issue);
      requireValue(known);
      return known;
    });
    const rows = array(file.routes, maxGatewayRoutes - routeCount);
    routeCount += rows.length;
    requireValue(file.sha256 !== null || (rows.length === 0 && issues.includes("unreadable_or_size_limit")));
    const routes = rows.map((value) => {
      const review = route(value);
      if (review.coordinates) {
        for (const path of [...review.coordinates.apiPaths, ...(review.coordinates.upstreamPaths || [])]) pathCharacters += path.length;
        for (const host of [...(review.coordinates.externalHosts || []), ...(review.coordinates.poolTargets || [])]) hostCharacters += host.length;
        requireValue(pathCharacters <= 256 * 1024 && hostCharacters <= 256 * 1024);
      }
      ownerReferences += review.owners.length;
      requireValue(ownerReferences <= maxOwnerReferences);
      // Repository IDs are ASCII. Their text alone must fit the stored detail budget.
      for (const owner of review.owners) ownerCharacters += owner.length;
      requireValue(ownerCharacters <= maxDetailBytes);
      summary[review.status]++;
      return review;
    });
    return { repositoryId: file.repository_id, path, sha256: file.sha256 === null ? null : digest(file.sha256),
      diagnostics: [...new Set(issues)], routes };
  });
  summary.fileCount = files.length;
  if (summary.omittedFiles || summary.omittedRoutes || files.some((file) => file.diagnostics.length))
    requireValue(summary.inputStatus === "partial");
  return { ...summary, digest: reportedDigest, files };
}

export function gatewayStorage(review: GatewayReview) {
  const { files, digest, ...summary } = review;
  const details = JSON.stringify({ digest, files });
  requireValue(new TextEncoder().encode(details).length <= maxDetailBytes);
  return { summary, data: { ...summary, details } };
}

/** Match only persisted endpoints and source identities from this import transaction. */
export function linkedGatewayDetails(
  review: GatewayReview, original: string,
  endpoints: {id: string; repositoryId: string; filePath: string; method: string; path: string; lineStart: number}[],
  sources: Map<string, {repositoryId: string; modulePath: string}>,
): string {
  const lookup = new Map<string, string | null>();
  for (const endpoint of endpoints) {
    const source = sources.get(endpoint.filePath);
    if (!source || source.repositoryId !== endpoint.repositoryId) continue;
    const key = JSON.stringify([source.repositoryId, source.modulePath, endpoint.method, endpoint.path, endpoint.lineStart]);
    lookup.set(key, lookup.has(key) ? null : endpoint.id);
  }
  const files = review.files.map(file => ({...file, routes: file.routes.map(route => {
    const info = route.coordinates;
    if (!info?.handlers?.length || route.status !== "resolved" || route.owners.length !== 1) return route;
    const handlers = info.handlers.map(handler => {
      const key = JSON.stringify([route.owners[0], handler.modulePath, handler.method, handler.path, handler.line]);
      const endpointId = lookup.get(key);
      return endpointId ? {...handler, endpointId} : handler;
    });
    return {...route, coordinates: {...info, handlers}};
  })}));
  const details = JSON.stringify({digest: review.digest, files});
  return new TextEncoder().encode(details).length <= maxDetailBytes ? details : original;
}

export function storedGatewayReview(row: (GatewaySummary & { details: string }) | null): GatewayReview | null {
  if (!row) return null;
  const { digest, files } = JSON.parse(row.details) as Pick<GatewayReview, "digest" | "files">;
  const { inputStatus, fileCount, resolved, ambiguous, unresolved, omittedFiles, omittedRoutes } = row;
  return { inputStatus, fileCount, resolved, ambiguous, unresolved, omittedFiles, omittedRoutes, digest, files };
}
