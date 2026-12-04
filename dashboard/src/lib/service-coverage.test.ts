import assert from "node:assert/strict";
import test from "node:test";
import { deploymentOperationsPolicy, parsePolicy } from "./operations-policy.ts";
import { serviceCoverage } from "./service-coverage.ts";
import type { ScanHealth } from "./sarif-evidence.ts";

test("route declarations, inaccessible source, and directory coverage remain distinguishable", () => {
  const health: ScanHealth = {status:"completed",scope:"workspace",gaps:[],evaluatedRules:["R"],analyzedFiles:["a","b"],
    analyzedSources:[{repositoryId:"mono",modulePath:"api/app.ts",filePath:"a"},{repositoryId:"mono",modulePath:"api-v2/main.ts",filePath:"b"}],
    repositoryCoverage:[{repositoryId:"edge",analyzedFiles:0,discoveryErrors:0},{repositoryId:"payments",analyzedFiles:0,discoveryErrors:1},{repositoryId:"mono",analyzedFiles:2,discoveryErrors:0}]};
  const sources = [{repository:"edge",path:""},{repository:"payments",path:""},{repository:"mono",path:"api"},{repository:"unknown",path:""}];
  const result = serviceCoverage(health,[{name:"payments",sources}],[{repositoryId:"edge",path:"kong.yml"}])[0];
  assert.equal(result.state,"needs_review");
  const scopes = JSON.parse(result.details);
  assert.deepEqual(scopes.map((s:{state:string; files:number|null}) => [s.state,s.files]), [["gateway_only",0],["complete",1],["discovery_failed",0],["missing_inventory",null]]);
  assert.throws(() => parsePolicy({services:[{name:"svc",sources:[{repository:"service",path:"../"}]}]}));
});

test("project policies round-trip directory scopes and validate deployment defaults", () => {
  assert.equal(deploymentOperationsPolicy('{"approval":"high"}').approval, "high");
  assert.throws(() => deploymentOperationsPolicy('{"approval":"typo"}'));
  const scope = {repository:"service", path:"src/api"};
  for (const sources of [[scope,scope], [{...scope,path:"C:/absolute"}], [{...scope,repository:"pipe|id"}],
    [{...scope,path:"trailing "}], [{...scope,unexpected:1}]]) {
    assert.throws(() => parsePolicy({services:[{name:"app",sources}]}));
  }
  assert.deepEqual(parsePolicy({services:[{name:"app",sources:[scope]}]}).services[0].sources,[scope]);
});
