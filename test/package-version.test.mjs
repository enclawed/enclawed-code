import "./isolation-guard.mjs"; // first: refuses unless no Enclaweder is reachable
// Enclawed Code ships the framework it was built and tested with (./framework, built from the
// vendored enclawed-oss commit; scripts/check-pack.mjs refuses to pack otherwise) and depends on
// no enclawed npm package: npm unpacks every platform's native binaries from a dependency's bundled
// shrinkwrap (4 GB; an install on Termux aborted out of memory). Its own dependencies (ajv, which
// the framework loads) are exact versions, the vendored enclawed-oss's own pins, and its
// npm-shrinkwrap.json pins every package of the tree with its integrity.
import assert from "node:assert/strict";
import fs from "node:fs";
import { test } from "node:test";

const pkg = JSON.parse(fs.readFileSync(new URL("../package.json", import.meta.url), "utf8"));
const shrinkwrap = JSON.parse(fs.readFileSync(new URL("../npm-shrinkwrap.json", import.meta.url), "utf8"));
const vendorPkg = new URL("../vendor/enclawed-oss/package.json", import.meta.url);

test("no enclawed npm dependency; every dependency an exact version, as the shrinkwrap's root has it", () => {
  assert.equal(pkg.dependencies?.enclawed, undefined);
  assert.equal(pkg.optionalDependencies?.enclawed, undefined);
  for (const [name, spec] of Object.entries(pkg.dependencies ?? {})) {
    assert.match(spec, /^\d+\.\d+\.\d+$/, name);
  }
  assert.deepEqual(shrinkwrap.packages[""].dependencies, pkg.dependencies);
  assert.equal(shrinkwrap.packages[""].version, pkg.version);
  assert.ok(pkg.files.includes("framework/"), "the shipped framework is in the package");
});

test("every package of the tree is pinned with its integrity; none is built for one platform", () => {
  const entries = Object.entries(shrinkwrap.packages).filter(([k]) => k !== "");
  assert.ok(entries.length > 0);
  for (const [k, v] of entries) {
    assert.match(v.integrity ?? "", /^sha512-/, k);
    assert.equal(v.os ?? v.cpu ?? null, null, `${k} is built for one platform`);
  }
});

test("ajv satisfies the vendored framework's own range (a caret range: same major, at least its version)", { skip: !fs.existsSync(vendorPkg) && "no vendored enclawed-oss" }, () => {
  const range = JSON.parse(fs.readFileSync(vendorPkg, "utf8")).dependencies.ajv;
  const m = /^\^(\d+)\.(\d+)\.(\d+)$/.exec(range);
  assert.ok(m, `the vendored ajv range ${range} is a caret range`);
  const [maj, min, pat] = pkg.dependencies.ajv.split(".").map(Number);
  const want = m.slice(1).map(Number);
  assert.equal(maj, want[0]);
  assert.ok(min > want[1] || (min === want[1] && pat >= want[2]), `${pkg.dependencies.ajv} is below ${range}`);
});
