import test from "node:test";
import assert from "node:assert/strict";
import { newPolicy, formatPolicy, gatewayError, interfaceError, parsePolicy, policyErrors } from "./lanPolicies.js";

const local = "10.26.0.1/24";
const check = (...lines) => policyErrors(lines.map(parsePolicy), local);

test("mixed sources round trip without changing the inclusive range", () => {
  const rule = "192.168.60.2-192.168.60.10,192.168.60.15,192.168.61.0/24 smart 10.26.0.2";
  assert.equal(formatPolicy(parsePolicy(rule)), rule);
  assert.deepEqual(check(rule), [{ sources: ["", "", ""], gateway: "" }]);
});

test("reject malformed IPs, reversed ranges and invalid prefixes", () => {
  for (const source of ["1.2.3", "1.02.3.4", "256.1.1.1", "1.2.3.4-1.2.3.3",
    "1.2.3.4/33", "0.0.0.0/0", "0.0.0.0-255.255.255.255"])
    assert.ok(check(source + " direct")[0].sources[0], source);
  assert.throws(() => parsePolicy("1.2.3.4 unknown"));
});

test("duplicate expanded blocks conflict but narrower exceptions work", () => {
  const range = "192.168.60.2-192.168.60.10 direct";
  assert.ok(check(range, "192.168.60.4/30 direct")[1].sources[0]);
  assert.ok(check("1.2.3.4,1.2.3.4/32 direct")[0].sources[1]);
  assert.equal(check(range, "192.168.60.6 direct")[1].sources[0], "");
});

test("gateway must be a different host on the virtual subnet", () => {
  for (const ip of ["", "10.26.0.1", "10.26.0.0", "10.26.0.255", "10.26.1.1", "127.0.0.1"])
    assert.ok(gatewayError(ip, local));
  assert.equal(gatewayError("10.26.0.2", local), "");
  assert.ok(check("192.168.1.1 lan")[0].gateway);
  assert.equal(check("192.168.1.1 direct")[0].gateway, "");
});

test("tunnel-only policies preserve their required gateway", () => {
  const rule = "192.168.60.15 tunnel 10.26.0.9";
  assert.equal(formatPolicy(parsePolicy(rule)), rule);
  assert.equal(check(rule)[0].gateway, "");
  assert.ok(check("192.168.60.15 tunnel")[0].gateway);
});

test("Global defaults to tunnel-only and both states round-trip", () => {
  const row = newPolicy();
  row.sources[0].address = "192.168.60.15";
  row.mode = "full";
  row.gateway = "10.26.0.9";
  assert.equal(formatPolicy(row), "192.168.60.15 tunnel 10.26.0.9");
  row.tunnelOnly = false;
  const saved = formatPolicy(row);
  assert.equal(saved, "192.168.60.15 full 10.26.0.9");
  assert.equal(parsePolicy(saved).mode, "full");
  assert.equal(parsePolicy(saved).tunnelOnly, false);
  assert.equal(parsePolicy("192.168.60.15 tunnel 10.26.0.9").tunnelOnly, true);
});

test("validate interface names and reject duplicates", () => {
  assert.equal(interfaceError("br-lan", [], 0), "");
  assert.ok(interfaceError("br-lan", ["br-lan"], 1));
  assert.ok(interfaceError("bad iface", [], 0));
});
