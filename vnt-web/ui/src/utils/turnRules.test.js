import assert from "node:assert/strict";
import test from "node:test";
import { formatTurnRule, parseTurnRule, turnRuleErrors } from "./turnRules.js";

test("turn rules parse and format multi-relay priority lists and strict mode", () => {
  const parsed = parseTurnRule("10.26.0.0/16, 10.26.0.2, 10.26.0.3, strict");
  assert.equal(parsed.targetKind, "network");
  assert.equal(parsed.targetAddress, "10.26.0.0");
  assert.equal(parsed.targetPrefix, "16");
  assert.deepEqual(parsed.relays, ["10.26.0.2", "10.26.0.3"]);
  assert.equal(parsed.strict, true);
  assert.equal(formatTurnRule(parsed), "10.26.0.0/16,10.26.0.2,10.26.0.3,strict");

  const host = parseTurnRule("10.26.1.9,10.26.0.4");
  assert.equal(host.targetKind, "ip");
  assert.equal(host.strict, false);
  assert.equal(formatTurnRule(host), "10.26.1.9,10.26.0.4");
});

test("turn rule validation detects invalid IPs, duplicate relays, and conflicting target CIDRs", () => {
  const rows = [
    parseTurnRule("10.26.1.0/24,10.26.0.2,10.26.0.3"),
    parseTurnRule("10.26.1.99/24,10.26.0.4,strict"),
    {
      id: Symbol(),
      targetKind: "network",
      targetAddress: "10.26.2.0",
      targetPrefix: "24",
      relays: ["10.26.0.2", "10.26.0.2", "bad"],
      strict: false,
    },
  ];
  const errs = turnRuleErrors(rows);
  assert.equal(errs[0].target, "");
  assert.match(errs[1].target, /重复且配置冲突/);
  assert.equal(errs[2].relays[0], "");
  assert.match(errs[2].relays[1], /重复/);
  assert.match(errs[2].relays[2], /有效/);
});
