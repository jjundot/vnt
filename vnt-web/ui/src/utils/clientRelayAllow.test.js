import assert from "node:assert/strict";
import test from "node:test";
import {
  clientRelayAllowErrors,
  formatClientRelayAllowRule,
  parseClientRelayAllowRule,
} from "./clientRelayAllow.js";

test("client_relay_allow parses single CIDR, unidirectional, and bidirectional rules", () => {
  const single = parseClientRelayAllowRule("10.26.1.0/24");
  assert.equal(single.srcKind, "network");
  assert.equal(single.destKind, "any");
  assert.equal(single.bidirectional, true);
  assert.equal(formatClientRelayAllowRule(single), "10.26.1.0/24,0.0.0.0/0,both");

  const uni = parseClientRelayAllowRule("10.26.1.0/24,10.26.2.8");
  assert.equal(uni.bidirectional, false);
  assert.equal(uni.destKind, "ip");
  assert.equal(formatClientRelayAllowRule(uni), "10.26.1.0/24,10.26.2.8");

  const bi = parseClientRelayAllowRule("10.26.1.0/24,*,both");
  assert.equal(bi.destKind, "any");
  assert.equal(bi.bidirectional, true);
  assert.equal(formatClientRelayAllowRule(bi), "10.26.1.0/24,0.0.0.0/0,both");
});

test("client_relay_allow validation flags invalid source and destination addresses", () => {
  const errs = clientRelayAllowErrors([
    {
      id: Symbol(),
      srcKind: "network",
      srcAddress: "999.1.1.1",
      srcPrefix: "24",
      destKind: "any",
      destAddress: "0.0.0.0",
      destPrefix: "0",
      bidirectional: true,
    },
    {
      id: Symbol(),
      srcKind: "ip",
      srcAddress: "10.26.0.5",
      srcPrefix: "32",
      destKind: "network",
      destAddress: "10.26.2.0",
      destPrefix: "40",
      bidirectional: false,
    },
  ]);
  assert.match(errs[0].src, /有效/);
  assert.equal(errs[0].dest, "");
  assert.equal(errs[1].src, "");
  assert.match(errs[1].dest, /0–32/);
});
