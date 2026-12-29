import assert from "node:assert/strict";
import test from "node:test";
import {
  DEFAULT_DOMESTIC_DNS,
  DEFAULT_OVERSEAS_DNS,
  NEW_CONFIG_TEMPLATE,
  emptyFormData,
  formToToml,
  parseTomlToForm,
} from "./toml.js";

test("DNS addresses work without a separate switch", () => {
  const form = emptyFormData();
  form.dns = ["10.26.0.3", "223.5.5.5"];
  const toml = formToToml(form);
  assert.match(toml, /dns = \["10.26.0.3", "223.5.5.5"\]/);
  assert.doesNotMatch(toml, /dns_tunnel/);
  assert.deepEqual(parseTomlToForm(toml).dns, form.dns);
});

test("clearing DNS preserves an explicit empty list", () => {
  const form = parseTomlToForm('dns = ["10.26.0.3"]');
  form.dns = [" "];
  const toml = formToToml(form);
  assert.match(toml, /dns = \[\]/);
  const parsed = parseTomlToForm(toml);
  assert.deepEqual(parsed.dns, []);
  assert.equal(parsed.dns_explicit, true);
});

test("default DNS is omitted and explicit empty DNS survives editing", () => {
  assert.doesNotMatch(formToToml(emptyFormData()), /^dns\s*=/m);
  assert.match(formToToml(parseTomlToForm("dns = []")), /^dns = \[\]/m);
});

test("an unrelated form edit preserves multiline arrays, explicit defaults, and extension data", () => {
  const source = [
    "# keep this comment",
    "'server' = [",
    "  'tcp://server.example:29872', # primary",
    '  "quic://backup.example:29872",',
    "]",
    "no_nat = false # true is not the value",
    "dns = []",
    'cert_mode = "skip"',
    "[other]",
    'device_name = "not the root device name"',
    "large_integer = 9223372036854775807",
    "decimal = 1.0",
    "",
  ].join("\n");
  const form = parseTomlToForm(source);
  assert.deepEqual(form.server, ["tcp://server.example:29872", "quic://backup.example:29872"]);
  assert.equal(form.no_nat, false);
  assert.equal(form.device_name, "");
  assert.equal(formToToml(form, source), source);
  form.device_name = "updated";
  const saved = formToToml(form, source);
  assert.equal(saved, source.replace("[other]", 'device_name = "updated"\n[other]'));
  assert.equal(parseTomlToForm(saved).device_name, "updated");
});

test("Windows paths and quotes survive both literal input and edited output", () => {
  const path = String.raw`C:\scripts\vnt-event.bat`;
  const source = `event_script = '${path}' # keep\n`;
  const form = parseTomlToForm(source);
  assert.equal(form.event_script, path);
  form.event_script = path + ' "quoted"';
  form.password = "line1\nline2\t\x7f";
  const updated = formToToml(form, source);
  assert.match(updated, /# keep/);
  const parsed = parseTomlToForm(updated);
  assert.equal(parsed.event_script, form.event_script);
  assert.equal(parsed.password, form.password);
});

test("edits the intended fields without rewriting comments or nested names", () => {
  const source = [
    'subscription = "old" # link',
    "compress = true",
    'dns = ["10.26.0.3"]',
    "tunnel_port = 29873 # legacy port",
    "extra.enabled = true",
    '[[extras]]',
    'subscription = "leave me alone"',
    "",
  ].join("\r\n");
  const form = parseTomlToForm(source);
  assert.deepEqual(form.tunnel_addr, ["0.0.0.0:29873"]);
  assert.equal(formToToml(form, source), source);
  form.subscription = "";
  form.compress = false;
  form.dns = [""];
  form.tunnel_addr = ["[::]:29874"];
  const updated = formToToml(form, source);
  assert.doesNotMatch(updated, /subscription = "old"|^tunnel_port\s*=/m);
  assert.match(updated, /compress = false\r\n/);
  assert.match(updated, /dns = \[\]\r\n/);
  assert.match(updated, /# link|# legacy port/);
  assert.match(updated, /extra\.enabled = true/);
  assert.match(updated, /\[\[extras\]\]\r\nsubscription = "leave me alone"/);
  assert.deepEqual(parseTomlToForm(updated).tunnel_addr, ["[::]:29874"]);
});

test("direct_route and geoip fields round-trip cleanly without breaking comments", () => {
  const form = emptyFormData();
  form.direct_route = ["geoip:cn", "192.168.0.0/16"];
  form.geoip_url = "https://mirror.example.com/cn.txt";
  form.geoip_update_interval_hours = 12;
  const toml = formToToml(form);
  assert.match(toml, /direct_route = \["geoip:cn", "192\.168\.0\.0\/16"\]/);
  assert.match(toml, /geoip_url = "https:\/\/mirror\.example\.com\/cn\.txt"/);
  assert.match(toml, /geoip_update_interval_hours = 12/);
  const parsed = parseTomlToForm(toml);
  assert.deepEqual(parsed.direct_route, ["geoip:cn", "192.168.0.0/16"]);
  assert.equal(parsed.geoip_url, "https://mirror.example.com/cn.txt");
  assert.equal(parsed.geoip_update_interval_hours, 12);
});

test("route_policy and domestic/overseas DNS round-trip cleanly", () => {
  const form = emptyFormData();
  form.route_policy = "smart";
  form.domestic_dns = ["223.5.5.5", "119.29.29.29", "114.114.114.114"];
  form.overseas_dns = ["1.1.1.1", "8.8.8.8", "208.67.222.222"];
  form.dns_listen = "127.0.0.1:5353";
  const toml = formToToml(form);
  assert.match(toml, /route_policy = "smart"/);
  assert.match(toml, /domestic_dns = \["223\.5\.5\.5", "119\.29\.29\.29", "114\.114\.114\.114"\]/);
  assert.match(toml, /overseas_dns = \["1\.1\.1\.1", "8\.8\.8\.8", "208\.67\.222\.222"\]/);
  assert.match(toml, /dns_listen = "127\.0\.0\.1:5353"/);
  const parsed = parseTomlToForm(toml);
  assert.equal(parsed.route_policy, "smart");
  assert.deepEqual(parsed.domestic_dns, form.domestic_dns);
  assert.deepEqual(parsed.overseas_dns, form.overseas_dns);
  assert.equal(parsed.dns_listen, "127.0.0.1:5353");
});

test("old LAN fields are ignored on load and removed on save without touching nested keys", () => {
  const source = `# keep
lan_direct_src = ["bad address"]
lan_proxy_src = [
  "192.168.60.100/30"
]
lan_proxy_ifaces = ["vnt_lan"]
[custom]
lan_direct_src = ["keep"]
`;
  const form = parseTomlToForm(source);
  assert.equal("lan_proxy_src" in form, false);
  assert.deepEqual(form.lan_policies, []);
  form.route_policy = "direct";
  form.lan_policies = ["192.168.60.2-192.168.60.10 smart 10.26.0.3"];
  const saved = formToToml(form, source);
  assert.doesNotMatch(saved.split("[custom]")[0], /lan_(direct|proxy)_src/);
  assert.match(saved, /lan_direct_src = \["keep"\]/);
  assert.match(saved, /# keep/);
  assert.deepEqual(parseTomlToForm(saved), form);
  assert.equal(formToToml(form, saved), saved);
});

test("custom direct_domains and overseas_domains round-trip cleanly", () => {
  const form = emptyFormData();
  form.direct_domains = ["cloud.tencent.com", "full:exact.example.cn"];
  form.overseas_domains = ["example-overseas.org"];
  const toml = formToToml(form);
  assert.match(toml, /direct_domains = \["cloud\.tencent\.com", "full:exact\.example\.cn"\]/);
  assert.match(toml, /overseas_domains = \["example-overseas\.org"\]/);
  const parsed = parseTomlToForm(toml);
  assert.deepEqual(parsed.direct_domains, form.direct_domains);
  assert.deepEqual(parsed.overseas_domains, form.overseas_domains);
});

test("LAN source policies round trip and can be cleared", () => {
  const form = emptyFormData();
  form.lan_policies = [
    "192.168.60.2-192.168.60.10 smart 10.26.0.2",
    "192.168.60.2,192.168.60.6 direct",
    "192.168.2.0/24 lan 10.26.0.3",
  ];
  const toml = formToToml(form);
  assert.deepEqual(parseTomlToForm(toml).lan_policies, form.lan_policies);
  form.lan_policies = [];
  assert.doesNotMatch(formToToml(form, toml), /lan_policies/);
});

test("domestic and overseas DNS default to three servers each and save edits cleanly", () => {
  const fresh = emptyFormData();
  assert.deepEqual(fresh.domestic_dns, DEFAULT_DOMESTIC_DNS);
  assert.deepEqual(fresh.overseas_dns, DEFAULT_OVERSEAS_DNS);

  const templateForm = parseTomlToForm(NEW_CONFIG_TEMPLATE);
  assert.deepEqual(templateForm.domestic_dns, DEFAULT_DOMESTIC_DNS);
  assert.deepEqual(templateForm.overseas_dns, DEFAULT_OVERSEAS_DNS);

  const source = 'network_code = "demo"\nroute_policy = "direct"\n';
  const loaded = parseTomlToForm(source);
  assert.deepEqual(loaded.domestic_dns, DEFAULT_DOMESTIC_DNS);
  assert.deepEqual(loaded.overseas_dns, DEFAULT_OVERSEAS_DNS);
  assert.equal(formToToml(loaded, source), source);

  loaded.domestic_dns = ["223.5.5.5", "180.76.76.76", "114.114.114.114"];
  loaded.overseas_dns = ["1.1.1.1", "8.8.4.4", "9.9.9.9"];
  const saved = formToToml(loaded, source);
  assert.match(saved, /domestic_dns = \["223\.5\.5\.5", "180\.76\.76\.76", "114\.114\.114\.114"\]/);
  assert.match(saved, /overseas_dns = \["1\.1\.1\.1", "8\.8\.4\.4", "9\.9\.9\.9"\]/);
  const reparsed = parseTomlToForm(saved);
  assert.deepEqual(reparsed.domestic_dns, loaded.domestic_dns);
  assert.deepEqual(reparsed.overseas_dns, loaded.overseas_dns);
});

test("turn priority rules and client_relay_allow round-trip cleanly", () => {
  const form = emptyFormData();
  form.turn = [
    "10.26.0.0/16,10.26.0.2,10.26.0.3",
    "10.26.1.0/24,10.26.0.2,strict",
  ];
  form.client_relay_allow = [
    "10.26.1.0/24,0.0.0.0/0,both",
    "10.26.2.0/24,10.26.3.0/24",
  ];
  const toml = formToToml(form);
  assert.match(toml, /turn = \["10\.26\.0\.0\/16,10\.26\.0\.2,10\.26\.0\.3", "10\.26\.1\.0\/24,10\.26\.0\.2,strict"\]/);
  assert.match(toml, /client_relay_allow = \["10\.26\.1\.0\/24,0\.0\.0\.0\/0,both", "10\.26\.2\.0\/24,10\.26\.3\.0\/24"\]/);
  const parsed = parseTomlToForm(toml);
  assert.deepEqual(parsed.turn, form.turn);
  assert.deepEqual(parsed.client_relay_allow, form.client_relay_allow);

  parsed.client_relay_allow = [];
  assert.doesNotMatch(formToToml(parsed, toml), /client_relay_allow/);
});
