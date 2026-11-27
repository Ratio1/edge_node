"""RM-165 Phase 2: RoE targeting values (pinned and vhosted targets, CIDR assets, engagement exclusions, the
window zone, declared source IPs, conditional assets) and the transport pinning that enforces them."""
import copy
from datetime import datetime, timezone
import socket
import unittest
from unittest.mock import patch
from uuid import uuid4

from extensions.business.cybersec.red_mesh.tenancy.assets import canonical_digest, cidr_hosts, normalize_target
from extensions.business.cybersec.red_mesh.tenancy.engagements import (
  EngagementInvalid, check_conditional_cleared, cidr_expansion, engagement_hash, hashed_fields, host_excluded,
  normalize_asset_requests, normalize_declared_source_ips, normalize_exclusions, normalize_local_window,
  normalize_window_tz, target_excluded, validate_engagement)
from extensions.business.cybersec.red_mesh.worker import transport_guard
from extensions.business.cybersec.red_mesh.tenancy.administration import AdministrationDenied
from . import test_tenant_engagements as engagements
from .asset_fixture import pick
from .test_engagement_drafts import COMPLETE, _EngagementDraftCase, ok, refused
from .test_engagement_record import ENGAGEMENT, SHA_A, TENANT, document, record


def network(**keys):
  return {"kind": "network", **keys}


class TestTargetGrammar(unittest.TestCase):
  def test_a_pinned_and_vhosted_network_target_is_accepted_in_its_canonical_form(self):
    self.assertEqual(normalize_target(network(address="shop.example.com", pinIp="198.51.100.7")),
                     network(address="shop.example.com", pinIp="198.51.100.7"))
    self.assertEqual(normalize_target(network(address="198.51.100.7", vhosts=["b.example.com", "A.example.com"])),
                     network(address="198.51.100.7", vhosts=["a.example.com", "b.example.com"]))
    self.assertEqual(normalize_target(network(address="host.example.com", pinIp="10.0.0.5", vhosts=["www.example.com"])),
                     network(address="host.example.com", pinIp="10.0.0.5", vhosts=["www.example.com"]))
    self.assertEqual(normalize_target({"kind": "webapp", "url": "https://app.example.com/", "allowedPathPrefix": "/",
                                       "pinIp": "198.51.100.8"})["pinIp"], "198.51.100.8")

  def test_a_bad_pin_vhost_or_shape_is_refused(self):
    for name, target in (
        ("pin on an IPv4 address", network(address="198.51.100.7", pinIp="198.51.100.7")),
        ("pin not canonical", network(address="a.example.com", pinIp="198.051.100.7")),
        ("pin IPv6", network(address="a.example.com", pinIp="2001:db8::1")),
        ("pin hostname", network(address="a.example.com", pinIp="b.example.com")),
        ("empty vhosts", network(address="198.51.100.7", vhosts=[])),
        ("vhost IPv4", network(address="198.51.100.7", vhosts=["198.51.100.8"])),
        ("vhost equals address", network(address="a.example.com", vhosts=["a.example.com"])),
        ("duplicate vhost", network(address="198.51.100.7", vhosts=["a.example.com", "a.example.com"])),
        ("too many vhosts", network(address="198.51.100.7", vhosts=["v%d.example.com" % n for n in range(33)])),
        ("vhosts not a list", network(address="198.51.100.7", vhosts="a.example.com")),
        ("cidr with vhosts", network(cidr="192.0.2.0/24", vhosts=["a.example.com"])),
        ("cidr with address", network(cidr="192.0.2.0/24", address="192.0.2.1")),
        ("cidr too wide", network(cidr="192.0.0.0/23")),
        ("cidr too narrow", network(cidr="192.0.2.0/31")),
        ("cidr host bits", network(cidr="192.0.2.1/24")),
        ("cidr not canonical", network(cidr="192.0.2.000/24")),
        ("webapp pin on an IP URL", {"kind": "webapp", "url": "https://198.51.100.7/", "allowedPathPrefix": "/",
                                     "pinIp": "198.51.100.7"}),
        ("webapp vhosts", {"kind": "webapp", "url": "https://app.example.com/", "allowedPathPrefix": "/",
                           "vhosts": ["b.example.com"]})):
      with self.subTest(name), self.assertRaises(ValueError):
        normalize_target(target)

  def test_an_existing_target_keeps_its_shape_and_digest(self):
    plain = network(address="192.0.2.10")
    self.assertEqual(normalize_target(plain), plain)
    self.assertEqual(canonical_digest(normalize_target(plain)), canonical_digest({"kind": "network", "address": "192.0.2.10"}))

  def test_a_cidr_expands_to_its_usable_hosts(self):
    self.assertEqual(normalize_target(network(cidr="192.0.2.0/24")), network(cidr="192.0.2.0/24"))
    hosts = cidr_hosts("192.0.2.0/24")
    self.assertEqual((len(hosts), hosts[0], hosts[-1]), (254, "192.0.2.1", "192.0.2.254"))
    self.assertEqual(cidr_hosts("192.0.2.4/30"), ["192.0.2.5", "192.0.2.6"])


class TestExclusions(unittest.TestCase):
  def test_the_canonical_form_is_sorted_unique_and_the_default_is_dropped(self):
    self.assertEqual(normalize_exclusions({"hosts": ["b.example.com", "192.0.2.9", "B.example.com"],
                                           "domains": ["Mail.example.com"], "cidrs": ["10.0.0.0/8"]}),
                     {"hosts": ["192.0.2.9", "b.example.com"], "domains": ["mail.example.com"], "cidrs": ["10.0.0.0/8"]})
    for default in (None, {}, {"hosts": []}, {"hosts": [], "domains": [], "cidrs": []}):
      with self.subTest(default=default):
        self.assertIsNone(normalize_exclusions(default))
    for bad in ({"ports": [25]}, {"cidrs": ["10.0.0.1/8"]}, {"cidrs": ["10.0.0.0/7"]}, {"domains": ["192.0.2.1"]},
                {"hosts": ["bad host"]}, {"hosts": ["h%d.example.com" % n for n in range(257)]}, ["192.0.2.9"]):
      with self.subTest(bad=bad), self.assertRaises(EngagementInvalid) as caught:
        normalize_exclusions(bad)
      self.assertEqual(caught.exception.code, "exclusions_invalid")

  def test_a_domain_excludes_itself_and_its_subdomains_on_a_label_boundary(self):
    rules = normalize_exclusions({"domains": ["mail.example.com"], "hosts": ["192.0.2.9"], "cidrs": ["10.1.0.0/16"]})
    for host, expected in (("mail.example.com", True), ("smtp.mail.example.com", True), ("gmail.example.com", False),
                           ("example.com", False), ("192.0.2.9", True), ("192.0.2.10", False), ("10.1.4.4", True)):
      with self.subTest(host=host):
        self.assertEqual(host_excluded(host, rules), expected)
    self.assertFalse(host_excluded("anything.example", None))

  def test_a_target_is_excluded_by_its_address_pin_vhost_or_url_host_and_a_cidr_only_when_wholly_covered(self):
    rules = normalize_exclusions({"hosts": ["198.51.100.66"], "domains": ["blocked.example.com"],
                                  "cidrs": ["192.0.2.0/25"]})
    self.assertTrue(target_excluded(network(address="198.51.100.66"), rules))
    self.assertTrue(target_excluded(network(address="a.example.com", pinIp="198.51.100.66"), rules))
    self.assertTrue(target_excluded(network(address="198.51.100.7", vhosts=["x.blocked.example.com"]), rules))
    self.assertTrue(target_excluded({"kind": "webapp", "url": "https://blocked.example.com/", "allowedPathPrefix": "/"},
                                    rules))
    self.assertTrue(target_excluded(network(cidr="192.0.2.0/26"), rules))
    self.assertFalse(target_excluded(network(cidr="192.0.2.0/24"), rules))
    self.assertFalse(target_excluded(network(address="198.51.100.7"), rules))
    # The partly covered CIDR loses the covered hosts at expansion.
    self.assertEqual(cidr_expansion("192.0.2.0/24", rules), ["192.0.2.%d" % n for n in range(128, 255)])
    self.assertEqual(len(cidr_expansion("192.0.2.0/24", None)), 254)


class TestWindowZoneAndSources(unittest.TestCase):
  def test_the_zone_is_an_iana_name_and_utc_is_the_absent_default(self):
    self.assertEqual(normalize_window_tz("Europe/Bucharest"), "Europe/Bucharest")
    for default in (None, "", "UTC"):
      self.assertIsNone(normalize_window_tz(default))
    for bad in ("Etc/UTC", "Zulu", "GMT", "Etc/GMT", "Etc/GMT0", "GMT0", "Greenwich", "Etc/Greenwich", "Etc/GMT+0",
                "Etc/GMT-0", "GMT+0", "GMT-0", "Mars/Olympus", "../etc/passwd", "/etc/localtime", 5, "Europe/" + "x" * 80):
      with self.subTest(bad=bad), self.assertRaises(EngagementInvalid) as caught:
        normalize_window_tz(bad)
      self.assertEqual(caught.exception.code, "window_tz_invalid")

  def test_a_local_window_is_converted_to_utc_and_a_dst_gap_or_fold_is_refused(self):
    self.assertEqual(normalize_local_window("2026-07-01T09:00:00", "2026-07-01T17:00:00", "Europe/Bucharest"),
                     ("2026-07-01T06:00:00Z", "2026-07-01T14:00:00Z"))
    # A `Z` instant is accepted beside a local one; without a zone a local time is refused as today.
    self.assertEqual(normalize_local_window("2026-07-01T06:00:00Z", "2026-07-01T17:00:00", "Europe/Bucharest"),
                     ("2026-07-01T06:00:00Z", "2026-07-01T14:00:00Z"))
    with self.assertRaises(EngagementInvalid) as caught:
      normalize_local_window("2026-07-01T09:00:00", "2026-07-02T09:00:00", None)
    self.assertEqual(caught.exception.code, "window_invalid")
    for gap_or_fold in ("2026-03-29T03:30:00", "2026-10-25T03:30:00"):
      with self.subTest(local=gap_or_fold), self.assertRaises(EngagementInvalid) as caught:
        normalize_local_window(gap_or_fold, "2026-12-01T00:00:00", "Europe/Bucharest")
      self.assertEqual(caught.exception.code, "window_local_time_invalid")

  def test_declared_source_ips_are_global_canonical_ipv4_sorted_and_unique(self):
    self.assertEqual(normalize_declared_source_ips(["9.9.9.9", "8.8.8.8"]), ["8.8.8.8", "9.9.9.9"])
    self.assertIsNone(normalize_declared_source_ips(None))
    self.assertIsNone(normalize_declared_source_ips([]))
    for bad in (["10.0.0.1"], ["192.168.1.1"], ["8.8.8.08"], ["2001:4860::8888"], ["8.8.8.8", "8.8.8.8"],
                ["8.8.8.%d" % n for n in range(1, 34)], "8.8.8.8"):
      with self.subTest(bad=bad), self.assertRaises(EngagementInvalid) as caught:
        normalize_declared_source_ips(bad)
      self.assertEqual(caught.exception.code, "declared_source_ips_invalid")


def scoped_record(**changes):
  """A `/6` row (scope keys on every asset) carrying `changes`."""
  assets = copy.deepcopy(record()["assets"])
  assets[0].update(authorized_ports="all", authorized_tests="all")
  assets[1].update(authorized_tests="all")
  return record(**{"assets": assets, **changes})


class TestEngagementRoeKeys(unittest.TestCase):
  ROE = {"exclusions": {"hosts": ["198.51.100.66"]}, "window_tz": "Europe/Bucharest",
         "declared_source_ips": ["8.8.8.8"]}

  def test_a_row_without_the_keys_hashes_as_before_and_each_key_enters_the_hash(self):
    base = scoped_record()
    self.assertEqual(set(hashed_fields(base)) & set(self.ROE), set())
    for key, value in self.ROE.items():
      with self.subTest(key=key):
        row = scoped_record(**{key: value})
        self.assertEqual(hashed_fields(row)[key], value)
        self.assertNotEqual(row["engagement_hash"], base["engagement_hash"])
        validate_engagement(row, (TENANT, ENGAGEMENT))

  def test_a_key_on_a_v4_row_or_at_its_default_is_refused(self):
    for key, value in self.ROE.items():
      with self.subTest(key=key), self.assertRaises(ValueError):
        validate_engagement(record(**{key: value}), (TENANT, ENGAGEMENT))
    for key, value in (("exclusions", {"hosts": []}), ("window_tz", "UTC"), ("declared_source_ips", [])):
      with self.subTest(default=key), self.assertRaises(ValueError):
        validate_engagement(scoped_record(**{key: value}), (TENANT, ENGAGEMENT))

  def test_a_conditional_entry_holds_true_only_on_a_scoped_entry(self):
    row = scoped_record()
    row["assets"][0]["conditional"] = True
    row["engagement_hash"] = engagement_hash(row)
    validate_engagement(row, (TENANT, ENGAGEMENT))
    self.assertNotEqual(row["engagement_hash"], scoped_record()["engagement_hash"])
    for value, base in ((False, scoped_record()), (True, record())):
      bad = copy.deepcopy(base)
      bad["assets"][0]["conditional"] = value
      bad["engagement_hash"] = engagement_hash(bad)
      with self.subTest(value=value), self.assertRaises(ValueError):
        validate_engagement(bad, (TENANT, ENGAGEMENT))

  def test_a_request_keeps_conditional_true_and_drops_false(self):
    asset = "ta_00000001-0000-4000-8000-000000000000"
    self.assertEqual(normalize_asset_requests([{"asset_id": asset, "conditional": True}]),
                     [{"asset_id": asset, "conditional": True}])
    self.assertEqual(normalize_asset_requests([{"asset_id": asset, "conditional": False}]), [{"asset_id": asset}])
    self.assertEqual(normalize_asset_requests([{"asset_id": asset, "conditional": False}], keep_all=True),
                     [{"asset_id": asset, "conditional": False}])
    with self.assertRaises(EngagementInvalid) as caught:
      normalize_asset_requests([{"asset_id": asset, "conditional": "yes"}])
    self.assertEqual(caught.exception.code, "conditional_invalid")

  def test_clearing_a_conditional_flag_needs_a_new_agreement_document(self):
    superseded = scoped_record()
    superseded["assets"][0]["conditional"] = True
    cleared = copy.deepcopy(superseded["assets"])
    del cleared[0]["conditional"]
    with self.assertRaises(EngagementInvalid) as caught:
      check_conditional_cleared(cleared, superseded, superseded["documents"])
    self.assertEqual(caught.exception.code, "confirmation_document_required")
    # A `third_party_consent` or the superseded agreement again is no confirmation; a new agreement is.
    with self.assertRaises(EngagementInvalid):
      check_conditional_cleared(cleared, superseded, [document(1, SHA_A), document(2, "d" * 64, "third_party_consent")])
    check_conditional_cleared(cleared, superseded, [document(1, SHA_A), document(2, "d" * 64)])
    # Keeping the flag needs nothing.
    check_conditional_cleared(superseded["assets"], superseded, superseded["documents"])


class TestTransportPinning(unittest.TestCase):
  def setUp(self):
    transport_guard._install()  # the resolver wrapper, so a patched `_real_getaddrinfo` is the only DNS
    self.addCleanup(transport_guard.activate, None)

  def test_a_pinned_name_resolves_to_its_pin_without_dns(self):
    policy = transport_guard.TransportPolicy("shop.example.com", pins={"shop.example.com": "127.0.0.1",
                                                                       "www.example.com": "127.0.0.1"})
    transport_guard.activate(policy)
    with patch.object(transport_guard, "_real_getaddrinfo", side_effect=AssertionError("DNS asked")):
      answer = socket.getaddrinfo("WWW.example.com", 443, 0, socket.SOCK_STREAM)
      self.assertEqual({entry[4] for entry in answer}, {("127.0.0.1", 443)})
      self.assertEqual(policy.check(("shop.example.com", 80)), ("127.0.0.1", 80))
    self.assertEqual(policy.allowed, frozenset({"127.0.0.1"}))

  def test_a_connect_ip_outside_the_pinned_target_aborts(self):
    policy = transport_guard.TransportPolicy("shop.example.com", pins={"shop.example.com": "198.51.100.7"})
    with self.assertRaises(transport_guard.TransportDenied):
      policy.check(("198.51.100.8", 443))
    self.assertEqual(policy.refused[-1]["reason"], "out_of_scope")

  def test_an_excluded_address_or_name_is_refused_before_any_packet(self):
    rules = normalize_exclusions({"hosts": ["192.0.2.9"], "domains": ["blocked.example.com"]})
    policy = transport_guard.TransportPolicy(None, hosts=["192.0.2.8", "192.0.2.9"], exclusions=rules)
    self.assertEqual(policy.allowed, frozenset({"192.0.2.8"}))
    with patch.object(transport_guard, "_real_getaddrinfo", side_effect=AssertionError("DNS asked")):
      for address in (("192.0.2.9", 25), ("a.blocked.example.com", 443)):
        with self.subTest(address=address), self.assertRaises(transport_guard.TransportDenied):
          policy.check(address)
    self.assertEqual([entry["reason"] for entry in policy.refused], ["exclusion", "exclusion"])

  def test_an_unpinned_hostname_is_checked_against_the_exclusions_only(self):
    rules = normalize_exclusions({"cidrs": ["203.0.113.0/24"]})
    answers = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("203.0.113.5", 0))]
    with patch.object(transport_guard, "_real_getaddrinfo", return_value=answers):
      policy = transport_guard.TransportPolicy("app.example.com", exclusions=rules, scoped=False)
      transport_guard.activate(policy)
      with self.assertRaises(transport_guard.TransportDenied):
        policy.check(("app.example.com", 443))
      self.assertEqual(policy.refused[-1]["reason"], "exclusion")
      answers[0] = (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("198.51.100.20", 0))
      self.assertEqual(policy.check(("app.example.com", 443)), ("198.51.100.20", 443))  # not scoped: any other IP


  def _server(self, reply):
    import threading
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("127.0.0.1", 0))
    server.listen(2)
    self.addCleanup(server.close)
    seen = []

    def serve():
      conn, _ = server.accept()
      with conn:
        conn.settimeout(3)
        seen.append(conn.recv(4096))
        if reply:
          conn.sendall(reply)
    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    return server.getsockname()[1], seen, thread

  def test_http_sends_the_pinned_name_as_host_and_tls_sends_it_as_sni_to_the_pin(self):
    import requests
    transport_guard.activate(transport_guard.policy_for(
      {"target_pin_ip": "127.0.0.1", "target_vhosts": ["www.shop.example.test"]}, "shop.example.test",
      roe_strict=False))
    with patch.object(transport_guard, "_real_getaddrinfo", side_effect=AssertionError("DNS asked")):
      port, seen, thread = self._server(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
      self.assertEqual(requests.get(f"http://www.shop.example.test:{port}/", timeout=3).status_code, 204)
      thread.join(3)
      self.assertIn(f"Host: www.shop.example.test:{port}".encode(), seen[0])
      port, seen, thread = self._server(b"")
      with self.assertRaises(requests.exceptions.RequestException):
        requests.get(f"https://shop.example.test:{port}/", timeout=3)
      thread.join(3)
      self.assertIn(b"shop.example.test", seen[0])  # the ClientHello's server_name extension

  def test_a_lax_job_without_targeting_keys_gets_no_policy(self):
    self.assertIsNone(transport_guard.policy_for({}, "192.0.2.1", roe_strict=False))
    self.assertIsNotNone(transport_guard.policy_for({}, "192.0.2.1", roe_strict=True))

  def test_the_job_policy_pins_the_name_and_each_vhost_to_the_connect_ip(self):
    policy = transport_guard.policy_for({"target_pin_ip": "198.51.100.7", "target_vhosts": ["www.example.com"]},
                                        "shop.example.com", roe_strict=False, user_agent="RedMesh (job j)")
    self.assertEqual(policy.pins, {"shop.example.com": "198.51.100.7", "www.example.com": "198.51.100.7"})
    self.assertEqual((policy.allowed, policy.scoped, policy.user_agent), (frozenset({"198.51.100.7"}), True, ""))
    vhosted = transport_guard.policy_for({"target_vhosts": ["a.example.com"]}, "192.0.2.4", roe_strict=True,
                                         user_agent="RedMesh (job j)")
    self.assertEqual((vhosted.pins, vhosted.user_agent), ({"a.example.com": "192.0.2.4"}, "RedMesh (job j)"))
    # A CIDR job is scoped to its expansion; an unpinned name with exclusions only is not scoped.
    cidr = transport_guard.policy_for({"target_hosts": ["192.0.2.1", "192.0.2.2"]}, "192.0.2.0/30", roe_strict=False)
    self.assertEqual(cidr.allowed, frozenset({"192.0.2.1", "192.0.2.2"}))
    with patch.object(transport_guard, "_real_getaddrinfo", return_value=[]):
      lax = transport_guard.policy_for({"engagement_exclusions": {"hosts": ["192.0.2.9"]}}, "app.example.com",
                                       roe_strict=False)
    self.assertFalse(lax.scoped)


class TestTargetSnapshot(unittest.TestCase):
  def _config(self, target, **fields):
    from .test_tenant_execution_effects import context
    return {"scan_type": "network", "target": target.get("address", target.get("cidr")),
            "execution_binding": context(target).build_binding("launcher", ["node-1"]).to_dict(), **fields}

  def test_the_snapshot_carries_the_pin_vhosts_and_the_cidr_expansion_minus_exclusions(self):
    from extensions.business.cybersec.red_mesh.tenancy.effective_targets import target_snapshot
    self.assertEqual(target_snapshot(network(address="192.0.2.1")), {})
    self.assertEqual(target_snapshot(network(address="a.example.com", pinIp="192.0.2.1", vhosts=["b.example.com"])),
                     {"target_pin_ip": "192.0.2.1", "target_vhosts": ["b.example.com"]})
    self.assertEqual(target_snapshot(network(cidr="192.0.2.0/30"), {"hosts": ["192.0.2.1"]}),
                     {"target_hosts": ["192.0.2.2"]})

  def test_a_snapshot_that_differs_from_the_bound_target_is_refused(self):
    from extensions.business.cybersec.red_mesh.tenancy.effective_targets import validate_effective_config
    pinned = network(address="a.example.com", pinIp="192.0.2.1")
    validate_effective_config(self._config(pinned, target_pin_ip="192.0.2.1"))
    cidr = network(cidr="192.0.2.0/30")
    validate_effective_config(self._config(cidr, target_hosts=["192.0.2.1", "192.0.2.2"]))
    validate_effective_config(self._config(cidr, target_hosts=["192.0.2.2"],
                                           engagement_exclusions={"hosts": ["192.0.2.1"]}))
    for name, config in (
        ("pin dropped", self._config(pinned)),
        ("pin changed", self._config(pinned, target_pin_ip="192.0.2.9")),
        ("vhost added", self._config(pinned, target_pin_ip="192.0.2.1", target_vhosts=["evil.example.com"])),
        ("host widened", self._config(cidr, target_hosts=["192.0.2.1", "192.0.2.2", "192.0.2.3"])),
        ("pin on a plain target", self._config(network(address="192.0.2.1"), target_pin_ip="192.0.2.1"))):
      with self.subTest(name), self.assertRaises(ValueError):
        validate_effective_config(config)

  def test_the_new_fields_survive_jobconfig(self):
    from extensions.business.cybersec.red_mesh.models.archive import JobConfig
    from .test_jobconfig_engagement import _base_jobconfig_kwargs
    fields = {"target_pin_ip": "192.0.2.1", "target_vhosts": ["b.example.com"], "target_hosts": ["192.0.2.2"],
              "engagement_exclusions": {"hosts": ["192.0.2.1"]}, "engagement_declared_source_ips": ["8.8.8.8"]}
    config = JobConfig.from_dict({**JobConfig(**_base_jobconfig_kwargs()).to_dict(), **fields}).to_dict()
    self.assertEqual({key: config.get(key) for key in fields}, fields)



class TestEngagementRoeService(unittest.TestCase):
  """RM-165 through the real service and CStore store: write, read, admission."""
  setUp_engagements = engagements.TestTenantEngagements.setUp
  new_tenant = engagements.TestTenantEngagements.new_tenant
  fields = engagements.TestTenantEngagements.fields
  default_assets = engagements.TestTenantEngagements.default_assets
  create = engagements.TestTenantEngagements.create
  refused = engagements.TestTenantEngagements.refused

  def setUp(self):
    self.setUp_engagements()
    self.service.clock = lambda: datetime(2026, 10, 15, tzinfo=timezone.utc)
    self.service.configured_peers_reader = lambda: ["node-a"]
    self.assertTrue(self.service.set_tenant_node_assignment(self.actor, self.tenant, "node-a", True)["success"])

  def roe(self, **changes):
    self.request = str(uuid4())
    return self.create(**changes)

  def test_the_keys_are_stored_hashed_and_returned_and_an_absent_key_changes_nothing(self):
    plain = self.roe()["data"]
    self.assertFalse({"exclusions", "windowTz", "declaredSourceIps"} & set(plain))
    created = self.roe(exclusions={"hosts": ["198.51.100.66"]}, window_tz="Europe/Bucharest",
                       valid_from="2026-10-01T09:00:00", valid_until="2026-10-31T18:00:00",
                       declared_source_ips=["8.8.8.8"])
    self.assertTrue(created["success"], created)
    data = created["data"]
    self.assertEqual((data["exclusions"], data["windowTz"], data["declaredSourceIps"], data["validFrom"],
                      data["validUntil"]),
                     ({"hosts": ["198.51.100.66"]}, "Europe/Bucharest", ["8.8.8.8"], "2026-10-01T06:00:00Z",
                      "2026-10-31T16:00:00Z"))
    # The default named in a request is dropped before storage.
    defaults = self.roe(exclusions={"hosts": []}, window_tz="UTC", declared_source_ips=[])["data"]
    self.assertFalse({"exclusions", "windowTz", "declaredSourceIps"} & set(defaults))

  def test_refusals(self):
    for changes, error in (({"exclusions": {"hosts": ["bad host"]}}, "exclusions_invalid"),
                           ({"window_tz": "Etc/UTC"}, "window_tz_invalid"),
                           ({"window_tz": "Europe/Bucharest", "valid_from": "2026-03-29T03:30:00",
                             "valid_until": "2026-10-31T00:00:00Z"}, "window_local_time_invalid"),
                           ({"declared_source_ips": ["10.0.0.1"]}, "declared_source_ips_invalid"),
                           # The fixture's network asset is 192.0.2.10.
                           ({"exclusions": {"cidrs": ["192.0.2.0/24"]}}, "asset_excluded")):
      with self.subTest(error=error):
        self.refused(self.roe(**changes), 400, error)

  def test_a_conditional_asset_is_listed_and_refused_at_launch_while_the_others_launch(self):
    created = self.roe(assets=[pick(self.net, conditional=True), pick(self.web), pick(self.model)])["data"]
    self.assertEqual([entry.get("conditional", False) for entry in created["assets"]], [True, False, False])
    with self.assertRaises(AdministrationDenied) as caught:
      self.service.resolve_execution_admission(self.actor, self.tenant, created["engagementId"], "ea_1")
    self.assertEqual((caught.exception.status_code, caught.exception.error), (400, "asset_conditional"))
    self.service.resolve_execution_admission(self.actor, self.tenant, created["engagementId"], "ea_2")

  def test_declared_source_ips_hold_the_launch_to_nodes_whose_egress_is_declared(self):
    directory = {"node-a": {"alias": "a", "tags": [], "ip": "9.9.9.9"}}
    self.service.node_directory_reader = lambda addresses: {address: directory[address] for address in addresses
                                                            if address in directory}
    created = self.roe(declared_source_ips=["8.8.8.8"])["data"]
    nodes = self.service.get_engagement_launch_nodes(self.actor, self.tenant, created["engagementId"])["data"]["nodes"]
    self.assertEqual([(node["eligible"], node["reason"]) for node in nodes], [(False, "egress_not_declared")])
    with self.assertRaises(AdministrationDenied) as caught:
      self.service.resolve_execution_admission(self.actor, self.tenant, created["engagementId"], "ea_1",
                                               selected_peers=["node-a"])
    self.assertEqual(caught.exception.details["nodes"], [{"nodeAddress": "node-a", "reason": "egress_not_declared", "alias": "a"}])
    del directory["node-a"]["ip"]
    nodes = self.service.get_engagement_launch_nodes(self.actor, self.tenant, created["engagementId"])["data"]["nodes"]
    self.assertEqual(nodes[0]["reason"], "egress_unknown")
    directory["node-a"]["ip"] = "8.8.8.8"
    context = self.service.resolve_execution_admission(self.actor, self.tenant, created["engagementId"], "ea_1")
    self.assertEqual(context.to_dict()["engagement"]["declared_source_ips"], ["8.8.8.8"])
    # Without declared IPs a node with no published IP launches as before.
    del directory["node-a"]["ip"]
    self.service.resolve_execution_admission(self.actor, self.tenant, self.roe()["data"]["engagementId"], "ea_1")

  def test_the_admission_facts_carry_the_exclusions(self):
    created = self.roe(exclusions={"domains": ["mail.example.com"]})["data"]
    facts = self.service.resolve_execution_admission(self.actor, self.tenant, created["engagementId"], "ea_1")
    self.assertEqual(facts.to_dict()["engagement"]["exclusions"], {"domains": ["mail.example.com"]})


class TestWorkerStart(unittest.TestCase):
  """`_require_worker_execution`, which every network and graybox worker passes before its first packet."""

  def _owner(self, ip, target=None, facts=None):
    from types import SimpleNamespace
    from unittest.mock import MagicMock
    from .test_api import TestPhase1ConfigCID
    from .test_tenant_execution_effects import context
    TestPhase1ConfigCID._mock_plugin_modules()
    from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin
    target = target or network(address="192.0.2.1")
    binding = context(target).build_binding("launcher", ["node-1"]).to_dict()
    record = {"job_id": "job", "job_pass": 1, "execution_binding": binding, "job_status": "RUNNING",
              "scan_type": target["kind"], "workers": {"node-1": {"assignment_revision": 1}}}
    repo, service = MagicMock(), MagicMock()
    repo.get_job.return_value = record
    if isinstance(facts, Exception):
      service.engagement_snapshot_facts.side_effect = facts
    else:
      service.engagement_snapshot_facts.return_value = {} if facts is None else facts
    owner = SimpleNamespace(_get_job_state_repository=lambda: repo, _execution_service=lambda: service,
                            ee_addr="node-1", cfg_instance_id="instance",
                            global_shmem={"location_data": {"ip": ip}})
    owner._execution_operation_allowed = lambda *args, **kwargs: PentesterApi01Plugin._execution_operation_allowed(
      owner, *args, **kwargs)
    config = ({"execution_binding": binding, "scan_type": "webapp", "target_url": target["url"]}
              if target["kind"] == "webapp" else
              {"execution_binding": binding, "scan_type": "network", "target": target.get("address", target.get("cidr"))})
    run = lambda extra: PentesterApi01Plugin._require_worker_execution(
      owner, "job", {**config, **extra}, execution_identity=("job", 1, "node-1", 1))
    return run

  def test_a_node_whose_egress_is_not_declared_does_not_start_its_part(self):
    declared = {"declared_source_ips": ["8.8.8.8"]}
    self._owner("8.8.8.8", facts=declared)({"engagement_declared_source_ips": ["8.8.8.8"]})
    self._owner(None)({})  # no declared IPs: unchanged
    for ip in ("9.9.9.9", None):
      with self.subTest(ip=ip), self.assertRaises(ValueError):
        self._owner(ip, facts=declared)({"engagement_declared_source_ips": ["8.8.8.8"]})

  def test_a_graybox_job_whose_pin_differs_from_the_binding_is_refused(self):
    pinned = {"kind": "webapp", "url": "https://app.example.com/", "allowedPathPrefix": "/", "pinIp": "198.51.100.7"}
    self._owner(None, pinned)({"target_pin_ip": "198.51.100.7"})
    for name, extra in (("changed", {"target_pin_ip": "198.51.100.9"}), ("dropped", {})):
      with self.subTest(name), self.assertRaises(ValueError):
        self._owner(None, pinned)(extra)

  def test_the_exclusions_and_declared_ips_must_be_the_bound_engagements(self):
    cidr = network(cidr="192.0.2.0/30")
    facts = {"exclusions": {"hosts": ["192.0.2.1"]}, "declared_source_ips": ["8.8.8.8"]}
    good = {"engagement_exclusions": {"hosts": ["192.0.2.1"]}, "engagement_declared_source_ips": ["8.8.8.8"],
            "target_hosts": ["192.0.2.2"]}
    self._owner("8.8.8.8", cidr, facts)(good)
    for name, extra in (
        ("exclusions dropped and hosts widened", {**good, "engagement_exclusions": None,
                                                  "target_hosts": ["192.0.2.1", "192.0.2.2"]}),
        ("declared IPs dropped", {key: value for key, value in good.items()
                                  if key != "engagement_declared_source_ips"})):
      with self.subTest(name), self.assertRaises(ValueError):
        self._owner("8.8.8.8", cidr, facts)(extra)

  def test_a_failed_engagement_read_refuses_the_start(self):
    for name, facts in (("store error", RuntimeError("store down")), ("not a mapping", ["192.0.2.1"])):
      with self.subTest(name), self.assertRaises(ValueError):
        self._owner(None, facts=facts)({})


class TestWebSchemeFromTls(unittest.TestCase):
  def test_the_scheme_is_https_on_any_port_the_fingerprint_saw_speak_tls(self):
    from types import SimpleNamespace
    from extensions.business.cybersec.red_mesh.worker.web.discovery import web_base_url, web_scheme
    worker = SimpleNamespace(state={"port_protocols": {2083: "https", 2082: "http", 80: "https", "9090": "https",
                                                       443: "http", 8443: "unknown"}})
    self.assertEqual([web_scheme(worker, port) for port in (443, 8443, 2083, 2082, 80, 9090, 5986)],
                     ["http", "https", "https", "http", "http", "https", "http"])
    self.assertEqual([web_scheme(SimpleNamespace(), port) for port in (443, 8443, 2083)],
                     ["https", "https", "http"])  # no fingerprint: as before
    self.assertEqual(web_base_url("h.example", 2083, "https"), "https://h.example:2083")
    self.assertEqual(web_base_url("h.example", 443), "https://h.example")
    self.assertEqual(web_base_url("h.example", 443, "http"), "http://h.example:443")
    self.assertEqual(web_base_url("h.example", 80, "http"), "http://h.example")

  def test_a_443_the_fingerprint_marks_plain_http_gets_http_requests(self):
    import requests
    worker = _plain_worker([443])
    worker.state["port_protocols"] = {443: "http"}
    seen = []

    def record(url, *args, **kwargs):
      seen.append(url)
      raise requests.ConnectionError("recorded")
    for module in ("hardening", "injection", "api_exposure", "discovery"):
      with self.subTest(module=module), patch(
          f"extensions.business.cybersec.red_mesh.worker.web.{module}.requests.get", side_effect=record), patch(
          f"extensions.business.cybersec.red_mesh.worker.web.{module}.requests.request", side_effect=record,
          create=True):
        seen.clear()
        for method in [name for name in dir(worker) if name.startswith("_web_test_")
                       and getattr(type(worker), name).__module__.endswith("." + module)][:6]:
          try:
            getattr(worker, method)("h.example", 443)
          except Exception:
            pass
        self.assertTrue(seen, module)
        self.assertTrue(all(url.startswith("http://h.example:443") for url in seen), seen)

  def test_a_silent_port_that_answers_only_tls_is_fingerprinted_https(self):
    import ssl
    import threading
    from .test_response_fingerprint import _TlsPeer
    context = _TlsPeer._server_context()
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("127.0.0.1", 0))
    server.listen(16)
    self.addCleanup(server.close)
    port = server.getsockname()[1]

    def handle(conn):
      try:
        conn.settimeout(2)
        with context.wrap_socket(conn, server_side=True) as tls:
          tls.recv(1024)
          tls.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
      except (OSError, ssl.SSLError):
        conn.close()

    def serve():
      while True:
        try:
          conn, _ = server.accept()
        except OSError:
          return
        threading.Thread(target=handle, args=(conn,), daemon=True).start()
    threading.Thread(target=serve, daemon=True).start()
    worker = _plain_worker([port], target="127.0.0.1")
    worker._target_timeout = lambda value: 0.3
    worker.state.update(open_ports=[port], port_protocols={port: "unknown"}, port_banner_confirmed={})
    worker._active_fingerprint_ports()
    self.assertEqual(worker.state["port_protocols"][port], "https")

  def test_an_unidentified_port_that_completes_a_tls_handshake_and_answers_http_is_https(self):
    from extensions.business.cybersec.red_mesh.worker.pentest_worker import PentestLocalWorker
    probe = PentestLocalWorker._tls_http_probe
    with patch("ssl.SSLContext.wrap_socket") as wrap, patch("socket.socket.connect"):
      wrap.return_value.recv.return_value = b"HTTP/1.1 200 OK\r\n"
      self.assertEqual(probe(SimpleWorker(), "h.example", 2083), (True, True))
      self.assertEqual(wrap.call_args.kwargs["server_hostname"], "h.example")
      wrap.side_effect = __import__("ssl").SSLError("no tls")
      self.assertEqual(probe(SimpleWorker(), "h.example", 2083), (False, False))


def _plain_worker(ports, target="h.example"):
  """A lax network worker (no execution config), every feature enabled."""
  from unittest.mock import MagicMock
  from extensions.business.cybersec.red_mesh.constants import NETWORK_FEATURE_METHODS
  from extensions.business.cybersec.red_mesh.worker.pentest_worker import PentestLocalWorker
  from .test_probes import DummyOwner
  worker = PentestLocalWorker(owner=DummyOwner(), target=target, job_id="job-165", initiator="init@example",
                              local_id_prefix="1", worker_target_ports=list(ports),
                              enabled_features=list(NETWORK_FEATURE_METHODS))
  worker.stop_event = MagicMock()
  worker.stop_event.is_set.return_value = False
  return worker


class TestPinnedWiring(unittest.TestCase):
  """Each wiring line of the pin: removing it fails one of these."""

  def setUp(self):
    transport_guard._install()
    self.addCleanup(transport_guard.activate, None)

  def test_the_reverse_dns_of_the_dns_probe_is_skipped_for_a_pinned_name(self):
    worker = _plain_worker([53])
    worker._target_timeout = lambda value: 0.05
    transport_guard.activate(transport_guard.policy_for({"target_pin_ip": "127.0.0.1"}, "ns.example.test",
                                                        roe_strict=False))
    with patch("socket.gethostbyaddr", side_effect=AssertionError("DNS asked")) as reverse:
      worker._dns_discover_zones("ns.example.test", 9)
    reverse.assert_not_called()
    transport_guard.activate(None)
    with patch("socket.gethostbyaddr", side_effect=OSError("none")) as reverse:
      worker._dns_discover_zones("127.0.0.1", 9)  # no policy: as before
    reverse.assert_called_once()

  def test_resolve_host_on_its_lookup_thread_answers_the_pin_without_dns(self):
    from extensions.business.cybersec.red_mesh.worker.response_fingerprint import resolve_host
    transport_guard.activate(transport_guard.policy_for({"target_pin_ip": "198.51.100.7"}, "shop.example.test",
                                                        roe_strict=False))
    with patch.object(transport_guard, "_real_getaddrinfo", side_effect=AssertionError("DNS asked")):
      self.assertEqual(resolve_host("shop.example.test", timeout=2), (["198.51.100.7"], None))

  def test_both_workers_build_their_policy_from_a_pinned_config(self):
    from extensions.business.cybersec.red_mesh.worker.pentest_worker import PentestLocalWorker
    from .test_probes import DummyOwner
    from .test_tenant_execution_effects import context
    rules = {"hosts": ["198.51.100.66"]}
    target = network(address="shop.example.test", pinIp="198.51.100.7")
    config = {"execution_binding": context(target).build_binding("launcher", ["node-1"]).to_dict(),
              "target_pin_ip": "198.51.100.7", "engagement_exclusions": rules}
    worker = PentestLocalWorker(owner=DummyOwner(), target="shop.example.test", job_id="j", initiator="i",
                                local_id_prefix="1", worker_target_ports=[80], execution_config=config)
    self.assertEqual((worker.transport_policy.pins, worker.transport_policy.exclusions),
                     ({"shop.example.test": "198.51.100.7"}, rules))
    from .test_worker import _make_worker
    graybox = _make_worker(target_pin_ip="198.51.100.7", engagement_exclusions=rules)
    host = graybox.target_url.split("//", 1)[1].split("/", 1)[0].split(":", 1)[0]
    self.assertEqual((graybox.transport_policy.pins, graybox.transport_policy.exclusions),
                     ({host: "198.51.100.7"}, rules))

  def test_announce_launch_writes_the_exclusions_and_the_target_snapshot(self):
    from . import test_api
    from .test_api import TestPhase1ConfigCID, _bound_context, _engagement
    from extensions.business.cybersec.red_mesh.tenancy.assets import canonical_digest
    from extensions.business.cybersec.red_mesh.tenancy.execution import ResolvedExecutionContext
    case = TestPhase1ConfigCID()
    plugin = case._build_mock_plugin(job_id="pin-job")
    engagement = {**_engagement(), "exclusions": {"hosts": ["198.51.100.66"]}, "declared_source_ips": ["8.8.8.8"]}
    target = network(address="shop.example.test", pinIp="198.51.100.7", vhosts=["www.example.test"])
    raw = _bound_context(engagement=engagement).to_dict()
    pinned = ResolvedExecutionContext({**raw, "asset_target": target, "asset_target_digest": canonical_digest(target)})
    with patch.object(test_api, "_bound_context", return_value=pinned):
      result = case._launch_network(plugin, engagement=engagement, target="shop.example.test")
    self.assertNotIn("error", result)
    config = case._latest_job_config(plugin)
    self.assertEqual({key: config.get(key) for key in ("engagement_exclusions", "engagement_declared_source_ips",
                                                    "target_pin_ip", "target_vhosts", "target_hosts")},
                     {"engagement_exclusions": {"hosts": ["198.51.100.66"]}, "engagement_declared_source_ips": ["8.8.8.8"],
                      "target_pin_ip": "198.51.100.7", "target_vhosts": ["www.example.test"], "target_hosts": None})


class TestConditionalReplacement(_EngagementDraftCase):
  """RM-165: a superseding engagement clears `conditional` only with a recorded confirmation. A draft can add no
  `agreement` until slice 2 (its added documents are consents or other files), so a draft keeps the flag."""

  def setUp(self):
    super().setUp()
    _, self.tenant_id = self.active_tenant()
    self.asset = self.asset_in(self.tenant_id)
    self.old_id = ok(self, self.plugin.create_engagement(
      self.actor, self.tenant_id, str(uuid4()), "Q4 external", COMPLETE["valid_from"], COMPLETE["valid_until"],
      COMPLETE["context"], [pick(self.asset, conditional=True)], []))["engagementId"]

  def replacement(self, entry):
    draft_id = ok(self, self.plugin.create_engagement_draft(
      self.actor, self.tenant_id, str(uuid4()), "Q4 replaced", supersedes=self.old_id))["engagement_draft_id"]
    self.fill(draft_id, assets=[entry])
    ok(self, self.upload_pack(draft_id))
    return draft_id

  def test_a_replacement_that_clears_the_flag_without_a_new_agreement_is_refused(self):
    refused(self, self.plugin.activate_engagement_draft(self.actor, self.replacement(
      pick(self.asset, conditional=False))), 400, "confirmation_document_required")

  def test_a_replacement_that_keeps_the_flag_activates_with_it(self):
    draft_id = self.replacement(pick(self.asset))
    ok(self, self.plugin.activate_engagement_draft(self.actor, draft_id))
    new = self.repo.get("engagement", self.tenant_id, "en_" + draft_id[4:])
    self.assertEqual([entry.get("conditional") for entry in new["assets"]], [True])


class SimpleWorker:
  def _target_timeout(self, value):
    return value


if __name__ == "__main__":
  unittest.main()
