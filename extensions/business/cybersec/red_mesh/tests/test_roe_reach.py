"""RM-165 Phase 2 slice 2: the RoE reach (drafts, pack and activation carry the RoE keys, the allowlist for CIDR and
pinned targets, vhost passes, the CIDR host loop, no packet for an excluded port or host, rows written before RM-165)."""
import json
import socket
import threading
import time
import unittest
from unittest.mock import MagicMock, patch
from uuid import uuid4

from extensions.business.cybersec.red_mesh.worker import transport_guard
from .test_roe_targeting import network
from .asset_fixture import pick
from .engagement_fixture import legacy_plugin_engagement
from .test_engagement_drafts import COMPLETE, _EngagementDraftCase, ok, refused
from .signed_pdf_fixture import signed_variant
from .test_supporting_documents import _SupportingCase

RULES = {"hosts": ["198.51.100.66"], "cidrs": ["203.0.113.0/24"]}


class TestDraftRoeKeys(_EngagementDraftCase):
  def setUp(self):
    super().setUp()
    _, self.tenant_id = self.active_tenant()

  def draft(self, **changes):
    draft_id = ok(self, self.plugin.create_engagement_draft(self.actor, self.tenant_id, str(uuid4()), "Q4"))[
      "engagement_draft_id"]
    self.fill(draft_id, **changes)
    return draft_id

  def test_a_draft_keeps_the_keys_in_their_stored_form_and_activates_with_them(self):
    draft_id = self.draft(exclusions={"hosts": ["198.51.100.66", "198.51.100.66"], "cidrs": []},
                          window_tz="Europe/Bucharest", declared_source_ips=["8.8.4.4", "8.8.8.8"],
                          valid_from="2026-10-01T09:00:00", valid_until="2026-10-31T18:00:00")
    row = self.stored_child(draft_id)
    self.assertEqual((row["exclusions"], row["window_tz"], row["declared_source_ips"]),
                     ({"hosts": ["198.51.100.66"]}, "Europe/Bucharest", ["8.8.4.4", "8.8.8.8"]))
    self.assertEqual((row["valid_from"], row["valid_until"]), ("2026-10-01T06:00:00Z", "2026-10-31T16:00:00Z"))
    dto = ok(self, self.plugin.get_engagement_draft(self.actor, draft_id))
    self.assertEqual(dto["window_tz"], "Europe/Bucharest")
    ok(self, self.upload_pack(draft_id))
    ok(self, self.plugin.activate_engagement_draft(self.actor, draft_id))
    engagement = self.repo.get("engagement", self.tenant_id, "en_" + draft_id[4:])
    self.assertEqual((engagement["exclusions"], engagement["window_tz"], engagement["declared_source_ips"]),
                     ({"hosts": ["198.51.100.66"]}, "Europe/Bucharest", ["8.8.4.4", "8.8.8.8"]))
    from extensions.business.cybersec.red_mesh.tenancy.engagements import engagement_hash
    self.assertEqual(engagement["engagement_hash"], engagement_hash(engagement))

  def test_the_defaults_are_dropped_and_a_bad_value_is_refused_with_its_code(self):
    draft_id = self.draft(exclusions={"hosts": []}, window_tz="UTC", declared_source_ips=[])
    row = self.stored_child(draft_id)
    self.assertFalse({"exclusions", "window_tz", "declared_source_ips"} & set(row))
    for changes, code in (({"exclusions": {"ports": [25]}}, "exclusions_invalid"),
                          ({"window_tz": "Etc/UTC"}, "window_tz_invalid"),
                          ({"declared_source_ips": ["10.0.0.1"]}, "declared_source_ips_invalid"),
                          ({"window_tz": "America/New_York", "valid_from": "2026-03-08T02:30:00"},
                           "window_local_time_invalid")):
      with self.subTest(code=code):
        refused(self, self.update_child(draft_id, changes), 400, code)

  def test_an_entry_whose_whole_target_is_excluded_is_refused_at_activation(self):
    draft_id = self.draft(exclusions={"hosts": ["192.0.2.10"]})
    ok(self, self.upload_pack(draft_id))
    refused(self, self.plugin.activate_engagement_draft(self.actor, draft_id), 400, "asset_excluded")

  def test_the_pack_binds_the_keys_a_change_marks_it_stale_and_a_pack_that_prints_other_keys_is_refused(self):
    draft_id = self.draft(exclusions={"hosts": ["198.51.100.66"]}, window_tz="Europe/Bucharest")
    printed = {"exclusions": {"hosts": ["198.51.100.66"]}, "windowTz": "Europe/Bucharest"}
    refused(self, self.generate(None, engagement_draft_id=draft_id, document_kind="engagement_pack",
                                snapshot=self.pack_snapshot(draft_id)), 409, "draft_changed")
    self.generate_pack(draft_id, snapshot=self.pack_snapshot(draft_id, **printed))
    self.assertEqual(self.stored_child(draft_id)["pack_roe"], {"exclusions": {"hosts": ["198.51.100.66"]},
                                                              "window_tz": "Europe/Bucharest"})
    self.assertNotIn("item:engagement_pack_stale", self.plugin.get_engagement_draft(
      self.actor, draft_id)["data"]["completeness"]["missing"])
    ok(self, self.update_child(draft_id, {"declared_source_ips": ["8.8.8.8"]}))
    self.assertIn("item:engagement_pack_stale", self.plugin.get_engagement_draft(
      self.actor, draft_id)["data"]["completeness"]["missing"])

  def test_a_replacement_copy_keeps_the_keys(self):
    draft_id = self.draft(exclusions={"hosts": ["198.51.100.66"]}, declared_source_ips=["8.8.8.8"])
    ok(self, self.upload_pack(draft_id))
    old_id = ok(self, self.plugin.activate_engagement_draft(self.actor, draft_id))["engagementId"]
    copy_id = ok(self, self.plugin.create_engagement_draft(
      self.actor, self.tenant_id, str(uuid4()), "Q4 again", supersedes=old_id))["engagement_draft_id"]
    row = self.stored_child(copy_id)
    self.assertEqual((row["exclusions"], row["declared_source_ips"]), ({"hosts": ["198.51.100.66"]}, ["8.8.8.8"]))


class TestAgreementClearsConditional(_SupportingCase):
  def setUp(self):
    super().setUp()
    self.tenant_id, _ = self.scenario()
    self.asset = self.asset_in(self.tenant_id)
    self.old_id = ok(self, legacy_plugin_engagement(
      self.plugin, self.actor, self.tenant_id, str(uuid4()), "Q4 external", COMPLETE["valid_from"], COMPLETE["valid_until"],
      COMPLETE["context"], [pick(self.asset, conditional=True)], []))["engagementId"]

  def replacement(self, agreement):
    draft_id = ok(self, self.plugin.create_engagement_draft(
      self.actor, self.tenant_id, str(uuid4()), "Q4 replaced", supersedes=self.old_id))["engagement_draft_id"]
    self.fill(draft_id, assets=[pick(self.asset, conditional=False)])
    if agreement:
      ok(self, self.add_to_draft(draft_id, signed_variant("client-confirmation"), kind="agreement", title="Client confirmation"))
    ok(self, self.upload_pack(draft_id))
    return draft_id

  def test_a_draft_with_an_added_agreement_clears_the_flag_and_one_without_does_not(self):
    refused(self, self.plugin.activate_engagement_draft(self.actor, self.replacement(False)), 400,
            "confirmation_document_required")
    draft_id = self.replacement(True)
    ok(self, self.plugin.activate_engagement_draft(self.actor, draft_id))
    new = self.repo.get("engagement", self.tenant_id, "en_" + draft_id[4:])
    self.assertEqual([entry.get("conditional") for entry in new["assets"]], [None])
    self.assertIn("agreement", {document["kind"] for document in new["documents"]})


class TestAllowlistForCidrPinAndVhosts(unittest.TestCase):
  def check(self, allowlist, target, extra=()):
    from extensions.business.cybersec.red_mesh.services.launch_api import _validate_authorization_context
    owner = MagicMock()
    owner.cfg_scan_target_allowlist = allowlist
    return _validate_authorization_context(owner, target_host=target, scan_type="network", authorized=True,
                                           target_confirmation="", target_config=None, extra_hosts=extra)[1]

  def test_a_cidr_passes_only_when_the_allowlist_holds_that_exact_string(self):
    self.assertIsNone(self.check([], "192.0.2.0/30"))
    self.assertIsNone(self.check(["192.0.2.0/30"], "192.0.2.0/30"))
    for allowlist in (["192.0.2.0/29"], ["example.com"], ["2.0/30"], ["/api/"], ["192.0.2.1"]):
      with self.subTest(allowlist=allowlist):
        self.assertIn("allowlist", self.check(allowlist, "192.0.2.0/30")["detail"])

  def test_the_pin_and_every_vhost_are_checked_beside_the_address(self):
    self.assertIsNone(self.check(["shop.example.com", "198.51.100.7"], "shop.example.com",
                                 ["198.51.100.7", "www.shop.example.com"]))
    self.assertIn("allowlist", self.check(["shop.example.com"], "shop.example.com", ["198.51.100.7"])["detail"])
    self.assertIn("allowlist", self.check(["shop.example.com"], "shop.example.com", ["evil.example.net"])["detail"])


class TestAllowlistAtLaunch(unittest.TestCase):
  def launch(self, allowlist, target):
    from . import test_api
    from .test_api import TestPhase1ConfigCID, _bound_context, _engagement
    from extensions.business.cybersec.red_mesh.tenancy.assets import canonical_digest
    from extensions.business.cybersec.red_mesh.tenancy.execution import ResolvedExecutionContext
    case = TestPhase1ConfigCID()
    plugin = case._build_mock_plugin(job_id="allow-job")
    plugin.cfg_scan_target_allowlist = allowlist
    raw = _bound_context(engagement=_engagement()).to_dict()
    bound = ResolvedExecutionContext({**raw, "asset_target": target, "asset_target_digest": canonical_digest(target)})
    with patch.object(test_api, "_bound_context", return_value=bound):
      return case._launch_network(plugin, engagement=_engagement(), target=target.get("address", target.get("cidr")))

  def test_the_launch_checks_the_pin_and_the_vhosts_of_the_bound_target(self):
    target = network(address="shop.example.test", pinIp="198.51.100.7", vhosts=["www.example.test"])
    self.assertIn("allowlist", self.launch(["shop.example.test"], target)["detail"])
    self.assertIn("allowlist", self.launch(["shop.example.test", "198.51.100.7"], target)["detail"])
    self.assertNotIn("error", self.launch(["shop.example.test", "198.51.100.7", "example.test"], target))

  def test_the_launch_of_a_cidr_needs_that_exact_cidr_in_the_allowlist(self):
    cidr = network(cidr="192.0.2.0/30")
    self.assertIn("allowlist", self.launch(["192.0.2.1"], cidr)["detail"])
    self.assertNotIn("error", self.launch(["192.0.2.0/30"], cidr))


def _bound_config(target, **fields):
  """A job config holding the binding of `target` and the snapshot `fields`, as the launch writes them."""
  from .test_tenant_execution_effects import context
  return {"scan_type": "network", "target": target.get("address", target.get("cidr")),
          "execution_binding": context(target).build_binding("launcher", ["node-1"]).to_dict(), **fields}


def _worker(target, ports, config, enabled=("_service_info_generic",), exceptions=None, **extra):
  from extensions.business.cybersec.red_mesh.worker.pentest_worker import PentestLocalWorker
  from .test_probes import DummyOwner
  owner = DummyOwner()
  owner._require_worker_execution = lambda *args, **kwargs: {}
  worker = PentestLocalWorker(owner=owner, target=target, job_id="job-165", initiator="init@example",
                              local_id_prefix="1", worker_target_ports=list(ports), exceptions=exceptions,
                              enabled_features=list(enabled), execution_config=config, **extra)
  worker._target_timeout = lambda value: 0.5
  worker.stop_event = MagicMock()
  worker.stop_event.is_set.return_value = False
  return worker


class _Listener:
  """A listening socket on a loopback address that counts the connections the kernel completed for it."""

  def __init__(self, test, address, port=0, reply=b""):
    self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    self.sock.bind((address, port))
    self.sock.listen(64)
    self.port = self.sock.getsockname()[1]
    self.reply, self.hosts, self.connections = reply, [], 0
    test.addCleanup(self.sock.close)
    threading.Thread(target=self._serve, daemon=True).start()

  def _serve(self):
    while True:
      try:
        conn, _ = self.sock.accept()
      except OSError:
        return
      self.connections += 1
      threading.Thread(target=self._answer, args=(conn,), daemon=True).start()

  def _answer(self, conn):
    try:
      conn.settimeout(1)
      data = conn.recv(4096)
      for line in data.split(b"\r\n"):
        if line.lower().startswith(b"host:"):
          self.hosts.append(line.split(b":", 1)[1].strip().decode())
      conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s"
                   % (len(self.reply), self.reply))
    except OSError:
      pass
    finally:
      conn.close()


class TestVhostPasses(unittest.TestCase):
  def setUp(self):
    transport_guard._install()
    self.addCleanup(transport_guard.activate, None)
    self.server = _Listener(self, "127.0.0.1", reply=b"<html>PASSWORD</html>")
    self.target = network(address="shop.example.test", pinIp="127.0.0.1", vhosts=["www.shop.example.test"])
    self.config = _bound_config(self.target, target_pin_ip="127.0.0.1", target_vhosts=["www.shop.example.test"])

  def worker(self, **kwargs):
    worker = _worker("shop.example.test", [self.server.port], self.config, enabled=("_web_test_homepage",
                                                                                   "_service_info_tls"), **kwargs)
    worker.state.update(open_ports=[self.server.port], port_protocols={self.server.port: "http"})
    return worker

  def test_the_web_tests_run_once_per_vhost_with_that_vhost_as_host_and_each_finding_names_it(self):
    worker = self.worker()
    transport_guard.activate(worker.transport_policy)
    with patch.object(transport_guard, "_real_getaddrinfo", side_effect=AssertionError("DNS asked")):
      worker._run_web_tests()
    self.assertEqual(sorted(set(self.server.hosts)), [f"shop.example.test:{self.server.port}",
                                                      f"www.shop.example.test:{self.server.port}"])
    key = f"{self.server.port}/www.shop.example.test"
    base = worker.state["web_tests_info"][self.server.port]["_web_test_homepage"]["findings"]
    vhost = worker.state["web_tests_info"][key]["_web_test_homepage"]["findings"]
    self.assertTrue(base and vhost)
    self.assertEqual({finding.get("vhost") for finding in base}, {None})
    self.assertEqual({finding["vhost"] for finding in vhost}, {"www.shop.example.test"})
    self.assertFalse({f["finding_id"] for f in base} & {f["finding_id"] for f in vhost})
    self.assertIn("_web_test_homepage@www.shop.example.test", worker.state["completed_tests"])

  def test_the_tls_probe_runs_once_per_vhost_on_a_port_that_speaks_tls(self):
    from extensions.business.cybersec.red_mesh.findings import probe_result
    worker = self.worker()
    worker.state["port_protocols"] = {self.server.port: "https"}
    worker._web_pass = MagicMock()
    calls = []
    worker._service_info_tls = lambda target, port: calls.append((target, port)) or probe_result(findings=[])
    transport_guard.activate(worker.transport_policy)
    worker._run_web_tests()
    self.assertEqual(calls, [("www.shop.example.test", self.server.port)])
    self.assertIn(f"{self.server.port}/www.shop.example.test", worker.state["service_info"])

  def test_a_job_with_no_vhost_runs_one_pass_as_before(self):
    worker = _worker("127.0.0.1", [self.server.port], _bound_config(network(address="127.0.0.1")),
                     enabled=("_web_test_homepage",))
    worker.state.update(open_ports=[self.server.port], port_protocols={self.server.port: "http"})
    worker._run_web_tests()
    self.assertEqual(list(worker.state["web_tests_info"]), [self.server.port])
    self.assertEqual(set(self.server.hosts), {f"127.0.0.1:{self.server.port}"})


class TestCidrHosts(unittest.TestCase):
  def setUp(self):
    transport_guard._install()
    self.addCleanup(transport_guard.activate, None)

  def run_job(self, cidr, hosts, ports, exclusions=None, exceptions=None, **extra):
    config = _bound_config(network(cidr=cidr), target_hosts=hosts,
                           **({"engagement_exclusions": exclusions} if exclusions else {}))
    worker = _worker(cidr, ports, config, enabled=("_web_test_homepage",), exceptions=exceptions, **extra)
    worker.stop_event = threading.Event()
    transport_guard.activate(worker.transport_policy)
    worker.execute_job()
    transport_guard.activate(None)
    return worker

  def test_each_expanded_host_is_scanned_and_the_report_is_per_host(self):
    one, two = _Listener(self, "127.0.0.1", reply=b"<html>PASSWORD</html>"), None
    two = _Listener(self, "127.0.0.2", port=one.port, reply=b"<html>PASSWORD</html>")
    worker = self.run_job("127.0.0.0/30", ["127.0.0.1", "127.0.0.2"], [one.port])
    self.assertTrue(worker.state["done"])
    status = worker.get_status(for_aggregations=True)
    self.assertEqual(status["target"], "127.0.0.0/30")
    self.assertEqual(sorted(status["hosts"]), ["127.0.0.1", "127.0.0.2"])
    self.assertEqual({host: entry["open_ports"] for host, entry in status["hosts"].items()},
                     {"127.0.0.1": [one.port], "127.0.0.2": [one.port]})
    self.assertEqual(status["open_ports"], [one.port])
    self.assertEqual(status["ports_scanned"], 2)
    keys = sorted(status["web_tests_info"])
    self.assertEqual(keys, [f"{one.port}/127.0.0.1", f"{one.port}/127.0.0.2"])
    findings = {key: status["web_tests_info"][key]["_web_test_homepage"]["findings"] for key in keys}
    self.assertTrue(all(findings.values()))
    self.assertEqual({key: {f["affected_assets"][0]["host"] for f in found} for key, found in findings.items()},
                     {keys[0]: {"127.0.0.1"}, keys[1]: {"127.0.0.2"}})
    # The same weakness on two hosts is two findings.
    self.assertFalse({f["finding_id"] for f in findings[keys[0]]} & {f["finding_id"] for f in findings[keys[1]]})

  def three_hosts(self):
    one = _Listener(self, "127.0.0.1", reply=b"<html>PASSWORD</html>")
    for address in ("127.0.0.2", "127.0.0.3"):
      _Listener(self, address, port=one.port, reply=b"<html>PASSWORD</html>")
    # /29 holds .1-.6; the exclusions leave the three listening hosts.
    return one.port, {"hosts": ["127.0.0.4", "127.0.0.5", "127.0.0.6"]}

  def test_a_host_whose_scan_fails_is_reported_failed_and_the_other_hosts_still_run(self):
    from extensions.business.cybersec.red_mesh.worker.pentest_worker import PentestLocalWorker
    port, rules = self.three_hosts()
    real = PentestLocalWorker._run_scan

    def scan(worker, start=True):
      if worker.target == "127.0.0.2":
        worker.state["scan_error"] = "RuntimeError"  # what `_run_scan` records when a phase raises
        worker.state["done"] = True
        return
      return real(worker, start)
    with patch.object(PentestLocalWorker, "_run_scan", scan):
      worker = self.run_job("127.0.0.0/29", ["127.0.0.1", "127.0.0.2", "127.0.0.3"], [port], exclusions=rules)
    status = worker.get_status(for_aggregations=True)
    self.assertEqual(sorted(status["hosts"]), ["127.0.0.1", "127.0.0.2", "127.0.0.3"])
    self.assertEqual({host: entry.get("failed") for host, entry in status["hosts"].items()},
                     {"127.0.0.1": None, "127.0.0.2": "RuntimeError", "127.0.0.3": None})
    self.assertEqual([entry["open_ports"] for host, entry in status["hosts"].items() if host != "127.0.0.2"],
                     [[port], [port]])
    self.assertEqual((status["aborted"], status["abort_reason_class"]), (True, "host_failed"))

  def test_a_stamp_failure_marks_the_host_failed_and_a_scan_exception_is_recorded_by_the_scan(self):
    from extensions.business.cybersec.red_mesh.worker.pentest_worker import PentestLocalWorker
    port, rules = self.three_hosts()
    with patch.object(PentestLocalWorker, "_stamp_findings", side_effect=ValueError("x")):
      worker = self.run_job("127.0.0.0/29", ["127.0.0.1", "127.0.0.2", "127.0.0.3"], [port], exclusions=rules)
    self.assertEqual(worker.host_failures, dict.fromkeys(("127.0.0.1", "127.0.0.2", "127.0.0.3"), "ValueError"))
    lone = _worker("192.0.2.1", [80], _bound_config(network(address="192.0.2.1")))
    lone._get_enabled_feature_methods = MagicMock(side_effect=RuntimeError("boom"))
    lone._run_scan()
    self.assertEqual(lone.state["scan_error"], "RuntimeError")

  def test_every_host_keeps_the_comparison_tier(self):
    from extensions.business.cybersec.red_mesh.worker.pentest_worker import PentestLocalWorker
    port, rules = self.three_hosts()
    seen = []
    with patch.object(PentestLocalWorker, "_capture_response_fingerprint",
                      lambda worker: seen.append((worker.target, worker.comparison_ports))):
      self.run_job("127.0.0.0/29", ["127.0.0.1", "127.0.0.2", "127.0.0.3"], [port], exclusions=rules,
                   comparison_ports=[port])
    self.assertEqual(seen, [(f"127.0.0.{n}", [port]) for n in (1, 2, 3)])

  def test_a_stop_after_the_first_host_scans_one_host_and_cancels_the_job(self):
    from extensions.business.cybersec.red_mesh.worker.pentest_worker import PentestLocalWorker
    port, rules = self.three_hosts()
    real = PentestLocalWorker._run_scan

    def scan(worker, start=True):
      real(worker, start)
      worker.stop_event.set()  # the stop arrives while host 1 finishes
    with patch.object(PentestLocalWorker, "_run_scan", scan):
      worker = self.run_job("127.0.0.0/29", ["127.0.0.1", "127.0.0.2", "127.0.0.3"], [port], exclusions=rules)
    self.assertEqual(list(worker.host_workers), ["127.0.0.1"])
    self.assertEqual((worker.state["done"], worker.state["canceled"]), (True, True))

  def test_a_status_built_while_the_job_adds_a_host_does_not_fail(self):
    one = _Listener(self, "127.0.0.1", reply=b"<html>PASSWORD</html>")
    _Listener(self, "127.0.0.2", port=one.port, reply=b"<html>PASSWORD</html>")
    worker = self.run_job("127.0.0.0/30", ["127.0.0.1", "127.0.0.2"], [one.port])
    first = worker.host_workers["127.0.0.1"]
    real = first.get_status

    def racing(**kwargs):
      worker.host_workers["127.0.0.9"] = first  # the job thread starts another host mid-build
      return real(**kwargs)
    first.get_status = racing
    self.assertEqual(sorted(worker.get_status(for_aggregations=True)["hosts"]), ["127.0.0.1", "127.0.0.2"])

  def test_the_phase_durations_of_every_host_are_summed(self):
    one = _Listener(self, "127.0.0.1", reply=b"<html>PASSWORD</html>")
    _Listener(self, "127.0.0.2", port=one.port, reply=b"<html>PASSWORD</html>")
    from extensions.business.cybersec.red_mesh.worker.pentest_worker import PentestLocalWorker
    real = PentestLocalWorker._web_pass

    def slow(worker, vhost=None):
      time.sleep(0.3)
      return real(worker, vhost)
    with patch.object(PentestLocalWorker, "_web_pass", slow):
      worker = self.run_job("127.0.0.0/30", ["127.0.0.1", "127.0.0.2"], [one.port])
    self.assertGreaterEqual(worker.metrics.build().to_dict()["phase_durations"]["web_tests"], 0.6)

  def test_the_report_keeps_each_hosts_protocols_and_banners_and_os_claims(self):
    one = _Listener(self, "127.0.0.1", reply=b"<html>PASSWORD</html>")
    _Listener(self, "127.0.0.2", port=one.port, reply=b"<html>PASSWORD</html>")
    worker = self.run_job("127.0.0.0/30", ["127.0.0.1", "127.0.0.2"], [one.port])
    for host, child in worker.host_workers.items():
      child.state["scan_metadata"]["os_claims"] = {"ssh:22": "Ubuntu" if host.endswith("1") else "Windows"}
      child.state["port_protocols"] = {one.port: "http" if host.endswith("1") else "https"}
    status = worker.get_status(for_aggregations=True)
    self.assertEqual(status["hosts"]["127.0.0.1"]["port_protocols"], {one.port: "http"})
    self.assertEqual(status["hosts"]["127.0.0.2"]["port_protocols"], {one.port: "https"})
    self.assertEqual(status["scan_metadata"]["os_claims"], {"ssh:22/127.0.0.1": "Ubuntu", "ssh:22/127.0.0.2": "Windows"})


class TestHoneypotVerdictPerHost(unittest.TestCase):
  def test_two_hosts_with_different_operating_systems_are_not_folded_but_one_host_with_two_is(self):
    from extensions.business.cybersec.red_mesh.worker.correlation import apply_host_honeypot_verdict
    from .test_rm061_r4_honeypot_fold import cve_row
    rep = {
      "open_ports": [22], "ports_scanned": 2,
      "hosts": {"192.0.2.1": {}, "192.0.2.2": {}},
      "scan_metadata": {"os_claims": {"ssh:22/192.0.2.1": "Ubuntu", "ssh:22/192.0.2.2": "Windows Server"}},
      "service_info": {"22/192.0.2.1": {"p": {"findings": [cve_row(22, 1)]}},
                       "22/192.0.2.2": {"p": {"findings": [cve_row(22, 2)]}}},
      "web_tests_info": {}}
    self.assertIsNone(apply_host_honeypot_verdict(rep))
    self.assertEqual({row["confidence"] for info in rep["service_info"].values() for m in info.values()
                      for row in m["findings"]}, {"firm"})
    rep["scan_metadata"]["os_claims"]["redis:6379/192.0.2.2"] = "Darwin 21.6.0"
    self.assertEqual(apply_host_honeypot_verdict(rep), "os_mismatch")
    first, second = (rep["service_info"][f"22/192.0.2.{n}"]["p"]["findings"][0] for n in (1, 2))
    self.assertEqual((first["confidence"], second["confidence"]), ("firm", "tentative"))


class TestFoldSignatures(unittest.TestCase):
  """The fold recomputes `finding_signature` over the identity the probe stamped, view and port included."""

  @staticmethod
  def probe_row(port, view=None):
    from contextlib import nullcontext
    from dataclasses import replace
    from extensions.business.cybersec.red_mesh import cve_db
    from extensions.business.cybersec.red_mesh.findings import probe_port_scope, probe_result, probe_view_scope
    base = replace(next(f for f in cve_db.check_cves("openssh", "8.9") if not f.kev), epss_score=0.4237)
    with probe_port_scope(port), (probe_view_scope(view) if view else nullcontext()):
      row = probe_result(findings=[base], probe_id="x")["findings"][0]
      mark = f"honeypot_verdict=os_mismatch; demoted_from={row['confidence']}:{row['confidence_reason']}"
      expected = probe_result(findings=[cve_db.confirm_cve(base, "openssh", "8.9", mark, unverified=True)],
                              probe_id="x")["findings"][0]["finding_signature"]
    row["vulndb_build_id"] = "b1"
    return row, expected

  @staticmethod
  def report(keys_rows, hosts=None):
    claims = {}
    for host in hosts or ():
      claims.update({f"ssh:22/{host}": "Ubuntu", f"redis:6379/{host}": "Darwin 21.6.0"})
    if not hosts:
      claims = {"ssh:22": "Ubuntu", "redis:6379": "Darwin 21.6.0"}
    return {"open_ports": [22], "ports_scanned": 2, "hosts": dict.fromkeys(hosts or ()),
            "scan_metadata": {"os_claims": claims}, "web_tests_info": {},
            "service_info": {key: {"p": {"findings": [row]}} for key, row in keys_rows.items()}}

  def test_two_demoted_rows_on_two_views_keep_different_signatures_each_its_own_identity(self):
    from extensions.business.cybersec.red_mesh.worker.correlation import apply_host_honeypot_verdict
    one, expect_one = self.probe_row(22, "192.0.2.1")
    two, expect_two = self.probe_row(22, "192.0.2.2")
    self.assertNotEqual(expect_one, expect_two)
    apply_host_honeypot_verdict(self.report({"22/192.0.2.1": one, "22/192.0.2.2": two}, ["192.0.2.1", "192.0.2.2"]))
    self.assertEqual((one["finding_signature"], two["finding_signature"]), (expect_one, expect_two))

  def test_a_udp_key_of_a_cidr_host_names_the_port_the_protocol_and_the_host(self):
    from extensions.business.cybersec.red_mesh.worker.correlation import apply_host_honeypot_verdict
    row, expected = self.probe_row(53, "192.0.2.1")
    apply_host_honeypot_verdict(self.report({"53/udp/192.0.2.1": row}, ["192.0.2.1"]))
    self.assertEqual(row["confidence"], "tentative")
    self.assertEqual(row["finding_signature"], expected)

  def test_a_udp_key_of_a_plain_job_keeps_the_identity_the_probe_stamped(self):
    from extensions.business.cybersec.red_mesh.worker.correlation import apply_host_honeypot_verdict
    row, expected = self.probe_row(161)
    apply_host_honeypot_verdict(self.report({"161/udp": row}))
    self.assertEqual(row["finding_signature"], expected)


class TestFailedHostAtFinalization(unittest.TestCase):
  def finalize(self, *, hosts):
    from . import test_api
    case = test_api.TestPhase2PassFinalization()
    cls, plugin, job_specs = case._build_aborted_graybox_plugin(probes_attempted=5, llm_enabled=False)
    job_specs["scan_type"] = "network"
    plugin._get_job_config = MagicMock(return_value={"target": "127.0.0.0/29", "scan_type": "network",
                                                     "run_mode": "SINGLEPASS", "monitor_interval": 60})
    plugin._get_aggregated_report = MagicMock(return_value={
      "open_ports": [80], "service_info": {}, "web_tests_info": {}, "completed_tests": [],
      "ports_scanned": 3, "nr_open_ports": 1, "port_protocols": {"80": "http"}, "scan_type": "network",
      "aborted": True, "abort_phase": "host_scan", "abort_reason_class": "host_failed", "abort_reason": "host_failed",
      "hosts": hosts, "target": "127.0.0.0/29"})
    plugin._compute_risk_and_findings = MagicMock(return_value=({"score": 3, "breakdown": {}}, []))
    with patch("extensions.business.cybersec.red_mesh.services.finalization._record_engagement_ledger_after_pass",
              side_effect=lambda owner, key, specs, *a, **kw: specs) as ledger:
      cls._maybe_finalize_pass(plugin)
    return case, plugin, job_specs, ledger

  HOSTS = {"127.0.0.1": {"open_ports": [80], "port_protocols": {80: "http"}, "port_banners": {80: "b"}},
           "127.0.0.2": {"open_ports": [], "failed": "RuntimeError"},
           "127.0.0.3": {"open_ports": [80]}}

  def test_a_job_with_a_failed_host_does_not_read_as_a_clean_complete_scan(self):
    case, plugin, job_specs, ledger = self.finalize(hosts=self.HOSTS)
    self.assertEqual(job_specs["job_status"], "FINALIZED")
    # The ledger sees the abort, so every in-scope row becomes a gap (tests/test_engagement_findings.py).
    abort = ledger.call_args.kwargs["abort_state"]
    self.assertEqual((abort["aborted"], abort["abort_reason_class"], abort["empty"]), (True, "host_failed", False))
    done = next(c for c in plugin._emit_timeline_event.call_args_list if c.args[1] == "scan_completed")
    self.assertEqual(done.kwargs["meta"], {"aborted": True, "abort_phase": "host_scan",
                                           "abort_reason_class": "host_failed"})
    (pass_report,) = case._pass_report_dicts(plugin)
    self.assertEqual((pass_report["aborted"], pass_report["abort_reason_class"]), (True, "host_failed"))
    archived = next(c[0][0] for c in plugin.r1fs.add_json.call_args_list if "open_ports" in c[0][0])
    self.assertEqual(archived["hosts"]["127.0.0.2"]["failed"], "RuntimeError")
    self.assertEqual(archived["hosts"]["127.0.0.1"]["port_banners"], {"80": "b"})  # written as JSON keys (I-286)


class TestLedgerAfterAFailedHost(unittest.TestCase):
  """The real finalization and ledger write on the in-memory store, for a CIDR asset."""

  def owner(self):
    from extensions.business.cybersec.red_mesh.tenancy.assets import canonical_digest
    from .test_engagement_findings import LedgerFinalizationOwner, finding
    owner = LedgerFinalizationOwner([finding(port=443)])
    cidr = network(cidr="192.0.2.8/30")
    for record in (owner.job, owner.r1fs.values["config"]):
      record["execution_binding"] = {**record["execution_binding"], "asset_target": cidr,
                                     "asset_target_digest": canonical_digest(cidr)}
    owner.job["target"] = owner.r1fs.values["config"]["target"] = "192.0.2.8/30"
    owner.r1fs.values["config"]["target_hosts"] = ["192.0.2.9", "192.0.2.10"]
    return owner

  def finalize(self, owner, job_id, now, *, failed_host, finding_seen):
    from extensions.business.cybersec.red_mesh.services.finalization import maybe_finalize_pass
    from .test_engagement_findings import finding
    owner.start(job_id)
    owner.now = now
    owner.findings = [finding(port=443)] if finding_seen else []
    report = owner.r1fs.values["worker-report"]
    for key in ("aborted", "abort_reason", "abort_phase", "abort_reason_class"):
      report.pop(key, None)
    report["hosts"] = {"192.0.2.9": {"open_ports": [443]}, "192.0.2.10": {"open_ports": []}}
    if failed_host:
      report["hosts"]["192.0.2.10"]["failed"] = "RuntimeError"
      report["scan_metrics"] = {**report["scan_metrics"], "probes_attempted": 3}  # the other hosts ran probes
      report.update(aborted=True, abort_reason="host_failed", abort_phase="host_scan", abort_reason_class="host_failed")
    maybe_finalize_pass(owner)
    self.assertEqual(owner.job["job_status"], "FINALIZED")
    return owner.ledger_fields()

  def test_a_pass_with_a_failed_host_is_a_gap_for_every_row_and_a_clean_pass_is_not(self):
    from .test_engagement_findings import F_KEY, kinds, ref
    owner = self.owner()
    fields = self.finalize(owner, "job-1", 100, failed_host=False, finding_seen=True)
    self.assertEqual(kinds(fields.get("events:job-1:1", [])), ["new"])
    # The failed host's evidence is missing: the row is neither missed nor tested, and the gap state starts.
    fields = self.finalize(owner, "job-2", 200, failed_host=True, finding_seen=False)
    row = fields["checkpoint"]["rows"][F_KEY]
    self.assertEqual((row["not_observed_since"], row["last_coverage_gap"], row["last_tested"]),
                     (None, ref("job-2", 1, 200), ref("job-1", 1, 100)))
    self.assertEqual(kinds(fields["events:job-2:1"]), ["coverage_gap"])
    self.assertEqual(fields["checkpoint"]["gap"]["network"]["state"]["cause"], "aborted")
    # A clean pass of the same asset that no longer reports the finding counts the miss: no gap.
    fields = self.finalize(owner, "job-3", 300, failed_host=False, finding_seen=False)
    row = fields["checkpoint"]["rows"][F_KEY]
    self.assertEqual(row["last_tested"], ref("job-3", 1, 300))
    self.assertEqual(row["last_coverage_gap"], ref("job-2", 1, 200))
    self.assertNotIn("coverage_gap", kinds(fields.get("events:job-3:1", [])))


class TestAggregateKeepsHosts(unittest.TestCase):
  def test_the_per_host_results_survive_the_archive_round_trip(self):
    from extensions.business.cybersec.red_mesh.models.reports import AggregatedScanData
    hosts = {"192.0.2.1": {"open_ports": [80], "port_protocols": {"80": "http"}, "port_banners": {"80": "b"}},
             "192.0.2.2": {"open_ports": [], "failed": "RuntimeError"}}
    data = {"open_ports": [80], "service_info": {}, "web_tests_info": {}, "completed_tests": [], "hosts": hosts}
    self.assertEqual(AggregatedScanData.from_dict(data).to_dict()["hosts"], hosts)
    self.assertNotIn("hosts", AggregatedScanData.from_dict({k: v for k, v in data.items() if k != "hosts"}).to_dict())


class TestVhostAndUdpKeysInConsumers(unittest.TestCase):
  REPORT = {"service_info": {
    "53/udp": {"_udp_discovery": {"findings": []}}, "443/www.shop.example.test": {"_service_info_tls": {"findings": []}},
    443: {"_service_info_tls": {"findings": []}}, "22": {"_service_info_ssh": {"findings": []}}}}

  def test_the_service_summaries_sort_by_port_then_suffix(self):
    from extensions.business.cybersec.red_mesh.mixins import llm_agent_mixin, redmesh_llm_agent
    for module in (llm_agent_mixin, redmesh_llm_agent):
      host = module._RedMeshLlmAgentMixin.__new__(module._RedMeshLlmAgentMixin)
      host.P = host.Pd = MagicMock()
      services, meta = host._build_network_service_summary(dict(self.REPORT), "security_assessment")
      self.assertEqual([str(entry["port"]) for entry in services],
                       ["22", "53", "443", "443"] if module is redmesh_llm_agent
                       else ["22", "53/udp", "443", "443/www.shop.example.test"], module.__name__)
      self.assertEqual(meta["total_services"], 4)

  def test_a_vhosted_checkpoint_passes_the_slice_check_and_resumes_without_a_rescan(self):
    import copy
    from . import test_api
    PentesterApi01Plugin = test_api.TestPhase2PassFinalization()._get_plugin_class()  # installs the stubs
    server = _Listener(self, "127.0.0.1", reply=b"<html>PASSWORD</html>")
    config = _bound_config(network(address="shop.example.test", pinIp="127.0.0.1", vhosts=["www.shop.example.test"]),
                           target_pin_ip="127.0.0.1", target_vhosts=["www.shop.example.test"])

    def build():
      worker = _worker("shop.example.test", [server.port], config, enabled=("_web_test_homepage",))
      return worker
    first = build()
    first.state.update(open_ports=[server.port], port_protocols={server.port: "http"}, ports_scanned=[server.port])
    transport_guard._install()
    self.addCleanup(transport_guard.activate, None)
    transport_guard.activate(first.transport_policy)
    first._run_web_tests()
    payload = {"state": json.loads(json.dumps(first.state)), "initial_ports": [server.port],
               "metrics": dict(vars(first.metrics)), "local_worker_id": first.local_worker_id, "saved_at": 0}
    self.assertTrue(PentesterApi01Plugin._resume_ports_in_slice(payload))
    seen = server.connections
    second = build()
    second.restore_from_checkpoint(copy.deepcopy(payload))
    second._run_web_tests()
    self.assertEqual(server.connections, seen)


class TestCidrConsumers(unittest.TestCase):
  def test_the_findings_host_of_a_cidr_asset_is_the_key_triage_uses(self):
    from extensions.business.cybersec.red_mesh.services.engagement_findings import _host
    from extensions.business.cybersec.red_mesh.tenancy.execution import triage_scope
    from .test_tenant_execution_effects import context
    target = network(cidr="192.0.2.0/30")
    binding = context(target).build_binding("launcher", ["node-1"])
    self.assertEqual((_host(target), _host(network(address="192.0.2.1"))), ("192.0.2.0/30", "192.0.2.1"))
    self.assertEqual(triage_scope(binding)[1], _host(target))


class _SocketSpy:
  """Every address a connect, connect_ex or sendto of any thread names, recorded above the guard."""

  def __init__(self, test):
    self.addresses = []
    cls = socket.socket
    for name in ("connect", "connect_ex"):
      real = getattr(cls, name)

      def spy(sock, address, _real=real):
        self.addresses.append(address)
        return _real(sock, address)
      patcher = patch.object(cls, name, spy)
      patcher.start()
      test.addCleanup(patcher.stop)
    real_sendto = cls.sendto

    def sendto(sock, data, *args):
      self.addresses.append(args[-1])
      return real_sendto(sock, data, *args)
    patcher = patch.object(cls, "sendto", sendto)
    patcher.start()
    test.addCleanup(patcher.stop)


class TestNoPacketForExcludedTargets(unittest.TestCase):
  def test_an_excluded_port_and_an_excluded_cidr_host_get_no_connect_at_all(self):
    transport_guard._install()
    self.addCleanup(transport_guard.activate, None)
    open_host = _Listener(self, "127.0.0.2")
    _Listener(self, "127.0.0.1", port=open_host.port)  # the excluded host
    banned_port = _Listener(self, "127.0.0.2")
    spy = _SocketSpy(self)
    config = _bound_config(network(cidr="127.0.0.0/30"), target_hosts=["127.0.0.2"],
                           engagement_exclusions={"hosts": ["127.0.0.1"]})
    worker = _worker("127.0.0.0/30", [open_host.port, banned_port.port], config, exceptions=[banned_port.port])
    worker.stop_event = threading.Event()
    transport_guard.activate(worker.transport_policy)
    worker.execute_job()
    time.sleep(0.1)
    self.assertIn(("127.0.0.2", open_host.port), spy.addresses)
    self.assertEqual([a for a in spy.addresses if a[0] == "127.0.0.1" or a[1] == banned_port.port], [])
    # The spy is the proof. Listener counts see every process on loopback (parallel test workers scan it too),
    # so they are not asserted; the listeners only give a leak somewhere to land.


class TestNoPacketOnTheSynPath(unittest.TestCase):
  def test_a_syn_scan_sends_nothing_to_an_excluded_host_or_port(self):
    from extensions.business.cybersec.red_mesh.worker import syn_scan
    transport_guard._install()
    self.addCleanup(transport_guard.activate, None)
    open_host = _Listener(self, "127.0.0.2")
    banned_port = _Listener(self, "127.0.0.2")
    spy = _SocketSpy(self)

    def probe(target_ip, port, timeout, **kwargs):
      # A stand-in for the raw SYN (a raw socket needs CAP_NET_RAW): one datagram to the same address, so the
      # worker's `sendto` guard and the spy see what the raw `sendto` would.
      with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.sendto(b"", (target_ip, port))
      return syn_scan.CLOSED
    config = _bound_config(network(cidr="127.0.0.0/30"), target_hosts=["127.0.0.2"],
                           engagement_exclusions={"hosts": ["127.0.0.1"]})
    with patch.object(syn_scan, "raw_socket_available", return_value=True), patch.object(syn_scan, "syn_probe", probe):
      worker = _worker("127.0.0.0/30", [open_host.port, banned_port.port], config, exceptions=[banned_port.port],
                       scan_mode="syn")
      worker.stop_event = threading.Event()
      transport_guard.activate(worker.transport_policy)
      worker.execute_job()
    self.assertIn(("127.0.0.2", open_host.port), spy.addresses)
    self.assertEqual([a for a in spy.addresses if a[0] == "127.0.0.1" or a[1] == banned_port.port], [])


class TestRowsWrittenBeforeRm165(_EngagementDraftCase):
  """An engagement row, a job snapshot and a draft with none of the new keys read and launch as they did."""

  LEGACY_FIELDS = ("schema", "tenant_id", "engagement_id", "display_name", "valid_from", "valid_until",
                   "contract_sha256", "documents", "supersedes", "context", "assets")

  def test_a_draft_without_the_keys_activates_to_an_engagement_that_hashes_as_before(self):
    from extensions.business.cybersec.red_mesh.tenancy.assets import canonical_digest
    from extensions.business.cybersec.red_mesh.tenancy.engagements import hashed_fields, validate_engagement
    _, tenant_id = self.active_tenant()
    draft_id = ok(self, self.plugin.create_engagement_draft(self.actor, tenant_id, str(uuid4()), "Old"))[
      "engagement_draft_id"]
    self.fill(draft_id)
    roe_keys = {"exclusions", "window_tz", "declared_source_ips", "pack_roe"}
    self.assertFalse(roe_keys & set(self.stored_child(draft_id)))
    self.generate_pack(draft_id)
    self.assertFalse(roe_keys & set(self.stored_child(draft_id)))
    self.assertNotIn("item:engagement_pack_stale", self.plugin.get_engagement_draft(
      self.actor, draft_id)["data"]["completeness"]["missing"])
    ok(self, self.upload_pack(draft_id))
    ok(self, self.plugin.activate_engagement_draft(self.actor, draft_id))
    row = self.repo.get("engagement", tenant_id, "en_" + draft_id[4:])
    self.assertFalse(roe_keys & set(row))
    self.assertEqual(set(hashed_fields(row)), set(self.LEGACY_FIELDS))
    legacy = {key: hashed_fields(row)[key] for key in self.LEGACY_FIELDS}
    self.assertEqual(row["engagement_hash"], canonical_digest(legacy))
    validate_engagement(row, [tenant_id, row["engagement_id"]])

  def test_a_job_snapshot_without_the_keys_validates_builds_no_policy_and_runs_one_pass(self):
    from extensions.business.cybersec.red_mesh.models.archive import JobConfig
    from extensions.business.cybersec.red_mesh.tenancy.effective_targets import validate_effective_config
    from .test_jobconfig_engagement import _base_jobconfig_kwargs
    server = _Listener(self, "127.0.0.1", reply=b"<html>PASSWORD</html>")
    config = _bound_config(network(address="127.0.0.1"))
    validate_effective_config(config, target="127.0.0.1")
    old = JobConfig(**_base_jobconfig_kwargs()).to_dict()
    new_fields = ("target_pin_ip", "target_vhosts", "target_hosts", "engagement_exclusions",
                  "engagement_declared_source_ips", "engagement_stop_generation")
    self.assertEqual({key: JobConfig.from_dict({k: v for k, v in old.items() if k not in new_fields}).to_dict().get(key)
                      for key in new_fields}, dict.fromkeys(new_fields))
    self.assertIsNone(transport_guard.policy_for(config, "127.0.0.1", roe_strict=False))
    worker = _worker("127.0.0.1", [server.port], config, enabled=("_web_test_homepage",))
    self.assertEqual((worker.transport_policy, worker.target_vhosts, worker.target_hosts), (None, [], []))
    worker.stop_event = threading.Event()
    worker.execute_job()  # the launch path: guard, validation, every phase
    status = worker.get_status(for_aggregations=True)
    self.assertTrue(worker.state["done"] and not worker.state.get("canceled"))
    self.assertEqual((status["open_ports"], list(status["web_tests_info"]), status["target"]),
                     ([server.port], [server.port], "127.0.0.1"))
    self.assertTrue(status["web_tests_info"][server.port]["_web_test_homepage"]["findings"])
    self.assertFalse({"hosts", "aborted"} & set(status))
    self.assertEqual(set(self.server_hosts(server)), {f"127.0.0.1:{server.port}"})

  @staticmethod
  def server_hosts(server):
    return server.hosts


class TestCveRowPerVhost(unittest.TestCase):
  """Lab step 9: one CVE row on three vhost keys of one port (BEAST on 2083) kept one row in the flat findings."""

  def test_a_cve_row_on_each_vhost_of_one_port_stays_one_finding_per_vhost(self):
    from extensions.business.cybersec.red_mesh.mixins.risk import _RiskScoringMixin
    row = {"title": "TLS 1.0 with CBC cipher — BEAST risk (CVE-2011-3389)", "severity": "MEDIUM",
           "description": "TLS on 198.51.100.7:2083 accepts TLS 1.0", "evidence": "Negotiated TLSv1",
           "finding_signature": "s", "confidence": "certain"}
    report = {"target": "roe-lab.test", "port_protocols": {"2083": "https"}, "service_info": {
      f"2083/{vhost}": {"_service_info_tls": {"findings": [dict(row, finding_signature=f"s-{vhost}")]}}
      for vhost in ("www.roe-lab.test", "app.roe-lab.test")}}
    report["service_info"]["2083"] = {"_service_info_tls": {"findings": [dict(row, finding_signature="s-bare")]}}
    host = type("Host", (_RiskScoringMixin,), {})()
    self.assertEqual(sum("CVE-2011-3389" in f["title"] for f in host._compute_risk_and_findings(report)[1]), 3)
    # the same row with one signature on every key (content dedup runs first), and on the web walk
    same = {f"80/{vhost}": {"_web_test_x": {"findings": [dict(row)]}} for vhost in ("www.x.test", "app.x.test")}
    report = {"target": "x.test", "port_protocols": {"80": "http"}, "service_info": dict(same), "web_tests_info": {}}
    self.assertEqual(sum("CVE-2011-3389" in f["title"] for f in host._compute_risk_and_findings(report)[1]), 2)
    report = {"target": "x.test", "port_protocols": {"80": "http"}, "service_info": {}, "web_tests_info": same}
    self.assertEqual(sum("CVE-2011-3389" in f["title"] for f in host._compute_risk_and_findings(report)[1]), 2)


if __name__ == "__main__":
  unittest.main()
