"""RM-167 Phase 3: the network job hook of the credentialed host audit (credential, host key, RoE, report)."""

import gc
import json
from contextlib import nullcontext
import threading
import unittest
import weakref
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import patch

from extensions.business.cybersec.red_mesh.worker.host_audit import runner
from extensions.business.cybersec.red_mesh.worker.host_audit.commands import ALLOWED_COMMANDS
from extensions.business.cybersec.red_mesh.worker.host_audit.ssh import (
  OUTCOME_OK, OUTCOME_TRUNCATED, AuditSessionError, CommandResult)
from extensions.business.cybersec.red_mesh.worker.pentest_worker import PentestLocalWorker

PROBE_KEY = "SHA256:" + "P" * 43
ASSET_KEY = "SHA256:" + "A" * 43
SECRET = "s3cret-pw-do-not-log"
USERNAME = "ops$adm"
HASH = "sha256:" + "e" * 64
LOAD = "extensions.business.cybersec.red_mesh.services.secrets.R1fsSecretStore.load_host_credentials"

OUTPUTS = {
  "cpanel_version": (OUTCOME_OK, 127, b""),
  "packages_dpkg": (OUTCOME_OK, 127, b""),
  "packages_rpm": (OUTCOME_OK, 0, b"openssl\t3.0.7-27.el9\tx86_64\n"),
  "sshd_effective": (OUTCOME_OK, 0, b"permitrootlogin yes\n"),
  "security_updates": (OUTCOME_TRUNCATED, None, b"RHSA-2030:0101 Important/Sec. openssl-3\n"),
  "docker_version": (OUTCOME_OK, 1, b""),
}


class FakeSession:
  instances = []

  def __init__(self, host, port, expected_key, *, stop_event=None):
    self.host, self.port, self.expected_key, self.stop_event = host, port, expected_key, stop_event
    self.opened, self.commands, self.closed, self.seen_key = None, [], False, PROBE_KEY
    self.fail, self.on_run = None, None
    FakeSession.instances.append(self)
    if FakeSession.configure:
      FakeSession.configure(self)

  def open(self, username, secret):
    self.opened = (username, dict(secret))
    if self.fail:
      raise AuditSessionError(self.fail)

  def run(self, command):
    self.commands.append(command)
    if self.on_run:
      self.on_run(self)
    command_id = next(entry.id for entry in ALLOWED_COMMANDS if entry.command == command)
    outcome, exit_code, stdout = OUTPUTS.get(command_id, (OUTCOME_OK, 0, b""))
    return CommandResult(outcome, exit_code, stdout, len(stdout), 0.01)

  def close(self):
    self.closed = True

  @property
  def alive(self):
    return not self.closed


class _Owner:
  def __init__(self, row, ee_addr="node-a"):
    self.row, self.ee_addr, self.messages = row, ee_addr, []

  def P(self, message, **kwargs):
    self.messages.append(message)

  def _execution_service(self):
    return SimpleNamespace(store=SimpleNamespace(get=lambda kind, tenant, engagement: self.row))


def _row(**changes):
  row = {"engagement_hash": HASH, "active": True,
         "valid_until": (datetime.now(timezone.utc) + timedelta(days=1)).isoformat(),
         "host_credentials": {"ea_1": {"kind": "ssh", "username": USERNAME, "secret_ref": "ref-1",
                                       "secret_store_unsafe_fallback": True, "set_by": "a", "set_at": "t"}}}
  row.update(changes)
  return row


def _config(**changes):
  config = {"execution_binding": {"tenant_id": "tn_1", "engagement_id": "en_1", "engagement_asset_id": "ea_1",
                                  "engagement_hash": HASH, "participant_order": ["node-a", "node-b"]},
            "distribution_strategy": "SLICE"}
  config.update(changes)
  return config


class TestHostAuditHook(unittest.TestCase):

  def setUp(self):
    FakeSession.instances, FakeSession.configure = [], None
    runner._claims.clear()

  def _worker(self, row=None, config=None, owner=None, target="192.0.2.10", keys=None):
    """`keys`: open SSH port -> the key its probe saw (None: the probe recorded none). Default: 22 with PROBE_KEY."""
    keys = {22: PROBE_KEY} if keys is None else keys
    owner = owner or _Owner(_row() if row is None else row)
    worker = PentestLocalWorker(owner=owner, target=target, job_id="job-1", initiator="init",
                                local_id_prefix="1", worker_target_ports=[22, 80, 2222])
    worker._host_audit_scope = runner.audit_scope(_config() if config is None else config)
    worker._execution_identity = ("job-1", 1, "node-a", 1)
    worker.stop_event = threading.Event()
    worker.state.update(open_ports=sorted(keys, reverse=True) + [80],
                        port_protocols={**{port: "ssh" for port in keys}, 80: "http"})
    worker.state["service_info"] = {port: {"_service_info_ssh": {"host_key_sha256": key}}
                                    for port, key in keys.items() if key}
    return worker

  def _with_asset_key(self, key=ASSET_KEY):
    credentials = _row()["host_credentials"]
    credentials["ea_1"]["host_key_sha256"] = key
    return _row(host_credentials=credentials)

  def _run(self, worker, secret=None):
    with patch(LOAD, return_value={"password": SECRET} if secret is None else secret) as load:
      runner.run_host_audit(worker, session_cls=FakeSession)
    return load

  def test_audit_with_the_probe_key(self):
    worker = self._worker()
    worker.credential_attempts = "auth_only"  # the principal's own login runs under every setting
    load = self._run(worker)
    load.assert_called_once_with("ref-1", tenant_id="tn_1", engagement_id="en_1", asset_id="ea_1")
    [session] = FakeSession.instances
    self.assertEqual((session.host, session.port, session.expected_key), ("192.0.2.10", 22, PROBE_KEY))
    self.assertEqual(session.opened, (USERNAME, {"password": SECRET}))
    self.assertEqual(session.commands, [command.command for command in ALLOWED_COMMANDS])
    self.assertTrue(session.closed)
    status = worker.get_status()
    section = status["host_audit"]["192.0.2.10"]
    self.assertEqual((section["status"], section["port"], section["host_key_source"], section["host_key_sha256"]),
                     ("completed", 22, "probe", PROBE_KEY))
    self.assertEqual(section["commands"][0], {"id": "packages_rpm", "command": ALLOWED_COMMANDS[0].command,
                                              "exit_code": 0, "bytes": 28, "elapsed_s": 0.01})
    self.assertTrue(all(set(entry) == {"id", "command", "exit_code", "bytes", "elapsed_s"}
                        for entry in section["commands"]))
    facts = section["facts"]
    self.assertEqual({key: facts[key]["status"] for key in ("packages_rpm", "packages_dpkg", "cpanel_version",
                                                            "security_updates", "docker_version")},
                     {"packages_rpm": "ok", "packages_dpkg": "not_present", "cpanel_version": "not_present",
                      "security_updates": "truncated", "docker_version": "error"})
    self.assertEqual(facts["packages_rpm"]["items"][0]["name"], "openssl")
    self.assertNotIn("advisories", facts["security_updates"])  # a truncated read establishes nothing
    titles = [finding["title"] for finding in status["service_info"][22]["_host_audit_ssh"]["findings"]]
    self.assertEqual(titles, ["SSH server permits root login with any method (PermitRootLogin yes)"])
    dumped = json.dumps(status, default=str) + " ".join(worker.owner.messages)
    for leaked in (SECRET, USERNAME, "ref-1"):
      self.assertNotIn(leaked, dumped)

  def test_asset_fingerprint_picks_the_port_whose_probe_key_matches(self):
    worker = self._worker(row=self._with_asset_key(), keys={22: PROBE_KEY, 2222: ASSET_KEY, 2200: ASSET_KEY})
    self._run(worker)
    [session] = FakeSession.instances
    self.assertEqual((session.port, session.expected_key), (2200, ASSET_KEY))  # the lowest of the matches
    section = worker.state["host_audit"]["192.0.2.10"]
    self.assertEqual((section["port"], section["host_key_source"]), (2200, "asset"))

  def test_asset_fingerprint_without_a_matching_port_sends_nothing(self):
    worker = self._worker(row=self._with_asset_key(), keys={22: PROBE_KEY, 2222: None})
    load = self._run(worker)
    self.assertEqual(FakeSession.instances, [])
    load.assert_not_called()
    section = worker.state["host_audit"]["192.0.2.10"]
    self.assertEqual((section["status"], section["reason"], section["port"], section["ssh_ports"]),
                     ("skipped", "host_key_mismatch", None, [22, 2222]))

  def test_without_an_asset_fingerprint_only_a_single_ssh_port(self):
    cases = (({22: PROBE_KEY, 2222: PROBE_KEY}, "ambiguous_ssh_port"), ({22: None}, "no_trusted_host_key"))
    for keys, reason in cases:
      with self.subTest(reason=reason):
        runner._claims.clear()
        worker = self._worker(keys=keys)
        load = self._run(worker)
        load.assert_not_called()
        self.assertEqual(worker.state["host_audit"]["192.0.2.10"]["reason"], reason)
    self.assertEqual(FakeSession.instances, [])

  def test_host_key_mismatch_is_skipped_before_commands(self):
    FakeSession.configure = lambda session: setattr(session, "fail", "host_key_mismatch")
    worker = self._worker()
    self._run(worker)
    section = worker.state["host_audit"]["192.0.2.10"]
    self.assertEqual((section["status"], section["reason"]), ("skipped", "host_key_mismatch"))
    self.assertEqual(FakeSession.instances[0].commands, [])
    self.assertNotIn("facts", section)

  def test_no_credential_no_audit(self):
    worker = self._worker(row=_row(host_credentials={}))
    self._run(worker)
    self.assertEqual(FakeSession.instances, [])
    self.assertNotIn("host_audit", worker.get_status())
    worker = self._worker()
    worker._host_audit_scope = runner.audit_scope({})  # a bare job: no binding
    self._run(worker)
    self.assertEqual(FakeSession.instances, [])

  def test_engagement_rules_refuse_the_login(self):
    past = (datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat()
    winrm = {"ea_1": {**_row()["host_credentials"]["ea_1"], "kind": "winrm"}}
    cases = {"engagement_window_closed": _row(valid_until=past), "engagement_revoked": _row(active=False),
             "engagement_stop_all": _row(stop_all_generation=2), "engagement_suspended": _row(suspended=True),
             "engagement_unavailable": _row(engagement_hash="sha256:" + "0" * 64),
             "credential_kind_unsupported": _row(host_credentials=winrm)}
    for reason, row in cases.items():
      with self.subTest(reason=reason):
        runner._claims.clear()
        worker = self._worker(row=row, config=_config(engagement_stop_generation=1))
        load = self._run(worker)
        self.assertEqual(worker.state["host_audit"]["192.0.2.10"]["reason"], reason)
        load.assert_not_called()
    self.assertEqual(FakeSession.instances, [])

  def test_a_session_ended_by_the_watchdog_ends_the_audit(self):
    FakeSession.configure = lambda session: setattr(session, "on_run", lambda s: setattr(s, "closed", True))
    worker = self._worker()
    self._run(worker)
    section = worker.state["host_audit"]["192.0.2.10"]
    self.assertEqual((section["status"], section["reason"], len(section["commands"])), ("failed", "session_ended", 1))

  def test_window_closing_mid_audit_stops_it(self):
    row = _row()
    FakeSession.configure = lambda session: setattr(
      session, "on_run", lambda s: row.update(valid_until=(datetime.now(timezone.utc) - timedelta(1)).isoformat()))
    worker = self._worker(row=row)
    self._run(worker)
    section = worker.state["host_audit"]["192.0.2.10"]
    self.assertEqual((section["status"], section["reason"], len(section["commands"])),
                     ("stopped", "engagement_window_closed", 1))
    self.assertTrue(FakeSession.instances[0].closed)

  def test_an_unexpected_error_never_fails_the_scan(self):
    cases = {"checks": (_row(), patch.object(runner, "audit_findings", side_effect=RuntimeError("boom secret"))),
             "malformed row": (_row(host_credentials={"ea_1": "not-a-dict"}), nullcontext())}
    for label, (row, patcher) in cases.items():
      with self.subTest(label=label):
        runner._claims.clear()
        worker = self._worker(row=row)
        with patcher:
          self._run(worker)
        section = worker.state["host_audit"]["192.0.2.10"]
        self.assertEqual((section["status"], section["reason"]), ("failed", "internal_error"))
        self.assertNotIn("boom", " ".join(worker.owner.messages))

  def test_only_the_claimant_records_the_host(self):
    first = self._worker()
    self._run(first)
    second = self._worker(keys={2222: None})  # another worker of the node holds the host's other SSH port
    self._run(second)
    self.assertEqual(first.state["host_audit"]["192.0.2.10"]["status"], "completed")
    self.assertNotIn("host_audit", second.state)

  def test_a_worker_that_cannot_choose_never_blocks_one_that_can(self):
    # Reverse order: the worker holding only the non-matching port (a honeypot on :22) runs first.
    row = self._with_asset_key()
    skipper = self._worker(row=row, keys={22: PROBE_KEY})
    self._run(skipper)
    self.assertEqual(skipper.state["host_audit"]["192.0.2.10"]["reason"], "host_key_mismatch")
    auditor = self._worker(row=row, keys={2222: ASSET_KEY})
    self._run(auditor)
    late = self._worker(row=row, keys={2200: None})  # a third worker that cannot choose either
    self._run(late)
    [session] = FakeSession.instances
    self.assertEqual(session.port, 2222)
    self.assertEqual(auditor.state["host_audit"]["192.0.2.10"]["status"], "completed")
    # One section per host on the node: the skip record gave way to the audit.
    self.assertNotIn("host_audit", skipper.state)
    self.assertNotIn("host_audit", late.state)

  def test_one_skip_record_when_no_worker_can_choose(self):
    row = self._with_asset_key()
    first, second = self._worker(row=row, keys={22: PROBE_KEY}), self._worker(row=row, keys={2222: None})
    self._run(first)
    self._run(second)
    self.assertEqual(first.state["host_audit"]["192.0.2.10"]["reason"], "host_key_mismatch")
    self.assertNotIn("host_audit", second.state)
    self.assertEqual(FakeSession.instances, [])

  def test_the_claim_store_does_not_keep_a_skipper_alive(self):
    skipper = self._worker(row=self._with_asset_key(), keys={22: PROBE_KEY})
    self._run(skipper)
    self.assertIn("host_audit", skipper.state)
    held = skipper.state["held"] = threading.Event()  # any weak-referenceable object kept in the worker state
    probe = weakref.ref(held)
    del skipper, held
    gc.collect()
    self.assertIsNone(probe())

  def test_one_session_per_host(self):
    for node, mirrored in (("node-b", True), ("node-a", True), ("node-a", False)):
      worker = self._worker(owner=_Owner(_row(), ee_addr=node),
                            config=_config(distribution_strategy="MIRROR" if mirrored else "SLICE"))
      self._run(worker)
    # MIRROR: only the first participant audits; the third worker finds the host claimed for this pass.
    self.assertEqual(len(FakeSession.instances), 1)

  def test_stop_ends_the_audit(self):
    FakeSession.configure = lambda session: setattr(session, "on_run", lambda s: s.stop_event.set())
    worker = self._worker()
    self._run(worker)
    section = worker.state["host_audit"]["192.0.2.10"]
    self.assertEqual((section["status"], len(section["commands"])), ("stopped", 1))

  def test_phase_and_cidr_status(self):
    self.assertEqual(PentestLocalWorker.PHASE_EXECUTION_PLAN[-1],
                     {"phase": "host_audit", "runner": "_run_host_audit", "skip_on_ics": True,
                      "skip_without_host_audit": True})
    bare = self._worker()
    bare._host_audit_scope = None  # a job with no binding: the phase does not run, no metrics entry
    with patch("extensions.business.cybersec.red_mesh.worker.pentest_worker.run_host_audit") as hook:
      bare._execute_phase(PentestLocalWorker.PHASE_EXECUTION_PLAN[-1])
    hook.assert_not_called()
    self.assertNotIn("host_audit", bare.metrics._phase_starts)
    self.assertIs(PentestLocalWorker.get_worker_specific_result_fields()["host_audit"], runner.merge_host_audit)
    parent, child = self._worker(), self._worker(target="192.0.2.11")
    child.state["host_audit"] = {"192.0.2.11": {"status": "completed"}}
    parent.target_hosts, parent.host_workers = ["192.0.2.11"], {"192.0.2.11": child}
    self.assertEqual(parent.get_status()["host_audit"], {"192.0.2.11": {"status": "completed"}})


if __name__ == "__main__":
  unittest.main()
