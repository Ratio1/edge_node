import json
import sys
import struct
import unittest
from unittest.mock import MagicMock, patch

from .conftest import DummyOwner, MANUAL_RUN, PentestLocalWorker, color_print, mock_plugin_modules
from extensions.business.cybersec.red_mesh.tenancy.effects import EffectLedger
from .read_endpoint_fixtures import install_tenant_read_store


def _install_pymisp_stub():
  if "pymisp" in sys.modules:
    return

  class _FakeMISPObject:
    def __init__(self, *args, **kwargs):
      self.args = args
      self.kwargs = kwargs
      self.attributes = []

    def add_attribute(self, *args, **kwargs):
      self.attributes.append((args, kwargs))

  class _FakeMISPEvent(_FakeMISPObject):
    def add_object(self, *args, **kwargs):
      self.attributes.append((args, kwargs))

  module = MagicMock()
  module.MISPEvent = _FakeMISPEvent
  module.MISPObject = _FakeMISPObject
  module.MISPAttribute = _FakeMISPObject
  module.PyMISP = MagicMock
  sys.modules["pymisp"] = module


class TestLaunchOptionDefaults(unittest.TestCase):
  """Launch-option defaults and production guardrails."""

  def test_continuous_monitor_interval_defaults_to_one_day(self):
    mock_plugin_modules()
    _install_pymisp_stub()
    from extensions.business.cybersec.red_mesh.constants import (
      DISTRIBUTION_SLICE,
      PORT_ORDER_SEQUENTIAL,
      RUN_MODE_CONTINUOUS_MONITORING,
    )
    from extensions.business.cybersec.red_mesh.services.launch_api import (
      DEFAULT_MONITOR_INTERVAL_SECONDS,
      UNSAFE_CONFIRMATION_CONTINUOUS_INTERVAL_LOW,
      normalize_common_launch_options,
      required_unsafe_confirmation_ids,
    )

    owner = MagicMock()
    owner.cfg_distribution_strategy = DISTRIBUTION_SLICE
    owner.cfg_port_order = PORT_ORDER_SEQUENTIAL

    options = normalize_common_launch_options(
      owner,
      distribution_strategy="",
      port_order="",
      run_mode=RUN_MODE_CONTINUOUS_MONITORING,
      monitor_interval=0,
      scan_min_delay=30,
      scan_max_delay=80,
      nr_local_workers=1,
      unsafe_confirmation_ids=set(),
    )

    self.assertEqual(options["monitor_interval"], DEFAULT_MONITOR_INTERVAL_SECONDS)
    self.assertNotIn(
      UNSAFE_CONFIRMATION_CONTINUOUS_INTERVAL_LOW,
      required_unsafe_confirmation_ids(
        scan_type="network",
        options=options,
        redact_credentials=True,
        ics_safe_mode=True,
        verify_tls=True,
        allow_stateful_probes=False,
      ),
    )

  def test_continuous_monitor_interval_below_one_day_requires_confirmation(self):
    mock_plugin_modules()
    _install_pymisp_stub()
    from extensions.business.cybersec.red_mesh.constants import (
      DISTRIBUTION_SLICE,
      PORT_ORDER_SEQUENTIAL,
      RUN_MODE_CONTINUOUS_MONITORING,
    )
    from extensions.business.cybersec.red_mesh.services.launch_api import (
      UNSAFE_CONFIRMATION_CONTINUOUS_INTERVAL_LOW,
      normalize_common_launch_options,
      required_unsafe_confirmation_ids,
    )

    owner = MagicMock()
    owner.cfg_distribution_strategy = DISTRIBUTION_SLICE
    owner.cfg_port_order = PORT_ORDER_SEQUENTIAL

    options = normalize_common_launch_options(
      owner,
      distribution_strategy="",
      port_order="",
      run_mode=RUN_MODE_CONTINUOUS_MONITORING,
      monitor_interval=3600,
      scan_min_delay=30,
      scan_max_delay=80,
      nr_local_workers=1,
      unsafe_confirmation_ids=set(),
    )

    self.assertIn(
      UNSAFE_CONFIRMATION_CONTINUOUS_INTERVAL_LOW,
      required_unsafe_confirmation_ids(
        scan_type="network",
        options=options,
        redact_credentials=True,
        ics_safe_mode=True,
        verify_tls=True,
        allow_stateful_probes=False,
      ),
    )


class TestPhase12LiveProgress(unittest.TestCase):
  """Phase 12: Live Worker Progress."""

  @classmethod
  def _mock_plugin_modules(cls):
    if 'extensions.business.cybersec.red_mesh.pentester_api_01' in sys.modules:
      return
    mock_plugin_modules()

  def _get_plugin_class(self):
    self._mock_plugin_modules()
    from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin
    return PentesterApi01Plugin

  def _read_actor(self, plugin):
    """RM-084 P6: the reader admits through a real tenant; the selector is stashed for the call."""
    job = plugin.chainstore_hget.return_value
    live = plugin.chainstore_hgetall.return_value
    plugin.chainstore_hget.side_effect = lambda hkey, key: live.get(key) if hkey.endswith(":live") else None
    jobs = {job["job_id"]: job} if isinstance(job, dict) else {}
    actor, tenant_id = install_tenant_read_store(self, plugin, self._get_plugin_class(), jobs=jobs)
    self._tenant_id = tenant_id
    return actor

  def _make_live_hsync_plugin(self, jobs, live_payloads, cfg=None, now=100.0, last_hsync_at=0.0):
    """Build a plugin mock backed by mutable job/live dictionaries."""
    Plugin = self._get_plugin_class()
    plugin = MagicMock()
    plugin.cfg_instance_id = "test-instance"
    plugin.ee_addr = "launcher-A"
    plugin.ee_id = "launcher-alias"
    plugin.cfg_distributed_job_reconciliation = cfg or {"LIVE_HSYNC_ENABLED": True}
    plugin._last_live_hsync_at = last_hsync_at
    plugin._normalize_job_record.side_effect = lambda job_id, payload: (job_id, payload)
    plugin._get_job_state_repository = lambda: Plugin._get_job_state_repository(plugin)
    plugin._emit_timeline_event = lambda job_specs, event_type, label, actor=None, actor_type="system", meta=None: (
      Plugin._emit_timeline_event(plugin, job_specs, event_type, label, actor, actor_type, meta)
    )
    plugin._write_job_record = lambda job_id, job_specs, context="": (
      Plugin._write_job_record(plugin, job_id, job_specs, context=context)
    )
    plugin.time.return_value = now
    plugin.P = MagicMock()
    plugin._log_audit_event = MagicMock()

    def _hgetall(*, hkey):
      if hkey == "test-instance":
        return jobs
      if hkey == "test-instance:live":
        return live_payloads
      return {}

    def _hget(*, hkey, key):
      if hkey == "test-instance":
        return jobs.get(key)
      if hkey == "test-instance:live":
        return live_payloads.get(key)
      return None

    def _hset(*, hkey, key, value):
      if hkey == "test-instance":
        jobs[key] = value
      elif hkey == "test-instance:live":
        live_payloads[key] = value

    plugin.chainstore_hgetall.side_effect = _hgetall
    plugin.chainstore_hget.side_effect = _hget
    plugin.chainstore_hset.side_effect = _hset
    return Plugin, plugin

  def test_worker_progress_model_roundtrip(self):
    """WorkerProgress.from_dict(wp.to_dict()) preserves all fields."""
    from extensions.business.cybersec.red_mesh.models import WorkerProgress
    wp = WorkerProgress(
      job_id="job-1",
      worker_addr="0xWorkerA",
      pass_nr=2,
      assignment_revision_seen=4,
      progress=45.5,
      phase="service_probes",
      scan_type="network",
      phase_index=3,
      total_phases=5,
      ports_scanned=500,
      ports_total=1024,
      open_ports_found=[22, 80, 443],
      completed_tests=["fingerprint_completed", "service_info_completed"],
      updated_at=1700000000.0,
      started_at=1699999990.0,
      first_seen_live_at=1699999990.0,
      last_seen_at=1700000000.0,
      finished=False,
      live_metrics={"total_duration": 30.5},
    )
    d = wp.to_dict()
    wp2 = WorkerProgress.from_dict(d)
    self.assertEqual(wp2.job_id, "job-1")
    self.assertEqual(wp2.worker_addr, "0xWorkerA")
    self.assertEqual(wp2.pass_nr, 2)
    self.assertEqual(wp2.assignment_revision_seen, 4)
    self.assertAlmostEqual(wp2.progress, 45.5)
    self.assertEqual(wp2.phase, "service_probes")
    self.assertEqual(wp2.scan_type, "network")
    self.assertEqual(wp2.phase_index, 3)
    self.assertEqual(wp2.total_phases, 5)
    self.assertEqual(wp2.ports_scanned, 500)
    self.assertEqual(wp2.ports_total, 1024)
    self.assertEqual(wp2.open_ports_found, [22, 80, 443])
    self.assertEqual(wp2.completed_tests, ["fingerprint_completed", "service_info_completed"])
    self.assertEqual(wp2.updated_at, 1700000000.0)
    self.assertEqual(wp2.started_at, 1699999990.0)
    self.assertEqual(wp2.first_seen_live_at, 1699999990.0)
    self.assertEqual(wp2.last_seen_at, 1700000000.0)
    self.assertFalse(wp2.finished)
    self.assertEqual(wp2.live_metrics, {"total_duration": 30.5})

  def test_get_job_progress_filters_by_job(self):
    """get_job_progress returns only workers for the requested job."""
    Plugin = self._get_plugin_class()
    plugin = MagicMock()
    plugin.cfg_instance_id = "test-instance"

    # Simulate two jobs' progress in the :live hset
    live_data = {
      "job-A:worker-1": {
        "job_id": "job-A",
        "worker_addr": "worker-1",
        "pass_nr": 1,
        "assignment_revision_seen": 1,
        "progress": 50,
        "phase": "service_probes",
        "ports_scanned": 50,
        "ports_total": 100,
        "open_ports_found": [],
        "completed_tests": [],
        "updated_at": 100.0,
        "started_at": 90.0,
        "first_seen_live_at": 90.0,
        "last_seen_at": 100.0,
      },
      "job-A:worker-2": {
        "job_id": "job-A",
        "worker_addr": "worker-2",
        "pass_nr": 1,
        "assignment_revision_seen": 1,
        "progress": 75,
        "phase": "web_tests",
        "ports_scanned": 75,
        "ports_total": 100,
        "open_ports_found": [],
        "completed_tests": [],
        "updated_at": 100.0,
        "started_at": 90.0,
        "first_seen_live_at": 90.0,
        "last_seen_at": 100.0,
      },
      "job-B:worker-3": {"job_id": "job-B", "progress": 30},
    }
    plugin.chainstore_hgetall.return_value = live_data
    plugin.chainstore_hget.return_value = {
      "job_id": "job-A",
      "job_status": "RUNNING",
      "job_pass": 1,
      "workers": {
        "worker-1": {"start_port": 1, "end_port": 100, "assignment_revision": 1},
        "worker-2": {"start_port": 101, "end_port": 200, "assignment_revision": 1},
      },
    }
    plugin.time.return_value = 100.0

    result = Plugin.get_job_progress(plugin, job_id="job-A", request_actor=self._read_actor(plugin), tenant_id=self._tenant_id)
    self.assertEqual(result["job_id"], "job-A")
    self.assertEqual(result["status"], "RUNNING")
    self.assertEqual(len(result["workers"]), 2)
    self.assertIn("worker-1", result["workers"])
    self.assertIn("worker-2", result["workers"])
    self.assertNotIn("worker-3", result["workers"])
    self.assertEqual(result["workers"]["worker-1"]["worker_state"], "active")
    self.assertEqual(result["workers"]["worker-2"]["worker_state"], "active")

  def test_get_job_progress_empty(self):
    """A missing checked job is a typed not-found response, not empty progress success."""
    Plugin = self._get_plugin_class()
    plugin = MagicMock()
    plugin.cfg_instance_id = "test-instance"
    plugin.chainstore_hgetall.return_value = {}
    plugin.chainstore_hget.return_value = None

    result = Plugin.get_job_progress(plugin, job_id="nonexistent", request_actor=self._read_actor(plugin), tenant_id=self._tenant_id)
    self.assertEqual(result, {"success": False, "error": "not_found", "status_code": 404})

  def test_get_job_progress_marks_unseen_assigned_worker(self):
    """Assigned workers with no matching :live record are surfaced as unseen."""
    Plugin = self._get_plugin_class()
    plugin = MagicMock()
    plugin.cfg_instance_id = "test-instance"
    plugin.chainstore_hgetall.return_value = {}
    plugin.chainstore_hget.return_value = {
      "job_id": "job-A",
      "job_status": "RUNNING",
      "job_pass": 3,
      "workers": {
        "worker-1": {"start_port": 1, "end_port": 10, "assignment_revision": 2},
      },
    }
    plugin.time.return_value = 100.0

    result = Plugin.get_job_progress(plugin, job_id="job-A", request_actor=self._read_actor(plugin), tenant_id=self._tenant_id)

    self.assertEqual(result["workers"]["worker-1"]["worker_state"], "unseen")
    self.assertEqual(result["workers"]["worker-1"]["assignment_revision"], 2)

  def test_get_job_progress_ignores_live_from_old_revision(self):
    """Mismatched live revision is ignored for the current assignment."""
    Plugin = self._get_plugin_class()
    plugin = MagicMock()
    plugin.cfg_instance_id = "test-instance"
    plugin.chainstore_hgetall.return_value = {
      "job-A:worker-1": {
        "job_id": "job-A",
        "worker_addr": "worker-1",
        "pass_nr": 1,
        "assignment_revision_seen": 1,
        "progress": 60,
        "phase": "service_probes",
        "ports_scanned": 60,
        "ports_total": 100,
        "open_ports_found": [],
        "completed_tests": [],
        "updated_at": 100.0,
        "started_at": 90.0,
        "first_seen_live_at": 90.0,
        "last_seen_at": 100.0,
      },
    }
    plugin.chainstore_hget.return_value = {
      "job_id": "job-A",
      "job_status": "RUNNING",
      "job_pass": 1,
      "workers": {
        "worker-1": {"start_port": 1, "end_port": 10, "assignment_revision": 2},
      },
    }
    plugin.time.return_value = 100.0

    result = Plugin.get_job_progress(plugin, job_id="job-A", request_actor=self._read_actor(plugin), tenant_id=self._tenant_id)

    self.assertEqual(result["workers"]["worker-1"]["worker_state"], "unseen")
    self.assertEqual(result["workers"]["worker-1"]["ignored_live_reason"], "revision_mismatch")

  def test_get_job_progress_ignores_live_from_old_pass(self):
    """Mismatched live pass is ignored for the current assignment."""
    Plugin = self._get_plugin_class()
    plugin = MagicMock()
    plugin.cfg_instance_id = "test-instance"
    plugin.chainstore_hgetall.return_value = {
      "job-A:worker-1": {
        "job_id": "job-A",
        "worker_addr": "worker-1",
        "pass_nr": 1,
        "assignment_revision_seen": 2,
        "progress": 60,
        "phase": "service_probes",
        "ports_scanned": 60,
        "ports_total": 100,
        "open_ports_found": [],
        "completed_tests": [],
        "updated_at": 100.0,
        "started_at": 90.0,
        "first_seen_live_at": 90.0,
        "last_seen_at": 100.0,
      },
    }
    plugin.chainstore_hget.return_value = {
      "job_id": "job-A",
      "job_status": "RUNNING",
      "job_pass": 2,
      "workers": {
        "worker-1": {"start_port": 1, "end_port": 10, "assignment_revision": 2},
      },
    }
    plugin.time.return_value = 100.0

    result = Plugin.get_job_progress(plugin, job_id="job-A", request_actor=self._read_actor(plugin), tenant_id=self._tenant_id)

    self.assertEqual(result["workers"]["worker-1"]["worker_state"], "unseen")
    self.assertEqual(result["workers"]["worker-1"]["ignored_live_reason"], "pass_mismatch")

  def test_get_job_progress_ignores_malformed_live_payload(self):
    """A live row with unproven worker identity fails the checked read without leaking it."""
    Plugin = self._get_plugin_class()
    plugin = MagicMock()
    plugin.cfg_instance_id = "test-instance"
    plugin.chainstore_hgetall.return_value = {
      "job-A:worker-1": {
        "job_id": "job-A",
        "pass_nr": 2,
      },
    }
    plugin.chainstore_hget.return_value = {
      "job_id": "job-A",
      "job_status": "RUNNING",
      "job_pass": 2,
      "workers": {
        "worker-1": {"start_port": 1, "end_port": 10, "assignment_revision": 1},
      },
    }
    plugin.time.return_value = 100.0
    plugin.P = MagicMock()

    result = Plugin.get_job_progress(plugin, job_id="job-A", request_actor=self._read_actor(plugin), tenant_id=self._tenant_id)

    self.assertEqual(result, {"success": False, "error": "unavailable", "status_code": 503})

  def test_publish_live_progress(self):
    """_publish_live_progress writes stage-based progress to CStore :live hset."""
    Plugin = self._get_plugin_class()
    plugin = MagicMock()
    plugin.cfg_instance_id = "test-instance"
    plugin.ee_addr = "node-A"
    plugin._last_progress_publish = 0
    plugin.time.return_value = 100.0

    # Mock a local worker with state (port scan partial + fingerprint done)
    worker = MagicMock()
    worker.state = {
      "ports_scanned": list(range(100)),
      "open_ports": [22, 80],
      "completed_tests": ["fingerprint_completed"],
      "done": False,
    }
    worker.initial_ports = list(range(1, 513))

    plugin.scan_jobs = {"job-1": {"worker-thread-1": worker}}

    # Mock CStore lookup for pass_nr
    plugin.chainstore_hget.return_value = {"job_pass": 3}

    Plugin._publish_live_progress(plugin)

    # Verify hset was called with correct key pattern
    plugin.chainstore_hset.assert_called_once()
    call_args = plugin.chainstore_hset.call_args
    self.assertEqual(call_args.kwargs["hkey"], "test-instance:live")
    self.assertEqual(call_args.kwargs["key"], "job-1:node-A")
    progress_data = call_args.kwargs["value"]
    self.assertEqual(progress_data["job_id"], "job-1")
    self.assertEqual(progress_data["worker_addr"], "node-A")
    self.assertEqual(progress_data["pass_nr"], 3)
    self.assertEqual(progress_data["assignment_revision_seen"], 1)
    self.assertEqual(progress_data["phase"], "service_probes")
    self.assertEqual(progress_data["scan_type"], "network")
    self.assertEqual(progress_data["phase_index"], 3)
    self.assertEqual(progress_data["total_phases"], 5)
    self.assertEqual(progress_data["ports_scanned"], 100)
    self.assertEqual(progress_data["ports_total"], 512)
    self.assertIn(22, progress_data["open_ports_found"])
    self.assertIn(80, progress_data["open_ports_found"])
    self.assertEqual(progress_data["started_at"], 100.0)
    self.assertEqual(progress_data["first_seen_live_at"], 100.0)
    self.assertEqual(progress_data["last_seen_at"], 100.0)
    self.assertFalse(progress_data["finished"])
    # Stage-based progress: service_probes = stage 3 (idx 2), so 2/5*100 = 40%
    self.assertEqual(progress_data["progress"], 40.0)
    # Single thread — no threads field
    self.assertNotIn("threads", progress_data)

  def test_publish_live_progress_missing_interval_uses_default(self):
    """Missing publish interval falls back to the default safely."""
    Plugin = self._get_plugin_class()
    plugin = MagicMock()
    plugin.cfg_instance_id = "test-instance"
    plugin.ee_addr = "node-A"
    plugin._last_progress_publish = 0
    plugin.time.return_value = 100.0
    plugin._progress_publish_interval = None
    plugin.cfg_progress_publish_interval = None
    plugin.CONFIG = {"PROGRESS_PUBLISH_INTERVAL": 30}

    worker = MagicMock()
    worker.state = {
      "ports_scanned": list(range(10)),
      "open_ports": [],
      "completed_tests": [],
      "done": False,
    }
    worker.initial_ports = list(range(1, 33))
    plugin.scan_jobs = {"job-1": {"worker-thread-1": worker}}
    plugin.chainstore_hget.return_value = {"job_pass": 1}

    Plugin._publish_live_progress(plugin)

    self.assertEqual(Plugin._get_progress_publish_interval(plugin), 30.0)
    plugin.chainstore_hset.assert_called_once()

  def test_publish_live_progress_invalid_interval_uses_default(self):
    """Malformed publish interval falls back to the default safely."""
    Plugin = self._get_plugin_class()
    plugin = MagicMock()
    plugin.cfg_instance_id = "test-instance"
    plugin.ee_addr = "node-A"
    plugin._last_progress_publish = 80
    plugin.time.return_value = 100.0
    plugin._progress_publish_interval = None
    plugin.cfg_progress_publish_interval = "invalid"
    plugin.CONFIG = {"PROGRESS_PUBLISH_INTERVAL": 30}

    worker = MagicMock()
    worker.state = {
      "ports_scanned": list(range(10)),
      "open_ports": [],
      "completed_tests": [],
      "done": False,
    }
    worker.initial_ports = list(range(1, 33))
    plugin.scan_jobs = {"job-1": {"worker-thread-1": worker}}
    plugin.chainstore_hget.return_value = {"job_pass": 1}

    Plugin._publish_live_progress(plugin)

    self.assertEqual(Plugin._get_progress_publish_interval(plugin), 30.0)
    plugin.chainstore_hset.assert_not_called()

  def test_publish_live_progress_zero_interval_uses_default(self):
    """Zero publish interval falls back to the default instead of tight-looping."""
    Plugin = self._get_plugin_class()
    plugin = MagicMock()
    plugin.cfg_instance_id = "test-instance"
    plugin.ee_addr = "node-A"
    plugin._last_progress_publish = 80
    plugin.time.return_value = 100.0
    plugin._progress_publish_interval = None
    plugin.cfg_progress_publish_interval = 0
    plugin.CONFIG = {"PROGRESS_PUBLISH_INTERVAL": 30}

    worker = MagicMock()
    worker.state = {
      "ports_scanned": list(range(10)),
      "open_ports": [],
      "completed_tests": [],
      "done": False,
    }
    worker.initial_ports = list(range(1, 33))
    plugin.scan_jobs = {"job-1": {"worker-thread-1": worker}}
    plugin.chainstore_hget.return_value = {"job_pass": 1}

    Plugin._publish_live_progress(plugin)

    self.assertEqual(Plugin._get_progress_publish_interval(plugin), 30.0)
    plugin.chainstore_hset.assert_not_called()

  def test_live_hsync_due_uses_fixed_config_interval(self):
    """Launcher live-hsync schedule uses the normalized fixed interval."""
    Plugin = self._get_plugin_class()
    plugin = MagicMock()
    plugin._last_live_hsync_at = 10.0
    cfg = {"LIVE_HSYNC_INTERVAL_SECONDS": 90.0}

    self.assertFalse(Plugin._live_hsync_due(plugin, 99.9, cfg))
    self.assertTrue(Plugin._live_hsync_due(plugin, 100.0, cfg))
    self.assertTrue(Plugin._live_hsync_due(plugin, 101.0, cfg))

  def test_publish_live_progress_final_requires_report_cid(self):
    """Final live progress is not reconciliable until a report CID exists."""
    Plugin = self._get_plugin_class()
    plugin = MagicMock()
    plugin.time.return_value = 100.0

    result = Plugin._publish_live_progress_final(plugin, "job-1", "")

    self.assertFalse(result)
    plugin.chainstore_hset.assert_not_called()

  def test_publish_live_progress_final_writes_terminal_cid_row(self):
    """Final live progress includes terminal state and the worker report CID."""
    Plugin = self._get_plugin_class()
    plugin = MagicMock()
    plugin.cfg_instance_id = "test-instance"
    plugin.ee_addr = "node-A"
    plugin.time.return_value = 120.0
    plugin._execution_live_meta = {
      "job-1": {
        "started_at": 90.0,
        "first_seen_live_at": 90.0,
        "assignment_revision_seen": 4,
      },
    }
    plugin.chainstore_hget.return_value = {
      "job_id": "job-1",
      "job_pass": 3,
      "workers": {
        "node-A": {"assignment_revision": 4},
      },
    }

    worker = MagicMock()
    worker.initial_ports = [80, 443, 8080]
    worker.state = {
      "scan_type": "network",
      "ports_scanned": [80, 443, 8080],
      "open_ports": [80, 443],
      "completed_tests": ["correlation_completed"],
    }

    result = Plugin._publish_live_progress_final(
      plugin,
      "job-1",
      "QmReport123",
      local_workers={"thread-1": worker},
      report={"scan_metrics": {"total_duration": 42.0}},
    )

    self.assertTrue(result)
    plugin.chainstore_hset.assert_called_once()
    call = plugin.chainstore_hset.call_args.kwargs
    value = call["value"]
    self.assertEqual(call["hkey"], "test-instance:live")
    self.assertEqual(call["key"], "job-1:node-A")
    self.assertEqual(value["job_id"], "job-1")
    self.assertEqual(value["worker_addr"], "node-A")
    self.assertEqual(value["pass_nr"], 3)
    self.assertEqual(value["assignment_revision_seen"], 4)
    self.assertEqual(value["finished"], True)
    self.assertEqual(value["phase"], "done")
    self.assertEqual(value["progress"], 100.0)
    self.assertEqual(value["report_cid"], "QmReport123")
    self.assertEqual(value["ports_scanned"], 3)
    self.assertEqual(value["ports_total"], 3)
    self.assertEqual(value["open_ports_found"], [80, 443])
    self.assertEqual(value["live_metrics"], {"total_duration": 42.0})

  def test_publish_live_progress_multi_thread_phase(self):
    """Phase is the earliest active phase; per-thread data is included."""
    Plugin = self._get_plugin_class()
    plugin = MagicMock()
    plugin.cfg_instance_id = "test-instance"
    plugin.ee_addr = "node-A"
    plugin._last_progress_publish = 0
    plugin.time.return_value = 100.0

    # Thread 1: fully done
    worker1 = MagicMock()
    worker1.state = {
      "ports_scanned": list(range(256)),
      "open_ports": [22],
      "completed_tests": ["fingerprint_completed", "service_info_completed", "web_tests_completed", "correlation_completed"],
      "done": True,
    }
    worker1.initial_ports = list(range(1, 257))

    # Thread 2: still on port scan (50 of 256 ports)
    worker2 = MagicMock()
    worker2.state = {
      "ports_scanned": list(range(50)),
      "open_ports": [],
      "completed_tests": [],
      "done": False,
    }
    worker2.initial_ports = list(range(257, 513))

    plugin.scan_jobs = {"job-1": {"t1": worker1, "t2": worker2}}
    plugin.chainstore_hget.return_value = {"job_pass": 1}

    Plugin._publish_live_progress(plugin)

    call_args = plugin.chainstore_hset.call_args
    progress_data = call_args.kwargs["value"]
    # Phase should be port_scan (earliest across threads), not done
    self.assertEqual(progress_data["phase"], "port_scan")
    # Stage-based: port_scan (idx 0) + sub-progress (306/512 * 20%) = ~12%
    self.assertGreater(progress_data["progress"], 10)
    self.assertLess(progress_data["progress"], 15)
    # Per-thread data should be present (2 threads)
    self.assertIn("threads", progress_data)
    self.assertEqual(progress_data["threads"]["t1"]["phase"], "done")
    self.assertEqual(progress_data["threads"]["t2"]["phase"], "port_scan")
    self.assertEqual(progress_data["threads"]["t2"]["ports_scanned"], 50)
    self.assertEqual(progress_data["threads"]["t2"]["ports_total"], 256)

  def test_publish_live_progress_webapp_phase_metadata(self):
    """Graybox live progress publishes explicit scan_type and phase metadata."""
    Plugin = self._get_plugin_class()
    plugin = MagicMock()
    plugin.cfg_instance_id = "test-instance"
    plugin.ee_addr = "node-A"
    plugin._last_progress_publish = 0
    plugin.time.return_value = 100.0

    worker = MagicMock()
    worker.state = {
      "scan_type": "webapp",
      "ports_scanned": [443],
      "open_ports": [443],
      "completed_tests": ["graybox_auth", "graybox_discovery"],
      "done": False,
    }
    worker.initial_ports = [443]

    plugin.scan_jobs = {"job-1": {"worker-thread-1": worker}}
    plugin.chainstore_hget.return_value = {"job_pass": 2}

    Plugin._publish_live_progress(plugin)

    progress_data = plugin.chainstore_hset.call_args.kwargs["value"]
    self.assertEqual(progress_data["scan_type"], "webapp")
    self.assertEqual(progress_data["phase"], "graybox_probes")
    self.assertEqual(progress_data["phase_index"], 4)
    self.assertEqual(progress_data["total_phases"], 5)

  def test_maybe_launch_jobs_publishes_worker_startup_live_progress(self):
    """Assigned worker launch writes an immediate startup record to :live."""
    Plugin = self._get_plugin_class()
    plugin = MagicMock()
    plugin.cfg_instance_id = "test-instance"
    plugin.cfg_check_jobs_each = 15
    plugin.ee_addr = "node-A"
    plugin.scan_jobs = {}
    plugin.completed_jobs_reports = {}
    plugin.lst_completed_jobs = []
    plugin._active_execution_identities = {}
    plugin._execution_live_meta = {}
    plugin._foreign_jobs_logged = set()
    plugin._PentesterApi01Plugin__last_checked_jobs = 0
    plugin.time.side_effect = [100.0, 100.0, 100.0]
    plugin._normalize_job_record.side_effect = lambda job_id, payload: (job_id, payload)
    plugin._get_job_config.return_value = {"scan_type": "network"}
    plugin.P = MagicMock()
    plugin._get_worker_entry = lambda job_id, spec: Plugin._get_worker_entry(plugin, job_id, spec)
    plugin._remember_execution_identity = lambda job_id, identity, started_at: Plugin._remember_execution_identity(
      plugin, job_id, identity, started_at
    )
    plugin._publish_worker_startup_progress = lambda job_id, job_specs, local_jobs, assignment_revision, started_at: (
      Plugin._publish_worker_startup_progress(
        plugin,
        job_id,
        job_specs,
        local_jobs,
        assignment_revision,
        started_at,
      )
    )

    job_specs = {
      "job_id": "job-1",
      "target": "10.0.0.1",
      "job_status": "RUNNING",
      "job_pass": 2,
      "launcher": "node-launcher",
      "launcher_alias": "rm1",
      "workers": {
        "node-A": {
          "start_port": 1,
          "end_port": 100,
          "assignment_revision": 2,
        },
      },
    }
    plugin.chainstore_hgetall.return_value = {"job-1": job_specs}

    worker = MagicMock()
    worker.state = {"scan_type": "network"}
    worker.initial_ports = list(range(1, 101))
    local_jobs = {"local-1": worker}

    with patch("extensions.business.cybersec.red_mesh.pentester_api_01.launch_local_jobs", return_value=local_jobs):
      Plugin._maybe_launch_jobs(plugin)

    self.assertEqual(plugin.scan_jobs["job-1"], local_jobs)
    startup_progress = plugin.chainstore_hset.call_args.kwargs["value"]
    self.assertEqual(startup_progress["job_id"], "job-1")
    self.assertEqual(startup_progress["pass_nr"], 2)
    self.assertEqual(startup_progress["assignment_revision_seen"], 2)
    self.assertEqual(startup_progress["phase"], "port_scan")
    self.assertEqual(startup_progress["started_at"], 100.0)
    self.assertEqual(plugin._active_execution_identities["job-1"], ("job-1", 2, "node-A", 2))

  def test_maybe_launch_jobs_starts_bound_network_job_on_first_announcement(self):
    """A tenant-bound network launch is picked up at revision 1, before any reannounce."""
    from extensions.business.cybersec.red_mesh.services.launch_api import build_network_workers
    from extensions.business.cybersec.red_mesh.tests.test_execution_binding_models import binding_payload

    Plugin = self._get_plugin_class()
    plugin = MagicMock()
    plugin.cfg_instance_id = "test-instance"
    plugin.cfg_check_jobs_each = 15
    plugin.ee_addr = "node-A"
    plugin.scan_jobs = {}
    plugin.completed_jobs_reports = {}
    plugin.lst_completed_jobs = []
    plugin._active_execution_identities = {}
    plugin._execution_live_meta = {}
    plugin._foreign_jobs_logged = set()
    plugin._PentesterApi01Plugin__last_checked_jobs = 0
    plugin.time.return_value = 100.0
    plugin._normalize_job_record.side_effect = lambda job_id, payload: (job_id, payload)
    plugin.P = MagicMock()
    plugin._get_worker_entry = lambda job_id, spec: Plugin._get_worker_entry(plugin, job_id, spec)
    plugin._remember_execution_identity = lambda job_id, identity, started_at: Plugin._remember_execution_identity(
      plugin, job_id, identity, started_at
    )

    binding = binding_payload()
    plugin._get_job_config.return_value = {"scan_type": "network", "execution_binding": binding}
    workers, error = build_network_workers(plugin, ["node-A"], 1, 100, "MIRROR")
    self.assertIsNone(error)
    job_specs = {
      "job_id": "job-1",
      "target": "10.0.0.1",
      "scan_type": "network",
      "job_status": "RUNNING",
      "job_pass": 1,
      "launcher": "node-launcher",
      "launcher_alias": "rm1",
      "execution_binding": binding,
      "workers": workers,
    }
    plugin.chainstore_hgetall.return_value = {"job-1": job_specs}

    with patch("extensions.business.cybersec.red_mesh.pentester_api_01.launch_local_jobs") as mocked_launch:
      Plugin._maybe_launch_jobs(plugin)

    mocked_launch.assert_called_once()
    self.assertEqual(mocked_launch.call_args.kwargs["execution_identity"], ("job-1", 1, "node-A", 1))
    self.assertEqual(plugin._active_execution_identities["job-1"], ("job-1", 1, "node-A", 1))

  def test_maybe_launch_jobs_skips_duplicate_execution_identity(self):
    """A repeated announce of the same execution identity does not relaunch."""
    Plugin = self._get_plugin_class()
    plugin = MagicMock()
    plugin.cfg_instance_id = "test-instance"
    plugin.cfg_check_jobs_each = 15
    plugin.ee_addr = "node-A"
    plugin.scan_jobs = {"job-1": {"local-1": MagicMock()}}
    plugin.completed_jobs_reports = {}
    plugin.lst_completed_jobs = []
    plugin._active_execution_identities = {"job-1": ("job-1", 2, "node-A", 2)}
    plugin._execution_live_meta = {
      "job-1": {
        "pass_nr": 2,
        "assignment_revision_seen": 2,
        "started_at": 95.0,
        "first_seen_live_at": 95.0,
      },
    }
    plugin._foreign_jobs_logged = set()
    plugin._PentesterApi01Plugin__last_checked_jobs = 0
    plugin.time.return_value = 100.0
    plugin._normalize_job_record.side_effect = lambda job_id, payload: (job_id, payload)
    plugin.P = MagicMock()
    plugin._get_worker_entry = lambda job_id, spec: Plugin._get_worker_entry(plugin, job_id, spec)

    job_specs = {
      "job_id": "job-1",
      "target": "10.0.0.1",
      "job_pass": 2,
      "launcher": "node-launcher",
      "launcher_alias": "rm1",
      "workers": {
        "node-A": {
          "start_port": 1,
          "end_port": 100,
          "assignment_revision": 2,
        },
      },
    }
    plugin.chainstore_hgetall.return_value = {"job-1": job_specs}

    with patch("extensions.business.cybersec.red_mesh.pentester_api_01.launch_local_jobs") as mocked_launch:
      Plugin._maybe_launch_jobs(plugin)

    mocked_launch.assert_not_called()

  def test_maybe_reannounce_worker_assignments_retries_unseen_worker_only(self):
    """Launcher bumps only the missing worker assignment revision."""
    Plugin = self._get_plugin_class()
    plugin = MagicMock()
    plugin.cfg_instance_id = "test-instance"
    plugin.ee_addr = "node-launcher"
    plugin.cfg_check_jobs_each = 15
    plugin.cfg_distributed_job_reconciliation = {
      "STARTUP_TIMEOUT": 30,
      "STALE_GRACE": 20,
      "MAX_REANNOUNCE_ATTEMPTS": 3,
    }
    plugin._last_worker_reconcile_check = 0
    plugin._normalize_job_record.side_effect = lambda job_id, payload: (job_id, payload)
    plugin.P = MagicMock()
    plugin._log_audit_event = MagicMock()
    plugin.time.return_value = 100.0

    job_specs = {
      "job_id": "job-1",
      "job_status": "RUNNING",
      "job_pass": 1,
      "run_mode": "SINGLEPASS",
      "launcher": "node-launcher",
      "launcher_alias": "rm1",
      "target": "10.0.0.1",
      "start_port": 1,
      "end_port": 200,
      "date_created": 10.0,
      "job_config_cid": "QmConfig",
      "workers": {
        "worker-B": {
          "start_port": 1,
          "end_port": 100,
          "assignment_revision": 1,
          "assigned_at": 10.0,
        },
        "worker-C": {
          "start_port": 101,
          "end_port": 200,
          "assignment_revision": 1,
          "assigned_at": 10.0,
        },
      },
      "timeline": [],
      "pass_reports": [],
      "job_revision": 0,
    }
    live_payloads = {
      "job-1:worker-B": {
        "job_id": "job-1",
        "worker_addr": "worker-B",
        "pass_nr": 1,
        "assignment_revision_seen": 1,
        "progress": 25.0,
        "phase": "service_probes",
        "ports_scanned": 25,
        "ports_total": 100,
        "open_ports_found": [],
        "completed_tests": [],
        "updated_at": 100.0,
        "started_at": 20.0,
        "first_seen_live_at": 20.0,
        "last_seen_at": 100.0,
      },
    }

    def _hgetall(*, hkey):
      if hkey == "test-instance":
        return {"job-1": dict(job_specs)}
      if hkey == "test-instance:live":
        return dict(live_payloads)
      return {}

    plugin.chainstore_hgetall.side_effect = _hgetall
    plugin.chainstore_hget.return_value = dict(job_specs)

    Plugin._maybe_reannounce_worker_assignments(plugin)

    persisted = plugin.chainstore_hset.call_args.kwargs["value"]
    self.assertEqual(persisted["workers"]["worker-B"]["assignment_revision"], 1)
    self.assertEqual(persisted["workers"]["worker-C"]["assignment_revision"], 2)
    self.assertEqual(persisted["workers"]["worker-C"]["reannounce_count"], 1)
    self.assertEqual(persisted["workers"]["worker-C"]["retry_reason"], "startup_timeout")
    self.assertEqual(persisted["timeline"][-1]["type"], "worker_reannounced")

  def test_maybe_reannounce_worker_assignments_retries_stale_worker(self):
    """Launcher retries a matched worker whose live state is stale past grace."""
    Plugin = self._get_plugin_class()
    plugin = MagicMock()
    plugin.cfg_instance_id = "test-instance"
    plugin.ee_addr = "node-launcher"
    plugin.cfg_check_jobs_each = 15
    plugin.cfg_distributed_job_reconciliation = {
      "STARTUP_TIMEOUT": 30,
      "STALE_TIMEOUT": 10,
      "STALE_GRACE": 20,
      "MAX_REANNOUNCE_ATTEMPTS": 3,
    }
    plugin._last_worker_reconcile_check = 0
    plugin._normalize_job_record.side_effect = lambda job_id, payload: (job_id, payload)
    plugin.P = MagicMock()
    plugin._log_audit_event = MagicMock()
    plugin.time.return_value = 100.0

    job_specs = {
      "job_id": "job-2",
      "job_status": "RUNNING",
      "job_pass": 1,
      "run_mode": "SINGLEPASS",
      "launcher": "node-launcher",
      "launcher_alias": "rm1",
      "target": "10.0.0.2",
      "start_port": 1,
      "end_port": 100,
      "date_created": 10.0,
      "job_config_cid": "QmConfig",
      "workers": {
        "worker-C": {
          "start_port": 1,
          "end_port": 100,
          "assignment_revision": 1,
          "assigned_at": 10.0,
        },
      },
      "timeline": [],
      "pass_reports": [],
      "job_revision": 0,
    }
    live_payloads = {
      "job-2:worker-C": {
        "job_id": "job-2",
        "worker_addr": "worker-C",
        "pass_nr": 1,
        "assignment_revision_seen": 1,
        "progress": 10.0,
        "phase": "service_probes",
        "ports_scanned": 10,
        "ports_total": 100,
        "open_ports_found": [],
        "completed_tests": [],
        "updated_at": 60.0,
        "started_at": 20.0,
        "first_seen_live_at": 20.0,
        "last_seen_at": 60.0,
      },
    }

    def _hgetall(*, hkey):
      if hkey == "test-instance":
        return {"job-2": dict(job_specs)}
      if hkey == "test-instance:live":
        return dict(live_payloads)
      return {}

    plugin.chainstore_hgetall.side_effect = _hgetall
    plugin.chainstore_hget.return_value = dict(job_specs)

    Plugin._maybe_reannounce_worker_assignments(plugin)

    persisted = plugin.chainstore_hset.call_args.kwargs["value"]
    self.assertEqual(persisted["workers"]["worker-C"]["assignment_revision"], 2)
    self.assertEqual(persisted["workers"]["worker-C"]["retry_reason"], "stale_live")
    self.assertEqual(persisted["timeline"][-1]["type"], "worker_reannounced")

  def test_maybe_reannounce_worker_assignments_stops_job_after_retry_exhaustion(self):
    """Launcher stops the job explicitly once a worker exhausts re-announcement budget."""
    Plugin = self._get_plugin_class()
    plugin = MagicMock()
    plugin.cfg_instance_id = "test-instance"
    plugin.ee_addr = "node-launcher"
    plugin.cfg_check_jobs_each = 15
    plugin.cfg_distributed_job_reconciliation = {
      "STARTUP_TIMEOUT": 30,
      "STALE_GRACE": 20,
      "MAX_REANNOUNCE_ATTEMPTS": 3,
    }
    plugin._last_worker_reconcile_check = 0
    plugin._normalize_job_record.side_effect = lambda job_id, payload: (job_id, payload)
    plugin.P = MagicMock()
    plugin._log_audit_event = MagicMock()
    plugin.time.return_value = 100.0

    job_specs = {
      "job_id": "job-3",
      "job_status": "RUNNING",
      "job_pass": 1,
      "run_mode": "SINGLEPASS",
      "launcher": "node-launcher",
      "launcher_alias": "rm1",
      "target": "10.0.0.3",
      "start_port": 1,
      "end_port": 100,
      "date_created": 10.0,
      "job_config_cid": "QmConfig",
      "workers": {
        "worker-C": {
          "start_port": 1,
          "end_port": 100,
          "assignment_revision": 4,
          "assigned_at": 10.0,
          "reannounce_count": 3,
        },
      },
      "timeline": [],
      "pass_reports": [],
      "job_revision": 0,
    }

    def _hgetall(*, hkey):
      if hkey == "test-instance":
        return {"job-3": dict(job_specs)}
      if hkey == "test-instance:live":
        return {}
      return {}

    plugin.chainstore_hgetall.side_effect = _hgetall
    plugin.chainstore_hget.return_value = dict(job_specs)

    Plugin._maybe_reannounce_worker_assignments(plugin)

    persisted = plugin.chainstore_hset.call_args.kwargs["value"]
    self.assertEqual(persisted["job_status"], "STOPPED")
    self.assertEqual(persisted["workers"]["worker-C"]["terminal_reason"], "unreachable")
    self.assertEqual(persisted["workers"]["worker-C"]["retry_reason"], "startup_timeout")
    self.assertIn("worker-C", persisted["workers"]["worker-C"]["error"])
    # RM-269 K: a system stop with a known cause, so the report cover is not the neutral line.
    self.assertEqual(
      (persisted["stop_info"]["reason"], persisted["stop_info"]["actor"]),
      ("worker_unreachable", "system"),
    )

  def test_maybe_reannounce_skips_when_local_live_has_terminal_row(self):
    """Defensive guard: a matching terminal :live row repairs the durable record
    and prevents an assignment_revision bump that would otherwise clobber the
    worker's completion."""
    Plugin = self._get_plugin_class()
    plugin = MagicMock()
    plugin.cfg_instance_id = "test-instance"
    plugin.ee_addr = "node-launcher"
    plugin.cfg_check_jobs_each = 15
    plugin.cfg_distributed_job_reconciliation = {
      "STARTUP_TIMEOUT": 30,
      "STALE_GRACE": 20,
      "MAX_REANNOUNCE_ATTEMPTS": 3,
    }
    plugin._last_worker_reconcile_check = 0
    plugin._normalize_job_record.side_effect = lambda job_id, payload: (job_id, payload)
    plugin._get_job_state_repository = lambda: Plugin._get_job_state_repository(plugin)
    plugin._emit_timeline_event = lambda job_specs, event_type, label, actor=None, actor_type="system", meta=None: (
      Plugin._emit_timeline_event(plugin, job_specs, event_type, label, actor, actor_type, meta)
    )
    plugin._write_job_record = lambda job_id, job_specs, context="": (
      Plugin._write_job_record(plugin, job_id, job_specs, context=context)
    )
    plugin.P = MagicMock()
    plugin._log_audit_event = MagicMock()
    plugin.time.return_value = 100.0

    job_specs = {
      "job_id": "job-rescue",
      "job_status": "RUNNING",
      "job_pass": 1,
      "run_mode": "SINGLEPASS",
      "launcher": "node-launcher",
      "launcher_alias": "rm1",
      "target": "10.0.0.4",
      "start_port": 1,
      "end_port": 100,
      "date_created": 10.0,
      "job_config_cid": "QmConfig",
      "workers": {
        "worker-A": {
          "start_port": 1,
          "end_port": 100,
          "assignment_revision": 1,
          "assigned_at": 10.0,
        },
      },
      "timeline": [],
      "pass_reports": [],
      "job_revision": 0,
    }
    # Worker A's announce was lost to the launcher's top-level replica, but its
    # :live terminal row arrived. Without the defensive guard, the launcher would
    # see worker-A as "unseen", trigger startup_timeout reannounce, bump
    # assignment_revision to 2 — and any subsequent hsync rescue would then be
    # rejected by the revision filter.
    live_payloads = {
      "job-rescue:worker-A": {
        "job_id": "job-rescue",
        "worker_addr": "worker-A",
        "pass_nr": 1,
        "assignment_revision_seen": 1,
        "progress": 100.0,
        "phase": "done",
        "ports_scanned": 100,
        "ports_total": 100,
        "open_ports_found": [22, 80],
        "completed_tests": ["correlation_completed"],
        "updated_at": 100.0,
        "started_at": 20.0,
        "first_seen_live_at": 20.0,
        "last_seen_at": 100.0,
        "finished": True,
        "report_cid": "QmRescuedReport",
      },
    }

    def _hgetall(*, hkey):
      if hkey == "test-instance":
        return {"job-rescue": job_specs}
      if hkey == "test-instance:live":
        return live_payloads
      return {}

    plugin.chainstore_hgetall.side_effect = _hgetall
    plugin.chainstore_hget.return_value = job_specs

    Plugin._maybe_reannounce_worker_assignments(plugin)

    persisted = plugin.chainstore_hset.call_args.kwargs["value"]
    worker = persisted["workers"]["worker-A"]
    # Durable record was repaired via the defensive guard.
    self.assertEqual(worker["finished"], True)
    self.assertEqual(worker["report_cid"], "QmRescuedReport")
    self.assertIsNone(worker["result"])
    # Critically, assignment_revision was NOT bumped — no clobber.
    self.assertEqual(worker["assignment_revision"], 1)
    self.assertNotIn("reannounce_count", worker)
    # Timeline shows reconciliation, not reannounce.
    timeline_types = [event["type"] for event in persisted["timeline"]]
    self.assertIn("reconciled", timeline_types)
    self.assertNotIn("worker_reannounced", timeline_types)

  def test_maybe_hsync_live_progress_reconciles_local_live_without_network(self):
    """Launcher repairs from already-local :live rows before any network hsync."""
    Plugin = self._get_plugin_class()
    plugin = MagicMock()
    plugin.cfg_instance_id = "test-instance"
    plugin.ee_addr = "launcher-A"
    plugin.cfg_distributed_job_reconciliation = {"LIVE_HSYNC_ENABLED": True}
    plugin._normalize_job_record.side_effect = lambda job_id, payload: (job_id, payload)
    plugin._get_job_state_repository = lambda: Plugin._get_job_state_repository(plugin)
    plugin._emit_timeline_event = lambda job_specs, event_type, label, actor=None, actor_type="system", meta=None: (
      Plugin._emit_timeline_event(plugin, job_specs, event_type, label, actor, actor_type, meta)
    )
    plugin._write_job_record = lambda job_id, job_specs, context="": (
      Plugin._write_job_record(plugin, job_id, job_specs, context=context)
    )
    plugin.time.return_value = 100.0
    plugin.P = MagicMock()
    plugin._log_audit_event = MagicMock()

    job_specs = {
      "job_id": "job-1",
      "job_status": "RUNNING",
      "job_pass": 2,
      "run_mode": "SINGLEPASS",
      "launcher": "launcher-A",
      "target": "10.0.0.1",
      "start_port": 1,
      "end_port": 100,
      "date_created": 10.0,
      "job_config_cid": "QmConfig",
      "workers": {
        "worker-A": {
          "start_port": 1,
          "end_port": 100,
          "finished": False,
          "assignment_revision": 3,
        },
      },
      "timeline": [],
      "pass_reports": [],
      "job_revision": 0,
    }
    live_payloads = {
      "job-1:worker-A": {
        "job_id": "job-1",
        "worker_addr": "worker-A",
        "pass_nr": 2,
        "assignment_revision_seen": 3,
        "progress": 100.0,
        "phase": "done",
        "ports_scanned": 100,
        "ports_total": 100,
        "open_ports_found": [80],
        "completed_tests": ["correlation_completed"],
        "updated_at": 100.0,
        "started_at": 20.0,
        "first_seen_live_at": 20.0,
        "last_seen_at": 100.0,
        "finished": True,
        "report_cid": "QmWorkerReport",
      },
    }

    def _hgetall(*, hkey):
      if hkey == "test-instance":
        return {"job-1": job_specs}
      if hkey == "test-instance:live":
        return live_payloads
      return {}

    plugin.chainstore_hgetall.side_effect = _hgetall
    plugin.chainstore_hget.return_value = job_specs

    changed_jobs = Plugin._maybe_hsync_live_progress(plugin)

    self.assertEqual(changed_jobs, ["job-1"])
    self.assertFalse(plugin.chainstore_hsync.called)
    persisted = plugin.chainstore_hset.call_args.kwargs["value"]
    worker = persisted["workers"]["worker-A"]
    self.assertEqual(worker["finished"], True)
    self.assertEqual(worker["report_cid"], "QmWorkerReport")
    self.assertIsNone(worker["result"])
    self.assertEqual(persisted["timeline"][-1]["type"], "reconciled")

  def test_maybe_hsync_live_progress_disabled_does_not_repair_or_hsync(self):
    """Disabled live hsync leaves local repair and network calls inactive."""
    Plugin = self._get_plugin_class()
    plugin = MagicMock()
    plugin.cfg_distributed_job_reconciliation = {"LIVE_HSYNC_ENABLED": False}

    changed_jobs = Plugin._maybe_hsync_live_progress(plugin)

    self.assertEqual(changed_jobs, [])
    plugin.chainstore_hgetall.assert_not_called()
    self.assertFalse(plugin.chainstore_hsync.called)

  def test_maybe_hsync_live_progress_targets_missing_worker_peer(self):
    """Launcher hsyncs the live namespace from the relevant worker and repairs."""
    jobs = {
      "job-1": {
        "job_id": "job-1",
        "job_status": "RUNNING",
        "job_pass": 2,
        "run_mode": "SINGLEPASS",
        "launcher": "launcher-A",
        "target": "10.0.0.1",
        "start_port": 1,
        "end_port": 100,
        "date_created": 10.0,
        "job_config_cid": "QmConfig",
        "workers": {
          "worker-A": {
            "start_port": 1,
            "end_port": 100,
            "finished": False,
            "assignment_revision": 3,
          },
        },
        "timeline": [],
        "pass_reports": [],
        "job_revision": 0,
      },
    }
    live_payloads = {}
    cfg = {
      "LIVE_HSYNC_ENABLED": True,
      "LIVE_HSYNC_INTERVAL_SECONDS": 90.0,
      "LIVE_HSYNC_TIMEOUT": 2.0,
      "LIVE_HSYNC_FALLBACK_DEFAULT_PEERS": False,
    }
    Plugin, plugin = self._make_live_hsync_plugin(jobs, live_payloads, cfg=cfg, now=100.0)

    def _hsync(**kwargs):
      live_payloads["job-1:worker-A"] = {
        "job_id": "job-1",
        "worker_addr": "worker-A",
        "pass_nr": 2,
        "assignment_revision_seen": 3,
        "progress": 100.0,
        "phase": "done",
        "ports_scanned": 100,
        "ports_total": 100,
        "open_ports_found": [80],
        "completed_tests": ["correlation_completed"],
        "updated_at": 100.0,
        "started_at": 20.0,
        "first_seen_live_at": 20.0,
        "last_seen_at": 100.0,
        "finished": True,
        "report_cid": "QmWorkerReport",
      }
      return {"merged_fields": 1}

    plugin.chainstore_hsync.side_effect = _hsync

    changed_jobs = Plugin._maybe_hsync_live_progress(plugin)

    self.assertEqual(changed_jobs, ["job-1"])
    plugin.chainstore_hsync.assert_called_once_with(
      hkey="test-instance:live",
      extra_peers=["worker-A"],
      include_default_peers=False,
      include_configured_peers=False,
      timeout=2.0,
    )
    worker = jobs["job-1"]["workers"]["worker-A"]
    self.assertEqual(worker["finished"], True)
    self.assertEqual(worker["report_cid"], "QmWorkerReport")
    self.assertIsNone(worker["result"])
    self.assertEqual(plugin._last_live_hsync_at, 100.0)
    summary = plugin._last_live_hsync_summary
    self.assertEqual(summary["jobs"], 1)
    self.assertEqual(summary["missing_workers"], 1)
    self.assertEqual(summary["targeted_calls"], 1)
    self.assertEqual(summary["changed_jobs"], 1)
    self.assertEqual(summary["changed_workers"], 1)
    self.assertEqual(summary["targeted_failures"], 0)
    self.assertEqual(plugin._live_hsync_counters["live_hsync_due"], 1)
    self.assertEqual(plugin._live_hsync_counters["live_reconcile_changed_workers"], 1)

  def test_maybe_hsync_live_progress_waits_for_fixed_interval(self):
    """Missing workers do not trigger network hsync before the fixed cadence."""
    jobs = {
      "job-1": {
        "job_id": "job-1",
        "job_status": "RUNNING",
        "job_pass": 1,
        "run_mode": "SINGLEPASS",
        "launcher": "launcher-A",
        "target": "10.0.0.1",
        "start_port": 1,
        "end_port": 100,
        "date_created": 10.0,
        "job_config_cid": "QmConfig",
        "workers": {"worker-A": {"assignment_revision": 1, "finished": False}},
        "timeline": [],
        "pass_reports": [],
        "job_revision": 0,
      },
    }
    cfg = {"LIVE_HSYNC_ENABLED": True, "LIVE_HSYNC_INTERVAL_SECONDS": 90.0}
    Plugin, plugin = self._make_live_hsync_plugin(jobs, {}, cfg=cfg, now=100.0, last_hsync_at=20.0)

    changed_jobs = Plugin._maybe_hsync_live_progress(plugin)

    self.assertEqual(changed_jobs, [])
    plugin.chainstore_hsync.assert_not_called()
    self.assertEqual(plugin._last_live_hsync_at, 20.0)

  def test_maybe_hsync_live_progress_summarizes_ignored_live_rows(self):
    """Stale pass, stale revision, and missing CID ignores are summarized once."""
    jobs = {
      "job-1": {
        "job_id": "job-1",
        "job_status": "RUNNING",
        "job_pass": 2,
        "run_mode": "SINGLEPASS",
        "launcher": "launcher-A",
        "target": "10.0.0.1",
        "start_port": 1,
        "end_port": 100,
        "date_created": 10.0,
        "job_config_cid": "QmConfig",
        "workers": {
          "worker-A": {"assignment_revision": 1, "finished": False},
          "worker-B": {"assignment_revision": 2, "finished": False},
          "worker-C": {"assignment_revision": 3, "finished": False},
        },
        "timeline": [],
        "pass_reports": [],
        "job_revision": 0,
      },
    }
    live_payloads = {
      "job-1:worker-A": {
        "job_id": "job-1",
        "worker_addr": "worker-A",
        "pass_nr": 1,
        "assignment_revision_seen": 1,
        "progress": 100.0,
        "phase": "done",
        "finished": True,
        "report_cid": "QmOldPass",
      },
      "job-1:worker-B": {
        "job_id": "job-1",
        "worker_addr": "worker-B",
        "pass_nr": 2,
        "assignment_revision_seen": 1,
        "progress": 100.0,
        "phase": "done",
        "finished": True,
        "report_cid": "QmOldRevision",
      },
      "job-1:worker-C": {
        "job_id": "job-1",
        "worker_addr": "worker-C",
        "pass_nr": 2,
        "assignment_revision_seen": 3,
        "progress": 100.0,
        "phase": "done",
        "finished": True,
        "report_cid": "",
      },
    }
    cfg = {
      "LIVE_HSYNC_ENABLED": True,
      "LIVE_HSYNC_FALLBACK_DEFAULT_PEERS": False,
    }
    Plugin, plugin = self._make_live_hsync_plugin(jobs, live_payloads, cfg=cfg, now=100.0)
    plugin.chainstore_hsync.return_value = {"merged_fields": 0}

    changed_jobs = Plugin._maybe_hsync_live_progress(plugin)

    self.assertEqual(changed_jobs, [])
    summary = plugin._last_live_hsync_summary
    self.assertEqual(summary["ignored_stale_pass"], 1)
    self.assertEqual(summary["ignored_revision"], 1)
    self.assertEqual(summary["ignored_no_report_cid"], 1)
    self.assertEqual(summary["changed_workers"], 0)
    plugin.P.assert_called_once()
    log_line = plugin.P.call_args.args[0]
    self.assertIn("ignored_stale_pass=1", log_line)
    self.assertIn("ignored_revision=1", log_line)
    self.assertIn("ignored_no_report_cid=1", log_line)

  def test_maybe_hsync_live_progress_bounds_targeted_peers_per_tick(self):
    """One tick hsyncs no more than the configured number of missing workers."""
    jobs = {
      "job-1": {
        "job_id": "job-1",
        "job_status": "RUNNING",
        "job_pass": 1,
        "run_mode": "SINGLEPASS",
        "launcher": "launcher-A",
        "target": "10.0.0.1",
        "start_port": 1,
        "end_port": 100,
        "date_created": 10.0,
        "job_config_cid": "QmConfig",
        "workers": {
          "worker-A": {"assignment_revision": 1, "finished": False},
          "worker-B": {"assignment_revision": 1, "finished": False},
          "worker-C": {"assignment_revision": 1, "finished": False},
        },
        "timeline": [],
        "pass_reports": [],
        "job_revision": 0,
      },
    }
    cfg = {
      "LIVE_HSYNC_ENABLED": True,
      "LIVE_HSYNC_MAX_PEERS_PER_TICK": 2,
      "LIVE_HSYNC_FALLBACK_DEFAULT_PEERS": False,
    }
    Plugin, plugin = self._make_live_hsync_plugin(jobs, {}, cfg=cfg, now=100.0)
    plugin.chainstore_hsync.return_value = {"merged_fields": 0}

    changed_jobs = Plugin._maybe_hsync_live_progress(plugin)

    self.assertEqual(changed_jobs, [])
    calls = plugin.chainstore_hsync.call_args_list
    self.assertEqual(len(calls), 2)
    self.assertEqual([call.kwargs["extra_peers"] for call in calls], [["worker-A"], ["worker-B"]])
    for call in calls:
      self.assertEqual(call.kwargs["hkey"], "test-instance:live")
      self.assertFalse(call.kwargs["include_default_peers"])
      self.assertFalse(call.kwargs["include_configured_peers"])

  def test_maybe_hsync_live_progress_fallbacks_after_targeted_failure(self):
    """Targeted hsync failures are logged and can fall back without raising."""
    jobs = {
      "job-1": {
        "job_id": "job-1",
        "job_status": "RUNNING",
        "job_pass": 1,
        "run_mode": "SINGLEPASS",
        "launcher": "launcher-A",
        "target": "10.0.0.1",
        "start_port": 1,
        "end_port": 100,
        "date_created": 10.0,
        "job_config_cid": "QmConfig",
        "workers": {"worker-A": {"assignment_revision": 1, "finished": False}},
        "timeline": [],
        "pass_reports": [],
        "job_revision": 0,
      },
    }
    cfg = {
      "LIVE_HSYNC_ENABLED": True,
      "LIVE_HSYNC_TIMEOUT": 1.5,
      "LIVE_HSYNC_FALLBACK_DEFAULT_PEERS": True,
    }
    Plugin, plugin = self._make_live_hsync_plugin(jobs, {}, cfg=cfg, now=100.0)
    plugin.chainstore_hsync.side_effect = [ValueError("target timeout"), {"merged_fields": 0}]

    changed_jobs = Plugin._maybe_hsync_live_progress(plugin)

    self.assertEqual(changed_jobs, [])
    self.assertEqual(plugin.chainstore_hsync.call_count, 2)
    targeted_call = plugin.chainstore_hsync.call_args_list[0].kwargs
    fallback_call = plugin.chainstore_hsync.call_args_list[1].kwargs
    self.assertEqual(targeted_call["extra_peers"], ["worker-A"])
    self.assertFalse(targeted_call["include_default_peers"])
    self.assertEqual(fallback_call, {"hkey": "test-instance:live", "timeout": 1.5})
    self.assertTrue(plugin.P.called)

  def test_clear_live_progress(self):
    """_clear_live_progress deletes progress keys for all workers."""
    Plugin = self._get_plugin_class()
    plugin = MagicMock()
    plugin.cfg_instance_id = "test-instance"

    Plugin._clear_live_progress(plugin, "job-1", ["worker-A", "worker-B"])

    self.assertEqual(plugin.chainstore_hset.call_count, 2)
    calls = plugin.chainstore_hset.call_args_list
    keys_deleted = {c.kwargs["key"] for c in calls}
    self.assertEqual(keys_deleted, {"job-1:worker-A", "job-1:worker-B"})
    for c in calls:
      self.assertIsNone(c.kwargs["value"])



# RM-026 I1b B9 put admission in front of the three destructive endpoints, which are now
# Super-Tenant-Admin-only and tenant-scoped. These exercise the purge mechanics downstream of that
# on a MagicMock plugin with no account store, so they call the service functions directly with the
# snapshot admission would have supplied. Admission itself is covered by test_purge_admission_b9.py.
def _purge_job_service(plugin, job_id, **kwargs):
  from extensions.business.cybersec.red_mesh.services.control import purge_job
  return purge_job(plugin, job_id, **kwargs)


def _stop_and_delete_service(plugin, job_id, **kwargs):
  from extensions.business.cybersec.red_mesh.services.control import stop_and_delete_job
  return stop_and_delete_job(plugin, job_id, **kwargs)


def _purge_all_service(plugin, **kwargs):
  from extensions.business.cybersec.red_mesh.services.control import purge_all_jobs
  return purge_all_jobs(plugin, **kwargs)


class TestPhase14Purge(unittest.TestCase):
  """Phase 14: Job Deletion & Purge."""

  @classmethod
  def _mock_plugin_modules(cls):
    if 'extensions.business.cybersec.red_mesh.pentester_api_01' in sys.modules:
      return
    mock_plugin_modules()

  def _get_plugin_class(self):
    self._mock_plugin_modules()
    from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin
    return PentesterApi01Plugin

  def _make_plugin(self):
    plugin = MagicMock()
    plugin.cfg_instance_id = "test-instance"
    plugin.ee_addr = "node-A"
    plugin.chainstore_hset.return_value = True  # a confirmed write, as the store answers
    return plugin

  def test_purge_finalized_collects_all_cids(self):
    """Finalized purge collects archive + config + aggregated_report + worker report CIDs."""
    Plugin = self._get_plugin_class()
    plugin = self._make_plugin()

    # CStore stub for a finalized job
    job_specs = {
      "job_id": "job-1",
      "job_status": "FINALIZED",
      "job_cid": "cid-archive",
      "job_config_cid": "cid-config",
    }
    plugin.chainstore_hget.return_value = job_specs

    # Archive contains nested CIDs
    archive = {
      "passes": [
        {
          "aggregated_report_cid": "cid-agg-1",
          "worker_reports": {
            "worker-A": {"report_cid": "cid-wr-A"},
            "worker-B": {"report_cid": "cid-wr-B"},
          },
        },
      ],
    }
    plugin.r1fs.get_json.return_value = archive
    plugin.r1fs.delete_file.return_value = True
    plugin.chainstore_hgetall.side_effect = lambda *, hkey: {
      "test-instance:triage": {
        "job-1:f-1": {"job_id": "job-1", "finding_id": "f-1", "status": "accepted_risk"},
      },
      "test-instance:triage:audit": {
        "job-1:f-1": [{"job_id": "job-1", "finding_id": "f-1", "status": "accepted_risk", "timestamp": 1.0}],
      },
    }.get(hkey, {})

    # Normalize returns the specs as-is
    plugin._normalize_job_record = MagicMock(return_value=("job-1", job_specs))

    result = _purge_job_service(plugin, "job-1")
    self.assertEqual(result["status"], "success")

    # Verify all 5 CIDs were deleted
    deleted_cids = {c.args[0] for c in plugin.r1fs.delete_file.call_args_list}
    self.assertEqual(deleted_cids, {"cid-archive", "cid-config", "cid-agg-1", "cid-wr-A", "cid-wr-B"})
    self.assertEqual(result["cids_deleted"], 5)
    self.assertEqual(result["cids_total"], 5)
    triage_deletes = {
      (c.kwargs["hkey"], c.kwargs["key"])
      for c in plugin.chainstore_hset.call_args_list
      if c.kwargs.get("value") is None and c.kwargs.get("hkey", "").endswith(":triage")
    }
    self.assertEqual(triage_deletes, {("test-instance:triage", "job-1:f-1")})
    triage_audit_deletes = {
      (c.kwargs["hkey"], c.kwargs["key"])
      for c in plugin.chainstore_hset.call_args_list
      if c.kwargs.get("value") is None and c.kwargs.get("hkey", "").endswith(":triage:audit")
    }
    self.assertEqual(triage_audit_deletes, {("test-instance:triage:audit", "job-1:f-1")})

  def test_purge_deletes_the_reports_of_a_failed_pass_named_only_in_the_archive_timeline(self):
    plugin = self._make_plugin()
    job_specs = {"job_id": "job-1", "job_status": "FAILED", "job_cid": "cid-archive"}
    plugin.chainstore_hget.return_value = job_specs
    archive = {"passes": [], "timeline": [
      {"type": "created", "meta": {}},
      {"type": "worker_report_missing", "meta": {"pass_nr": 2, "worker_reports": {
        "worker-A": {"report_cid": "cid-wr-A"}, "worker-B": {"report_cid": "cid-wr-B"}}}},
    ]}
    finding = {"evidence_artifacts": [{"raw_evidence_cid": "cid-evidence"}]}
    report = {"graybox_results": {"443": {"probe": {"findings": [finding]}}}}
    plugin.r1fs.get_json.side_effect = lambda cid, *args, **kwargs: archive if cid == "cid-archive" else report
    plugin.r1fs.delete_file.return_value = True
    plugin.chainstore_hgetall.side_effect = lambda *, hkey: {}
    plugin._normalize_job_record = MagicMock(return_value=("job-1", job_specs))

    result = _purge_job_service(plugin, "job-1")

    self.assertEqual(result["status"], "success")
    self.assertEqual({c.args[0] for c in plugin.r1fs.delete_file.call_args_list},
                     {"cid-archive", "cid-wr-A", "cid-wr-B", "cid-evidence"})

  def test_purge_finalized_no_pass_report_cids(self):
    """Finalized purge does NOT try to delete individual pass report CIDs (they are inside archive)."""
    Plugin = self._get_plugin_class()
    plugin = self._make_plugin()

    job_specs = {
      "job_id": "job-1",
      "job_status": "FINALIZED",
      "job_cid": "cid-archive",
      # No pass_reports key — finalized stubs don't have them
    }
    plugin.chainstore_hget.return_value = job_specs
    plugin.r1fs.get_json.return_value = {"passes": []}
    plugin.r1fs.delete_file.return_value = True
    plugin.chainstore_hgetall.side_effect = lambda *, hkey: {
      "test-instance:triage": {
        "job-1:f-1": {"job_id": "job-1", "finding_id": "f-1", "status": "accepted_risk"},
      },
      "test-instance:triage:audit": {
        "job-1:f-1": [{"job_id": "job-1", "finding_id": "f-1", "status": "accepted_risk", "timestamp": 1.0}],
      },
    }.get(hkey, {})
    plugin._normalize_job_record = MagicMock(return_value=("job-1", job_specs))

    result = _purge_job_service(plugin, "job-1")
    self.assertEqual(result["status"], "success")

    # Only archive CID should be deleted (no pass_reports, no config, no workers)
    deleted_cids = {c.args[0] for c in plugin.r1fs.delete_file.call_args_list}
    self.assertEqual(deleted_cids, {"cid-archive"})

  def test_purge_running_collects_all_cids(self):
    """Stopped (was running) purge collects config + worker CIDs + pass report CIDs + nested CIDs."""
    Plugin = self._get_plugin_class()
    plugin = self._make_plugin()

    job_specs = {
      "job_id": "job-1",
      "job_status": "STOPPED",
      "job_config_cid": "cid-config",
      "workers": {
        "node-A": {"finished": True, "canceled": True, "report_cid": "cid-wr-A"},
      },
      "pass_reports": [
        {"report_cid": "cid-pass-1"},
      ],
    }
    plugin.chainstore_hget.return_value = job_specs

    # Pass report contains nested CIDs
    pass_report = {
      "aggregated_report_cid": "cid-agg-1",
      "worker_reports": {
        "node-A": {"report_cid": "cid-pass-wr-A"},
      },
    }
    plugin.r1fs.get_json.return_value = pass_report
    plugin.r1fs.delete_file.return_value = True
    plugin.chainstore_hgetall.return_value = {}
    plugin._normalize_job_record = MagicMock(return_value=("job-1", job_specs))

    result = _purge_job_service(plugin, "job-1")
    self.assertEqual(result["status"], "success")

    deleted_cids = {c.args[0] for c in plugin.r1fs.delete_file.call_args_list}
    self.assertEqual(deleted_cids, {"cid-config", "cid-wr-A", "cid-pass-1", "cid-agg-1", "cid-pass-wr-A"})

  def test_purge_r1fs_failure_keeps_cstore(self):
    """Partial R1FS failure leaves CStore intact and returns 'partial' status."""
    Plugin = self._get_plugin_class()
    plugin = self._make_plugin()

    job_specs = {
      "job_id": "job-1",
      "job_status": "FINALIZED",
      "job_cid": "cid-archive",
      "job_config_cid": "cid-config",
    }
    plugin.chainstore_hget.return_value = job_specs
    plugin.r1fs.get_json.return_value = {"passes": []}

    # First CID deletes ok, second raises
    plugin.r1fs.delete_file.side_effect = [True, Exception("disk error")]

    plugin._normalize_job_record = MagicMock(return_value=("job-1", job_specs))
    plugin.chainstore_hgetall.return_value = {}  # no signed-report rows: an unreadable store would keep the job instead

    result = _purge_job_service(plugin, "job-1")
    self.assertEqual(result["status"], "partial")
    self.assertEqual(result["cids_deleted"], 1)
    self.assertEqual(result["cids_failed"], 1)
    self.assertEqual(result["cids_total"], 2)

    # CStore should NOT be tombstoned
    tombstone_calls = [
      c for c in plugin.chainstore_hset.call_args_list
      if c.kwargs.get("hkey") == "test-instance" and c.kwargs.get("value") is None
    ]
    self.assertEqual(len(tombstone_calls), 0)

  def test_purge_cleans_live_progress(self):
    """Purge deletes live progress keys for the job from :live hset."""
    Plugin = self._get_plugin_class()
    plugin = self._make_plugin()

    job_specs = {
      "job_id": "job-1",
      "job_status": "STOPPED",
      "workers": {"node-A": {"finished": True}},
    }
    plugin.chainstore_hget.return_value = job_specs
    plugin.r1fs.delete_file.return_value = True

    # Live hset has keys for this job and another
    rows = {
      "job-1:node-A": {"progress": 100},
      "job-1:node-B": {"progress": 50},
      "job-2:node-C": {"progress": 30},
    }
    plugin.chainstore_hgetall.side_effect = lambda *, hkey: {} if "report_" in hkey else dict(rows)  # the report stores hold no rows of this job

    def confirmed_hset(*, hkey, key, value):  # a confirmed tombstone, and the row reads back gone
      if value is None:
        rows.pop(key, None)
      return True
    plugin.chainstore_hset.side_effect = confirmed_hset
    plugin._normalize_job_record = MagicMock(return_value=("job-1", job_specs))

    result = _purge_job_service(plugin, "job-1")
    self.assertEqual(result["status"], "success")

    # Check that live progress keys for job-1 were deleted
    live_delete_calls = [
      c for c in plugin.chainstore_hset.call_args_list
      if c.kwargs.get("hkey") == "test-instance:live" and c.kwargs.get("value") is None
    ]
    deleted_keys = {c.kwargs["key"] for c in live_delete_calls}
    self.assertEqual(deleted_keys, {"job-1:node-A", "job-1:node-B"})
    # job-2 key should NOT be touched
    self.assertNotIn("job-2:node-C", deleted_keys)

  def test_purge_success_tombstones_cstore(self):
    """After all CIDs deleted, CStore key is tombstoned (set to None)."""
    Plugin = self._get_plugin_class()
    plugin = self._make_plugin()

    job_specs = {
      "job_id": "job-1",
      "job_status": "FINALIZED",
      "job_cid": "cid-archive",
    }
    plugin.chainstore_hget.return_value = job_specs
    plugin.r1fs.get_json.return_value = {"passes": []}
    plugin.r1fs.delete_file.return_value = True
    plugin.chainstore_hgetall.return_value = {}
    plugin._normalize_job_record = MagicMock(return_value=("job-1", job_specs))

    result = _purge_job_service(plugin, "job-1")
    self.assertEqual(result["status"], "success")

    # CStore tombstone: hset(hkey=instance_id, key=job_id, value=None)
    tombstone_calls = [
      c for c in plugin.chainstore_hset.call_args_list
      if c.kwargs.get("hkey") == "test-instance"
        and c.kwargs.get("key") == "job-1"
        and c.kwargs.get("value") is None
    ]
    self.assertEqual(len(tombstone_calls), 1)

  def _failed_job_with_unfinished_sibling(self, plugin):
    job_specs = {
      "job_id": "job-1",
      "job_status": "FAILED",
      "workers": {"node-A": {"finished": True, "error_class": "report_unavailable"}, "node-B": {"finished": False}},
    }
    plugin.chainstore_hget.return_value = job_specs
    plugin.chainstore_hgetall.return_value = {}
    plugin._normalize_job_record = MagicMock(return_value=("job-1", job_specs))
    return job_specs

  def test_failed_job_with_unfinished_sibling_is_purgeable(self):
    plugin = self._make_plugin()
    plugin.scan_jobs = {}
    self._failed_job_with_unfinished_sibling(plugin)
    result = _purge_job_service(plugin, "job-1")
    self.assertEqual(result["status"], "success")

  def test_stop_and_delete_of_failed_job_deletes_without_a_stop_transition(self):
    plugin = self._make_plugin()
    plugin.scan_jobs = {}
    job_specs = self._failed_job_with_unfinished_sibling(plugin)
    result = _stop_and_delete_service(plugin, "job-1")
    self.assertEqual(result["status"], "success")
    self.assertEqual(job_specs["job_status"], "FAILED")

  def test_stop_and_delete_delegates_to_purge(self):
    """stop_and_delete_job marks job stopped then delegates to purge_job."""
    Plugin = self._get_plugin_class()
    plugin = self._make_plugin()
    plugin.scan_jobs = {}

    job_specs = {
      "job_id": "job-1",
      "job_status": "RUNNING",
      "workers": {"node-A": {"finished": False}},
    }
    plugin.chainstore_hget.return_value = job_specs
    plugin._normalize_job_record = MagicMock(return_value=("job-1", job_specs))

    # Mock purge_job to verify delegation
    purge_result = {"status": "success", "job_id": "job-1", "cids_deleted": 3, "cids_total": 3}
    # Internal delegation uses the module-level purge_job implementation.
    from extensions.business.cybersec.red_mesh.services import control as control_module
    purge_mock = MagicMock(return_value=purge_result)

    with patch.object(control_module, "purge_job", purge_mock):
      result = _stop_and_delete_service(plugin, "job-1")

    # Verify job was marked stopped before purge
    hset_calls = [
      c for c in plugin.chainstore_hset.call_args_list
      if c.kwargs.get("hkey") == "test-instance" and c.kwargs.get("key") == "job-1"
    ]
    self.assertEqual(len(hset_calls), 2)  # the stop, then the SOC delivery status of the stop event
    saved_specs = hset_calls[0].kwargs["value"]
    self.assertEqual(saved_specs["job_status"], "STOPPED")
    self.assertTrue(saved_specs["workers"]["node-A"]["finished"])
    self.assertTrue(saved_specs["workers"]["node-A"]["canceled"])

    # Verify purge was called. The ledger is forwarded so a raise inside the purge cannot report
    # "nothing happened" after the workers were stopped and the SOC was told (RM-026 I1b B9); the
    # snapshot is deliberately not forwarded, because the stop above just rewrote the record.
    purge_mock.assert_called_once_with(plugin, "job-1", ledger=None)
    self.assertEqual(result, purge_result)

  def test_stop_and_delete_refuses_a_stored_record_the_normalizer_refuses(self):
    """RM-108 phase 5: a record the normalizer refuses (foreign key, no launcher) must be refused
    before any side effect -- not treated the same as no record at all, which reports success with
    nothing to stop. Previously this stopped local worker threads and reported bare success without
    ever marking the job STOPPED or purging."""
    Plugin = self._get_plugin_class()
    plugin = self._make_plugin()
    plugin.scan_jobs = {"job-1": {"local-A": MagicMock()}}

    job_specs = {
      "job_id": "job-2",  # stored under a foreign key
      "job_status": "RUNNING",
      "launcher": "node-A",
      "workers": {"node-A": {"finished": False}},
    }
    plugin.chainstore_hget.return_value = job_specs
    plugin._normalize_job_record = MagicMock(return_value=(None, None))

    from extensions.business.cybersec.red_mesh.services import control as control_module
    purge_mock = MagicMock()

    with patch.object(control_module, "purge_job", purge_mock):
      result = _stop_and_delete_service(plugin, "job-1")

    self.assertEqual(result.get("error"), "job_not_found")
    # No worker was stopped, no record written, no purge attempted, no false-success audit.
    for worker in plugin.scan_jobs["job-1"].values():
      worker.stop.assert_not_called()
    plugin.chainstore_hset.assert_not_called()
    plugin._emit_timeline_event.assert_not_called()
    purge_mock.assert_not_called()


class TestPurgeAllJobs(unittest.TestCase):
  """purge_all_jobs: bulk wipe across every RedMesh job."""

  @classmethod
  def _mock_plugin_modules(cls):
    if 'extensions.business.cybersec.red_mesh.pentester_api_01' in sys.modules:
      return
    mock_plugin_modules()

  def _get_plugin_class(self):
    self._mock_plugin_modules()
    from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin
    return PentesterApi01Plugin

  def _make_plugin(self, jobs, live=None, triage=None, triage_audit=None, integrations=None):
    """Build a plugin mock backed by mutable hash dicts keyed by hkey."""
    plugin = MagicMock()
    # Production purge_all calls module-level purge_job / stop_and_delete_job implementations.
    # Route those seams to the MagicMock
    # attributes this class stubs and asserts against, with the historical one-argument shape.
    from extensions.business.cybersec.red_mesh.services import control as control_module
    for name in ("purge_job", "stop_and_delete_job"):
      patcher = patch.object(control_module, name, (lambda n: (lambda owner, job_id: getattr(plugin, n)(job_id)))(name))
      patcher.start()
      self.addCleanup(patcher.stop)
    plugin.cfg_instance_id = "test-instance"
    plugin.ee_addr = "node-A"
    plugin.P = MagicMock()
    plugin._log_audit_event = MagicMock()

    hashes = {
      "test-instance": dict(jobs),
      "test-instance:live": dict(live or {}),
      "test-instance:triage": dict(triage or {}),
      "test-instance:triage:audit": dict(triage_audit or {}),
      "test-instance:integrations": dict(integrations or {}),
    }

    def _hgetall(*, hkey):
      return hashes.get(hkey, {})

    def _hset(*, hkey, key, value):
      bucket = hashes.setdefault(hkey, {})
      if value is None:
        bucket.pop(key, None)
      else:
        bucket[key] = value
      return True

    plugin.chainstore_hgetall.side_effect = _hgetall
    plugin.chainstore_hset.side_effect = _hset
    plugin._hashes = hashes
    return plugin

  def test_purges_every_job_and_sweeps_orphans(self):
    """All jobs are purged, orphan secondary-hash rows are tombstoned, audit logged."""
    Plugin = self._get_plugin_class()
    jobs = {
      "job-1": {"job_id": "job-1", "job_status": "FINALIZED"},
      "job-2": {"job_id": "job-2", "job_status": "STOPPED"},
    }
    live = {
      "job-1:node-A": {"progress": 100},
      "orphan-job:node-Z": {"progress": 0},
    }
    triage = {"orphan-job:f-1": {"status": "accepted_risk"}}
    triage_audit = {"orphan-job:f-1": [{"status": "accepted_risk"}]}
    integrations = {
      "wazuh": {"last_success_at": "2026-05-19T00:00:00Z", "last_event_id": "event-1"},
      "taxii": {"last_artifact_cid": "cid-taxii"},
    }
    plugin = self._make_plugin(
      jobs,
      live=live,
      triage=triage,
      triage_audit=triage_audit,
      integrations=integrations,
    )
    plugin._hashes["test-instance:auth"] = {"user-1": {"role": "admin"}}
    plugin._hashes["test-instance:purge_progress"] = {"orphan-job": {"cids": ["cid-x"], "deleted": []}}

    def _fake_purge(job_id):
      plugin._hashes["test-instance"].pop(job_id, None)
      return {"status": "success", "job_id": job_id, "cids_deleted": 3, "cids_total": 3}

    # FINALIZED/STOPPED jobs route directly to purge_job.
    plugin.purge_job.side_effect = _fake_purge

    result = _purge_all_service(plugin)

    self.assertEqual(result["status"], "success")
    self.assertEqual(result["jobs_total"], 2)
    self.assertEqual(result["jobs_succeeded"], 2)
    self.assertEqual(result["jobs_failed"], 0)
    self.assertEqual(result["jobs_force_purged"], 0)
    self.assertEqual(result["cids_deleted"], 6)
    self.assertEqual(result["integration_status_rows_deleted"], 2)
    plugin.stop_and_delete_job.assert_not_called()
    self.assertEqual(result["cids_failed"], 0)
    self.assertEqual(result["errors"], [])

    self.assertEqual(plugin._hashes["test-instance"], {})
    self.assertEqual(plugin._hashes["test-instance:live"], {})
    self.assertEqual(plugin._hashes["test-instance:triage"], {})
    self.assertEqual(plugin._hashes["test-instance:triage:audit"], {})
    self.assertEqual(plugin._hashes["test-instance:integrations"], {})
    self.assertEqual(plugin._hashes["test-instance:purge_progress"], {})
    self.assertEqual(plugin._hashes["test-instance:auth"], {"user-1": {"role": "admin"}})

    plugin._log_audit_event.assert_called_once()
    event_name, payload = plugin._log_audit_event.call_args.args
    self.assertEqual(event_name, "all_data_purged")
    self.assertEqual(payload["jobs_succeeded"], 2)
    self.assertEqual(payload["jobs_failed"], 0)
    self.assertEqual(payload["integration_status_rows_deleted"], 2)

  def test_partial_failure_keeps_failed_job_state(self):
    """A job whose CIDs failed to delete keeps its CStore + triage + live rows."""
    Plugin = self._get_plugin_class()
    jobs = {
      "job-good": {"job_id": "job-good", "job_status": "FINALIZED"},
      "job-bad": {"job_id": "job-bad", "job_status": "FINALIZED"},
    }
    live = {
      "job-good:node-A": {"progress": 100},
      "job-bad:node-B": {"progress": 100},
    }
    triage = {
      "job-good:f-1": {"status": "accepted_risk"},
      "job-bad:f-2": {"status": "accepted_risk"},
    }
    triage_audit = {
      "job-bad:f-2": [{"status": "accepted_risk"}],
    }
    integrations = {"taxii": {"last_artifact_cid": "cid-taxii"}}
    plugin = self._make_plugin(
      jobs,
      live=live,
      triage=triage,
      triage_audit=triage_audit,
      integrations=integrations,
    )

    def _fake_purge(job_id):
      if job_id == "job-good":
        plugin._hashes["test-instance"].pop(job_id, None)
        return {"status": "success", "job_id": job_id, "cids_deleted": 2, "cids_total": 2}
      # Simulate purge_job's partial-failure contract: cstore rows preserved.
      return {
        "status": "partial",
        "job_id": job_id,
        "cids_deleted": 1,
        "cids_failed": 1,
        "cids_total": 2,
        "message": "Some R1FS artifacts could not be deleted.",
      }

    plugin.purge_job.side_effect = _fake_purge

    result = _purge_all_service(plugin)

    self.assertEqual(result["status"], "partial")
    self.assertEqual(result["jobs_total"], 2)
    self.assertEqual(result["jobs_succeeded"], 1)
    self.assertEqual(result["jobs_failed"], 1)
    self.assertEqual(result["cids_deleted"], 3)
    self.assertEqual(result["cids_failed"], 1)
    self.assertEqual(result["integration_status_rows_deleted"], 0)
    self.assertEqual(len(result["errors"]), 1)
    self.assertEqual(result["errors"][0]["job_id"], "job-bad")

    # job-bad cstore + per-job secondary rows preserved
    self.assertIn("job-bad", plugin._hashes["test-instance"])
    self.assertIn("job-bad:node-B", plugin._hashes["test-instance:live"])
    self.assertIn("job-bad:f-2", plugin._hashes["test-instance:triage"])
    self.assertIn("job-bad:f-2", plugin._hashes["test-instance:triage:audit"])
    self.assertEqual(plugin._hashes["test-instance:integrations"], integrations)

    # job-good rows were tombstoned
    self.assertNotIn("job-good", plugin._hashes["test-instance"])
    self.assertNotIn("job-good:node-A", plugin._hashes["test-instance:live"])
    self.assertNotIn("job-good:f-1", plugin._hashes["test-instance:triage"])

  def test_exception_falls_back_to_force_purge(self):
    """Exception from stop_and_delete_job triggers force-purge (CStore tombstoned)."""
    Plugin = self._get_plugin_class()
    jobs = {
      "job-explode": {
        "job_id": "job-explode",
        "job_status": "FINALIZED",
        "job_cid": "cid-archive",
        "job_config_cid": "cid-config",
      },
      "job-ok": {"job_id": "job-ok", "job_status": "FINALIZED"},
    }
    live = {"job-explode:node-X": {"progress": 50}}
    triage = {"job-explode:f-99": {"status": "accepted_risk"}}
    plugin = self._make_plugin(jobs, live=live, triage=triage)
    plugin.r1fs = MagicMock()
    plugin.r1fs.delete_file.return_value = True

    def _fake_purge(job_id):
      if job_id == "job-explode":
        raise RuntimeError("schema mismatch")
      plugin._hashes["test-instance"].pop(job_id, None)
      return {"status": "success", "job_id": job_id, "cids_deleted": 1, "cids_total": 1}

    plugin.purge_job.side_effect = _fake_purge

    result = _purge_all_service(plugin)

    self.assertEqual(result["status"], "partial")
    self.assertEqual(result["jobs_failed"], 1)
    self.assertEqual(result["jobs_succeeded"], 1)
    self.assertEqual(result["jobs_force_purged"], 1)
    # 1 from job-ok + 2 force-purged CIDs (job_cid + job_config_cid) = 3
    self.assertEqual(result["cids_deleted"], 3)
    self.assertGreaterEqual(len(result["errors"]), 1)
    self.assertEqual(result["errors"][0]["job_id"], "job-explode")
    self.assertEqual(result["errors"][0]["error"], "purge_item_failed")
    self.assertIn("RuntimeError", result["errors"][0]["detail"])
    # job-explode force-purged: cstore + secondary rows tombstoned
    self.assertNotIn("job-explode", plugin._hashes["test-instance"])
    self.assertNotIn("job-explode:node-X", plugin._hashes["test-instance:live"])
    self.assertNotIn("job-explode:f-99", plugin._hashes["test-instance:triage"])
    # job-ok was purged normally
    self.assertNotIn("job-ok", plugin._hashes["test-instance"])
    # R1FS deletes called for the force-purged CIDs
    deleted_cids = {c.args[0] for c in plugin.r1fs.delete_file.call_args_list}
    self.assertEqual(deleted_cids, {"cid-archive", "cid-config"})

  def test_force_purge_legacy_schema_recursively_finds_cids(self):
    """Force-purge of a legacy record finds nested *_cid fields recursively."""
    Plugin = self._get_plugin_class()
    jobs = {
      "legacy-job": {
        "job_id": "legacy-job",
        "weird_old_field": "stale",
        "report_cid": "cid-report-top",
        "nested": {
          "passes": [
            {"aggregated_report_cid": "cid-agg", "worker_reports": {"w1": {"report_cid": "cid-w1"}}},
            {"aggregated_report_cid": "cid-agg-2"},
          ],
        },
      },
    }
    plugin = self._make_plugin(jobs)
    plugin.r1fs = MagicMock()
    plugin.r1fs.delete_file.return_value = True

    plugin.stop_and_delete_job.side_effect = RuntimeError("cannot parse legacy schema")

    result = _purge_all_service(plugin)

    self.assertEqual(result["status"], "partial")
    self.assertEqual(result["jobs_force_purged"], 1)
    self.assertEqual(result["cids_deleted"], 4)
    deleted_cids = {c.args[0] for c in plugin.r1fs.delete_file.call_args_list}
    self.assertEqual(deleted_cids, {"cid-report-top", "cid-agg", "cid-w1", "cid-agg-2"})
    self.assertNotIn("legacy-job", plugin._hashes["test-instance"])

  def test_status_error_falls_back_to_force_purge(self):
    """status='error' from purge_job also triggers force-purge (distinct from 'partial')."""
    Plugin = self._get_plugin_class()
    jobs = {
      "job-error": {
        "job_id": "job-error",
        "job_cid": "cid-x",
      },
    }
    plugin = self._make_plugin(jobs)
    plugin.r1fs = MagicMock()
    plugin.r1fs.delete_file.return_value = True

    plugin.stop_and_delete_job.return_value = {"status": "error", "message": "not found"}

    result = _purge_all_service(plugin)

    self.assertEqual(result["status"], "partial")
    self.assertEqual(result["jobs_force_purged"], 1)
    self.assertNotIn("job-error", plugin._hashes["test-instance"])
    deleted_cids = {c.args[0] for c in plugin.r1fs.delete_file.call_args_list}
    self.assertEqual(deleted_cids, {"cid-x"})

  def test_purge_all_never_force_purges_a_job_that_may_still_run(self):
    for case, answer in (
        ("still running", {"return_value": {"status": "error", "error_code": "job_running", "detail": "Stop it first."}}),
        ("stop not stored", {"return_value": {"error": "unavailable", "detail": "Not stored.", "status_code": 503}}),
        ("stop raised", {"side_effect": RuntimeError("store down")})):
      with self.subTest(case=case):
        jobs = {"job-running": {"job_id": "job-running", "job_status": "RUNNING", "job_config_cid": "cid-config",
                                "launcher": "node-B"}}
        plugin = self._make_plugin(jobs, live={"job-running:node-B": {"progress": 40}})
        plugin.r1fs = MagicMock()
        plugin.stop_and_delete_job.configure_mock(**answer)

        result = _purge_all_service(plugin)

        self.assertEqual((result["status"], result["jobs_force_purged"]), ("partial", 0))
        self.assertEqual(result["outcomes"][0]["outcome"], "refused")
        self.assertEqual(plugin._hashes["test-instance"], jobs)
        self.assertIn("job-running:node-B", plugin._hashes["test-instance:live"])
        plugin.r1fs.delete_file.assert_not_called()

  def test_partial_status_preserves_state_no_force_purge(self):
    """status='partial' is the retry contract — state preserved, no force-purge."""
    Plugin = self._get_plugin_class()
    jobs = {"job-partial": {"job_id": "job-partial", "job_cid": "cid-y"}}
    plugin = self._make_plugin(jobs)
    plugin.r1fs = MagicMock()

    plugin.stop_and_delete_job.return_value = {
      "status": "partial",
      "cids_deleted": 0,
      "cids_failed": 1,
    }

    result = _purge_all_service(plugin)

    self.assertEqual(result["status"], "partial")
    self.assertEqual(result["jobs_force_purged"], 0)
    self.assertEqual(result["cids_failed"], 1)
    # cstore preserved
    self.assertIn("job-partial", plugin._hashes["test-instance"])
    # no force-purge R1FS calls
    plugin.r1fs.delete_file.assert_not_called()

  def test_purge_all_deletes_orphan_submission_cids_before_sweeping_registry(self):
    Plugin = self._get_plugin_class()
    plugin = self._make_plugin({})
    submission_hkey = "test-instance:rulebook_review:submissions"
    plugin._hashes[submission_hkey] = {
      "orphan-job:nis2.eu_baseline.v1": {
        "contract_version": "1.0.0",
        "latest_revision": 1,
        "submissions": [{"revision": 1, "cid": "cid-orphan-submission"}],
      },
    }
    plugin.r1fs = MagicMock()
    plugin.r1fs.delete_file.return_value = True
    plugin.r1fs.get_json.return_value = {"artifact_kind": "review_submission"}

    result = _purge_all_service(plugin)

    self.assertEqual(result["status"], "success")
    self.assertEqual(result["cids_deleted"], 1)
    plugin.r1fs.delete_file.assert_called_once()
    plugin.r1fs.get_json.assert_not_called()
    self.assertEqual(plugin._hashes[submission_hkey], {})

  def test_purge_all_protects_orphan_cid_referenced_by_failed_job_record(self):
    Plugin = self._get_plugin_class()
    jobs = {
      "job-partial": {
        "job_id": "job-partial",
        "job_status": "RUNNING",
        "legacy_submission_cid": "cid-shared-submission",
      },
    }
    plugin = self._make_plugin(jobs)
    submission_hkey = "test-instance:rulebook_review:submissions"
    orphan_key = "orphan-job:nis2.eu_baseline.v1"
    plugin._hashes[submission_hkey] = {
      orphan_key: {"submissions": [{"revision": 1, "cid": "cid-shared-submission"}]},
    }
    plugin.stop_and_delete_job.return_value = {
      "status": "partial",
      "cids_deleted": 0,
      "cids_failed": 1,
    }
    plugin.r1fs = MagicMock()

    result = _purge_all_service(plugin)

    self.assertEqual(result["status"], "partial")
    self.assertIn(orphan_key, plugin._hashes[submission_hkey])
    plugin.r1fs.delete_file.assert_not_called()

  def test_force_purge_retains_rows_when_submission_cid_is_shared(self):
    Plugin = self._get_plugin_class()
    jobs = {"job-bad": {"job_id": "job-bad", "job_status": "legacy"}}
    plugin = self._make_plugin(jobs)
    submission_hkey = "test-instance:rulebook_review:submissions"
    plugin._hashes[submission_hkey] = {
      "job-bad:nis2.eu_baseline.v1": {
        "submissions": [{"revision": 1, "cid": "cid-shared-submission"}],
      },
      "orphan-peer:nis2.eu_baseline.v1": {
        "submissions": [{"revision": 1, "cid": "cid-shared-submission"}],
      },
    }
    plugin.r1fs = MagicMock()
    plugin.r1fs.delete_file.return_value = True
    plugin.stop_and_delete_job.side_effect = RuntimeError("legacy parse failure")

    result = _purge_all_service(plugin)

    self.assertEqual(result["status"], "partial")
    self.assertIn("job-bad", plugin._hashes["test-instance"])
    self.assertIn("job-bad:nis2.eu_baseline.v1", plugin._hashes[submission_hkey])
    self.assertIn("orphan-peer:nis2.eu_baseline.v1", plugin._hashes[submission_hkey])
    self.assertNotIn("cid-shared-submission", {call.args[0] for call in plugin.r1fs.delete_file.call_args_list})

  def test_force_purge_retains_rows_when_submission_registry_read_fails(self):
    from extensions.business.cybersec.red_mesh.services.control import _force_purge_job

    jobs = {"job-bad": {"job_id": "job-bad", "job_status": "legacy"}}
    plugin = self._make_plugin(jobs)
    submission_hkey = "test-instance:rulebook_review:submissions"
    submission_key = "job-bad:nis2.eu_baseline.v1"
    plugin._hashes[submission_hkey] = {
      submission_key: {"submissions": [{"revision": 1, "cid": "cid-retained-submission"}]},
    }
    original_hgetall = plugin.chainstore_hgetall.side_effect

    def _fail_submission_read(*, hkey):
      if hkey == submission_hkey:
        raise RuntimeError("submission registry unavailable")
      return original_hgetall(hkey=hkey)

    plugin.chainstore_hgetall.side_effect = _fail_submission_read
    plugin.r1fs = MagicMock()
    errors = []

    cids_deleted, cids_failed = _force_purge_job(plugin, "job-bad", jobs["job-bad"], errors)

    self.assertEqual((cids_deleted, cids_failed), (0, 1))
    self.assertIn("job-bad", plugin._hashes["test-instance"])
    self.assertIn(submission_key, plugin._hashes[submission_hkey])
    plugin.r1fs.delete_file.assert_not_called()

  def test_force_purge_retains_rows_when_shared_cid_discovery_fails(self):
    from extensions.business.cybersec.red_mesh.services.control import _force_purge_job

    jobs = {"job-bad": {"job_id": "job-bad", "job_status": "legacy"}}
    plugin = self._make_plugin(jobs)
    submission_hkey = "test-instance:rulebook_review:submissions"
    submission_key = "job-bad:nis2.eu_baseline.v1"
    plugin._hashes[submission_hkey] = {
      submission_key: {"submissions": [{"revision": 1, "cid": "cid-retained-submission"}]},
    }
    original_hgetall = plugin.chainstore_hgetall.side_effect

    def _fail_job_registry_read(*, hkey):
      if hkey == "test-instance":
        raise RuntimeError("job registry unavailable")
      return original_hgetall(hkey=hkey)

    plugin.chainstore_hgetall.side_effect = _fail_job_registry_read
    plugin.r1fs = MagicMock()
    errors = []

    cids_deleted, cids_failed = _force_purge_job(plugin, "job-bad", jobs["job-bad"], errors)

    self.assertEqual((cids_deleted, cids_failed), (0, 1))
    self.assertIn("job-bad", plugin._hashes["test-instance"])
    self.assertIn(submission_key, plugin._hashes[submission_hkey])
    plugin.r1fs.delete_file.assert_not_called()

  def test_force_purge_deletes_recorded_children_and_clears_purge_progress(self):
    from extensions.business.cybersec.red_mesh.services.control import _force_purge_job

    jobs = {"job-bad": {"job_id": "job-bad", "job_status": "legacy"}}
    plugin = self._make_plugin(jobs)
    progress = {"job-bad": {"cids": ["cid-archive", "cid-child"], "deleted": ["cid-archive"]}}
    plugin._hashes["test-instance:purge_progress"] = progress
    plugin.chainstore_hget.side_effect = lambda *, hkey, key: plugin._hashes.get(hkey, {}).get(key)
    plugin.r1fs = MagicMock()
    plugin.r1fs.delete_file.return_value = True

    _force_purge_job(plugin, "job-bad", jobs["job-bad"], [])

    self.assertEqual({call.args[0] for call in plugin.r1fs.delete_file.call_args_list}, {"cid-child"})
    self.assertEqual(progress, {})

  def test_force_purge_keeps_purge_progress_when_a_recorded_child_fails(self):
    from extensions.business.cybersec.red_mesh.services.control import _force_purge_job

    jobs = {"job-bad": {"job_id": "job-bad", "job_status": "legacy"}}
    plugin = self._make_plugin(jobs)
    plugin._hashes["test-instance:purge_progress"] = {"job-bad": {"cids": ["cid-child"], "deleted": []}}
    plugin.chainstore_hget.side_effect = lambda *, hkey, key: plugin._hashes.get(hkey, {}).get(key)
    plugin.r1fs = MagicMock()
    plugin.r1fs.delete_file.return_value = False

    _force_purge_job(plugin, "job-bad", jobs["job-bad"], [])

    self.assertIn("job-bad", plugin._hashes["test-instance:purge_progress"])

  def test_force_purge_clears_rows_after_relay_acknowledges_formal_cid_delete(self):
    Plugin = self._get_plugin_class()
    jobs = {"job-bad": {"job_id": "job-bad", "job_status": "legacy"}}
    plugin = self._make_plugin(jobs)
    submission_hkey = "test-instance:rulebook_review:submissions"
    submission_key = "job-bad:nis2.eu_baseline.v1"
    plugin._hashes[submission_hkey] = {
      submission_key: {
        "submissions": [{"revision": 1, "cid": "cid-retained-submission"}],
      },
    }
    plugin.r1fs = MagicMock()
    plugin.r1fs.delete_file.return_value = True
    plugin.r1fs.get_json.return_value = {"artifact_kind": "review_submission"}
    plugin.stop_and_delete_job.side_effect = RuntimeError("legacy parse failure")

    result = _purge_all_service(plugin)

    self.assertEqual(result["status"], "partial")
    self.assertEqual(result["cids_failed"], 0)
    self.assertNotIn("job-bad", plugin._hashes["test-instance"])
    self.assertNotIn(submission_key, plugin._hashes[submission_hkey])
    plugin.r1fs.get_json.assert_not_called()

  def test_confirm_required(self):
    """Endpoint refuses to purge without confirm=True.

    RM-026 I1b B9 runs admission before the confirmation check, so a denial cannot be used to probe
    whether confirmation would have been accepted. This plugin has no account store, so admission is
    stood up as satisfied and the confirmation branch is what stays under test.
    """
    Plugin = self._get_plugin_class()
    plugin = self._make_plugin({"job-1": {"job_id": "job-1"}})

    with patch.object(Plugin, "_effect_operation",
                      staticmethod(lambda _self, _actor, _tenant, apply_effect, **_kwargs:
                                   apply_effect({}, "tenant_bound", EffectLedger()))):
      result = Plugin.purge_all_redmesh_data(plugin, request_actor={"account_id": "reader"},
                                             tenant_id="tn_7bd2f70d-0000-4000-8000-000000000002")
    self.assertEqual(result["status"], "error")
    self.assertIn("confirm", result["detail"].lower())
    plugin.stop_and_delete_job.assert_not_called()
    # cstore untouched
    self.assertIn("job-1", plugin._hashes["test-instance"])

  def test_non_dict_job_rows_are_skipped(self):
    """Tombstoned (None) or non-dict job rows do not count toward jobs_total."""
    Plugin = self._get_plugin_class()
    jobs = {
      "real-job": {"job_id": "real-job", "job_status": "FINALIZED"},
      "tombstoned": None,
      "weird-row": "not-a-dict",
    }
    plugin = self._make_plugin(jobs)

    def _fake_purge(job_id):
      plugin._hashes["test-instance"].pop(job_id, None)
      return {"status": "success", "job_id": job_id, "cids_deleted": 0, "cids_total": 0}

    plugin.purge_job.side_effect = _fake_purge

    result = _purge_all_service(plugin)

    self.assertEqual(result["jobs_total"], 1)
    self.assertEqual(result["jobs_succeeded"], 1)
    plugin.purge_job.assert_called_once_with("real-job")

  def test_running_jobs_route_through_stop_and_delete(self):
    """RUNNING jobs go through stop_and_delete_job; terminal jobs go direct to purge_job."""
    Plugin = self._get_plugin_class()
    jobs = {
      "job-running": {"job_id": "job-running", "job_status": "RUNNING"},
      "job-finalized": {"job_id": "job-finalized", "job_status": "FINALIZED"},
      "job-stopped": {"job_id": "job-stopped", "job_status": "STOPPED"},
    }
    plugin = self._make_plugin(jobs)

    def _success(job_id):
      plugin._hashes["test-instance"].pop(job_id, None)
      return {"status": "success", "job_id": job_id, "cids_deleted": 0, "cids_total": 0}

    plugin.stop_and_delete_job.side_effect = _success
    plugin.purge_job.side_effect = _success

    result = _purge_all_service(plugin)

    self.assertEqual(result["status"], "success")
    self.assertEqual(result["jobs_succeeded"], 3)
    plugin.stop_and_delete_job.assert_called_once_with("job-running")
    purge_call_args = {c.args[0] for c in plugin.purge_job.call_args_list}
    self.assertEqual(purge_call_args, {"job-finalized", "job-stopped"})

  def test_empty_state_returns_success(self):
    """No jobs and no orphans → success with zero counts."""
    Plugin = self._get_plugin_class()
    plugin = self._make_plugin({})

    result = _purge_all_service(plugin)

    self.assertEqual(result["status"], "success")
    self.assertEqual(result["jobs_total"], 0)
    self.assertEqual(result["jobs_succeeded"], 0)
    self.assertEqual(result["cids_deleted"], 0)
    plugin._log_audit_event.assert_called_once()


class TestPhase15Listing(unittest.TestCase):
  """Phase 15: Listing Endpoint Optimization."""

  @classmethod
  def _mock_plugin_modules(cls):
    if 'extensions.business.cybersec.red_mesh.pentester_api_01' in sys.modules:
      return
    mock_plugin_modules()

  def _get_plugin_class(self):
    self._mock_plugin_modules()
    from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin
    return PentesterApi01Plugin

  def test_list_finalized_returns_stub_fields(self):
    """Finalized jobs return exact CStoreJobFinalized fields."""
    Plugin = self._get_plugin_class()
    plugin = MagicMock()
    plugin.cfg_instance_id = "test-instance"

    finalized_stub = {
      "job_id": "job-1",
      "job_status": "FINALIZED",
      "target": "10.0.0.1",
      "scan_type": "webapp",
      "target_url": "https://example.com/app",
      "task_name": "scan-1",
      "risk_score": 75,
      "run_mode": "SINGLEPASS",
      "duration": 120.5,
      "pass_count": 1,
      "launcher": "0xLauncher",
      "launcher_alias": "node1",
      "worker_count": 2,
      "start_port": 1,
      "end_port": 1024,
      "date_created": 1700000000.0,
      "date_completed": 1700000120.0,
      "job_cid": "QmArchive123",
      "job_config_cid": "QmConfig456",
    }
    plugin.chainstore_hgetall.return_value = {"job-1": finalized_stub}
    plugin._normalize_job_record = MagicMock(return_value=("job-1", finalized_stub))

    actor, tenant_id = install_tenant_read_store(self, plugin, Plugin,
                                                 jobs=plugin.chainstore_hgetall.return_value)
    result = Plugin.list_network_jobs(plugin, request_actor=actor, tenant_id=tenant_id)
    self.assertIn("job-1", result)
    entry = result["job-1"]

    # All CStoreJobFinalized fields present
    self.assertEqual(entry["job_id"], "job-1")
    self.assertEqual(entry["job_status"], "FINALIZED")
    self.assertEqual(entry["job_cid"], "QmArchive123")
    self.assertEqual(entry["job_config_cid"], "QmConfig456")
    self.assertEqual(entry["scan_type"], "webapp")
    self.assertEqual(entry["target_url"], "https://example.com/app")
    self.assertEqual(entry["target"], "10.0.0.1")
    self.assertEqual(entry["risk_score"], 75)
    self.assertEqual(entry["duration"], 120.5)
    self.assertEqual(entry["pass_count"], 1)
    self.assertEqual(entry["worker_count"], 2)

  def test_list_running_stripped(self):
    """Running jobs have listing fields but no heavy data."""
    Plugin = self._get_plugin_class()
    plugin = MagicMock()
    plugin.cfg_instance_id = "test-instance"

    running_spec = {
      "job_id": "job-2",
      "job_status": "RUNNING",
      "target": "10.0.0.2",
      "scan_type": "webapp",
      "target_url": "https://example.com/live",
      "task_name": "scan-2",
      "risk_score": 0,
      "run_mode": "CONTINUOUS_MONITORING",
      "start_port": 1,
      "end_port": 65535,
      "date_created": 1700000000.0,
      "launcher": "0xLauncher",
      "launcher_alias": "node1",
      "job_pass": 3,
      "job_config_cid": "QmConfig789",
      "workers": {
        "addr-A": {"start_port": 1, "end_port": 32767, "finished": False, "report_cid": "QmBigReport1"},
        "addr-B": {"start_port": 32768, "end_port": 65535, "finished": False, "report_cid": "QmBigReport2"},
      },
      "timeline": [
        {"event": "created", "ts": 1700000000.0},
        {"event": "started", "ts": 1700000001.0},
      ],
      "pass_reports": [
        {"pass_nr": 1, "report_cid": "QmPass1"},
        {"pass_nr": 2, "report_cid": "QmPass2"},
      ],
      "redmesh_job_start_attestation": {"big": "blob"},
    }
    plugin.chainstore_hgetall.return_value = {"job-2": running_spec}
    plugin._normalize_job_record = MagicMock(return_value=("job-2", running_spec))

    actor, tenant_id = install_tenant_read_store(self, plugin, Plugin,
                                                 jobs=plugin.chainstore_hgetall.return_value)
    result = Plugin.list_network_jobs(plugin, request_actor=actor, tenant_id=tenant_id)
    self.assertIn("job-2", result)
    entry = result["job-2"]

    # Listing essentials present
    self.assertEqual(entry["job_id"], "job-2")
    self.assertEqual(entry["job_status"], "RUNNING")
    self.assertEqual(entry["target"], "10.0.0.2")
    self.assertEqual(entry["scan_type"], "webapp")
    self.assertEqual(entry["target_url"], "https://example.com/live")
    self.assertEqual(entry["task_name"], "scan-2")
    self.assertEqual(entry["run_mode"], "CONTINUOUS_MONITORING")
    self.assertEqual(entry["job_pass"], 3)
    self.assertEqual(entry["worker_count"], 2)
    self.assertEqual(entry["pass_count"], 2)

    # Heavy fields stripped
    self.assertNotIn("workers", entry)
    self.assertNotIn("timeline", entry)
    self.assertNotIn("pass_reports", entry)
    self.assertNotIn("redmesh_job_start_attestation", entry)
    self.assertNotIn("job_config_cid", entry)
    self.assertNotIn("report_cid", entry)



class TestPhase16ScanMetrics(unittest.TestCase):
  """Phase 16: Scan Metrics Collection."""

  def test_metrics_collector_empty_build(self):
    """build() with zero data returns ScanMetrics with defaults, no crash."""
    from extensions.business.cybersec.red_mesh.worker import MetricsCollector
    mc = MetricsCollector()
    result = mc.build()
    d = result.to_dict()
    self.assertEqual(d.get("total_duration", 0), 0)
    self.assertEqual(d.get("rate_limiting_detected", False), False)
    self.assertEqual(d.get("blocking_detected", False), False)
    # No crash, sparse output
    self.assertNotIn("connection_outcomes", d)
    self.assertNotIn("response_times", d)

  def test_metrics_collector_records_connections(self):
    """After recording outcomes, connection_outcomes has correct counts."""
    from extensions.business.cybersec.red_mesh.worker import MetricsCollector
    mc = MetricsCollector()
    mc.start_scan(100)
    mc.record_connection("connected", 0.05)
    mc.record_connection("connected", 0.03)
    mc.record_connection("timeout", 1.0)
    mc.record_connection("refused", 0.01)
    d = mc.build().to_dict()
    outcomes = d["connection_outcomes"]
    self.assertEqual(outcomes["connected"], 2)
    self.assertEqual(outcomes["timeout"], 1)
    self.assertEqual(outcomes["refused"], 1)
    self.assertEqual(outcomes["total"], 4)
    # Response times computed
    rt = d["response_times"]
    self.assertIn("mean", rt)
    self.assertIn("p95", rt)
    self.assertEqual(rt["count"], 4)

  def test_metrics_collector_records_probes(self):
    """After recording probes, probe_breakdown has entries."""
    from extensions.business.cybersec.red_mesh.worker import MetricsCollector
    mc = MetricsCollector()
    mc.start_scan(10)
    mc.record_probe("_service_info_http", "completed")
    mc.record_probe("_service_info_ssh", "completed")
    mc.record_probe("_web_test_xss", "skipped:no_http")
    d = mc.build().to_dict()
    self.assertEqual(d["probes_attempted"], 3)
    self.assertEqual(d["probes_completed"], 2)
    self.assertEqual(d["probes_skipped"], 1)
    self.assertEqual(d["probe_breakdown"]["_service_info_http"], "completed")
    self.assertEqual(d["probe_breakdown"]["_web_test_xss"], "skipped:no_http")

  def test_metrics_collector_phase_durations(self):
    """start/end phases produce positive durations."""
    import time
    from extensions.business.cybersec.red_mesh.worker import MetricsCollector
    mc = MetricsCollector()
    mc.start_scan(10)
    mc.phase_start("port_scan")
    time.sleep(0.01)
    mc.phase_end("port_scan")
    d = mc.build().to_dict()
    self.assertIn("phase_durations", d)
    self.assertGreater(d["phase_durations"]["port_scan"], 0)

  def test_metrics_collector_findings(self):
    """record_finding tracks severity distribution."""
    from extensions.business.cybersec.red_mesh.worker import MetricsCollector
    mc = MetricsCollector()
    mc.start_scan(10)
    mc.record_finding("HIGH")
    mc.record_finding("HIGH")
    mc.record_finding("MEDIUM")
    mc.record_finding("INFO")
    d = mc.build().to_dict()
    fd = d["finding_distribution"]
    self.assertEqual(fd["HIGH"], 2)
    self.assertEqual(fd["MEDIUM"], 1)
    self.assertEqual(fd["INFO"], 1)

  def test_metrics_collector_coverage(self):
    """Coverage tracks ports scanned vs in range."""
    from extensions.business.cybersec.red_mesh.worker import MetricsCollector
    mc = MetricsCollector()
    mc.start_scan(100)
    for i in range(50):
      mc.record_connection("connected" if i < 5 else "refused", 0.01)
    # Simulate finding 5 open ports with banner confirmation
    for i in range(5):
      mc.record_open_port(8000 + i, protocol="http" if i < 3 else "ssh", banner_confirmed=(i < 3))
    d = mc.build().to_dict()
    cov = d["coverage"]
    self.assertEqual(cov["ports_in_range"], 100)
    self.assertEqual(cov["ports_scanned"], 50)
    self.assertEqual(cov["coverage_pct"], 50.0)
    self.assertEqual(cov["open_ports_count"], 5)
    # Open port details
    self.assertEqual(len(d["open_port_details"]), 5)
    self.assertEqual(d["open_port_details"][0]["port"], 8000)
    self.assertEqual(d["open_port_details"][0]["protocol"], "http")
    self.assertTrue(d["open_port_details"][0]["banner_confirmed"])
    self.assertFalse(d["open_port_details"][3]["banner_confirmed"])
    # Banner confirmation
    self.assertEqual(d["banner_confirmation"]["confirmed"], 3)
    self.assertEqual(d["banner_confirmation"]["guessed"], 2)

  def test_scan_metrics_model_roundtrip(self):
    """ScanMetrics.from_dict(sm.to_dict()) preserves all fields."""
    from extensions.business.cybersec.red_mesh.models.shared import ScanMetrics
    sm = ScanMetrics(
      phase_durations={"port_scan": 10.5, "fingerprint": 3.2},
      total_duration=15.0,
      connection_outcomes={"connected": 50, "timeout": 5, "total": 55},
      response_times={"min": 0.01, "max": 1.0, "mean": 0.1, "median": 0.08, "stddev": 0.05, "p95": 0.5, "p99": 0.9, "count": 55},
      rate_limiting_detected=True,
      blocking_detected=False,
      coverage={"ports_in_range": 1000, "ports_scanned": 1000, "ports_skipped": 0, "coverage_pct": 100.0},
      probes_attempted=5,
      probes_completed=4,
      probes_skipped=1,
      probes_failed=0,
      probe_breakdown={"_service_info_http": "completed"},
      finding_distribution={"HIGH": 3, "MEDIUM": 2},
    )
    d = sm.to_dict()
    sm2 = ScanMetrics.from_dict(d)
    self.assertEqual(sm2.to_dict(), d)

  def test_scan_metrics_strip_none(self):
    """Empty/None fields stripped from serialization."""
    from extensions.business.cybersec.red_mesh.models.shared import ScanMetrics
    sm = ScanMetrics()
    d = sm.to_dict()
    self.assertNotIn("phase_durations", d)
    self.assertNotIn("connection_outcomes", d)
    self.assertNotIn("response_times", d)
    self.assertNotIn("slow_ports", d)
    self.assertNotIn("probe_breakdown", d)

  def test_merge_worker_metrics(self):
    """_merge_worker_metrics sums outcomes, coverage, findings, and recomputes flags."""
    mock_plugin_modules()
    from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin
    m1 = {
      "connection_outcomes": {"connected": 30, "timeout": 5, "total": 35},
      "coverage": {"ports_in_range": 500, "ports_scanned": 500, "ports_skipped": 0, "coverage_pct": 100.0, "open_ports_count": 3},
      "finding_distribution": {"HIGH": 2, "MEDIUM": 1},
      "service_distribution": {"http": 2, "ssh": 1},
      "probe_breakdown": {"_service_info_http": "completed", "_web_test_xss": "completed"},
      "phase_durations": {"port_scan": 30.0, "fingerprint": 10.0, "service_probes": 15.0},
      "response_times": {"min": 0.01, "max": 0.5, "mean": 0.05, "median": 0.04, "stddev": 0.03, "p95": 0.2, "p99": 0.4, "count": 500},
      "probes_attempted": 3, "probes_completed": 3, "probes_skipped": 0, "probes_failed": 0,
      "total_duration": 60.0,
      "rate_limiting_detected": False, "blocking_detected": False,
      "open_port_details": [
        {"port": 22, "protocol": "ssh", "banner_confirmed": True},
        {"port": 80, "protocol": "http", "banner_confirmed": True},
        {"port": 443, "protocol": "http", "banner_confirmed": False},
      ],
      "banner_confirmation": {"confirmed": 2, "guessed": 1},
    }
    m2 = {
      "connection_outcomes": {"connected": 20, "timeout": 10, "total": 30},
      "coverage": {"ports_in_range": 500, "ports_scanned": 400, "ports_skipped": 100, "coverage_pct": 80.0, "open_ports_count": 2},
      "finding_distribution": {"HIGH": 1, "LOW": 3},
      "service_distribution": {"http": 1, "mysql": 1},
      "probe_breakdown": {"_service_info_http": "completed", "_service_info_mysql": "completed", "_web_test_xss": "failed"},
      "phase_durations": {"port_scan": 45.0, "fingerprint": 8.0, "service_probes": 20.0},
      "response_times": {"min": 0.02, "max": 0.8, "mean": 0.08, "median": 0.06, "stddev": 0.05, "p95": 0.3, "p99": 0.7, "count": 400},
      "probes_attempted": 3, "probes_completed": 2, "probes_skipped": 1, "probes_failed": 0,
      "total_duration": 75.0,
      "rate_limiting_detected": True, "blocking_detected": False,
      "open_port_details": [
        {"port": 80, "protocol": "http", "banner_confirmed": True},  # duplicate port 80
        {"port": 3306, "protocol": "mysql", "banner_confirmed": True},
      ],
      "banner_confirmation": {"confirmed": 2, "guessed": 0},
    }
    merged = PentesterApi01Plugin._merge_worker_metrics([m1, m2])
    # Sums
    self.assertEqual(merged["connection_outcomes"]["connected"], 50)
    self.assertEqual(merged["connection_outcomes"]["timeout"], 15)
    self.assertEqual(merged["connection_outcomes"]["total"], 65)
    self.assertEqual(merged["coverage"]["ports_in_range"], 1000)
    self.assertEqual(merged["coverage"]["ports_scanned"], 900)
    self.assertEqual(merged["coverage"]["ports_skipped"], 100)
    self.assertEqual(merged["coverage"]["coverage_pct"], 90.0)
    self.assertEqual(merged["coverage"]["open_ports_count"], 5)
    self.assertEqual(merged["finding_distribution"]["HIGH"], 3)
    self.assertEqual(merged["finding_distribution"]["LOW"], 3)
    self.assertEqual(merged["finding_distribution"]["MEDIUM"], 1)
    self.assertEqual(merged["probes_attempted"], 6)
    self.assertEqual(merged["probes_completed"], 5)
    self.assertEqual(merged["probes_skipped"], 1)
    # Service distribution summed
    self.assertEqual(merged["service_distribution"]["http"], 3)
    self.assertEqual(merged["service_distribution"]["ssh"], 1)
    self.assertEqual(merged["service_distribution"]["mysql"], 1)
    # Probe breakdown: union, worst status wins
    self.assertEqual(merged["probe_breakdown"]["_service_info_http"], "completed")
    self.assertEqual(merged["probe_breakdown"]["_service_info_mysql"], "completed")
    self.assertEqual(merged["probe_breakdown"]["_web_test_xss"], "failed")  # failed > completed
    # Phase durations: max per phase (threads/nodes run in parallel)
    self.assertEqual(merged["phase_durations"]["port_scan"], 45.0)
    self.assertEqual(merged["phase_durations"]["fingerprint"], 10.0)
    self.assertEqual(merged["phase_durations"]["service_probes"], 20.0)
    # Response times: merged stats
    rt = merged["response_times"]
    self.assertEqual(rt["min"], 0.01)   # global min
    self.assertEqual(rt["max"], 0.8)    # global max
    self.assertEqual(rt["count"], 900)  # total count
    # Weighted mean: (0.05*500 + 0.08*400) / 900 ≈ 0.0633
    self.assertAlmostEqual(rt["mean"], 0.0633, places=3)
    self.assertEqual(rt["p95"], 0.3)    # max of per-thread p95
    self.assertEqual(rt["p99"], 0.7)    # max of per-thread p99
    # Max duration
    self.assertEqual(merged["total_duration"], 75.0)
    # Flags without count-bearing windows are not treated as verified evidence.
    self.assertFalse(merged["rate_limiting_detected"])
    self.assertFalse(merged["blocking_detected"])
    # Open port details: deduplicated by port, sorted
    opd = merged["open_port_details"]
    self.assertEqual(len(opd), 4)  # 22, 80, 443, 3306 (80 deduplicated)
    self.assertEqual(opd[0]["port"], 22)
    self.assertEqual(opd[1]["port"], 80)
    self.assertEqual(opd[2]["port"], 443)
    self.assertEqual(opd[3]["port"], 3306)
    # Banner confirmation: summed
    self.assertEqual(merged["banner_confirmation"]["confirmed"], 4)
    self.assertEqual(merged["banner_confirmation"]["guessed"], 1)


  def test_close_job_merges_thread_metrics(self):
    """16b: _close_job replaces generically-merged scan_metrics with properly summed metrics."""
    mock_plugin_modules()
    from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin

    plugin = MagicMock()
    plugin.cfg_instance_id = "test-instance"
    plugin.ee_addr = "node-A"

    # Two mock workers with different scan_metrics
    worker1 = MagicMock()
    worker1.get_status.return_value = {
      "open_ports": [80], "service_info": {}, "scan_metrics": {
        "connection_outcomes": {"connected": 10, "timeout": 2, "total": 12},
        "total_duration": 30.0,
        "probes_attempted": 2, "probes_completed": 2, "probes_skipped": 0, "probes_failed": 0,
        "rate_limiting_detected": False, "blocking_detected": False,
      }
    }
    worker2 = MagicMock()
    worker2.get_status.return_value = {
      "open_ports": [443], "service_info": {}, "scan_metrics": {
        "connection_outcomes": {"connected": 8, "timeout": 5, "total": 13},
        "total_duration": 45.0,
        "probes_attempted": 2, "probes_completed": 1, "probes_skipped": 1, "probes_failed": 0,
        "rate_limiting_detected": True, "blocking_detected": False,
      }
    }
    plugin.scan_jobs = {"job-1": {"t1": worker1, "t2": worker2}}

    # _get_aggregated_report with merge_objects_deep would do last-writer-wins on leaf ints
    # Simulate that by returning worker2's metrics (wrong — should be summed)
    plugin._get_aggregated_report = MagicMock(return_value={
      "open_ports": [80, 443], "service_info": {},
      "scan_metrics": {
        "connection_outcomes": {"connected": 8, "timeout": 5, "total": 13},
        "total_duration": 45.0,
      }
    })
    # Use real static method for merge
    plugin._merge_worker_metrics = PentesterApi01Plugin._merge_worker_metrics

    saved_reports = []
    def capture_add_json(data, show_logs=False):
      saved_reports.append(data)
      return "QmReport123"
    plugin.r1fs.add_json.side_effect = capture_add_json

    job_specs = {"job_id": "job-1", "target": "10.0.0.1", "workers": {}}
    plugin.chainstore_hget.return_value = job_specs
    plugin._normalize_job_record = MagicMock(return_value=("job-1", job_specs))
    plugin._get_job_config = MagicMock(return_value={"redact_credentials": False})
    plugin._redact_report = MagicMock(side_effect=lambda r: r)

    PentesterApi01Plugin._close_job(plugin, "job-1")

    # The report saved to R1FS should have properly merged metrics
    self.assertEqual(len(saved_reports), 1)
    sm = saved_reports[0].get("scan_metrics")
    self.assertIsNotNone(sm)
    # Connection outcomes should be summed, not last-writer-wins
    self.assertEqual(sm["connection_outcomes"]["connected"], 18)
    self.assertEqual(sm["connection_outcomes"]["timeout"], 7)
    self.assertEqual(sm["connection_outcomes"]["total"], 25)
    # Max duration
    self.assertEqual(sm["total_duration"], 45.0)
    # Probes summed
    self.assertEqual(sm["probes_attempted"], 4)
    self.assertEqual(sm["probes_completed"], 3)
    # Flags are recomputed from windows, not ORed from thread booleans.
    self.assertFalse(sm["rate_limiting_detected"])

    live_writes = [
      call.kwargs["value"]
      for call in plugin.chainstore_hset.call_args_list
      if call.kwargs.get("hkey") == "test-instance:live"
      and call.kwargs.get("key") == "job-1:node-A"
    ]
    self.assertGreaterEqual(len(live_writes), 2)
    self.assertNotIn("report_cid", live_writes[0])
    self.assertEqual(live_writes[-1]["report_cid"], "QmReport123")
    self.assertEqual(live_writes[-1]["finished"], True)

  def test_close_job_stores_a_report_with_an_open_udp_port(self):
    """I-286: R1FS writes JSON with sorted keys, so an integer TCP port key beside `161/udp` must still store."""
    import json
    mock_plugin_modules()
    from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin

    plugin = MagicMock()
    plugin.cfg_instance_id = "test-instance"
    plugin.ee_addr = "node-A"
    plugin.global_shmem = {"location_data": {"ip": "203.0.113.5", "country_code": "ro"}}
    worker = MagicMock()
    worker.get_status.return_value = {"open_ports": [80], "service_info": {}, "scan_metrics": {}}
    plugin.scan_jobs = {"job-1": {"t1": worker}}
    plugin._get_aggregated_report = MagicMock(return_value={
      "open_ports": [80], "service_info": {80: {"_service_info_http": {}}, "161/udp": {"_service_info_snmp": {}}},
    })
    plugin._merge_worker_metrics = PentesterApi01Plugin._merge_worker_metrics
    stored = []
    plugin.r1fs.add_json.side_effect = lambda data, show_logs=False: stored.append(
      json.loads(json.dumps(data, sort_keys=True))) or "QmReport123"
    job_specs = {"job_id": "job-1", "target": "10.0.0.1", "workers": {}}
    plugin.chainstore_hget.return_value = job_specs
    plugin._normalize_job_record = MagicMock(return_value=("job-1", job_specs))
    plugin._get_job_config = MagicMock(return_value={"redact_credentials": False})
    plugin._redact_report = MagicMock(side_effect=lambda r: r)

    PentesterApi01Plugin._close_job(plugin, "job-1")

    self.assertEqual(set(stored[0]["service_info"]), {"80", "161/udp"})
    self.assertEqual(job_specs["workers"]["node-A"]["report_cid"], "QmReport123")

  def test_finalize_pass_attaches_pass_metrics(self):
    """16c: _maybe_finalize_pass merges node metrics into PassReport.scan_metrics."""
    mock_plugin_modules()
    from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin

    plugin = MagicMock()
    plugin.cfg_instance_id = "test-instance"
    plugin.ee_addr = "node-launcher"
    plugin.cfg_llm_agent = {"ENABLED": False}
    plugin.cfg_attestation = {"ENABLED": True, "PRIVATE_KEY": "", "MIN_SECONDS_BETWEEN_SUBMITS": 3600, "RETRIES": 2}

    # Two workers, each with a report_cid
    workers = {
      "node-A": {"finished": True, "report_cid": "cid-report-A"},
      "node-B": {"finished": True, "report_cid": "cid-report-B"},
    }
    job_specs = {
      "job_id": "job-1",
      "job_status": "RUNNING",
      "target": "10.0.0.1",
      "run_mode": "SINGLEPASS",
      "launcher": "node-launcher",
      "workers": workers,
      "job_pass": 1,
      "pass_reports": [],
      "timeline": [{"event": "created", "ts": 1700000000.0}],
    }
    plugin.chainstore_hgetall.return_value = {"job-1": job_specs}
    plugin._normalize_job_record = MagicMock(return_value=("job-1", job_specs))
    plugin.time.return_value = 1700000120.0

    # Node reports with different metrics
    node_report_a = {
      "open_ports": [80], "service_info": {}, "web_tests_info": {},
      "correlation_findings": [], "start_port": 1, "end_port": 32767,
      "ports_scanned": 32767,
      "scan_metrics": {
        "connection_outcomes": {"connected": 5, "timeout": 1, "total": 6},
        "total_duration": 50.0,
        "probes_attempted": 3, "probes_completed": 3, "probes_skipped": 0, "probes_failed": 0,
        "rate_limiting_detected": False, "blocking_detected": False,
      }
    }
    node_report_b = {
      "open_ports": [443], "service_info": {}, "web_tests_info": {},
      "correlation_findings": [], "start_port": 32768, "end_port": 65535,
      "ports_scanned": 32768,
      "scan_metrics": {
        "connection_outcomes": {"connected": 3, "timeout": 4, "total": 7},
        "total_duration": 65.0,
        "probes_attempted": 3, "probes_completed": 2, "probes_skipped": 0, "probes_failed": 1,
        "rate_limiting_detected": False, "blocking_detected": True,
      }
    }

    node_reports_by_addr = {"node-A": node_report_a, "node-B": node_report_b}
    plugin._collect_node_reports = MagicMock(return_value=node_reports_by_addr)
    # _get_aggregated_report would use merge_objects_deep (wrong for metrics)
    # Return a dict with last-writer-wins metrics to simulate the bug
    plugin._get_aggregated_report = MagicMock(return_value={
      "open_ports": [80, 443], "service_info": {}, "web_tests_info": {},
      "scan_metrics": node_report_b["scan_metrics"],  # wrong — just node B's
    })
    # Use real static method for merge
    plugin._merge_worker_metrics = PentesterApi01Plugin._merge_worker_metrics

    # Capture what gets saved as pass report
    saved_pass_reports = []
    def capture_add_json(data, show_logs=False):
      saved_pass_reports.append(data)
      return f"QmPassReport{len(saved_pass_reports)}"
    plugin.r1fs.add_json.side_effect = capture_add_json

    plugin._compute_risk_and_findings = MagicMock(return_value=({"score": 25, "breakdown": {}}, []))
    plugin._summarize_worker_findings = MagicMock(return_value=(0, {}, []))
    plugin._get_job_config = MagicMock(return_value={})
    plugin._build_job_archive = MagicMock()
    plugin._clear_live_progress = MagicMock()
    plugin._emit_timeline_event = MagicMock()
    plugin._get_timeline_date = MagicMock(return_value=1700000000.0)
    plugin.Pd = MagicMock()

    PentesterApi01Plugin._maybe_finalize_pass(plugin)

    # Should have saved: aggregated_data (step 6) + pass_report (step 10)
    self.assertGreaterEqual(len(saved_pass_reports), 2)
    pass_report = saved_pass_reports[-1]  # Last one is the PassReport

    sm = pass_report.get("scan_metrics")
    self.assertIsNotNone(sm, "PassReport should have scan_metrics")
    # Connection outcomes summed across nodes
    self.assertEqual(sm["connection_outcomes"]["connected"], 8)
    self.assertEqual(sm["connection_outcomes"]["timeout"], 5)
    self.assertEqual(sm["connection_outcomes"]["total"], 13)
    # Max duration
    self.assertEqual(sm["total_duration"], 65.0)
    # Probes summed
    self.assertEqual(sm["probes_attempted"], 6)
    self.assertEqual(sm["probes_completed"], 5)
    self.assertEqual(sm["probes_failed"], 1)
    # Flags are recomputed from windows, not ORed from node booleans.
    self.assertFalse(sm["rate_limiting_detected"])
    self.assertFalse(sm["blocking_detected"])
