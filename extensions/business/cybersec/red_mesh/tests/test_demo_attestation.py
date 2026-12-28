"""RM-141, RM-345: Demo attestations on Base Sepolia through a token-gated bridge, sent to the Demo registry."""
import hashlib
import threading
import time
import unittest
from unittest.mock import MagicMock, patch


TOKEN = "test-backend-token-material-at-least-32-bytes"
DEMO_KEY = "0xdemo-private-key-value"
REGISTRY = "0x" + "12" * 20


class _Sink:
  """The Demo registry sink: records each send; `error` raises instead, `answer` is the tx hash."""

  def __init__(self):
    self.sends, self.error, self.answer = [], None, "0x" + "ab" * 32

  def send(self, *args):
    if self.error is not None:
      raise self.error
    self.sends.append(args)
    return self.answer() if callable(self.answer) else self.answer


def _host(attestation=None, demo=None, store=None):
  class MockHost:
    cfg_instance_id = "jobs"

    def __init__(self):
      self.store = {} if store is None else store
      self.cfg_attestation = attestation if attestation is not None else {
        "ENABLED": True, "PRIVATE_KEY": "0xlive", "RETRIES": 2}
      if demo is not None:
        self.cfg_demo = {"ATTESTATION": demo}
      self.bc = MagicMock()
      self.bc.eth_address = "0xsender"
      self._demo_attestation_sink = _Sink()

    def P(self, *_args, **_kwargs):
      return None

    def chainstore_hget(self, hkey, key, **_kwargs):
      return self.store.get((hkey, key))

    def chainstore_hset(self, hkey, key, value, **_kwargs):
      self.store[(hkey, key)] = value
      return True

  return MockHost()


class _Postponed:
  def __init__(self, solver_method, method_kwargs):
    self.solver_method = solver_method
    self.method_kwargs = method_kwargs


def _bridge_host(demo=None, attestation=None, store=None):
  from extensions.business.cybersec.red_mesh.services import demo_attestation

  host = _host(attestation=attestation, store=store, demo=demo if demo is not None else {
    "ENABLED": True, "PRIVATE_KEY": DEMO_KEY, "REGISTRY_ADDRESS": REGISTRY, "SETTLE_SECONDS": 0})
  host.create_postponed_request = lambda solver_method, method_kwargs: _Postponed(solver_method, method_kwargs)
  host.solve_postponed_demo_attestation = lambda pending_id: demo_attestation.solve_demo_attestation(host, pending_id)
  return host


def _resolve(result, rounds=200):
  """Drive a postponed request to its answer, as the web app loop does."""
  for _ in range(rounds):
    if not isinstance(result, _Postponed):
      return result
    time.sleep(0.01)
    result = result.solver_method(**result.method_kwargs)
  raise AssertionError("postponed request never resolved")


def _submit(host, **overrides):
  from extensions.business.cybersec.red_mesh.services.demo_attestation import submit_demo_attestation
  kwargs = {"job_id": "demo-job-1234", "event": "start", "target": "192.0.2.10",
            "run_mode": "SINGLEPASS", "node_count": 2, "vulnerability_score": 0}
  kwargs.update(overrides)
  return submit_demo_attestation(host, **kwargs)


def _packed_demo_id(job_id):
  return "0x" + hashlib.sha256(job_id.encode()).hexdigest()[:8].encode("ascii").hex()


class TestDemoAttestationConfig(unittest.TestCase):

  def test_defaults_are_off_with_an_empty_key_on_testnet(self):
    from extensions.business.cybersec.red_mesh.services.config import get_demo_attestation_config
    host = _host()
    cfg = get_demo_attestation_config(host)
    self.assertEqual((cfg["ENABLED"], cfg["PRIVATE_KEY"], cfg["NETWORK"]), (False, "", "testnet"))

  def test_a_none_key_is_empty_and_mainnet_falls_back_to_testnet(self):
    from extensions.business.cybersec.red_mesh.services.config import get_demo_attestation_config
    host = _host(demo={"ENABLED": "false", "PRIVATE_KEY": None, "NETWORK": "mainnet"})
    cfg = get_demo_attestation_config(host)
    self.assertEqual((cfg["ENABLED"], cfg["PRIVATE_KEY"], cfg["NETWORK"]), (False, "", "testnet"))
    host = _host(demo={"NETWORK": " DEVNET "})
    self.assertEqual(get_demo_attestation_config(host)["NETWORK"], "devnet")

  def test_the_block_lives_under_demo_and_a_partial_override_keeps_the_defaults(self):
    from extensions.business.cybersec.red_mesh.services.config import get_demo_attestation_config
    host = _host()
    host.cfg_demo = {"ATTESTATION": {"ENABLED": True, "PRIVATE_KEY": DEMO_KEY}, "OTHER": {"X": 1}}
    cfg = get_demo_attestation_config(host)
    self.assertEqual((cfg["ENABLED"], cfg["PRIVATE_KEY"], cfg["NETWORK"], cfg["RETRIES"]), (True, DEMO_KEY, "testnet", 2))
    # A flat block at the root is not read.
    host = _host()
    host.cfg_demo_attestation = {"ENABLED": True, "PRIVATE_KEY": DEMO_KEY}
    self.assertEqual(get_demo_attestation_config(host)["ENABLED"], False)

  def test_status_says_configured_and_never_returns_the_key(self):
    from extensions.business.cybersec.red_mesh.services.demo_attestation import get_demo_attestation_status
    self.assertEqual(get_demo_attestation_status(_host())["configured"], False)
    no_registry = get_demo_attestation_status(_host(demo={"ENABLED": True, "PRIVATE_KEY": DEMO_KEY}))
    self.assertEqual(no_registry["configured"], False)
    status = get_demo_attestation_status(_host(demo={"ENABLED": True, "PRIVATE_KEY": DEMO_KEY,
                                                     "REGISTRY_ADDRESS": REGISTRY}))
    self.assertEqual(status, {"configured": True, "network": "base-sepolia", "evm_network": "testnet"})
    self.assertNotIn(DEMO_KEY, str(status))


class TestDemoAttestationBridge(unittest.TestCase):

  def test_start_is_sent_to_the_demo_registry_as_a_scan_launched_anchor(self):
    # Live attestation off, Demo on: the Demo path never consults the live block.
    host = _bridge_host(attestation={"ENABLED": False, "PRIVATE_KEY": "", "RETRIES": 2})
    result = _resolve(_submit(host))
    (record_hash, category, event_type, item_type), = host._demo_attestation_sink.sends
    self.assertEqual((category, event_type, item_type), (3, 7, 9))  # scan / launched / blackbox
    self.assertEqual(result, {"status": "ok", "tx_hash": "0x" + "ab" * 32,
                              "execution_id": _packed_demo_id("demo-job-1234"), "record_hash": record_hash,
                              "network": "base-sepolia", "signer": "0xsender"})
    self.assertNotIn(DEMO_KEY, str(result))

  def test_a_repeated_event_of_a_job_answers_the_first_send_and_never_anchors_twice(self):
    from extensions.business.cybersec.red_mesh.services import demo_attestation
    host = _bridge_host()
    first = _resolve(_submit(host, event="complete", vulnerability_score=250))
    (sent,) = host._demo_attestation_sink.sends
    self.assertEqual(sent[1:], (3, 9, 9))  # scan / completed / blackbox
    self.assertEqual(_resolve(_submit(host, event="complete", vulnerability_score=90)), first)
    restarted = _bridge_host(store=host.store)  # same CStore, another node
    restarted.bc.eth_address = "0xother-node"
    self.assertEqual(_resolve(_submit(restarted, event="complete")), first)  # the first send's signer, unchanged
    self.assertEqual(first["signer"], "0xsender")
    self.assertEqual(restarted._demo_attestation_sink.sends, [])
    queued = _bridge_host()  # a repeat queued behind the first send, before it was recorded
    with patch.object(demo_attestation.time, "sleep"):
      one, two = _submit(queued, event="complete"), _submit(queued, event="complete")
      self.assertEqual(_resolve(one)["tx_hash"], _resolve(two)["tx_hash"])
    self.assertEqual(len(queued._demo_attestation_sink.sends), 1)
    self.assertEqual(len(_resolve(_submit(queued, event="start")) and queued._demo_attestation_sink.sends), 2)

  def test_an_event_already_on_chain_without_a_record_here_is_refused_not_resent(self):
    from extensions.business.cybersec.red_mesh.attestation_v2.sink import SinkDuplicate
    host = _bridge_host()
    host._demo_attestation_sink.error = SinkDuplicate("00" * 32)
    result = _resolve(_submit(host))
    self.assertEqual((result["status_code"], result["error_class"]), (502, "already_attested"))

  def test_refusals_happen_before_any_submit(self):
    cases = (
      (_bridge_host(demo={"ENABLED": False, "PRIVATE_KEY": DEMO_KEY, "REGISTRY_ADDRESS": REGISTRY}), {}, 409,
       "demo_attestation_disabled"),
      (_bridge_host(demo={"ENABLED": True, "PRIVATE_KEY": "  ", "REGISTRY_ADDRESS": REGISTRY}), {}, 409,
       "demo_attestation_not_configured"),
      (_bridge_host(demo={"ENABLED": True, "PRIVATE_KEY": DEMO_KEY}), {}, 409, "demo_attestation_not_configured"),
      (_bridge_host(attestation={"ENABLED": True, "PRIVATE_KEY": DEMO_KEY, "RETRIES": 2}), {}, 409,
       "demo_wallet_shared"),
      # The same key written without `0x` and in another case is still the same wallet.
      (_bridge_host(attestation={"ENABLED": True, "PRIVATE_KEY": DEMO_KEY[2:].upper(), "RETRIES": 2}), {}, 409,
       "demo_wallet_shared"),
      (_bridge_host(), {"job_id": "abcd1234"}, 400, "demo_job_required"),
      (_bridge_host(), {"job_id": None}, 400, "demo_job_required"),
      (_bridge_host(), {"event": "pass-1"}, 400, "invalid_event"),
      (_bridge_host(), {"event": ["start"]}, 400, "invalid_event"),
    )
    for host, overrides, status, error_class in cases:
      with self.subTest(error_class=error_class, overrides=overrides):
        result = _submit(host, **overrides)
        self.assertEqual((result["status_code"], result["error_class"]), (status, error_class))
        self.assertEqual(host._demo_attestation_sink.sends, [])

  def test_a_failed_submit_reports_only_an_error_class(self):
    from extensions.business.cybersec.red_mesh.attestation_v2.sink import SinkTransientError
    host = _bridge_host()
    host._demo_attestation_sink.error = SinkTransientError("insufficient_funds")
    result = _resolve(_submit(host))
    self.assertEqual((result["status_code"], result["error_class"]), (502, "insufficient_funds"))
    self.assertNotIn(DEMO_KEY, str(result))
    host._demo_attestation_sink.error = SinkTransientError("Web3RPCError")
    self.assertEqual(_resolve(_submit(host))["error_class"], "submit_failed")

  def test_two_sends_are_spaced_by_the_settle_delay(self):
    from extensions.business.cybersec.red_mesh.services import demo_attestation
    host = _bridge_host(demo={"ENABLED": True, "PRIVATE_KEY": DEMO_KEY, "REGISTRY_ADDRESS": REGISTRY,
                              "SETTLE_SECONDS": 5})
    sleeps = []
    with patch.object(demo_attestation.time, "sleep", side_effect=lambda s: sleeps.append(s)):
      first = _submit(host)
      second = _submit(host, event="complete")
      host._demo_attestation_executor.shutdown(wait=True)
    self.assertEqual(len(host._demo_attestation_sink.sends), 2)
    self.assertEqual(len([s for s in sleeps if s > 4]), 1, sleeps)
    del first, second

  def test_a_request_past_its_deadline_answers_a_timeout(self):
    from extensions.business.cybersec.red_mesh.services import demo_attestation
    host = _bridge_host()
    release = threading.Event()
    host._demo_attestation_sink.answer = lambda: release.wait(5) and "0xlate"
    postponed = _submit(host)
    state = demo_attestation._pending(host)[postponed.method_kwargs["pending_id"]]
    state["deadline"] = 0
    result = postponed.solver_method(**postponed.method_kwargs)
    release.set()
    self.assertEqual((result["status_code"], result["error_class"]), (504, "timeout"))
    self.assertEqual(demo_attestation._pending(host), {})

  def test_the_worker_never_sends_after_the_deadline(self):
    from extensions.business.cybersec.red_mesh.services import demo_attestation
    host = _bridge_host()
    work = {"event": "start", "record_hash": "00" * 32, "cfg": {}, "retries": 2, "settle_seconds": 0,
            "deadline": time.monotonic() - 1}
    self.assertEqual(demo_attestation._run_demo_submit(host, work), {"error_class": "deadline"})
    self.assertEqual(host._demo_attestation_sink.sends, [])


if __name__ == "__main__":
  unittest.main()
