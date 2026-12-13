"""RM-292 phase 4b, fix round 2: the lock order of the forwarded access decision, the signature record that follows
its entry, and the error field name (contract §14.4)."""
from unittest.mock import patch

from extensions.business.cybersec.red_mesh.services import action_wallet_signature as action
from extensions.business.cybersec.red_mesh.tenancy import administration, http_runtime
from extensions.business.cybersec.red_mesh.tenancy.audit import AUDIT_LOCK
from extensions.business.cybersec.red_mesh.tenancy.ports import AuditStoreError
from .test_membership_signing import AccessCase


class TestLockOrder(AccessCase):
  def test_the_administration_lock_is_never_taken_while_the_audit_lock_is_held(self):
    """Administration code appends to the chain under its own lock (administration, then audit); the emitter must
    not take them the other way round, or two requests can wait on each other."""
    taken = []

    class Spy:
      def __init__(self, inner):
        self.inner = inner

      def __enter__(self):
        taken.append(AUDIT_LOCK._is_owned())
        return self.inner.__enter__()

      def __exit__(self, *args):
        return self.inner.__exit__(*args)

    call, _ = self.post("membership_changed", "role_set", "bob", role="tenant_user")
    signed = self.signature_for(call, "role_grant")
    with patch.object(administration, "_ADMINISTRATION_LOCK", Spy(administration._ADMINISTRATION_LOCK)):
      self.ok(self.record(call, wallet_signature=signed))
    self.assertTrue(taken)  # the spy is on the path
    self.assertFalse(any(taken))


class TestSignatureRecordAndEntry(AccessCase):
  def test_a_failed_append_leaves_the_chain_empty_and_the_retry_commits(self):
    call, _ = self.post("membership_changed", "role_set", "bob", role="tenant_user")
    signed = self.signature_for(call, "role_grant")
    with patch.object(self.Plugin, "_log_audit_event", side_effect=AuditStoreError("down")):
      result = self.record(call, wallet_signature=signed)
    self.assertEqual((result["status_code"], result["error"]), (503, "audit_append_failed"))
    self.assertEqual(self.chain(), [])
    data = self.ok(self.record(call, wallet_signature=signed))
    self.assertTrue(data["wallet_signature_committed"])
    self.assertEqual(len(self.chain()), 1)

  def test_a_slot_adopted_by_recovery_keeps_its_signature_record_fetchable(self):
    call, _ = self.post("membership_changed", "role_set", "bob", role="tenant_user")
    signed = self.signature_for(call, "role_grant")
    key = action.commitment(signed["signature"])
    write = self.storage.chainstore_hset

    def head_fails(*, hkey, key, value, **kwargs):
      if key == "head":
        raise RuntimeError("head write down")
      return write(hkey=hkey, key=key, value=value, **kwargs)

    with patch.object(self.storage, "chainstore_hset", head_fails), patch.object(self.plugin, "chainstore_hset", head_fails):
      result = self.record(call, wallet_signature=signed)
    self.assertEqual((result["status_code"], result["error"]), (503, "audit_append_failed"))  # the entry is half-written
    self.assertEqual(self.chain(), [])
    again = self.ok(self.record(call, wallet_signature=signed))  # the next call adopts it
    self.assertTrue(again["already_decided"])
    entry = self.chain()[-1]
    self.assertEqual(entry["actor_signature"], "sha256:" + key)
    self.assertEqual(self.ok(self.plugin.get_action_signature(self.sta, key))["signature"], signed["signature"])


def test_a_field_name_with_a_trailing_newline_is_not_carried():
  body = http_runtime._read_error_response(400, code="wallet_typed_data_mismatch", field="operation\n")
  assert b"detail" not in body.body
  assert b"operation" in http_runtime._read_error_response(400, code="wallet_typed_data_mismatch", field="operation").body
