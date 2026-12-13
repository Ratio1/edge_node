"""RM-313 WP-34: the audit endpoint and helper bodies live in `services/audit_api/`; the plugin only delegates.

Source-level check, no plugin import: each listed plugin method is a docstring plus one `return audit_<module>.<name>(...)`.
"""
import ast
from pathlib import Path

RED_MESH = Path(__file__).resolve().parents[1]
DELEGATED = {
  "audit_write": ("_audit_store", "_log_local_audit_event", "_log_local_refusal", "_log_audit_event", "_audit_alert",
                  "_lookup_decision", "_audit_body", "_log_emitter_denial", "record_audit_event", "_replayed_decision",
                  "_commit_signature", "_access_decision"),
  "audit_admin": ("_maybe_compact_audit_segments", "_audited_administration", "resubmit_audit_checkpoint",
                  "repair_audit_chain"),
  "audit_read": ("get_audit_log", "list_audit_events", "list_audit_quarantine"),
  "audit_verify": ("_audit_chain_caller", "verify_audit_chain", "export_audit_chain"),
}


def _plugin_methods():
  tree = ast.parse((RED_MESH / "pentester_api_01.py").read_text())
  cls = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == "PentesterApi01Plugin")
  return {n.name: n for n in cls.body if isinstance(n, ast.FunctionDef)}


def test_each_audit_method_is_one_call_into_audit_api():
  methods = _plugin_methods()
  for module, names in DELEGATED.items():
    for name in names:
      body = [s for i, s in enumerate(methods[name].body)
              if not (i == 0 and isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant))]
      assert len(body) == 1 and isinstance(body[0], ast.Return), name
      call = body[0].value
      assert isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute), name
      assert isinstance(call.func.value, ast.Name) and call.func.value.id == module, name
      assert call.func.attr == name.lstrip("_"), name


def test_each_audit_api_module_defines_what_the_plugin_delegates_to():
  for module, names in DELEGATED.items():
    tree = ast.parse((RED_MESH / "services" / "audit_api" / (module[len("audit_"):] + ".py")).read_text())
    defined = {n.name for n in tree.body if isinstance(n, ast.FunctionDef)}
    assert {name.lstrip("_") for name in names} <= defined, module
