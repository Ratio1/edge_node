"""The Navigator catalogue's exported backend code contract."""
import ast
import json
import re
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).parents[1]
CATALOGUE = ROOT / "references" / "static" / "error-codes.json"
CODE = re.compile(r"[a-z][a-z0-9_]*\Z")
# Dynamic `error` expressions (including `exc.code`) need an explicit catalogue entry.
DYNAMIC_CODES = (
  "anonymous_credentials_refused", "anonymous_mode_unavailable", "anonymous_not_allowed",
  "archive_unavailable", "artifact_not_found", "invalid_messages", "invalid_profile",
  "invalid_review_actor", "invalid_review_answer", "job_not_finalized", "llm_request_failed",
  "misp_export_failed", "note_required", "purge_force_purged", "purge_refused",
  "purge_retained", "query_failed", "reopen_idempotency_conflict",
  "review_already_submitted", "review_contract_unsupported", "review_draft_save_failed", "review_not_submitted",
  "review_reopen_failed", "review_revision_conflict", "reviewer_profile_incomplete", "roe_enforcement_unavailable",
  "rulebook_assessment_failed", "insufficient_funds", "submit_failed",
  "submission_comments_required", "submission_contract_unsupported", "submission_idempotency_conflict",
  "submission_in_progress", "submission_pass_stale", "submission_profile_stale", "triage_contention",
)


def literal_codes(root=ROOT):
  found = set()
  failures = []
  for path in root.rglob("*.py"):
    if "tests" in path.parts or "worker" in path.parts or path.name == "llm_security_probe.py":
      continue
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    error_helpers = {}
    for definition in (node for node in tree.body if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                       and node.name == "_error"):
      code_args = [index for index, arg in enumerate(definition.args.args)
                   if arg.arg in ("error", "code", "error_class")]
      if len(code_args) != 1:
        failures.append(f"{path}:{definition.lineno}: _error must have one code parameter")
      else:
        error_helpers[definition.name] = code_args[0]
    constants = {target.id: node.value.value for node in tree.body
                 if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant)
                 and isinstance(node.value.value, str) for target in node.targets
                 if isinstance(target, ast.Name)}
    for imported in (node for node in tree.body if isinstance(node, ast.ImportFrom) and node.level):
      source = path.parents[imported.level - 1].joinpath(*(imported.module or "").split(".")).with_suffix(".py")
      if not source.is_file():
        continue
      imported_tree = ast.parse(source.read_text(encoding="utf-8"), filename=str(source))
      source_constants = {target.id: node.value.value for node in imported_tree.body
                          if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant)
                          and isinstance(node.value.value, str) for target in node.targets
                          if isinstance(target, ast.Name)}
      for alias in imported.names:
        if alias.name in source_constants:
          constants[alias.asname or alias.name] = source_constants[alias.name]

    def collect(value, node, *, strict=False):
      if isinstance(value, ast.Name):
        value = ast.Constant(value=constants[value.id]) if value.id in constants else value
      if isinstance(value, ast.Constant) and isinstance(value.value, str):
        if CODE.fullmatch(value.value):
          found.add(value.value)
        elif strict:
          failures.append(f"{path}:{node.lineno}: non-code error literal {value.value!r}")
      elif isinstance(value, ast.JoinedStr):
        failures.append(f"{path}:{node.lineno}: f-string error")
      elif strict and isinstance(value, ast.Name) and value.id.isupper():
        failures.append(f"{path}:{node.lineno}: unresolved error constant {value.id}")

    for node in ast.walk(tree):
      if isinstance(node, ast.Call):
        name = node.func.id if isinstance(node.func, ast.Name) else (
          node.func.attr if isinstance(node.func, ast.Attribute) else None)
        positions = {"_denied": 1, "_refuse": 0, "AssessmentInvalid": 0,
                     "TenantStoreError": 0, "_manual_analysis_error": 0, "LlmCallError": 0,
                     **error_helpers}
        if name == "_error" and name not in error_helpers:
          failures.append(f"{path}:{node.lineno}: _error has no local code signature")
        if name in positions:
          index = positions[name]
          if len(node.args) > index:
            collect(node.args[index], node)
          for keyword in node.keywords:
            if keyword.arg in ("error", "code", "error_class"):
              collect(keyword.value, node, strict=keyword.arg == "error")
        elif name in ("_backend_auth_error", "_denial"):
          for keyword in node.keywords:
            if keyword.arg == "error":
              collect(keyword.value, node, strict=True)
        if name == "update" and isinstance(node.func, ast.Attribute):
          for keyword in node.keywords:
            if keyword.arg in ("error", "error_code"):
              collect(keyword.value, node, strict=True)
      if isinstance(node, ast.Dict):
        for key, value in zip(node.keys, node.values):
          if isinstance(key, ast.Constant) and key.value in ("error", "error_code"):
            collect(value, node, strict=True)
      if isinstance(node, (ast.Assign, ast.AnnAssign)):
        targets = node.targets if isinstance(node, ast.Assign) else [node.target]
        for target in targets:
          if (isinstance(target, ast.Subscript) and isinstance(target.slice, ast.Constant)
              and target.slice.value in ("error", "error_code")
              and (target.slice.value == "error_code" or isinstance(node.value, (ast.Constant, ast.Name)))):
            collect(node.value, node, strict=True)
  if failures:
    raise AssertionError("\n".join(failures))
  return found


class TestErrorCodes(unittest.TestCase):
  @classmethod
  def setUpClass(cls):
    cls.catalogue = json.loads(CATALOGUE.read_text(encoding="utf-8"))
    cls.codes = {entry["code"] for entry in cls.catalogue["codes"]}

  def test_catalogue_schema_order_and_parameter_shape(self):
    self.assertEqual(self.catalogue["schema"], "redmesh.error_codes.v1")
    entries = self.catalogue["codes"]
    self.assertEqual([entry["code"] for entry in entries], sorted(self.codes))
    for entry in entries:
      self.assertEqual(set(entry), {"code", "params"})
      self.assertRegex(entry["code"], CODE)
      self.assertEqual(entry["params"], sorted(set(entry["params"])))
      self.assertTrue(all(CODE.fullmatch(param) for param in entry["params"]))

  def test_every_literal_source_code_is_exported(self):
    self.assertFalse(literal_codes() - self.codes)

  def test_error_code_dict_and_subscript_sites_require_catalogue_entries(self):
    with tempfile.TemporaryDirectory() as directory:
      source = Path(directory) / "responses.py"
      source.write_text('def reply():\n  body = {"error_code": "missing_dict_code"}\n'
                        '  body["error_code"] = "missing_subscript_code"\n'
                        '  body["error"] = "missing_error_assignment"\n  return body\n', encoding="utf-8")
      self.assertEqual(literal_codes(Path(directory)) - self.codes,
                       {"missing_dict_code", "missing_subscript_code", "missing_error_assignment"})

  def test_error_code_dict_rejects_non_codes_and_unresolved_constants(self):
    with tempfile.TemporaryDirectory() as directory:
      source = Path(directory) / "responses.py"
      for value in ('"A sentence."', 'f"dynamic_{value}"', 'UNKNOWN_CODE'):
        source.write_text(f'def reply():\n  return {{"error_code": {value}}}\n', encoding="utf-8")
        with self.subTest(value=value), self.assertRaises(AssertionError):
          literal_codes(Path(directory))

  def test_error_code_subscript_rejects_f_strings(self):
    with tempfile.TemporaryDirectory() as directory:
      source = Path(directory) / "responses.py"
      source.write_text('def reply(value):\n  body = {}\n  body["error_code"] = f"dynamic_{value}"\n'
                        '  body["error"] = f"stored_{value}"\n  return body\n', encoding="utf-8")
      with self.assertRaisesRegex(AssertionError, "f-string error"):
        literal_codes(Path(directory))
      source.write_text('def store(value):\n  body = {}\n  body["error"] = f"stored_{value}"\n'
                        '  return body\n', encoding="utf-8")
      self.assertEqual(literal_codes(Path(directory)), set())

  def test_update_keyword_codes_require_catalogue_entries(self):
    with tempfile.TemporaryDirectory() as directory:
      source = Path(directory) / "responses.py"
      source.write_text('def reply(result):\n  result.update(error="missing_update_error")\n'
                        '  result.update(error_code="missing_update_code")\n  return result\n', encoding="utf-8")
      self.assertEqual(literal_codes(Path(directory)) - self.codes,
                       {"missing_update_error", "missing_update_code"})

  def test_error_helper_code_argument_follows_its_signature(self):
    with tempfile.TemporaryDirectory() as directory:
      source = Path(directory) / "responses.py"
      source.write_text('def _error(status_code, error):\n  return error\n'
                        'def reply():\n  return _error(404, "signature_code")\n', encoding="utf-8")
      self.assertEqual(literal_codes(Path(directory)), {"signature_code"})

  def test_the_code_of_a_raised_call_error_requires_a_catalogue_entry(self):
    with tempfile.TemporaryDirectory() as directory:
      source = Path(directory) / "calls.py"
      source.write_text('MISSING = "missing_constant_code"\ndef call(error):\n'
                        '  if error:\n    raise LlmCallError(error.code, "x")\n'
                        '  if error is None:\n    raise LlmCallError(MISSING, "x")\n'
                        '  raise LlmCallError("missing_raised_code", "x")\n', encoding="utf-8")
      self.assertEqual(literal_codes(Path(directory)), {"missing_constant_code", "missing_raised_code"})

  def test_dynamic_codes_are_exported(self):
    self.assertFalse(set(DYNAMIC_CODES) - self.codes)

  def test_literal_response_params_are_exported(self):
    metadata = {"error", "detail", "status", "status_code", "success", "error_class",
                "retryable", "found", "enabled", "http_status", "provider_status"}
    params = {entry["code"]: set(entry["params"]) for entry in self.catalogue["codes"]}
    for path in ROOT.rglob("*.py"):
      if "tests" in path.parts:
        continue
      for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"), filename=str(path))):
        if not isinstance(node, ast.Return) or not isinstance(node.value, ast.Dict):
          continue
        fields = {key.value: value for key, value in zip(node.value.keys, node.value.values)
                  if isinstance(key, ast.Constant) and isinstance(key.value, str)}
        code = fields.get("error")
        if not isinstance(code, ast.Constant) or not isinstance(code.value, str) or code.value not in params:
          continue
        self.assertFalse(set(fields) - metadata - params[code.value], f"{path}:{node.lineno}: {code.value}")
    self.assertEqual(params["scope_exceeded"], {"ports", "tests"})
    self.assertEqual(params["unknown_feature"], {"features"})
    self.assertEqual(params["environment_dune_floor"], {"environment", "min_seconds", "max_seconds"})


if __name__ == "__main__":
  unittest.main()
