"""RM-164: no target value reaches a finding title unwrapped (data-minimisation rule, design §5.6).

An AST scan of every `title=` keyword, `"title":` dict entry and `*title* = ...` assignment under worker/ and
graybox/. Each interpolated expression (f-string field, `.format` argument, `%` operand, `+` operand) must call
`title_value` (data_minimisation.py), or be listed below with the reason it is not target content.
"""
import ast
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
HELPER = "title_value"

_CONSTANT = "a probe constant"
_CREDENTIAL = "a candidate credential from the probe's own list; never sent under auth_only"
# (file, expression source) -> reason. Shrink only: an entry no producer uses fails the test.
ALLOWLIST = {
  ("graybox/anonymous_runner.py", "row.probe_key"): _CONSTANT,
  ("graybox/probes/base.py", "probe_name"): _CONSTANT,
  ("graybox/probes/injection.py", "hit['technique']"): _CONSTANT,
  ("graybox/probes/injection.py", "label.upper()"): _CONSTANT,
  ("graybox/worker.py", "store_key"): _CONSTANT,
  ("worker/service/common.py", "protocol"): _CONSTANT,
  ("worker/service/common.py", "cred"): _CREDENTIAL,
  ("worker/service/common.py", "cred_str"): _CREDENTIAL,
  ("worker/service/common.py", "user"): _CREDENTIAL,
  ("worker/service/common.py", "passwd"): _CREDENTIAL,
  ("worker/service/common.py", "resp.status_code"): "an HTTP status code (a count)",
  ("worker/service/common.py", "test_dir"): _CONSTANT,
  ("worker/service/common.py", "cve_id"): "a CVE id from our own data",
  ("worker/service/common.py", "method"): "PUT or DELETE: the probe's own verb constants",
  ("worker/service/common.py", "' and accepted' if accepted else ''"): _CONSTANT,
  ("worker/service/common.py", "key_bits"): "a key size (a count)",
  ("worker/service/common.py", "cipher_list"): "the intersection with the probe's weak-cipher constant set",
  ("worker/service/common.py", "kex_list"): "the intersection with the probe's weak-kex constant set",
  ("worker/service/common.py", "name"): "IMAP or POP3: a protocol name chosen by the probe from the greeting's first token",
  ("worker/service/common.py", "mta"): "regex-bounded: a fixed MTA name alternation plus [0-9.]*",
  ("worker/service/common.py", "cmd_name"): _CONSTANT,
  ("worker/service/common.py", "port"): "a port",
  ("worker/service/database.py", "cred_str"): _CREDENTIAL,
  ("worker/service/database.py", "username"): _CREDENTIAL,
  ("worker/service/database.py", "product"): "a probe constant ('MariaDB' or 'MySQL')",
  ("worker/service/infrastructure.py", "port"): "a port",
  ("worker/service/tls.py", "label"): _CONSTANT,
  ("worker/service/tls.py", "proto"): "ssl.SSLSocket.version(): a protocol name from our TLS library",
  ("worker/service/tls.py", "span.days"): "a count",
  ("worker/service/tls.py", "product"): "regex-bounded: _GENERIC_BANNER_PATTERNS product constant",
  ("worker/service/tls.py", "version"): "regex-bounded: the `ver` group of _GENERIC_BANNER_PATTERNS",
  ("worker/web/api_exposure.py", "provider"): _CONSTANT,
  ("worker/web/api_exposure.py", "param"): _CONSTANT,
  ("worker/web/api_exposure.py", "path"): _CONSTANT,
  ("worker/web/app_detection.py", "name"): _CONSTANT,
  ("worker/web/app_detection.py", "verb"): _CONSTANT,
  ("worker/web/app_detection.py", "path"): "a constant path of the detection rules (RM-166 I-310)",
  ("worker/web/discovery.py", "CATCH_ALL_ERROR_TITLE_PREFIX"): _CONSTANT,
  ("worker/web/discovery.py", "CATCH_ALL_ERROR_TITLE_SUFFIX"): _CONSTANT,
  ("worker/web/discovery.py", "error_status"): "an HTTP status code (a count)",
  ("worker/web/discovery.py", "path"): _CONSTANT,
  ("worker/web/discovery.py", "entry['product']"): _CONSTANT,
  ("worker/web/discovery.py", "cms_name"): _CONSTANT,
  ("worker/web/discovery.py", "eol_date"): "an end-of-life date from our own data",
  ("worker/web/discovery.py", "name"): _CONSTANT,
  ("worker/web/discovery.py", "framework"): _CONSTANT,
  ("worker/web/discovery.py", "mgr_path"): _CONSTANT,
  ("worker/web/discovery.py", "raw['java_server']"): "a probe constant ('JBoss' or 'WildFly')",
  ("worker/web/discovery.py", "lib_name"): _CONSTANT,
  ("worker/web/hardening.py", "header"): _CONSTANT,
  ("worker/web/hardening.py", "acao"): "only '*' or the probe's own origin reach the title",
  ("worker/web/hardening.py", "risky_str"): "methods from the probe's constant list",
  ("worker/web/hardening.py", "path"): _CONSTANT,
  ("worker/web/hardening.py", "resource_type"): _CONSTANT,
  ("worker/web/injection.py", "ep['path']"): _CONSTANT,
  ("worker/web/injection.py", "ep['cve']"): "a CVE id from our own data",
  ("worker/web/injection.py", "ep['product']"): _CONSTANT,
  ("worker/web/injection.py", "cve_id"): "a CVE id from our own data",
  ("worker/web/injection.py", "param"): _CONSTANT,
  ("worker/web/injection.py", "engine"): _CONSTANT,
  ("worker/web/injection.py", "cgi_path"): _CONSTANT,
  ("worker/web/injection.py", "path"): _CONSTANT,
  ("worker/web/injection.py", "path_prefix"): _CONSTANT,
  ("worker/web/injection.py", "technique"): "a probe constant ('error', 'boolean' or 'time')",
}


def _title_values(tree):
  for node in ast.walk(tree):
    if isinstance(node, ast.Call):
      yield from (k.value for k in node.keywords if k.arg == "title")
      # Finding(severity, title, description, ...): the title is also passed by position.
      if isinstance(node.func, ast.Name) and node.func.id == "Finding" and len(node.args) >= 2:
        yield node.args[1]
    elif isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
      targets = node.targets if isinstance(node, ast.Assign) else [node.target]
      if any(isinstance(t, ast.Name) and "title" in t.id.lower() for t in targets):
        yield node.value
    elif isinstance(node, ast.Dict):
      yield from (v for k, v in zip(node.keys, node.values) if isinstance(k, ast.Constant) and k.value == "title")


def _interpolated(value):
  for node in ast.walk(value):
    if isinstance(node, ast.JoinedStr):
      yield from (part.value for part in node.values if isinstance(part, ast.FormattedValue))
    elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
      yield from node.args
      yield from (k.value for k in node.keywords)
    elif isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Mod, ast.Add)):
      sides = (node.right,) if isinstance(node.op, ast.Mod) else (node.left, node.right)
      yield from (side for side in sides if not isinstance(side, (ast.Constant, ast.JoinedStr, ast.BinOp)))


def _wrapped(expr):
  return any(isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == HELPER for n in ast.walk(expr))


def scan():
  """(file, line, expression source) of every unwrapped interpolation in a title, and the allowlist keys used."""
  unwrapped, used = [], set()
  for folder in ("worker", "graybox"):
    for path in sorted((ROOT / folder).rglob("*.py")):
      rel = path.relative_to(ROOT).as_posix()
      for value in _title_values(ast.parse(path.read_text())):
        for expr in _interpolated(value):
          if _wrapped(expr):
            continue
          key = (rel, ast.unparse(expr))
          if key in ALLOWLIST:
            used.add(key)
          else:
            unwrapped.append(f"{rel}:{expr.lineno}: {key[1]}")
  return unwrapped, used


class TestTitleMinimisation(unittest.TestCase):
  def test_every_target_value_in_a_title_goes_through_title_value(self):
    unwrapped, _ = scan()
    self.assertEqual(unwrapped, [], "wrap in title_value(self, value, kind) or allowlist with a reason")

  def test_the_allowlist_only_shrinks(self):
    _, used = scan()
    self.assertEqual(sorted(set(ALLOWLIST) - used), [], "allowlist entries no producer uses")

  def test_the_scan_sees_correlation_titles(self):
    self.assertIn("worker/correlation.py", {p.relative_to(ROOT).as_posix() for p in (ROOT / "worker").rglob("*.py")})
    values = list(_title_values(ast.parse((ROOT / "worker/correlation.py").read_text())))
    self.assertTrue(any(list(_interpolated(v)) for v in values))


class TestTitleValue(unittest.TestCase):
  def test_each_kind_under_roe_strict_and_lax(self):
    from types import SimpleNamespace
    from extensions.business.cybersec.red_mesh.data_minimisation import title_value
    strict, lax = SimpleNamespace(roe_strict=True), SimpleNamespace(roe_strict=False)
    self.assertEqual(title_value(strict, "5.7.42-log", "version"), "5.7.42-log")
    for value in ("9.18.1 seed-host", "x" * 33, "", "-1.0"):
      self.assertEqual(title_value(strict, value, "version"), "[withheld]", value)
    self.assertRegex(title_value(strict, "seed_target_ABC123", "key"), r"^\[key sha256=[0-9a-f]{8}\]$")
    self.assertEqual(title_value(strict, "mx.internal.example"), "[withheld]")
    for kind in ("version", "key", "text"):
      self.assertEqual(title_value(lax, "seed value", kind), "seed value")


if __name__ == "__main__":
  unittest.main()
