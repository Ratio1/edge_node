import json
import sys
import struct
import types
import unittest

import pytest
from unittest.mock import MagicMock, patch

from extensions.business.cybersec.red_mesh.worker import PentestLocalWorker

from xperimental.utils import color_print

MANUAL_RUN = False


def install_pymisp_stub():
  """Install a small PyMISP stand-in when the optional test dependency is absent."""
  if "pymisp" in sys.modules:
    return
  try:
    __import__("pymisp")
    return
  except ModuleNotFoundError:
    pass

  class FakeMISPTag:
    def __init__(self, name):
      self.name = name

    def to_dict(self):
      return {"name": self.name}

  class FakeMISPAttribute:
    def __init__(self, attribute_type=None, value=None, object_relation=None, comment=None, **kwargs):
      self.type = attribute_type
      self.value = value
      self.object_relation = object_relation or attribute_type
      self.comment = comment
      self.tags = []
      for key, val in kwargs.items():
        setattr(self, key, val)

    def add_tag(self, tag):
      tag_obj = tag if hasattr(tag, "name") else FakeMISPTag(tag)
      self.tags.append(tag_obj)
      return tag_obj

    def to_dict(self):
      return {
        "type": self.type,
        "value": self.value,
        "object_relation": self.object_relation,
        "comment": self.comment,
        "tags": [tag.to_dict() for tag in self.tags],
      }

  class FakeMISPObject:
    def __init__(self, name=None, *args, **kwargs):
      self.name = name
      self.attributes = []
      self.tags = []
      self.comment = kwargs.get("comment", "")

    def add_attribute(self, object_relation, value=None, **kwargs):
      attr = FakeMISPAttribute(
        kwargs.pop("type", object_relation),
        value,
        object_relation=object_relation,
        **kwargs,
      )
      self.attributes.append(attr)
      return attr

    def add_tag(self, tag):
      tag_obj = tag if hasattr(tag, "name") else FakeMISPTag(tag)
      self.tags.append(tag_obj)
      return tag_obj

    def to_dict(self):
      return {
        "name": self.name,
        "attributes": [attr.to_dict() for attr in self.attributes],
        "tags": [tag.to_dict() for tag in self.tags],
        "comment": self.comment,
      }

  class FakeMISPEvent(FakeMISPObject):
    def __init__(self, *args, **kwargs):
      super().__init__("event", *args, **kwargs)
      self.info = ""
      self.distribution = None
      self.threat_level_id = None
      self.analysis = None
      self.objects = []
      self.uuid = ""
      self.id = None

    def add_object(self, obj):
      self.objects.append(obj)
      return obj

    def to_dict(self):
      data = super().to_dict()
      data.update({
        "info": self.info,
        "distribution": self.distribution,
        "threat_level_id": self.threat_level_id,
        "analysis": self.analysis,
        "objects": [obj.to_dict() for obj in self.objects],
        "uuid": self.uuid,
        "id": self.id,
      })
      return data

  pymisp_stub = types.ModuleType("pymisp")
  pymisp_stub.MISPEvent = FakeMISPEvent
  pymisp_stub.MISPObject = FakeMISPObject
  pymisp_stub.MISPAttribute = FakeMISPAttribute
  pymisp_stub.PyMISP = MagicMock
  sys.modules["pymisp"] = pymisp_stub


class DummyOwner:
  def __init__(self):
    self.messages = []

  def P(self, message, **kwargs):
    self.messages.append(message)
    if MANUAL_RUN:
      if "VULNERABILITY" in message:
        color = 'r'
      elif any(x in message for x in ["WARNING", "findings:"]):
        color = 'y'
      else:
        color = 'd'
      color_print(f"[DummyOwner] {message}", color=color)
    return


def private_ok_client(*args, **kwargs):
  """A `GrayboxHttpClient` that may reach private or unresolvable test hosts.

  RM-273 (D30): the client refuses private targets by default; suites about scope, auth or
  redirects run against hosts like `target.local` that resolve nowhere in the test sandbox.
  """
  from extensions.business.cybersec.red_mesh.graybox.http_client import GrayboxHttpClient
  kwargs.setdefault("allow_private_targets", True)
  return GrayboxHttpClient(*args, **kwargs)


def mock_plugin_modules():
  """Install mock modules so pentester_api_01 can be imported without naeural_core."""
  install_pymisp_stub()
  if 'extensions.business.cybersec.red_mesh.pentester_api_01' in sys.modules:
    return  # Already imported successfully

  # Build a real class to avoid metaclass conflicts
  def endpoint_decorator(*args, **kwargs):
    # Mirror the real decorator (fast_api_web_app.py): set the discovery attributes and
    # return the function, so the authz surface test enumerates exactly what the framework does.
    def _mark(fn, method="get", require_token=False):
      fn.__endpoint__ = True
      fn.__http_method__ = str(method).lower()
      fn.__require_token__ = require_token
      return fn
    if args and callable(args[0]):
      return _mark(args[0])
    def wrapper(fn):
      return _mark(fn, kwargs.get("method", "get"), kwargs.get("require_token", False))
    return wrapper

  class FakeBasePlugin:
    CONFIG = {'VALIDATION_RULES': {}}
    endpoint = staticmethod(endpoint_decorator)
    cfg_instance_id = "test-instance"
    ee_addr = "test-node"
    ee_id = "test-node"

    def P(self, *_args, **_kwargs):
      pass

    def json_dumps(self, value):
      import json
      return json.dumps(value)

    def chainstore_hget(self, *, hkey, key):
      return getattr(self, "_fake_audit_fields", {}).get((hkey, key))

    def chainstore_hset(self, *, hkey, key, value, **_kwargs):
      if not hasattr(self, "_fake_audit_fields"):
        self._fake_audit_fields = {}
      self._fake_audit_fields[(hkey, key)] = value
      return True

    def chainstore_hkeys(self, *, hkey):
      storage = getattr(getattr(self, "chainstore_hget", None), "__self__", None)
      if storage is not None and storage is not self and callable(getattr(storage, "chainstore_hkeys", None)):
        return storage.chainstore_hkeys(hkey=hkey)
      return [key for bucket, key in getattr(self, "_fake_audit_fields", {}) if bucket == hkey]

    def create_postponed_request(self, solver_method, method_kwargs=None):
      return {
        "solver_method": solver_method,
        "method_kwargs": dict(method_kwargs or {}),
      }

    def process(self):
      return None

    def on_close(self):
      self._base_closed = True
      return None

  mock_module = MagicMock()
  mock_module.FastApiWebAppPlugin = FakeBasePlugin

  modules_to_mock = {
    'naeural_core': MagicMock(),
    'naeural_core.business': MagicMock(),
    'naeural_core.business.default': MagicMock(),
    'naeural_core.business.default.web_app': MagicMock(),
    'naeural_core.business.default.web_app.fast_api_web_app': mock_module,
  }
  for mod_name, mod in modules_to_mock.items():
    sys.modules.setdefault(mod_name, mod)


@pytest.fixture(autouse=True)
def audit_verify_replies_conform(request, monkeypatch):
  """Every reply a verifier gives in an audit or Demo test validates against `schemas/audit_verify_reply.schema.json`."""
  if not any(word in request.module.__name__ for word in ("audit", "demo")):
    yield
    return
  from extensions.business.cybersec.red_mesh.services import audit_chain_verify, audit_export, demo_audit
  from . import audit_reply_schema

  def checked(function, unwrap=lambda reply: reply):
    def call(*args, **kwargs):
      reply = function(*args, **kwargs)
      data = unwrap(reply)
      if data is not None:
        problems = audit_reply_schema.errors(data)
        assert not problems, f"{function.__name__} reply breaks the schema: {problems[:5]}"
      return reply
    call.__name__ = function.__name__
    return call

  for module, name in ((audit_chain_verify, "verify_chain"), (audit_export, "verify_export"), (demo_audit, "verify_chain"),
                       (demo_audit, "verify_export")):
    monkeypatch.setattr(module, name, checked(getattr(module, name)))
  # the plugin binds these names when it is imported (after this fixture, by the test's setUp), so it gets the wrappers
  monkeypatch.setattr(demo_audit, "demo_audit_verify", checked(
    demo_audit.demo_audit_verify, lambda reply: reply["data"] if isinstance(reply, dict) and reply.get("success") else None))
  yield
