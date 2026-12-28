import importlib
import json
import sys
import struct
import types
import unittest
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


# The modules whose plugin class derives from a naeural_core base class.
PLUGIN_MODULES = (
  'extensions.business.cybersec.red_mesh.pentester_api_01',
  'extensions.business.cybersec.red_mesh.redmesh_llm_agent_api',
)


def mock_plugin_modules():
  """Import the plugin modules over a stub base class, so that they need no naeural_core.

  The stubs leave sys.modules again: a later test in the same process can need the real core.
  """
  install_pymisp_stub()
  if all(name in sys.modules for name in PLUGIN_MODULES):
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
  added = [name for name in modules_to_mock if name not in sys.modules]
  sys.modules.update({name: modules_to_mock[name] for name in added})
  try:
    for name in PLUGIN_MODULES:
      importlib.import_module(name)
  finally:
    for name in added:
      sys.modules.pop(name, None)
