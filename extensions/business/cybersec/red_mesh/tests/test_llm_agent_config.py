import importlib.util
import unittest
from pathlib import Path
from unittest.mock import MagicMock


def _load_config_module():
  path = Path(__file__).resolve().parents[1] / "services" / "config.py"
  spec = importlib.util.spec_from_file_location("redmesh_config_under_test", path)
  module = importlib.util.module_from_spec(spec)
  spec.loader.exec_module(module)
  return module


_config = _load_config_module()


class LlmAgentConfigTests(unittest.TestCase):
  def test_enabled_is_the_only_setting_and_a_typed_false_is_false(self):
    for value, expected in ((None, False), (True, True), ("true", True), ("false", False), ("False ", False), ("0", False)):
      with self.subTest(value=value):
        owner = MagicMock()
        owner.cfg_llm_agent = {
          "ENABLED": value, "PROVIDER": "remote", "MODEL": "x", "TIMEOUT": 5, "STRUCTURED_MAX_FINDINGS": 3}
        self.assertEqual(_config.get_llm_agent_config(owner), {"ENABLED": expected})

  def test_a_missing_block_is_disabled(self):
    owner = MagicMock()
    owner.cfg_llm_agent = None
    owner.CONFIG = {}
    self.assertEqual(_config.get_llm_agent_config(owner), {"ENABLED": False})

  def test_every_other_llm_key_of_the_card_is_named_and_no_value_is(self):
    card = {
      "LLM_AGENT": {"ENABLED": True, "TIMEOUT": 600, "MODEL": "secret-value"},
      "LLM_AGENT_API_HOST": "10.0.0.1", "LLM_API_RETRIES": 3, "REMOTE_LLM_API_KEY": "secret-value",
      "MODEL_N_CTX": 8192, "SEMAPHORED_KEYS": ["llm_agent"], "PORT": 5082,
    }
    self.assertEqual(_config.ignored_llm_keys(card), [
      "LLM_AGENT.MODEL", "LLM_AGENT.TIMEOUT", "LLM_AGENT_API_HOST", "LLM_API_RETRIES", "MODEL_N_CTX",
      "REMOTE_LLM_API_KEY"])

  def test_an_unusable_card_names_nothing(self):
    for card in (None, [], {}, {"LLM_AGENT": None}, {"LLM_AGENT": "on"}):
      with self.subTest(card=card):
        self.assertEqual(_config.ignored_llm_keys(card), [])


if __name__ == "__main__":
  unittest.main()
