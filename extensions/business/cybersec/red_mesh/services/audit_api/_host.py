"""Late-bound access to the plugin module.

The audit bodies moved here read a few names from `pentester_api_01` at call time (`host.time`, `host.PentesterApi01Plugin`,
and the names tests patch on that module), so a patch on the plugin module still reaches the moved code and calls
between audit helpers still dispatch through the plugin class. The plugin imports this package, so the lookup cannot
be an import at load time.
"""
import sys

PLUGIN_MODULE = __package__.rsplit(".", 2)[0] + ".pentester_api_01"


class _Host:
  def __getattr__(self, name):
    return getattr(sys.modules[PLUGIN_MODULE], name)


host = _Host()
