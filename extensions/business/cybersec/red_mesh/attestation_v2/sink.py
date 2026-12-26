"""Where an anchor goes: the interface, a fake for tests, and the errors a sink raises. The real sender is
`registry.RegistrySink` (RM-345)."""
import time


class SinkTransientError(RuntimeError):
  """The send did not happen (network, nonce, gas): try again later."""


class SinkReverted(RuntimeError):
  """The chain refused the anchor for a reason that a retry cannot change."""


class SinkDuplicate(RuntimeError):
  """The hash was already sent or anchored (`AlreadyAnchored`): confirm it, never resend."""


class SinkUnmapped(RuntimeError):
  """The registry has no kind for these codes: the row stays queued, untouched, and is never sent."""


class AnchorSink:
  registry_address = "registry"  # names the registry the records are on

  def send(self, hash_hex, category, event_type, item_type):
    """Submit one anchor; returns a tx hash. Raises SinkTransientError, SinkReverted, SinkDuplicate or
    SinkUnmapped."""
    raise NotImplementedError

  def confirm(self, hash_hex):
    """True only when the chain state holds the hash (`anchoredAt[hash] != 0`). A tx hash never counts."""
    raise NotImplementedError

  def landed(self, hash_hex):
    """True when the chain head holds the hash, confirmed or not yet: a row that landed is never sent again."""
    return self.confirm(hash_hex)

  def attested_at(self, hash_hex, registry=None):
    """The chain's time (epoch seconds) of the record that holds the hash in `registry` (None: this sink's own); 0 when
    unknown."""
    return 0

  def find_tx(self, hash_hex, registry=None):
    """The tx hash that put `hash_hex` on chain in `registry` (None: this sink's own), for a row that reached it
    by `SinkDuplicate`; None when unknown."""
    return None


class FakeAnchorSink(AnchorSink):
  """In-memory chain: `send` accepts, `mine` confirms. Set `transient`, `revert` or send twice to try the rest."""

  def __init__(self):
    self.accepted = {}   # hash -> codes, sent but not mined
    self.chain = {}      # hash -> codes, confirmed
    self.sends = []      # every send that was accepted
    self.transient = 0   # next N sends raise SinkTransientError
    self.revert = False  # next send raises SinkReverted

  def send(self, hash_hex, category, event_type, item_type):
    if self.transient > 0:
      self.transient -= 1
      raise SinkTransientError("fake sink unavailable")
    if self.revert:
      self.revert = False
      raise SinkReverted("fake sink reverted")
    if hash_hex in self.accepted or hash_hex in self.chain:
      raise SinkDuplicate(hash_hex)
    self.accepted[hash_hex] = (category, event_type, item_type)
    self.sends.append(hash_hex)
    return f"0x{len(self.sends):064x}"

  def mine(self):
    self.chain.update(self.accepted)
    self.accepted.clear()

  def confirm(self, hash_hex):
    return hash_hex in self.chain

  def attested_at(self, hash_hex, registry=None):
    return int(time.time()) if hash_hex in self.chain else 0
