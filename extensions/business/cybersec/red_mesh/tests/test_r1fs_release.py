"""I-503: files deleted on one node are released by the other nodes that still hold them."""

import os
import tempfile
import unittest
from unittest.mock import ANY, patch

from extensions.business.cybersec.red_mesh.repositories import ArtifactRepository
from extensions.business.cybersec.red_mesh.services.r1fs_release import release_deleted_files

PINNED_PROBE = "extensions.business.cybersec.red_mesh.services.data_maintenance.pinned_locally"
NOT_PINNED = 'Failed to notify relay to unpin CID x: {"Message":"not pinned or pinned indirectly"}'
JOBS = "rm"
RELEASED = "rm:r1fs_released"


class FakeR1fs:
  def __init__(self, folder):
    self.pins, self.download_folder, self.relay_error, self.gc_runs = set(), folder, None, 0

  def list_pins(self):
    return sorted(self.pins)

  def delete_file(self, cid, unpin_remote=True, raise_on_error=False, cleanup_local_files=False, **kwargs):
    self.pins.discard(cid)
    if unpin_remote and self.relay_error:
      if raise_on_error:
        raise RuntimeError(self.relay_error)
      return False
    if cleanup_local_files and os.path.isdir(os.path.join(self.download_folder, cid)):
      os.rmdir(os.path.join(self.download_folder, cid))
    return True

  def garbage_collect(self, **kwargs):
    self.gc_runs += 1


class Node:
  """One edge node: its own CStore replica, pins and downloads. `peer` answers its hsync."""

  def __init__(self, folder):
    self.cfg_instance_id, self.ee_addr, self.now, self.peer = JOBS, "node-a", 1000.0, None
    self.hashes, self.r1fs, self.write_ok = {}, FakeR1fs(folder), True

  def chainstore_hset(self, hkey, key, value):
    if value is None:
      self.hashes.get(hkey, {}).pop(key, None)
    else:
      self.hashes.setdefault(hkey, {})[key] = value
    return self.write_ok

  def chainstore_hgetall(self, hkey):
    return dict(self.hashes.get(hkey, {}))

  def chainstore_hsync(self, hkey, timeout=None):
    if self.peer is not None:
      self.hashes.setdefault(hkey, {}).update(self.peer.chainstore_hgetall(hkey))

  def time(self):
    return self.now

  def P(self, *args, **kwargs):
    pass

  def tick(self):
    self.now += 3600
    release_deleted_files(self)


class R1fsReleaseTest(unittest.TestCase):

  def setUp(self):
    folder = tempfile.TemporaryDirectory()
    self.addCleanup(folder.cleanup)
    self.folder = folder.name
    self.node = Node(self.folder)

  def test_a_delete_lists_the_cid_and_an_unconfirmed_listing_is_a_failed_delete(self):
    repo = ArtifactRepository(self.node)
    self.assertTrue(repo.delete("QmA", purge=True))
    self.assertEqual(self.node.hashes[RELEASED]["QmA"], {"ts": ANY, "by": "node-a"})
    self.node.write_ok = False
    self.node.r1fs.pins.add("QmB")
    self.assertFalse(repo.delete("QmB", purge=True))
    with self.assertRaises(RuntimeError):
      repo.delete("QmB", purge=True, raise_on_error=True)
    self.assertNotIn("QmB", self.node.r1fs.pins)  # a rollback of an orphan file still unpins here

  def test_a_pin_the_relay_no_longer_has_counts_as_removed_and_a_real_error_does_not(self):
    repo = ArtifactRepository(self.node)
    for error, pinned_here, removed in ((NOT_PINNED, False, True), (NOT_PINNED, True, False),
                                        (NOT_PINNED, None, False), ("Error notifying relay: timeout", False, False)):
      os.makedirs(os.path.join(self.folder, "QmA"), exist_ok=True)
      self.node.r1fs.relay_error = error
      with patch(PINNED_PROBE, return_value=pinned_here):
        self.assertIs(repo.delete("QmA", purge=True), removed, (error, pinned_here))
        self.assertEqual(os.path.exists(os.path.join(self.folder, "QmA")), not removed)
        if not removed:
          with self.assertRaises(RuntimeError):
            repo.delete("QmA", purge=True, raise_on_error=True)

  def test_a_node_that_missed_the_purge_releases_its_copies_after_hsync(self):
    purger = Node(self.folder)
    ArtifactRepository(purger).delete("QmPinned", purge=True)
    ArtifactRepository(purger).delete("QmDownloaded", purge=True)
    self.node.peer = purger
    self.node.r1fs.pins.update({"QmPinned", "QmOther"})
    os.makedirs(os.path.join(self.folder, "QmDownloaded"))
    self.node.tick()
    self.assertEqual(self.node.r1fs.pins, {"QmOther"})
    self.assertEqual(os.listdir(self.folder), [])
    self.assertEqual(self.node.r1fs.gc_runs, 1)
    self.node.r1fs.pins.add("QmPinned")  # fetched again
    release_deleted_files(self.node)  # inside the interval: not yet
    self.assertIn("QmPinned", self.node.r1fs.pins)
    self.node.tick()
    self.assertNotIn("QmPinned", self.node.r1fs.pins)

  def test_content_a_live_job_or_its_report_rows_use_is_never_released(self):
    # job-a is purged; this node missed the tombstones of its record and signed row. job-b lives and shares a CID.
    self.node.hashes[JOBS] = {
      "job-a": {"job_config_cid": "QmConfigA", "workers": {"w": {"report_cid": "QmStale"}}},
      "job-b": {"job_config_cid": "QmConfigB", "workers": {"w": {"report_cid": "QmShared"}}},
    }
    self.node.hashes["rm:report_signed"] = {"job-a:1:1": {"cid": "QmSignedA"}, "job-b:1:1": {"cid": "QmSignedB"}}
    listed = ("QmConfigA", "QmStale", "QmSignedA", "QmShared", "QmSignedB")
    self.node.hashes[RELEASED] = {cid: {} for cid in listed}
    self.node.r1fs.pins.update(listed)
    self.node.tick()
    self.assertEqual(self.node.r1fs.pins, {"QmShared", "QmSignedB"})
    self.node.hashes[RELEASED]["QmConfigB"] = {}  # job-b purged too
    self.node.tick()
    self.assertEqual(self.node.r1fs.pins, set())

  def test_nothing_is_released_when_the_job_records_cannot_be_read(self):
    self.node.hashes[RELEASED] = {"QmA": {}}
    self.node.r1fs.pins.add("QmA")
    real = self.node.chainstore_hgetall
    def failing(hkey):
      if hkey == JOBS:
        raise RuntimeError("store down")
      return real(hkey)
    self.node.chainstore_hgetall = failing
    self.node.tick()
    self.assertIn("QmA", self.node.r1fs.pins)


if __name__ == "__main__":
  unittest.main()
