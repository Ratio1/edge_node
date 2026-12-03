"""Check which worker filesystem can back an initial legacy container bind."""
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from extensions.business.container_apps import container_utils
from extensions.business.container_apps.volume_capacity import check_volume_capacity


class TestFirstBindCapacity(unittest.TestCase):
  def test_missing_bind_root_measures_verified_parent_without_creating_folders(self):
    with tempfile.TemporaryDirectory() as folder:
      parent = Path(folder)
      root = parent / "container_volumes"
      rows = [["worker", "1", {}, ["state"], {}]]
      with patch.object(container_utils, "CONTAINER_VOLUMES_PATH", str(root)), patch.dict(os.environ, {"EE_DD": "1", "DOCKER_HOST": ""}):
        self.assertTrue(check_volume_capacity("/tmp", "app", rows))
        self.assertFalse(root.exists())  # The runner owns directory creation.
        fs = os.statvfs(parent)
        rows[0][1] = str(fs.f_blocks * fs.f_frsize + 1)  # More space than this entire filesystem.
        self.assertFalse(check_volume_capacity("/tmp", "app", rows))

  def test_unavailable_parent_or_unverified_docker_source_withholds_first_use(self):
    with tempfile.TemporaryDirectory() as folder:
      parent = Path(folder) / "data"
      root = parent / "container_volumes"
      rows = [["worker", "1", {}, ["state"], {}]]
      with patch.object(container_utils, "CONTAINER_VOLUMES_PATH", str(root)):
        with self.assertRaises((ValueError, FileNotFoundError)):
          check_volume_capacity("/tmp", "app", rows)  # The logger disk cannot replace a missing bind parent.
        parent.mkdir()
        for overrides in ({"EE_DD": "0"}, {"DOCKER_HOST": "tcp://remote-worker:2376"}):
          with self.subTest(overrides=overrides), patch.dict(os.environ, overrides), self.assertRaises(ValueError):
            check_volume_capacity("/tmp", "app", rows)
        root.mkdir()
        (root / "worker_state").touch()  # CAR requires this mount source to be a directory.
        with self.assertRaises(NotADirectoryError):
          check_volume_capacity("/tmp", "app", rows)
