"""
What the container app runner does differently now that the node's Docker store survives a node restart.

Before, the store of the node's inner Docker daemon was deleted with the node container at every stop: every app
started from a fresh pull and nothing was ever left behind. With the store kept (`docker/daemon.json`):
- an app with AUTOUPDATE starts from the stored image, which its tag may have left, so the first update check must
  compare the registry's image with the image the container runs;
- what earlier runs left in the store is removed once per node run by the node maintenance plugin, and an image a
  container uses keeps every tag;
- a container the runner removes takes its anonymous volumes with it, so they do not pile up between two sweeps.
"""

# The images and containers the fake Docker store hands out.
from types import SimpleNamespace
from pathlib import Path
from tempfile import TemporaryDirectory
# The test framework.
import unittest
# Stand-ins for Docker objects, and the expected Docker requests.
from unittest.mock import MagicMock, Mock, call, patch

# The docker-py stand-in for a test process without the docker package.
from extensions.business.container_apps.tests.support import install_docker_stub_if_needed

# Before the runner module is imported below: it imports docker at its top.
install_docker_stub_if_needed()

# The same docker module the runner sees (docker-py or its stand-in), for the errors the fake store raises.
import docker

# The plugin base stand-in and the runner wired for lifecycle tests.
from extensions.business.container_apps.tests.support import make_lifecycle_runner
# The state of an app that was stopped by hand, and the reason an update restart is made with.
from extensions.business.container_apps.container_app_runner import StopReason


def make_image(digest):
  """
  An image of the Docker store, as docker-py describes it.

  Parameters
  ----------
  digest : str or None
    The digest the registry serves the image under (`sha256:...`); None for an image that was loaded, not pulled.

  Returns
  -------
  MagicMock
    An image with `id` and `attrs["RepoDigests"]`.

  Examples
  --------
  >>> make_image("sha256:aaa").attrs["RepoDigests"]
  ['test/image@sha256:aaa']
  """
  # A docker-py image: only the fields `_get_image_digest` reads.
  image = MagicMock()
  # The id in this store; for a loaded image it is all there is to compare.
  image.id = "sha256:id-of-{}".format(digest)
  # The registry reference of a pulled image; a loaded image has none.
  image.attrs = {"RepoDigests": ["test/image@{}".format(digest)] if digest else []}
  # The image, as `container.image` or a pull gives it.
  return image


def make_running_runner(container_image):
  """
  A runner whose container is running from a given image, with no update check done yet.

  Parameters
  ----------
  container_image : MagicMock
    The image the running container was started from (`make_image`).

  Returns
  -------
  tuple
    `(plugin, docker_client)`; `plugin.current_image_hash` is None, as after every start.

  Examples
  --------
  >>> plugin, client = make_running_runner(make_image("sha256:aaa"))
  >>> plugin.current_image_hash is None
  True
  """
  # A runner with a mocked Docker client and the container that client starts.
  plugin, client, container = make_lifecycle_runner()
  # docker-py resolves `container.image` to the image the container was created from.
  container.image = container_image
  # The app is up: the update check and the sweep run only from the monitoring of a running container.
  plugin.container = container
  # The app and the Docker client its requests go to.
  return plugin, client


class TestUpdateCheckBaselineIsTheRunningImage(unittest.TestCase):
  """The first AUTOUPDATE check of a run compares the registry's image with the image the container runs."""

  def test_an_app_started_from_an_older_stored_image_is_restarted_on_the_first_check(self):
    """The tag moved while the node was down: the first check finds another image than the container runs and restarts."""
    # The container was started from the image the store held, an older one.
    plugin, _client = make_running_runner(make_image("sha256:old"))
    # The registry now serves another image under the tag.
    plugin._get_latest_image_hash = lambda: "sha256:new"
    # The restart itself is not under test.
    plugin._restart_container = MagicMock()
    # The first check of this run, due (the interval is 10 s, the last check was at 0).
    plugin._check_image_updates(current_time=100)
    # Restarted for the update; before, the pulled image became the baseline and the app kept the old one.
    plugin._restart_container.assert_called_once_with(StopReason.IMAGE_UPDATE)
    # The app is now known to be on the new image.
    self.assertEqual(plugin.current_image_hash, "sha256:new")

  def test_an_app_that_runs_the_registry_image_is_not_restarted_on_the_first_check(self):
    """The usual start: the stored image is still what the tag names, so the first check changes nothing."""
    # The container was started from the image the tag still names.
    plugin, _client = make_running_runner(make_image("sha256:same"))
    # The registry serves the image the container runs.
    plugin._get_latest_image_hash = lambda: "sha256:same"
    # Must not be called.
    plugin._restart_container = MagicMock()
    # The first check of this run.
    plugin._check_image_updates(current_time=100)
    # No restart.
    plugin._restart_container.assert_not_called()
    # The baseline is that image.
    self.assertEqual(plugin.current_image_hash, "sha256:same")

  def test_the_baseline_of_a_loaded_image_is_its_id(self):
    """An image that was loaded, not pulled, has no registry digest: it is compared by its id, as the pulled one is."""
    # No registry reference: `_get_image_digest` falls back to the image id for both sides.
    image = make_image(None)
    # The container runs that loaded image.
    plugin, _client = make_running_runner(image)
    # The check gives the id of the same image: nothing changed.
    self.assertFalse(plugin._has_image_hash_changed(image.id))
    # The baseline is the id.
    self.assertEqual(plugin.current_image_hash, image.id)
    # Another image under the tag later is an update.
    self.assertTrue(plugin._has_image_hash_changed("sha256:id-of-another"))

  def test_a_failed_pull_sets_no_baseline(self):
    """Without an answer from the registry nothing is compared and the baseline stays unset for the next check."""
    # A running app with no baseline yet.
    plugin, _client = make_running_runner(make_image("sha256:old"))
    # A failed pull gives no hash.
    self.assertFalse(plugin._has_image_hash_changed(None))
    # Still unset: the next check reads it from the running container.
    self.assertIsNone(plugin.current_image_hash)


class TestRemovedContainerTakesItsAnonymousVolumes(unittest.TestCase):
  """A container the runner removes at a stop or restart leaves no anonymous volume behind in the kept store."""

  def test_a_stopped_app_container_is_removed_with_its_anonymous_volumes(self):
    """Stop and restart remove the container with `v`: its anonymous volumes go with it and do not wait for a sweep."""
    # A running app; its image may declare a volume that no configured app volume covers.
    plugin, _client = make_running_runner(make_image("sha256:same"))
    # The container that is about to be stopped: the runner forgets it once it is removed.
    container = plugin.container
    # Stop and remove, as every restart and every update of the app does.
    self.assertTrue(plugin.stop_container())
    # With its volumes: the next container gets new ones, so the old ones would only fill the kept store.
    container.remove.assert_called_once_with(v=True)


class TestDockerStoreSweep(unittest.TestCase):
  """Node-level collection protects configured, active and retained runtime references."""

  def setUp(self):
    from threading import RLock
    from extensions.business.container_apps import docker_store
    self.store = docker_store
    self.journal = SimpleNamespace(lock=RLock(), records={})
    self.admin = {"NAME": "admin_pipeline", "PLUGINS": []}
    self.pipelines = [self.admin]
    self.client = MagicMock()
    self.client.containers.list.return_value = []
    self.client.images.list.return_value = []
    self.client.api._result.return_value = {}  # Size observations are optional.

  def _stopped_car(self, image_id, *, state="exited"):
    """Provide one eligible old CAR in both Engine inventory and inspection.

    Parameters
    ----------
    image_id : str
      Full image ID held by the test container.
    state : str, optional
      Reported Docker container state.

    Returns
    -------
    Mock
      Container deletion boundary for the fixture.

    Examples
    --------
    >>> TestDockerStoreSweep()._stopped_car("sha256:example")  # doctest: +SKIP
    """
    name = "/car_gone_app"
    owner = Mock(id="9" * 64, attrs={"Names": [name], "ImageID": image_id, "State": state, "Created": 1, "Mounts": []})
    self.client.containers.list.return_value = [owner]  # Match Moby's sparse and full snapshots.
    owner.remove.side_effect = lambda **kwargs: self.client.containers.list.return_value.clear()
    self.client.api.inspect_container.return_value = {
      "Id": owner.id, "State": {"Status": state}, "Name": name, "Image": image_id, "Mounts": [],
    }
    return owner

  def test_idle_node_reclaims_an_orphaned_registry_image_and_preserves_a_detached_build(self):
    self.client.images.list.return_value = [make_image("released"), make_image(None)]
    result = self.store.sweep(self.client, 300, self.pipelines, self.journal)
    self.assertEqual(result, self.store._SweepResult(images=1))
    self.client.images.remove.assert_called_once_with("sha256:id-of-released", force=True, noprune=True)
    self.client.volumes.prune.assert_not_called()

  def test_offline_bindings_and_registry_qualified_image(self):
    pipeline = {"NAME": "jobs", "PLUGINS": [{"SIGNATURE": "CONTAINER_APP_RUNNER", "INSTANCES": [
      {"INSTANCE_ID": "first", "IMAGE": "app:v1", "CR_DATA": {"SERVER": "registry:5000"},
       "PER_NODE_CONFIG": {"byIndex": {"0": {"IMAGE_DIGEST": "sha256:digest"}}},
       "DEEPLOY_RUNTIME_ARTIFACTS": {"image_id": "sha256:indirect"}}]}]}
    self.journal.records["retired"] = {"instances": [{"runtime_artifacts": {"image_id": "sha256:previous"}}]}
    names, refs, retired = self.store._references([self.admin, pipeline], self.journal)
    self.assertEqual(names, {"car_jobs_first"})
    self.assertEqual(refs, {"registry:5000/app:v1", "registry:5000/app@sha256:digest", "sha256:digest", "sha256:indirect", "sha256:previous"})
    self.assertEqual(retired, set())

  def test_unknown_configuration_does_no_work(self):
    for missing in (None, [], [None], [{"NAME": "other"}]):
      with self.assertRaises(ValueError):
        self.store.sweep(self.client, 300, missing, self.journal)
    self.assertEqual(self.client.mock_calls, [])

  def test_journal_releases_only_the_superseded_rollback_chain(self):
    """Keep exact rollback bindings until a later stop proves supersession.

    Parameters
    ----------
    None

    Returns
    -------
    None

    Examples
    --------
    >>> TestDockerStoreSweep().test_journal_releases_only_the_superseded_rollback_chain()  # doctest: +SKIP
    """
    def entry(operation_id, attempt, revision, image, *, active=False, app_id="stack", job_id=37):
      # Core reload reports old deploys as starting while preserving their inactive and aborted flags.
      status = "stopped" if attempt == "retire" else "starting"
      return dict(operation_id=operation_id, attempt=attempt, app_id=app_id, job_id=job_id, revision=revision,
                  active=active, aborted=attempt == "retire" or not active, status=status,
                  ready_reported=attempt == "deploy", instances=[dict(signature="CONTAINER_APP_RUNNER",
                  instance_id="app", status=status, runtime_artifacts={"image_id": image})])

    first_image = "sha256:" + "1" * 64  # Only full immutable Docker IDs can prove ownership of local-only images.
    for boundary in ("legacy", "explicit", "wrong_link", "other_job", "other_app", "stopping", "partial_stop",
                     "older_restore", "ambiguous", "unconfirmed", "no_identity", "shared", "native"):
      with self.subTest(boundary=boundary):
        # Reverse lifecycle order and include an unrelated higher-revision attempt. Neither proves succession.
        self.journal.records = {
          "other|deploy": entry("other", "deploy", 99, "detached", job_id=38),
          "third|deploy": entry("third", "deploy", 3, "v3", active=True),
          "third|retire": entry("third", "retire", 2, "v2", job_id="37"),
          "second|deploy": entry("second", "deploy", 2, "v2"),
          "second|retire": entry("second", "retire", 1, first_image),
          "first|deploy": entry("first", "deploy", 1, first_image),
        }
        self.journal.records["first|deploy"]["instances"][0]["process_bound"] = False
        newest_stop = self.journal.records["third|retire"]
        if boundary in ("ambiguous", "explicit"):
          self.journal.records["duplicate|restore"] = entry("duplicate", "restore", 2, "v2")
        if boundary == "explicit":
          newest_stop["retired_operation_id"] = "second"
        if boundary == "wrong_link":
          newest_stop["retired_operation_id"] = "other"
        if boundary == "other_job":
          newest_stop["job_id"] = 38
        if boundary == "other_app":
          newest_stop["app_id"] = "elsewhere"
        if boundary == "stopping":
          newest_stop["status"] = "stopping"
        if boundary == "partial_stop":
          newest_stop["instances"][0]["status"] = "stopping"
        if boundary == "older_restore":
          self.journal.records["second|restore"] = entry("second", "restore", 1, first_image, active=True)
        if boundary == "unconfirmed":
          self.journal.records["second|deploy"]["ready_reported"] = False
        if boundary == "no_identity":
          newest_stop.pop("job_id")
        if boundary == "shared":
          self.journal.records["sibling|retire"] = entry("sibling", "retire", 1, first_image, active=True, job_id=38)
        if boundary == "native":
          for key in ("first|deploy", "second|retire"):
            self.journal.records[key]["instances"][0]["signature"] = "OTHER_PLUGIN"

        names, refs, retired = self.store._references(self.pipelines, self.journal)
        self.assertEqual(names, {"car_stack_app"})
        expected = {"v2", "v3", "detached"}
        if boundary not in ("legacy", "explicit", "native"):
          expected.add(first_image)
        self.assertEqual(refs, expected)
        # A sibling use protects the same ID even when the journal can attribute it to a retired CAR.
        self.assertEqual(retired, {first_image} if boundary in ("legacy", "explicit", "shared") else set())

    # A fully restored revision can subsequently be retired like any other successful workload.
    self.journal.records = {
      "first|deploy": entry("first", "deploy", 1, "v1"),
      "second|retire": dict(entry("second", "retire", 1, "v1"), retired_operation_id="first"),
      "second|restore": dict(entry("second", "restore", 1, "v1"), ready_reported=True),
      "third|retire": dict(entry("third", "retire", 1, "v1"), retired_operation_id="second"),
      "third|deploy": entry("third", "deploy", 2, "v2"),
      "fourth|retire": dict(entry("fourth", "retire", 2, "v2"), retired_operation_id="third"),
      "fourth|deploy": entry("fourth", "deploy", 3, "v3", active=True),
    }
    self.assertEqual(self.store._references(self.pipelines, self.journal), ({"car_stack_app"}, {"v2", "v3"}, set()))

  def test_old_stopped_configured_container_keeps_image_aliases_and_data(self):
    self.pipelines.append({"NAME": "jobs", "PLUGINS": [{"SIGNATURE": "WORKER_APP_RUNNER",
                           "INSTANCES": [{"INSTANCE_ID": "first"}]}]})
    container = MagicMock()
    container.attrs = {"Names": ["/car_jobs_first"], "ImageID": "bound", "State": "exited", "Created": 1, "Mounts": []}
    self.client.containers.list.return_value = [container]
    self.client.images.list.return_value = [SimpleNamespace(id="bound", attrs={"RepoDigests": ["repo@digest"]})]
    self.assertEqual(self.store.sweep(self.client, 300, self.pipelines, self.journal), self.store._SweepResult())
    container.remove.assert_not_called()
    self.client.images.remove.assert_not_called()
    self.client.volumes.prune.assert_not_called()

  def test_conflict_keeps_all_aliases_and_continues_to_next_image(self):
    busy, obsolete = make_image("busy"), make_image("obsolete")
    self.client.images.list.return_value = [busy, obsolete]
    aliases = {"app:stable": busy, "app:rollback": busy, "other:stale": obsolete}

    def remove(image_id, **kwargs):
      if image_id == busy.id:
        raise docker.errors.APIError("new reference", response=SimpleNamespace(status_code=409))
      aliases.pop("other:stale")

    self.client.images.remove.side_effect = remove
    self.client.images.get.side_effect = aliases.__getitem__
    result = self.store.sweep(self.client, 300, self.pipelines, self.journal)
    self.assertEqual(result.images, 1)
    self.assertEqual(self.client.images.remove.call_args_list, [
      call(busy.id, force=True, noprune=True), call(obsolete.id, force=True, noprune=True),
    ])
    self.assertEqual({tag: self.client.images.get(tag).id for tag in aliases},
                     {"app:stable": busy.id, "app:rollback": busy.id})

  def test_server_error_aborts_and_retry_counts_only_confirmed_deletions(self):
    first, blocked, next_image = (make_image(name) for name in ("first", "blocked", "next"))
    self.client.images.list.return_value = [first, blocked, next_image]
    progress = self.store._SweepResult()

    def remove(image_id, **kwargs):
      if image_id == blocked.id:
        raise docker.errors.APIError("unavailable", response=SimpleNamespace(status_code=503))

    self.client.images.remove.side_effect = remove
    with self.assertRaises(docker.errors.APIError):
      self.store.sweep(self.client, 300, self.pipelines, self.journal, progress=progress)
    self.assertEqual(progress.images, 1)
    self.assertEqual(self.client.images.remove.call_args_list, [
      call(first.id, force=True, noprune=True), call(blocked.id, force=True, noprune=True),
    ])
    self.client.images.list.return_value = [blocked, next_image]
    self.client.images.remove.reset_mock(side_effect=True)
    result = self.store.sweep(self.client, 300, self.pipelines, self.journal, progress=progress)
    self.assertEqual(result.images, 3)
    self.assertEqual(self.client.images.remove.call_args_list, [
      call(blocked.id, force=True, noprune=True), call(next_image.id, force=True, noprune=True),
    ])

  def test_real_runner_lookups_use_retained_aliases_and_exact_rollback_id(self):
    rollback, current = make_image("old"), make_image("new")
    aliases = {"registry:5000/app:stable": current, "registry:5000/app:live": current, rollback.id: rollback}
    self.client.images.list.return_value = [rollback, current]
    self.client.images.get.side_effect = aliases.__getitem__
    self.client.containers.list.return_value = [
      SimpleNamespace(attrs={"Names": ["/unmanaged"], "State": state, "ImageID": current.id, "Mounts": []})
      for state in ("running", "exited", "created")
    ]
    self.journal.records["rollback"] = {"instances": [{"runtime_artifacts": {"image_id": rollback.id}}]}
    result = self.store.sweep(self.client, 300, self.pipelines, self.journal)
    self.assertEqual(result.images, 0)
    self.client.images.remove.assert_not_called()
    runner, _, docker_container = make_lifecycle_runner(docker_client=self.client, mock_container=Mock())
    runner.cfg_cr_data = {"SERVER": "registry:5000"}
    for tag in ("app:stable", "app:live"):
      runner.cfg_image = tag
      self.assertEqual(runner._get_local_image().id, current.id)
    self.assertTrue(runner._ensure_bound_image({"image_id": rollback.id}))
    self.assertEqual(runner._bound_image_store_id, rollback.id)
    # Docker resolves Container.image by ImageID even though the configured tag has moved.
    docker_container.image = rollback
    runner.container = docker_container
    self.assertTrue(runner._has_image_hash_changed("new"))
    self.assertEqual(runner.current_image_hash, "old")

  def test_once_per_node_and_unavailable_daemon_retries(self):
    import os
    from unittest.mock import patch
    plugin = SimpleNamespace(plugins_shmem={}, get_node_running_time=lambda: 3599, time=lambda: 6000,
                             node_pipelines=self.pipelines, global_shmem={"deeploy_lifecycle": self.journal}, P=Mock())
    self.client.info.return_value = {"DockerRootDir": str(self.store.STORE)}
    with patch.dict(os.environ, {"EE_DD": "1"}), patch.object(self.store, "_docker_bind_parent") as peer, \
         patch.object(self.store.docker, "from_env", return_value=self.client):
      self.store.sweep_if_due(plugin)
      peer.assert_not_called()
      plugin.get_node_running_time = lambda: 3600
      peer.side_effect = OSError("temporarily unavailable")
      self.store.sweep_if_due(plugin)
      self.assertEqual(self.store._gate(plugin).failure, "OSError")
      peer.side_effect = None
      self.store.sweep_if_due(plugin)
      self.store.sweep_if_due(plugin)
      self.client.images.list.assert_called_once()

  def test_node_memory_is_independent_and_survives_plugin_rediscovery(self):
    import os
    from importlib import reload
    first = SimpleNamespace(plugins_shmem={}, get_node_running_time=lambda: 3600, time=lambda: 6000,
                            node_pipelines=self.pipelines, global_shmem={"deeploy_lifecycle": self.journal}, P=Mock())
    rediscovered = SimpleNamespace(**vars(first))
    second_node = SimpleNamespace(**{**vars(first), "plugins_shmem": {}, "P": Mock()})
    self.client.info.return_value = {"DockerRootDir": str(self.store.STORE)}
    for module, plugin in ((self.store, first), (reload(self.store), rediscovered), (self.store, second_node)):
      with patch.dict(os.environ, {"EE_DD": "1"}), patch.object(module, "_docker_bind_parent"), \
           patch.object(module.docker, "from_env", return_value=self.client):
        module.sweep_if_due(plugin)
    first.P.assert_called_once()
    second_node.P.assert_called_once()
    self.assertEqual(self.client.images.list.call_count, 2)

  def test_external_daemon_and_daemon_with_another_root_are_untouched(self):
    import os
    from unittest.mock import patch
    plugin = SimpleNamespace(plugins_shmem={}, get_node_running_time=lambda: 4000)
    with patch.dict(os.environ, {"EE_DD": "0"}), patch.object(self.store.docker, "from_env") as factory:
      self.store.sweep_if_due(plugin)
      factory.assert_not_called()
    self.client.info.return_value = {"DockerRootDir": "/other"}
    with patch.dict(os.environ, {"EE_DD": "1"}), patch.object(self.store, "_docker_bind_parent"), \
         patch.object(self.store.docker, "from_env", return_value=self.client):
      self.store.sweep_if_due(plugin)
      self.client.images.list.assert_not_called()

  def test_active_runner_defers_maintenance_without_blocking_a_sibling(self):
    plugin = SimpleNamespace(plugins_shmem={}, get_node_running_time=lambda: 4000)
    from unittest.mock import patch
    @self.store.uses_store
    def inner(current):
      with patch.object(self.store.docker, "from_env") as factory:
        self.store.sweep_if_due(current)
        factory.assert_not_called()
      return self.store._gate(current).runners
    @self.store.uses_store
    def outer(current):
      return inner(current)
    self.assertEqual(outer(plugin), 2)
    self.assertEqual(self.store._gate(plugin).runners, 0)

  def test_normal_config_callback_reserves_cleanup_and_nested_launch(self):
    runner, _, _ = make_lifecycle_runner()
    gate = self.store._gate(runner)

    def cleanup():
      self.assertEqual(gate.runners, 1)  # Cleanup cannot remove a reference during the maintenance inventory.
      return True

    @self.store.uses_store
    def launch(plugin, reason, *, cleanup_first):
      self.assertEqual(gate.runners, 2)  # The same executor can enter another guarded operation.
      self.assertEqual(reason, StopReason.CONFIG_UPDATE)
      self.assertFalse(cleanup_first)

    runner._stop_container_and_save_logs_to_disk = cleanup
    runner._restart_container = Mock(side_effect=lambda *args, **kwargs: launch(runner, *args, **kwargs))
    runner._on_config()
    runner._restart_container.assert_called_once_with(StopReason.CONFIG_UPDATE, cleanup_first=False)
    self.assertEqual(gate.runners, 0)

  def test_retirement_recovers_after_a_restart_and_rechecks_new_bindings(self):
    """Keep local image provenance across retry and respect fresh references.

    Returns
    -------
    None

    Examples
    --------
    >>> TestDockerStoreSweep().test_retirement_recovers_after_a_restart_and_rechecks_new_bindings()  # doctest: +SKIP
    """
    for binding in (None, "alias", "journal", "container"):
      with self.subTest(binding=binding), TemporaryDirectory() as root:
        image_id = "sha256:" + "1" * 64
        unrelated_id = "sha256:" + "2" * 64
        obsolete = SimpleNamespace(id=image_id, attrs={"RepoDigests": []})
        unrelated = SimpleNamespace(id=unrelated_id, attrs={"RepoDigests": []})
        self.client.images.list.return_value = [obsolete, unrelated]
        retired = self._stopped_car(image_id)
        self.client.images.remove.reset_mock()
        self.client.images.remove.side_effect = docker.errors.DockerException("one interrupted image removal")
        # Fail after retirement. The image ID remains bound to a real observation on disk.
        markers = Path(root) / "retirements"
        with self.assertRaises(docker.errors.DockerException):
          self.store.sweep(self.client, 300, self.pipelines, self.journal, pending=markers)
        retired.remove.assert_called_once_with(v=False)

        # The next node run has no old container or memory state to consult.
        self.client.images.remove.reset_mock(side_effect=True)
        self.client.containers.list.return_value = []
        pipelines = [self.admin]
        journal = SimpleNamespace(lock=self.journal.lock, records={})
        if binding == "alias":
          self.client.images.get.return_value = obsolete
          pipelines.append({"NAME": "jobs", "PLUGINS": [{"SIGNATURE": "CONTAINER_APP_RUNNER",
                            "INSTANCES": [{"INSTANCE_ID": "next", "IMAGE": "app:alias"}]}]})
        elif binding == "journal":
          self.client.images.get.return_value = obsolete
          journal.records["late"] = {"instances": [{"runtime_artifacts": {"image_id": image_id}}]}
        elif binding == "container":
          self.client.containers.list.return_value = [Mock(attrs={"Names": ["/car_new_owner"], "ImageID": image_id,
                                                                   "State": "exited", "Created": 700, "Mounts": []})]
        counts = self.store.sweep(self.client, 600, pipelines, journal, pending=markers)
        self.assertEqual(counts, self.store._SweepResult(images=int(binding is None)))
        if binding is None:
          self.client.images.remove.assert_called_once_with(image_id, force=True, noprune=True)
        else:
          self.client.images.remove.assert_not_called()
        # Finished and protected IDs leave no stale marker to authorize a later unrelated sweep.
        self.assertEqual(list(markers.iterdir()), [])

  def test_cannot_retire_a_container_if_recording_its_image_fails(self):
    """Keep the original container when the checkpoint path is unavailable.

    Returns
    -------
    None

    Examples
    --------
    >>> TestDockerStoreSweep().test_cannot_retire_a_container_if_recording_its_image_fails()  # doctest: +SKIP
    """
    retired = self._stopped_car("sha256:" + "3" * 64, state="dead")
    with TemporaryDirectory() as root:
      # Use an unavailable marker parent to fail before the irreversible Docker operation.
      markers = Path(root) / "missing-parent" / "retirements"
      with self.assertRaises(FileNotFoundError):
        self.store.sweep(self.client, 300, self.pipelines, self.journal, pending=markers)
    retired.remove.assert_not_called()
    self.client.images.remove.assert_not_called()

  def test_incomplete_mount_inventory_prevents_mutation(self):
    retired = self._stopped_car("sha256:" + "4" * 64)
    for metadata, error in (({}, KeyError), ({"Mounts": None}, ValueError),
                            ({"Mounts": [{"Type": "bind"}]}, KeyError)):
      with self.subTest(metadata=metadata):
        retired.attrs.pop("Mounts", None)
        retired.attrs.update(metadata)
        with self.assertRaises(error):
          self.store.sweep(self.client, 300, self.pipelines, self.journal)
    retired.remove.assert_not_called()
    self.client.images.remove.assert_not_called()


if __name__ == "__main__":
  unittest.main()
