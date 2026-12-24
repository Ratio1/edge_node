from extensions.business.dauth.dauth_registry import (
  DAUTH_SECRET_PIPELINE_CID_KEY,
  dauth_registry_write_kwargs,
  get_dauth_registry_internal_peers,
  pipeline_registry_write_kwargs,
)

# Share the gated writer and compatible reader with the deployment and dAuth paths.
from . import r1fs_documents

R1FS_FILENAME = 'data.json'
DEEPLOY_JOBS_CSTORE_HKEY = "DEEPLOY_DEPLOYED_JOBS"
DAUTH_JOB_SECRETS_CSTORE_HKEY = "DAUTH_JOB_SECRETS"
PUBLICATION_REUPLOAD_SECONDS = 60


class _DeeployJobMixin:
  """
  A mixin that provides deep job related functionality.
  For saving a job in R1FS and CStore, etc.
  """
  def __init__(self):
    super(_DeeployJobMixin, self).__init__()
    return

  def extract_invariable_data_from_pipeline(self, pipeline: dict):
    """
    Extract the main invariable data from the pipeline (excluding TIME field).
    
    Example pipeline data:
    {
      "APP_ALIAS":"xxxxxxxxxxxxxxxxxxxxx",
      "DEEPLOY_SPECS":{
        "allow_replication_in_the_wild":false,
        "current_target_nodes":[
          "0xai_Avvuy6USRwVfbbxEG2HPiCz85mSJle3zo2MbDh5kBD-g"
        ],
        "date_created":1758744914.5231802,
        "date_updated":1758744914.5231802,
        "job_id":66,
        "job_tags":[],
        "nr_target_nodes":1,
        "project_id":null,
        "project_name":null,
        "spare_nodes":[]
      },
      "IS_DEEPLOYED":true,
      "LIVE_FEED":false,
      "NAME":"xxxxxxxxxxxxx_3e02d52",
      "OWNER":"0x311a63B88df90f19cd9bD7D9000B70480d842472",
      "PLUGINS":[
        {
          "INSTANCES":[
            {
              "CHAINSTORE_PEERS":[
                "0xai_Avvuy6USRwVfbbxEG2HPiCz85mSJle3zo2MbDh5kBD-g"
              ],
              "CHAINSTORE_RESPONSE_KEY":"CONTAINER_APP_2f710e_d4c52d05",
              "CLOUDFLARE_TOKEN":"",
              "CONTAINER_RESOURCES":{
                "cpu":1,
                "memory":"128m"
              },
              "CR":"docker.io",
              "IMAGE":"tvitalii/ratio1-drive",
              "IMAGE_PULL_POLICY":"always",
              "INSTANCE_ID":"CONTAINER_APP_2f710e",
              "NGROK_USE_API":true,
              "PORT":3333,
              "RESTART_POLICY":"always",
              "TUNNEL_ENGINE":"cloudflare"
            }
          ],
          "SIGNATURE":"CONTAINER_APP_RUNNER"
        }
      ],
      "TIME":"2025-09-24 20:15:14.563115",
      "TYPE":"void"
    }
    """

    if pipeline is None:
      return None
    if not isinstance(pipeline, dict):
      return None

    # Create a copy of the pipeline and remove the TIME field
    extracted_data = pipeline.copy()
    extracted_data.pop("TIME", None)
    extracted_data.pop("SESSION_ID", None)
    extracted_data.pop("LAST_UPDATE_TIME", None)
    extracted_data.pop("plugins", None)

    return extracted_data

  def save_job_pipeline_in_cstore(self, pipeline: dict, job_id: int):
    """
    Save the pipeline to CSTORE.
    Args:
        pipeline (dict): The pipeline to save.
        job_id (int): The job ID.

    Returns:
        None
    """
    result = False
    try: 
      if pipeline is None:
        self.P(f"Skipping CSTORE save for job {job_id}: pipeline is None", color='y')
        return False
      if not isinstance(pipeline, dict):
        self.P(f"Skipping CSTORE save for job {job_id}: pipeline is of type {type(pipeline).__name__}", color='y')
        return False

      self.P("Saving pipeline to CSTORE...")

      sanitized_pipeline = self.extract_invariable_data_from_pipeline(pipeline)
      if sanitized_pipeline is None:
        self.P(f"Skipping CSTORE save for job {job_id}: unable to sanitize pipeline payload", color='y')
        return False

      sorted_pipeline = self._recursively_sort_pipeline_data(sanitized_pipeline)
      cid = self._save_pipeline_to_r1fs(sorted_pipeline)

      self.P(f"Pipeline {job_id} saved to R1FS with CID: {cid}")

      pipeline_key = str(job_id)

      result = self.chainstore_hset(
        hkey=DEEPLOY_JOBS_CSTORE_HKEY,
        key=pipeline_key,
        value=cid,
        **pipeline_registry_write_kwargs(self),
      )
    except Exception as e:
      self.P(f"Error saving pipeline for job {job_id} to CSTORE: {e}", color='r')
      return False

    return result

  def commit_deployment_revision(self, operation, pipeline, resume_only=False):
    """Ask dAuth to publish an exact ready revision and its bound secrets.

    Replacement and guarded placement edits persist the exact pointer after
    metadata upload and before the first custody call. A resume-only call can
    finish a prior replacement write.
    A signed pointer records when the uploaded copy replaces a legacy copy, so
    a restart after publication can still produce the owner notice.
    dAuth can confirm that a pending copy was unreadable before custody changed.
    A retry may then upload the same plan under a new CID while the predecessor is current.

    Parameters
    ----------
    operation : dict
      Coordinator-owned finalization snapshot.
    pipeline : dict
      Representative redacted configuration from the deployment plan.
    resume_only : bool
      Let dAuth finish only a replacement publication it can prove started.

    Returns
    -------
    dict
      Authenticated custody result. Adds credential_rotation_required=True
      when the result confirms the exact CID of a signed legacy rewrite.

    Raises
    ------
    RuntimeError
      The canonical copy could not be saved or the exact replacement
      pointer is unavailable for resume. Custody failures also propagate.
    ReplacementPublicationRefused
      The first replacement send was refused before publication.

    Notes
    -----
    With protected writes enabled, an update marks a rewrite only when its
    expected prior CID still points to an unprotected copy. A retry reuses
    a matching published pointer or the saved replacement intent. A
    resume-only result must also confirm publication before it enables the
    rotation notice.

    Examples
    --------
    >>> plugin.commit_deployment_revision(operation, pipeline)  # doctest: +SKIP
    """
    from .deployment_operations import (
      DeploymentCustodyError, ReplacementPublicationRefused, STATELESS_MUTATIONS, deployment_operation_phase,
      matches_placement_publication, recovers_placement_publication,
    )

    replacing = operation.get("mutation") in STATELESS_MUTATIONS
    guarded = operation.get("mutation") in (None, "scale_up") and (
      operation.get("predecessor_pointer_signature") or operation.get("current_placement_edit") is True)
    # The restored worker still uses its saved revision. A prior publication attempt needs a newer custody generation.
    restoring = guarded and deployment_operation_phase(operation) == "finalizing_recovery"
    superseding_deploy = restoring and matches_placement_publication(self, operation, operation.get("deploy_publication"), "deploy")
    field = ("replacement_publication" if replacing else ("restore_publication" if restoring else "deploy_publication"))
    pointer = operation.get(field) if replacing or guarded else None
    # Only the first send can report a pre-write refusal that proves no prior request was in flight.
    first_send = replacing and pointer is None and not operation.get("replacement_publication_started")
    if resume_only and pointer is None:
      raise RuntimeError("The exact replacement publication pointer is unavailable.")
    generation = operation["target_revision"] + int(superseding_deploy)
    expected = dict(job_id=str(operation["job_id"]), revision=generation,
                    operation_id=operation["operation_id"], coordinator=operation["coordinator"],
                    deleted=False, plan_cid=operation["plan_cid"])

    def current_publication():
      return self.chainstore_hget(hkey=DEEPLOY_JOBS_CSTORE_HKEY, key=expected["job_id"])

    def upload_pointer(prior):
      # Use the same immutable plan and key policy for an initial upload or confirmed pre-write recovery.
      canonical = self.deepcopy(self.extract_invariable_data_from_pipeline(pipeline))
      canonical.pop("DEEPLOY_OPERATION", None)
      cid = self._save_pipeline_to_r1fs(self._recursively_sort_pipeline_data(canonical))
      if not cid:
        raise DeploymentCustodyError("Deployment metadata persistence is pending.")
      uploaded = dict(expected, pipeline_cid=cid)
      if r1fs_documents.ORACLE_R1FS_WRITES:
        prior_cid = prior.get("pipeline_cid") if isinstance(prior, dict) else prior
        prior_mode = prior.get(r1fs_documents.R1FS_ENCRYPTION) if isinstance(prior, dict) else None
        rewritten = (operation.get("kind") == "update" and prior_cid
                     and prior_cid == operation.get("previous_pipeline_cid")
                     and prior_mode not in r1fs_documents.PROTECTED_R1FS_MODES)
        uploaded[r1fs_documents.R1FS_ENCRYPTION] = (
          r1fs_documents.ORACLE_REWROTE_LEGACY if rewritten else r1fs_documents.ORACLE_ENCRYPTED
        )
      self.bc.sign(uploaded, add_data=True, use_digest=True)  # Bind protection and exact CID to this publication.
      return uploaded

    if pointer is None:
      # Prefer the published pointer after a partial finalization or a lost custody reply.
      prior = current_publication()
      if guarded:
        # Older in-flight operations wrote a signed canonical pointer without a persisted intent.
        reuse = (not (operation.get("deploy_publication") or operation.get("restore_publication"))
                 and recovers_placement_publication(self, operation, prior, pipeline))
      else:
        reuse = isinstance(prior, dict) and all(prior.get(key) == value for key, value in expected.items())
      if reuse:
        # dAuth still verifies this signature and the publication's contents.
        pointer = prior
      else:
        pointer = upload_pointer(prior)
      if replacing:
        # Preserve the exact signed CID before making the first custody request.
        operation.update(replacement_publication=pointer, replacement_publication_started=True)
        # A failed upload never records a custody intent.
        self._save_operation(operation)
      elif guarded:
        # Recovery may see this pointer only after a restart or delayed replication.
        operation[field] = pointer
        self._save_operation(operation)
    elif (superseding_deploy and pointer.get("revision") == operation["target_revision"]
          and matches_placement_publication(self, operation, pointer, "restore")):
      # Upgrade a persisted restore that could not replace the same-generation deploy without changing its artifact.
      pointer = dict(pointer, revision=generation)
      self.bc.sign(pointer, add_data=True, use_digest=True)
      operation[field] = pointer
      self._save_operation(operation)
    retry_upload = {"report_unreadable_publication": True} if (replacing or guarded) and not resume_only else {}
    if first_send:
      # Only the first dispatch can prove that a signed pre-write refusal leaves no earlier send in doubt.
      result = self._deployment_secret_request("commit", operation, pointer=pointer, report_prewrite_refusal=True, **retry_upload)
      if result.get("publication_refused_before_write") is True:
        raise ReplacementPublicationRefused("dAuth refused publication before writing because the reviewed placement changed.")
    else:
      # Retrying publication reuses the original signed CID and asks status only in resume-only mode.
      result = self._deployment_secret_request("status" if resume_only else "commit", operation, pointer=pointer, **retry_upload)
    if result.get("publication_unreadable_before_write") is True:
      # The SDK enforces the returned CID on commit. Keep a refusal from ever becoming a completed operation.
      if not retry_upload or result.get("pipeline_cid") != pointer["pipeline_cid"]:
        raise DeploymentCustodyError("The custodian did not confirm the intended deployment publication.")
      prior = current_publication()
      predecessor_cid = operation.get("previous_pipeline_cid")
      predecessor_signature = operation.get("predecessor_pointer_signature")
      # Local evidence must still agree with the signed refusal before an exact intent can change.
      if isinstance(prior, dict):
        prior_matches = (prior.get("pipeline_cid") == predecessor_cid and prior.get("deleted") is False
                         and prior.get("job_id") == expected["job_id"] and prior.get("EE_SENDER") == prior.get("coordinator")
                         and (not predecessor_signature or prior.get("EE_SIGN") == predecessor_signature)
                         and self.bc.verify(prior, return_full_info=True, log_hash_sign_fails=False).valid)
      else:
        prior_matches = not predecessor_signature and prior == predecessor_cid
      if operation.get("current_placement_edit") is True:
        prior_matches = prior_matches and prior == self._load_operation_plan(operation).get("current_placement_pointer")
      if restoring and matches_placement_publication(self, operation, prior, "deploy"):
        prior_matches = True  # A restore intentionally supersedes its own published deploy attempt.
      now = self.time()
      if (prior_matches and prior != pointer and operation.get(field) == pointer
          and now >= operation.get("publication_upload_after", 0)):
        # Save the retry limit before storage I/O so failed uploads and restarts keep the same cadence.
        operation["publication_upload_after"] = now + PUBLICATION_REUPLOAD_SECONDS
        self._save_operation(operation)
        replacement = upload_pointer(prior)
        if current_publication() == prior:
          operation[field] = replacement
          self._save_operation(operation)  # Publish only this newly signed intent on the next pass.
      raise DeploymentCustodyError("The unpublished deployment artifact is unavailable.")
    if (pointer.get(r1fs_documents.R1FS_ENCRYPTION) == r1fs_documents.ORACLE_REWROTE_LEGACY
        and result.get("pipeline_cid") == pointer["pipeline_cid"]
        and (not resume_only or result.get("publication_committed") is True)):
      # Pass proof to finalization without changing the still-signed operation used for revocation.
      return dict(result, credential_rotation_required=True)
    return result

  def _load_dauth_job_secret_bundle(self, job_id):
    return self.chainstore_hget(
      hkey=DAUTH_JOB_SECRETS_CSTORE_HKEY,
      key=str(job_id),
    )

  def _write_dauth_job_secret_bundle(self, job_id, bundle, write_kwargs=None):
    if write_kwargs is None:
      write_kwargs = dauth_registry_write_kwargs(self)
    return self.chainstore_hset(
      hkey=DAUTH_JOB_SECRETS_CSTORE_HKEY,
      key=str(job_id),
      value=bundle,
      **write_kwargs,
    )

  def _write_job_pipeline_cid(self, job_id, cid, write_kwargs=None):
    if write_kwargs is None:
      write_kwargs = pipeline_registry_write_kwargs(self)
    return self.chainstore_hset(
      hkey=DEEPLOY_JOBS_CSTORE_HKEY,
      key=str(job_id),
      value=cid,
      **write_kwargs,
    )

  def stage_job_pipeline_and_secrets(self, pipeline, job_id, secret_bundle):
    """Stage redacted pipeline metadata and its complete dAuth bundle."""
    if job_id in [None, ""]:
      raise ValueError("Cannot stage Deeploy metadata without job_id.")
    if not isinstance(pipeline, dict):
      raise ValueError("Cannot stage invalid Deeploy pipeline metadata.")
    if not isinstance(secret_bundle, dict):
      raise ValueError("Cannot stage invalid dAuth secret bundle.")

    job_id = str(job_id)
    # Resolve both routes before creating an R1FS object, so a missing registry
    # cannot leave an unreferenced staged CID behind.
    registry_peers = get_dauth_registry_internal_peers(self)
    pipeline_write_kwargs = pipeline_registry_write_kwargs(self, peers=registry_peers)
    secret_write_kwargs = dauth_registry_write_kwargs(self, peers=registry_peers)
    prior_cid = self._get_pipeline_from_cstore(job_id)
    prior_bundle = self._load_dauth_job_secret_bundle(job_id)
    sanitized_pipeline = self.extract_invariable_data_from_pipeline(pipeline)
    sorted_pipeline = self._recursively_sort_pipeline_data(sanitized_pipeline)
    staged_cid = self._save_pipeline_to_r1fs(sorted_pipeline)
    if not staged_cid:
      raise ValueError(f"Failed to stage pipeline metadata for job {job_id} in R1FS.")

    bound_secret_bundle = self.deepcopy(secret_bundle)
    bound_secret_bundle[DAUTH_SECRET_PIPELINE_CID_KEY] = staged_cid
    state = {
      "job_id": job_id,
      "prior_cid": prior_cid,
      "prior_bundle": self.deepcopy(prior_bundle),
      "staged_cid": staged_cid,
      "staged_bundle": self.deepcopy(bound_secret_bundle),
      "pipeline_staged": False,
      "bundle_staged": False,
      "pipeline_write_kwargs": pipeline_write_kwargs,
      "secret_write_kwargs": secret_write_kwargs,
    }
    try:
      if not self._write_dauth_job_secret_bundle(
        job_id,
        self.deepcopy(bound_secret_bundle),
        write_kwargs=secret_write_kwargs,
      ):
        raise ValueError(f"Failed to stage dAuth secrets for job {job_id}.")
      state["bundle_staged"] = True
      if not self._write_job_pipeline_cid(
        job_id,
        staged_cid,
        write_kwargs=pipeline_write_kwargs,
      ):
        raise ValueError(f"Failed to stage pipeline CID for job {job_id}.")
      state["pipeline_staged"] = True
    except Exception:
      self.rollback_staged_job_pipeline_and_secrets(state)
      raise
    return state

  def commit_staged_job_pipeline_and_secrets(self, state):
    """Commit a staged transaction by removing its superseded R1FS object."""
    if not isinstance(state, dict):
      return False
    if state.get("dauth_reconciled"):
      # dAuth already published; local metadata replication may still be pending.
      return True
    staged_cid = state.get("staged_cid")
    try:
      current_cid = self._get_pipeline_from_cstore(state.get("job_id"))
      current_bundle = self._load_dauth_job_secret_bundle(state.get("job_id"))
    except Exception as exc:
      self.Pd(f"Unable to verify staged pipeline commit: {exc}", color='y')
      return False
    if (
      current_cid != staged_cid
      or current_bundle != state.get("staged_bundle")
    ):
      return False
    prior_cid = state.get("prior_cid")
    if prior_cid and prior_cid != staged_cid:
      self._delete_pipeline_cid_from_r1fs(prior_cid)
    return True

  def rollback_staged_job_pipeline_and_secrets(self, state):
    """Restore matching staged state without disturbing a newer deployment."""
    if not isinstance(state, dict):
      return False
    # Reconciliation publishes on dAuth. Deployment restoration belongs to the
    # lifecycle flow; this coordinator has neither prior nor current secrets.
    if state.get("dauth_reconciled"):
      return False
    job_id = state.get("job_id")
    staged_cid = state.get("staged_cid")
    restored = False
    try:
      current_cid = self._get_pipeline_from_cstore(job_id)
      current_bundle = self._load_dauth_job_secret_bundle(job_id)
      expected_cid = (
        staged_cid if state.get("pipeline_staged") else state.get("prior_cid")
      )
      expected_bundle = (
        state.get("staged_bundle") if state.get("bundle_staged")
        else state.get("prior_bundle")
      )
      if current_cid == expected_cid and current_bundle == expected_bundle:
        try:
          pipeline_ok = True
          if state.get("pipeline_staged"):
            pipeline_ok = self._write_job_pipeline_cid(
              job_id,
              state.get("prior_cid"),
              write_kwargs=state.get("pipeline_write_kwargs"),
            )
          bundle_ok = True
          if state.get("bundle_staged"):
            bundle_ok = self._write_dauth_job_secret_bundle(
              job_id,
              self.deepcopy(state.get("prior_bundle")),
              write_kwargs=state.get("secret_write_kwargs"),
            )
          restored = bool(pipeline_ok and bundle_ok)
          if restored:
            self._delete_pipeline_cid_from_r1fs(staged_cid)
        except Exception as exc:
          self.Pd(f"Unable to restore staged Deeploy metadata for job {job_id}: {exc}", color='y')
    except Exception as exc:
      self.Pd(f"Unable to verify staged Deeploy rollback for job {job_id}: {exc}", color='y')
    return restored

  def settle_failed_staged_job_pipeline_and_secrets(self, state, reason, dispatch_uncertain=False):
    """Keep a failed new job's secrets while dispatched configs may still need them."""
    if not isinstance(state, dict):
      return False
    if state.get("retain_on_failed_dispatch") and (
      dispatch_uncertain or state.get("dispatch_attempted")
    ):
      state["dispatch_uncertain"] = True
      self.P(
        f"Keeping staged dAuth metadata for job {state.get('job_id')} after {reason}: "
        "node configs may still be running.", color='y'
      )
      return True
    return self.rollback_staged_job_pipeline_and_secrets(state)

  def list_all_deployed_jobs_from_cstore(self):
    """
    Get all the job pipelines from CSTORE.
    """
    records = self.chainstore_hgetall(hkey=DEEPLOY_JOBS_CSTORE_HKEY) or {}
    return {key: value.get("pipeline_cid") if isinstance(value, dict) else value
            for key, value in records.items()
            if not isinstance(value, dict) or not value.get("deleted")}

  def get_job_pipeline_from_cstore(
    self,
    job_id: int,
    timeout: int = None,
    pin: bool = True,
    raise_on_error: bool = False,
    show_logs: bool = False,
  ):
    """
    Get the pipeline from CSTORE and download it from R1FS.
    """
    cid = self._get_pipeline_from_cstore(job_id)
    if not cid:
      return None
    
    return self.get_pipeline_from_r1fs(
      cid,
      timeout=timeout,
      pin=pin,
      raise_on_error=raise_on_error,
      show_logs=show_logs,
    )
    
  def _get_pipeline_from_cstore(self, job_id: int):
    """
    Get the pipeline from CSTORE.
    """
    value = self.chainstore_hget(hkey=DEEPLOY_JOBS_CSTORE_HKEY, key=str(job_id))
    return value.get("pipeline_cid") if isinstance(value, dict) else value
  
  def get_pipeline_from_r1fs(
    self,
    cid: str,
    timeout: int = None,
    pin: bool = True,
    raise_on_error: bool = False,
    show_logs: bool = False,
  ):
    """Load a stored pipeline document by its content identifier.

    Read legacy and protected copies through the same SDK JSON reader.

    Parameters
    ----------
    cid : str
      Content identifier of the stored pipeline copy.
    timeout : int or None, optional
      Fetch timeout in seconds, or None to use the SDK default.
    pin : bool, optional
      Attempt to pin the document after fetching it.
    raise_on_error : bool, optional
      Ask the SDK to raise for an unsuccessful read, restore or parse.
    show_logs : bool, optional
      Enable SDK read diagnostics.

    Returns
    -------
    object or None
      Decoded JSON, normally a pipeline dictionary. None also represents
      an unsuccessful read when the SDK suppresses that error.

    Raises
    ------
    RuntimeError
      R1FS is unavailable, or the SDK cannot complete the read with
      raise_on_error enabled. Other SDK validation and I/O errors propagate.

    Notes
    -----
    Fallback passphrases are tried on the local copy after one download.

    Examples
    --------
    >>> pipeline = plugin.get_pipeline_from_r1fs(cid, pin=False)  # doctest: +SKIP
    """
    # All callers read the pending and legacy formats from the same local download.
    return r1fs_documents.read_r1fs_document(
      self.r1fs, cid,
      timeout=timeout,
      pin=pin,
      raise_on_error=raise_on_error,
      show_logs=show_logs,
    )

  def _save_pipeline_to_r1fs(self, pipeline: dict):
    """Write a job copy with an independent nonce and the active passphrase.

    Log a redacted summary and return the uploaded copy's identifier.

    Parameters
    ----------
    pipeline : dict
      Job configuration destined for the oracle readers.

    Returns
    -------
    str or None
      Uploaded CID, or None if a write could not complete.

    Notes
    -----
    The write activation flag selects the SDK default passphrase or the
    shared oracle key. If protected writes are enabled and the key is
    missing, the upload is skipped and this method returns None.

    Examples
    --------
    >>> plugin._save_pipeline_to_r1fs(pipeline)  # doctest: +SKIP
    """

    try:
      self.Pd(
        "Saving pipeline to R1FS: {}".format(
          self.json_dumps(self._redact_per_node_config_for_log(pipeline))
        )
      )
      # Use the SDK's fresh nonce and the current writer mode.
      cid = r1fs_documents.write_r1fs_document(self.r1fs, pipeline, R1FS_FILENAME)
      self.Pd(f"Pipeline saved to R1FS with CID: {cid}")
    except Exception as e:
      self.Pd(f"Error saving pipeline to R1FS: {e}")
      return None
    
    return cid

  def _delete_pipeline_cid_from_r1fs(self, cid: str):
    """
    Remove a pipeline payload from R1FS by CID.

    Parameters
    ----------
    cid: str
        The CID to remove from R1FS.

    Returns
    -------
    bool
        True when deletion completed without raising, False otherwise.
    """
    if not cid or not isinstance(cid, str):
      return False

    try:
      verbose_logs = getattr(self, "cfg_deeploy_verbose", 0) > 1
      self.Pd(f"Deleting R1FS pipeline CID {cid}", color='y')
      self.r1fs.delete_file(cid, show_logs=verbose_logs, raise_on_error=False)
    except Exception as exc:
      self.Pd(f"Unable to delete R1FS CID {cid}: {exc}", color='y')
      return False

    return True

  def persist_job_pipeline_metadata(
    self,
    pipeline: dict,
    job_id: int,
    previous_cid: str = None,
    delete_previous: bool = False,
  ):
    """
    Persist the latest deployed pipeline metadata after deployment succeeds.

    Parameters
    ----------
    pipeline: dict
        The pipeline payload to persist.
    job_id: int
        Deeploy job identifier.
    previous_cid: str
        Previously stored CID, when available.
    delete_previous: bool
        When True, best-effort delete the previous R1FS object after the new CID
        is committed in CSTORE.

    Returns
    -------
    bool
        True when the new metadata was saved successfully, False otherwise.
    """
    save_result = self.save_job_pipeline_in_cstore(pipeline, job_id)
    if not save_result:
      return False

    if not delete_previous or not previous_cid or not isinstance(previous_cid, str):
      return True

    try:
      current_cid = self._get_pipeline_from_cstore(job_id)
    except Exception as exc:
      self.Pd(f"Unable to read updated CSTORE CID for job {job_id}: {exc}", color='y')
      return True

    if not current_cid or current_cid == previous_cid:
      return True

    self._delete_pipeline_cid_from_r1fs(previous_cid)
    return True

  def delete_job_pipeline_from_r1fs(self, job_id: int, remove_chainstore_entry: bool = False):
    """
    Remove a stored pipeline definition from R1FS (and optionally CSTORE) for the given job.

    Parameters
    ----------
    job_id: int
        The job identifier whose pipeline should be deleted.
    remove_chainstore_entry: bool
        When True, the associated CSTORE hash entry is removed after deleting the CID.

    Notes
    -----
    This helper is best-effort; failures are logged and reported via a boolean result.
    """
    if job_id is None:
      return False

    pipeline_key = str(job_id)
    try:
      cid = self.chainstore_hget(hkey=DEEPLOY_JOBS_CSTORE_HKEY, key=pipeline_key)
    except Exception as exc:
      self.Pd(f"Unable to read pipeline CID for job {job_id} from CSTORE: {exc}", color='y')
      return False

    if not cid or not isinstance(cid, str):
      return False

    if not self._delete_pipeline_cid_from_r1fs(cid):
      return False

    if remove_chainstore_entry:
      try:
        self.chainstore_hset(hkey=DEEPLOY_JOBS_CSTORE_HKEY, key=pipeline_key, value=None)
      except Exception as exc:
        self.Pd(f"Failed to remove CSTORE entry for job {job_id}: {exc}", color='y')

    return True

  def _recursively_sort_pipeline_data(self, data):
    """Sort dict keys at every level for a stable CID; keep every list's order.

    The stored job is the baseline later updates rebuild node configs from, so it
    must be exact: list order is meaningful (commands run in order, node order
    selects per-node settings).
    """
    if isinstance(data, dict):
      return {key: self._recursively_sort_pipeline_data(data[key]) for key in sorted(data)}
    if isinstance(data, list):
      return [self._recursively_sort_pipeline_data(item) for item in data]
    return data
