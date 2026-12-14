"""
Blockchain attestation mixin for RedMesh pentester API.

Handles the legacy obfuscated scan metadata (IPs, CIDs, execution IDs, kept for the Demo bridge and
the stored records) and, since RM-295, the submission of job-start and test attestations to the
deployment's RedMesh registry (`services/redmesh_registry.py`). Nothing is written to the shared
Ratio1 `AttestationRegistry` any more.
"""

import ipaddress
import tempfile
from urllib.parse import urlparse

from ..model_testing.constants import MODEL_TEST_JOB_TYPE
from ..constants import RUN_MODE_SINGLEPASS, RUN_MODE_CONTINUOUS_MONITORING
from ..services import job_chain
from ..services import redmesh_registry as registry
from ..services.config import get_attestation_config
from ..services.resilience import run_bounded_retry


class _AttestationMixin:
  """Blockchain attestation methods for PentesterApi01Plugin."""

  @staticmethod
  def _resolve_attestation_report_cid(workers: dict, preferred_cid=None) -> str | None:
    if isinstance(preferred_cid, str) and preferred_cid.strip():
      return preferred_cid.strip()
    if not isinstance(workers, dict):
      return None

    report_cids = [
      worker.get("report_cid", "").strip()
      for worker in workers.values()
      if isinstance(worker, dict) and isinstance(worker.get("report_cid"), str) and worker.get("report_cid").strip()
    ]
    if len(report_cids) == 1:
      return report_cids[0]
    return None

  @staticmethod
  def _archive_report_cid(archive: dict, model_test: bool, job_pass=None):
    """The report CID an archive's end entry hashed: a model test's `ui_aggregate.worker_result_cid`, a scan's pass aggregate (the pass
    numbered `job_pass`, else the last pass). None when the archive lacks it. The one rule retry and the verifier share."""
    if model_test:
      return (archive.get("ui_aggregate") or {}).get("worker_result_cid")
    passes = [p for p in archive.get("passes") or [] if isinstance(p, dict)]
    chosen = passes[-1] if job_pass is None and passes else next((p for p in passes if p.get("pass_nr") == job_pass), {})
    return chosen.get("aggregated_report_cid")

  def _attestation_get_tenant_private_key(self):
    private_key = get_attestation_config(self)["PRIVATE_KEY"]
    if private_key:
      private_key = private_key.strip()
    if not private_key:
      return None
    return private_key

  @staticmethod
  def _attestation_pack_cid_obfuscated(report_cid) -> str:
    if not isinstance(report_cid, str) or len(report_cid.strip()) == 0:
      return "0x" + ("00" * 10)
    cid = report_cid.strip()
    if len(cid) >= 10:
      masked = cid[:5] + cid[-5:]
    else:
      masked = cid.ljust(10, "_")
    safe = "".join(ch if 32 <= ord(ch) <= 126 else "_" for ch in masked)[:10]
    data = safe.encode("ascii", errors="ignore")
    if len(data) < 10:
      data = data + (b"_" * (10 - len(data)))
    return "0x" + data[:10].hex()

  @staticmethod
  def _attestation_extract_host(target):
    if not isinstance(target, str):
      return None
    target = target.strip()
    if not target:
      return None
    if "://" in target:
      parsed = urlparse(target)
      if parsed.hostname:
        return parsed.hostname
    host = target.split("/", 1)[0]
    if host.count(":") == 1 and "." in host:
      host = host.split(":", 1)[0]
    return host

  def _attestation_pack_ip_obfuscated(self, target) -> str:
    host = self._attestation_extract_host(target)
    if not host:
      return "0x0000"
    if ".." in host:
      parts = host.split("..")
      if len(parts) == 2 and all(part.isdigit() for part in parts):
        first_octet = int(parts[0])
        last_octet = int(parts[1])
        if 0 <= first_octet <= 255 and 0 <= last_octet <= 255:
          return f"0x{first_octet:02x}{last_octet:02x}"
    try:
      ip_obj = ipaddress.ip_address(host)
    except Exception:
      return "0x0000"
    if ip_obj.version != 4:
      return "0x0000"
    octets = host.split(".")
    first_octet = int(octets[0])
    last_octet = int(octets[-1])
    return f"0x{first_octet:02x}{last_octet:02x}"

  @staticmethod
  def _attestation_pack_execution_id(job_id) -> str:
    if not isinstance(job_id, str):
      raise ValueError("job_id must be a string")
    job_id = job_id.strip()
    if len(job_id) != 8:
      raise ValueError("job_id must be exactly 8 characters")
    try:
      data = job_id.encode("ascii")
    except UnicodeEncodeError as exc:
      raise ValueError("job_id must contain only ASCII characters") from exc
    return "0x" + data.hex()

  def _attestation_get_worker_eth_addresses(self, workers: dict) -> list[str]:
    if not isinstance(workers, dict):
      return []
    eth_addresses = []
    for node_addr in workers.keys():
      eth_addr = self.bc.node_addr_to_eth_addr(node_addr)
      if not isinstance(eth_addr, str) or not eth_addr.startswith("0x"):
        raise ValueError(f"Unable to convert worker node to EVM address: {node_addr}")
      eth_addresses.append(eth_addr)
    eth_addresses.sort()
    return eth_addresses

  def _attestation_pack_node_hashes(self, workers: dict) -> str:
    eth_addresses = self._attestation_get_worker_eth_addresses(workers)
    if len(eth_addresses) == 0:
      return "0x" + ("00" * 32)
    digest = self.bc.eth_hash_message(types=["address[]"], values=[eth_addresses], as_hex=True)
    if isinstance(digest, str) and digest.startswith("0x"):
      return digest
    return "0x" + str(digest)

  # The old shared registry's two functions: the types the node signs (the domain, then the arguments in
  # order). Only the RM-141 Demo bridge still builds these; the live path uses the RedMesh registry.
  _ATTESTATION_SIGNATURE_TYPES = {
    "submitRedmeshTestAttestation": ["bytes32", "uint8", "uint16", "uint8", "bytes8", "bytes2", "bytes10"],
    "submitRedmeshJobStartAttestation": ["bytes32", "uint8", "uint16", "bytes8", "bytes32", "bytes2"],
  }
  _ATTESTATION_RETRY_ACTIONS = {
    "jobStarted": "submit_redmesh_job_start_attestation",
    "testCompleted": "submit_redmesh_test_attestation",
  }

  def _attestation_submit_kwargs(self, function_name, function_args, *, tx_private_key, network=None):
    """The `bc.submit_attestation` keyword arguments for already-packed registry arguments.

    Used by the RM-141 Demo bridge only (its own network and key, on the shared registry).
    `network` is passed on only when set.
    """
    function_args = list(function_args)
    submit_kwargs = {
      "function_name": function_name,
      "function_args": function_args,
      "signature_types": list(self._ATTESTATION_SIGNATURE_TYPES[function_name]),
      "signature_values": [self.REDMESH_ATTESTATION_DOMAIN, *function_args],
      "tx_private_key": tx_private_key,
    }
    if network is not None:
      submit_kwargs["network"] = network
    return submit_kwargs

  # --- RM-295: the deployment's RedMesh registry ---------------------------------------------

  def _attestation_rpc_url(self):
    """The node's EVM network RPC URL (`EE_DAUTH_RPC`)."""
    return self.bc.get_network_data()["EE_DAUTH_RPC"]

  def _attestation_web3(self, timeout=30, retries=True):
    """A Web3 on the node's EVM network RPC (`EE_DAUTH_RPC`); `timeout` is the seconds one RPC call may take.

    `retries=False` turns the provider's own request retries off, so one call posts its bytes once (a broadcast
    whose answer is lost must not be posted again by the client; the anchor sweep decides what happens next).
    """
    from web3 import Web3
    rpc_url = self.bc.get_network_data()["EE_DAUTH_RPC"]
    kwargs = {} if retries else {"exception_retry_configuration": None}
    return Web3(Web3.HTTPProvider(rpc_url, request_kwargs={"timeout": timeout}, **kwargs))

  def _attestation_expected_chain_id(self):
    return registry.EVM_NETWORK_CHAIN_IDS.get(self.bc.get_evm_network())

  def _attestation_shared_registry_address(self):
    """The shared Ratio1 attestation registry address the SDK holds for the attestation network, or None.

    The SDK keeps it in `bc._get_web3_vars(network).attestation_registry_address`; there is no
    top-level attribute. A lookup that fails answers None (the receipt-event check still stops a false anchor).
    """
    try:
      address = self.bc._get_web3_vars(self.REDMESH_ATTESTATION_NETWORK).attestation_registry_address
    except Exception:
      return None
    return address if isinstance(address, str) else None

  def _attestation_registry_check(self, address, web3_options=None, wrap=None, raises=False):
    """The cached startup check of a configured address; runs on first use, once per address.

    A definitive failure (wrong chain, no contract code) is cached. An RPC error is not, so the next
    call tries again; until then the status is `disabled` with the reason (`ok` is None). `wrap` is applied to
    the client before the check (the anchor sweep passes its budgeted one); with `raises` an RPC error propagates
    to the caller instead of becoming that status.
    """
    cached = self.__dict__.get("_redmesh_registry_check")
    if isinstance(cached, dict) and cached.get("address") == address:
      return cached
    try:
      w3 = self._attestation_web3(**(web3_options or {}))
      w3 = wrap(w3) if wrap else w3
      ok, reason = registry.check_registry(w3, address, self._attestation_expected_chain_id())
      if ok:
        # RM-291 phase 11: as the audit checkpoints (phase 6), the pinned factory must name the registry; unpinned passes.
        ok, why = registry.check_factory(w3, get_attestation_config(self))
        reason = reason if ok else f"factory_check_failed ({why})"
    except Exception as exc:
      if raises:
        raise
      # a RegistryError carries a reason of its own (`factory_scan_incomplete`: set REGISTRY_DEPLOY_BLOCK); keep it
      name = getattr(exc, "name", None) if isinstance(exc, registry.RegistryError) else None
      return {"address": address, "ok": None, "reason": f"rpc_unavailable ({name or type(exc).__name__})"}
    result = {"address": address, "ok": ok, "reason": reason}
    self._redmesh_registry_check = result
    if not ok:
      self.P(f"[ATTESTATION] Registry {address} is not usable: {reason}. On-chain proof is disabled.", color='y')
    return result

  def get_attestation_status(self, *, check_registry=True, web3_options=None):
    """What the node says about on-chain proof: `state` (`enabled` or `disabled`) and why.

    A disabled state never blocks a job, launch or report: an unusable registry, a failed startup check
    (an RPC error among them) and `PROOF=disabled` all run the job without proof. `proof_disabled` is the
    opt-out and carries no warning; every other reason does.
    """
    cfg = get_attestation_config(self)
    base = {"proof": cfg["PROOF"], "contract_version": registry.CONTRACT_VERSION}
    if cfg["PROOF_INVALID"]:
      # A typo must not read as the default: the status says the value was refused and which one is used.
      base["proof_invalid"] = True
      base["reason_note"] = "ATTESTATION.PROOF is not 'enabled' or 'disabled'; 'enabled' is used"
    if cfg["PROOF"] == "disabled":
      return {**base, "state": "disabled", "code": "proof_disabled", "reason": "on-chain proof disabled",
              "legacy_enabled_false": bool(cfg["LEGACY_ENABLED_FALSE"])}
    if cfg["REGISTRY_ADDRESS_STATE"] != "ok":
      code = "registry_address_" + cfg["REGISTRY_ADDRESS_STATE"]
      return {**base, "state": "disabled", "code": code,
              "reason": f"ATTESTATION.REGISTRY_ADDRESS is {cfg['REGISTRY_ADDRESS_STATE']}"}
    base["registry_address"] = cfg["REGISTRY_ADDRESS"]
    shared = self._attestation_shared_registry_address()
    if shared is not None and shared.lower() == cfg["REGISTRY_ADDRESS"].lower():
      return {**base, "state": "disabled", "code": "registry_address_shared",
              "reason": "ATTESTATION.REGISTRY_ADDRESS is the shared Ratio1 attestation registry"}
    if not check_registry:
      return {**base, "state": "enabled", "code": "ok", "reason": "enabled"}
    check = self._attestation_registry_check(cfg["REGISTRY_ADDRESS"], web3_options)
    if check["ok"] is None:
      return {**base, "state": "disabled", "code": "rpc_unavailable", "reason": check["reason"]}
    if not check["ok"]:
      return {**base, "state": "disabled", "code": "registry_check_failed", "reason": check["reason"]}
    return {**base, "state": "enabled", "code": "ok", "reason": "enabled"}

  def _attestation_ready(self, label, reasons=None, web3_options=None):
    """(config, key) when a registry attestation may be submitted now, else None after logging why.

    A list as `reasons` takes the refusal text instead of the log (the periodic anchor sweep logs once per change);
    `web3_options` are the `_attestation_web3` keywords (`timeout`, `retries`) of the startup registry check.
    """
    note = self.P if reasons is None else (lambda message, **_: reasons.append(message))
    cfg = get_attestation_config(self)
    if cfg["LEGACY_ENABLED_FALSE"]:
      note("[ATTESTATION] ATTESTATION.ENABLED=false is deprecated; use ATTESTATION.PROOF=\"disabled\".", color='y')
    if cfg["PROOF_INVALID"]:
      note("[ATTESTATION] ATTESTATION.PROOF is not 'enabled' or 'disabled'; 'enabled' is used.", color='y')
    self._attestation_failure_code = None  # each attempt records why it submitted nothing
    status = self.get_attestation_status() if web3_options is None else self.get_attestation_status(web3_options=web3_options)
    if status["state"] == "disabled" and status["code"] == "proof_disabled":
      self._attestation_failure_code = "attestation_disabled"
      note(f"[ATTESTATION] On-chain proof disabled. {label} skipped.")
      return None
    if status["state"] != "enabled":
      self._attestation_failure_code = "rpc_unavailable" if status["code"] == "rpc_unavailable" else "attestation_disabled"
      note(f"[ATTESTATION] {status['reason']}. {label} skipped.", color='y')
      return None
    key = self._attestation_get_tenant_private_key()
    if key is None:
      self._attestation_failure_code = "no_tenant_key"
      note("[ATTESTATION] ATTESTATION.PRIVATE_KEY is missing. " f"{label} skipped.", color='y')
      return None
    return cfg, key

  @staticmethod
  def _attestation_facts(job_specs):
    """(tenant_id, engagement hash bytes) of a job record: the execution binding's facts."""
    binding = job_specs.get("execution_binding") if isinstance(job_specs, dict) else None
    if hasattr(binding, "to_dict"):
      binding = binding.to_dict()
    binding = binding if isinstance(binding, dict) else {}
    tenant_id = binding.get("tenant_id") or job_specs.get("tenant_id")
    engagement = binding.get("engagement_hash") or job_specs.get("engagement_hash")
    if not isinstance(tenant_id, str) or not tenant_id:
      raise ValueError("job record has no tenant_id; it cannot be attested to the registry")
    try:
      engagement_hash = bytes.fromhex(engagement) if isinstance(engagement, str) and len(engagement) == 64 else None
    except ValueError:
      engagement_hash = None
    return tenant_id, engagement_hash or registry.no_engagement_hash()

  @staticmethod
  def _attestation_prior_execution_salt(job_specs):
    """The execution salt of the job's start attestation, so the end attestation names the same execution.

    None when the job has no registry start attestation. A start attestation whose salt cannot be read
    raises: a new salt would anchor a different execution than the one `jobStarted` named.
    """
    start = job_specs.get("redmesh_job_start_attestation") if isinstance(job_specs, dict) else None
    if not isinstance(start, dict) or not (start.get("commitments") or start.get("commitment_plaintext")):
      return None  # no start attestation, or one from the old shared registry (no link to this registry)
    salt = (start.get("commitment_plaintext") or {}).get("execution_salt")
    if not (isinstance(salt, str) and len(salt) in (64, 66)):
      raise ValueError("the start attestation has no readable execution salt; a new one would name another execution")
    return registry._bytes(salt)

  def _attestation_report_bytes(self, report_cid, report_bytes=None):
    """The exact bytes of the report file stored in R1FS; a report that cannot be read is not attested.

    R1FS decrypts the file to disk, and a failed download or decryption can leave a partial plaintext
    behind with no path to remove. So the download goes into a private temporary directory (mode 0700)
    that is removed whole after the read, whatever happened.
    """
    if report_bytes is None:
      if not (isinstance(report_cid, str) and report_cid.strip()):
        raise ValueError("no report to attest: the job has no report CID and no report bytes")
      scratch = None
      try:
        scratch = tempfile.TemporaryDirectory(prefix="rm-report-")
        path = self.r1fs.get_file(report_cid.strip(), local_folder=scratch.name, pin=False, show_logs=False)
        with open(path, "rb") as handle:
          report_bytes = handle.read()
      except Exception as exc:
        raise ValueError(f"the report {report_cid} cannot be read from R1FS ({type(exc).__name__})") from None
      finally:
        try:
          if scratch is not None:
            scratch.cleanup()
        except Exception as exc:  # a plaintext report may be left behind: say so, by type only
          self.P(f"[ATTESTATION] The temporary report directory could not be removed ({type(exc).__name__}).",
                 color='r')
    if not isinstance(report_bytes, (bytes, bytearray)) or not report_bytes:
      raise ValueError("no report to attest: the report is empty")
    return bytes(report_bytes)

  def _attestation_send_to_registry(self, function_name, message, *, key, registry_address, retries,
                                    scope_hash, identity_hash, job_specs):
    """Sign and send one `jobStarted` / `testCompleted`; a dict with the tx hash, or None after `retries`.

    Before each send the RPC's chain and the registry's code are checked on the same connection the
    transaction goes through. An `AlreadyAnchored` revert is a success only when the event that put the
    key on chain was emitted by the configured registry and every signed field equals ours; any other
    event fails the attempt and is kept in `job_specs["redmesh_attestation_conflict"]` as evidence.
    """
    primary = registry.EVENT_NAMES[function_name]
    fields = registry.TYPE_FIELDS[primary]
    conflicts = []

    def _send():
      w3 = self._attestation_web3()
      ok, reason = registry.check_registry(w3, registry_address, self._attestation_expected_chain_id())
      if not ok:
        raise registry.RegistryError("registry_check_failed", reason)
      chain_id = int(w3.eth.chain_id)
      digest = registry.eip712_digest(chain_id, registry_address, primary, message)
      args = [message[name] for name, _ in fields] + [registry.node_signature(key, digest)]
      try:
        tx_hash = registry.send_registry_call(w3, key, registry_address, function_name, args)
        return {"tx_hash": tx_hash, "chain_id": chain_id, "already_anchored": False}
      except registry.RegistryError as exc:
        if exc.name != "AlreadyAnchored":
          raise
      found = registry.find_anchor_event(w3, registry_address, function_name, scope_hash, identity_hash, message,
                                         from_block=get_attestation_config(self)["REGISTRY_DEPLOY_BLOCK"])
      if found is None:
        raise registry.RegistryError("already_anchored_event_not_found", "anchored, but its event was not found")
      if not found["matches"]:
        conflicts.append(registry.event_evidence(found["tx_hash"], found["event"]))
        raise registry.RegistryError("anchor_mismatch", "the key is anchored with other commitments")
      return {"tx_hash": found["tx_hash"], "chain_id": chain_id, "already_anchored": True}

    def _send_and_note_why_it_failed():
      try:
        return _send()
      except Exception as exc:
        # The code the finalization records: an unreachable RPC stays retryable, anything else is a failed submit.
        if isinstance(exc, registry.RegistryError) and exc.name in ("reconcile_rpc_error", "reconcile_deploy_block_too_high"):
          self._attestation_failure_code = exc.name
        else:
          self._attestation_failure_code = "rpc_unavailable" if isinstance(exc, (OSError, TimeoutError)) else "submit_failed"
        raise

    sent = run_bounded_retry(self, self._ATTESTATION_RETRY_ACTIONS[function_name], retries, _send_and_note_why_it_failed)
    if not sent and conflicts:
      job_specs["redmesh_attestation_conflict"] = {"function": function_name, **conflicts[-1]}
      self.P(f"[ATTESTATION] {function_name}: the key is already anchored with other commitments; "
             "the event is kept as evidence and nothing is recorded as submitted.", color='r')
    return sent

  def _attestation_record(self, sent, function_name, registry_address, node_hash):
    """The fields every registry attestation records: where it landed and under which contract version."""
    return {
      "tx_hash": sent["tx_hash"],
      "function": function_name,
      "chain_id": sent["chain_id"],
      "registry_address": registry_address,
      "contract_version": registry.CONTRACT_VERSION,
      "node_address_hash": registry._hex(node_hash),
      **({"already_anchored": True} if sent["already_anchored"] else {}),
    }

  @staticmethod
  def _attestation_stored_inputs(job_specs, function_name, job_id):
    """The inputs stored for this call (`commitments` and `commitment_plaintext`), or None when there are none.

    Once a record exists it is the only source of the call's salts and commitments. A record that does
    not hold every signed field raises: deriving new values could name another execution than the one
    that may already be mined.
    """
    inputs = job_specs.get("redmesh_attestation_inputs") if isinstance(job_specs, dict) else None
    entry = inputs.get(function_name) if isinstance(inputs, dict) else None
    if entry is None:
      return None
    names = {name for name, kind in registry.TYPE_FIELDS[registry.EVENT_NAMES[function_name]] if kind == "bytes32"}
    plaintext = entry.get("commitment_plaintext") if isinstance(entry, dict) else None
    commitments = entry.get("commitments") if isinstance(entry, dict) else None
    if not (isinstance(plaintext, dict) and isinstance(commitments, dict) and names <= set(commitments)
            and "test_mode" in plaintext and "node_count" in plaintext and plaintext.get("job_id") == job_id):
      raise ValueError(f"the stored {function_name} inputs are unusable; a new set would not match what may be anchored")
    return entry

  @staticmethod
  def _attestation_message(entry):
    """The signed fields of a call, from its stored inputs."""
    plaintext = entry["commitment_plaintext"]
    return {**{name: registry._bytes(value) for name, value in entry["commitments"].items()},
            "testMode": int(plaintext["test_mode"]), "nodeCount": int(plaintext["node_count"])}

  def _attestation_store_inputs(self, job_id, job_specs, function_name, entry):
    """Keep a call's inputs on the job record before the first send, so no retry or restart derives them again.

    The write goes through the guarded job write (`reject_stale=True`). Nothing is sent when:
    - the record cannot be read for a call that needs one (`testCompleted`; a launch's `jobStarted` has no
      record yet, its inputs travel with the record the launch writes after the start is sent, and a
      refused launch never reuses its job id);
    - another attempt already stored inputs for this call on the record (this caller's snapshot is stale);
    - the write loses a race (the revision moved since the read), or the guard returns the row unwritten
      because the job became terminal: the store counts only when the returned row holds this entry.
    The caller's `job_specs` takes the entry only after the store is confirmed.
    Each of these raises, and the caller sends nothing.
    """
    def keep():
      inputs = job_specs.get("redmesh_attestation_inputs")
      if not isinstance(inputs, dict):
        inputs = job_specs["redmesh_attestation_inputs"] = {}
      inputs[function_name] = entry

    repo = self._get_job_state_repository()
    record = repo.get_job(job_id)
    if not isinstance(record, dict):
      if function_name == "jobStarted":
        return keep()
      raise ValueError(f"the job record of {job_id} cannot be read; the {function_name} inputs are not stored and nothing is sent")
    stored = record.get("redmesh_attestation_inputs")
    if isinstance(stored, dict) and stored.get(function_name) is not None:
      raise ValueError(f"another attempt already stored the {function_name} inputs of {job_id}; nothing is sent from this snapshot")
    in_step = job_specs.get("job_revision", 0) == record.get("job_revision", 0)
    written = self._write_job_record(
      job_id, {**record, "redmesh_attestation_inputs": {**(stored or {}), function_name: entry}},
      context="attestation_inputs", reject_stale=True)
    # The guard returns the current row, unwritten, for a job that became terminal: only the entry itself
    # on the returned row proves the store.
    confirmed = isinstance(written, dict) and (written.get("redmesh_attestation_inputs") or {}).get(function_name) == entry
    if not confirmed:
      raise ValueError(f"the {function_name} inputs of {job_id} were not stored (the record changed); nothing is sent")
    keep()
    if in_step and "job_revision" in written:
      job_specs["job_revision"] = written["job_revision"]  # the caller's later guarded write stays current

  def _submit_redmesh_test_attestation(
    self,
    job_id: str,
    job_specs: dict,
    workers: dict,
    vulnerability_score=0,
    node_ips=None,
    report_cid=None,
    report_bytes=None,
  ):
    self.P(f"[ATTESTATION] Test attestation requested for job {job_id} (score={vulnerability_score})")
    ready = self._attestation_ready("Test attestation")
    if ready is None:
      return None
    attestation_cfg, key = ready
    registry_address = attestation_cfg["REGISTRY_ADDRESS"]
    tenant_id, _ = self._attestation_facts(job_specs)
    execution_id = self._attestation_pack_execution_id(job_id)

    entry = self._attestation_stored_inputs(job_specs, "testCompleted", job_id)
    if entry is None:
      run_mode = str(job_specs.get("run_mode", RUN_MODE_SINGLEPASS)).upper()
      test_mode = 1 if run_mode == RUN_MODE_CONTINUOUS_MONITORING else 0
      node_count = len(workers) if isinstance(workers, dict) else 0
      report_cid = self._resolve_attestation_report_cid(workers, preferred_cid=report_cid)
      # Refuses before anything is sent: a commitment to no report binds nothing.
      report_digest = registry.report_sha256(self._attestation_report_bytes(report_cid, report_bytes))
      node_eth_address = self.bc.eth_address
      score = max(int(round(float(vulnerability_score or 0))), 0)
      # New salts, once: the end attestation names the start's execution when the job has one.
      execution_salt = (self._attestation_prior_execution_salt(job_specs)
                        or registry.derive_salt(key, "execution", job_id))
      report_salt = registry.derive_salt(key, "report", job_id)
      score_salt = registry.derive_salt(key, "score", job_id)
      execution_hash = registry.execution_id_hash(job_id, execution_salt)
      tenant_hash = registry.tenant_id_hash(tenant_id)
      node_hash = registry.node_address_hash(node_eth_address)
      hashes = {
        "executionIdHash": execution_hash,
        "tenantIdHash": tenant_hash,
        "reportCommitment": registry.report_commitment(report_digest, report_salt),
        "vulnerabilityScoreCommitment": registry.score_commitment(score, score_salt),
        "nodeAddressHash": node_hash,
      }
      entry = {
        "commitments": {name: registry._hex(value) for name, value in hashes.items()},
        # Stored with the record, which verification needs; never on chain, and stripped from every outward
        # representation (services.redmesh_registry.strip_plaintext, public_attestation for the timeline).
        "commitment_plaintext": {
          "job_id": job_id, "tenant_id": tenant_id, "execution_salt": registry._hex(execution_salt),
          "report_cid": report_cid or "", "report_sha256": registry._hex(report_digest),
          "report_salt": registry._hex(report_salt),
          "vulnerability_score": score, "score_salt": registry._hex(score_salt),
          "node_eth_address": node_eth_address, "test_mode": test_mode, "node_count": node_count,
        },
      }
      self._attestation_store_inputs(job_id, job_specs, "testCompleted", entry)
    plaintext = entry["commitment_plaintext"]
    message = self._attestation_message(entry)
    test_mode, node_count, score = plaintext["test_mode"], plaintext["node_count"], plaintext["vulnerability_score"]
    report_cid, node_eth_address = plaintext["report_cid"] or None, plaintext["node_eth_address"]
    node_hash, tenant_hash, execution_hash = (
      message["nodeAddressHash"], message["tenantIdHash"], message["executionIdHash"])

    self.P(
      f"[ATTESTATION] Submitting test attestation: job={job_id}, mode={'CONTINUOUS' if test_mode else 'SINGLEPASS'}, "
      f"nodes={node_count}, score={score}, registry={registry_address}, sender={node_eth_address}"
    )
    retries = max(int(attestation_cfg["RETRIES"] or 1), 1)
    sent = self._attestation_send_to_registry(
      "testCompleted", message, key=key, registry_address=registry_address, retries=retries,
      scope_hash=tenant_hash, identity_hash=execution_hash, job_specs=job_specs)
    if not sent:
      self.P(f"[ATTESTATION] Test attestation failed after {retries} attempts.", color='y')
      return None

    # The old obfuscated fields stay in the record for the Navigator; they are no longer on chain.
    obfuscated_node_ips = []
    if node_ips:
      for ip in node_ips:
        obfuscated_node_ips.append(self._attestation_pack_ip_obfuscated(ip))

    result = {
      "job_id": job_id,
      **self._attestation_record(sent, "testCompleted", registry_address, node_hash),
      "test_mode": "C" if test_mode == 1 else "S",
      "node_count": node_count,
      "vulnerability_score": score,
      "execution_id": execution_id,
      "report_cid": report_cid,
      "node_eth_address": node_eth_address,
      "node_ips_obfuscated": obfuscated_node_ips,
      "commitments": dict(entry["commitments"]),
      "commitment_plaintext": dict(plaintext),
    }
    self.P(
      "Submitted RedMesh test attestation for "
      f"{job_id} (tx: {sent['tx_hash']}, node: {node_eth_address}, score: {score})",
      color='g'
    )
    return result

  def _submit_redmesh_job_start_attestation(self, job_id: str, job_specs: dict, workers: dict):
    self.P(f"[ATTESTATION] Job-start attestation requested for job {job_id}")
    ready = self._attestation_ready("Job-start attestation")
    if ready is None:
      return None
    attestation_cfg, key = ready
    registry_address = attestation_cfg["REGISTRY_ADDRESS"]
    tenant_id, engagement_hash = self._attestation_facts(job_specs)
    execution_id = self._attestation_pack_execution_id(job_id)
    node_hashes = self._attestation_pack_node_hashes(workers)

    entry = self._attestation_stored_inputs(job_specs, "jobStarted", job_id)
    if entry is None:
      run_mode = str(job_specs.get("run_mode", RUN_MODE_SINGLEPASS)).upper()
      test_mode = 1 if run_mode == RUN_MODE_CONTINUOUS_MONITORING else 0
      node_count = len(workers) if isinstance(workers, dict) else 0
      node_eth_address = self.bc.eth_address
      worker_addresses = sorted({a.lower() for a in self._attestation_get_worker_eth_addresses(workers)})
      execution_salt = (self._attestation_prior_execution_salt(job_specs)
                        or registry.derive_salt(key, "execution", job_id))
      hashes = {
        "executionIdHash": registry.execution_id_hash(job_id, execution_salt),
        "tenantIdHash": registry.tenant_id_hash(tenant_id),
        "operationDigest": bytes(32),  # not bound; RM-105 phase 6 supplies the digest
        "workerSetHash": registry.worker_set_hash(worker_addresses),
        "engagementHash": engagement_hash,
        "nodeAddressHash": registry.node_address_hash(node_eth_address),
      }
      entry = {
        "commitments": {name: registry._hex(value) for name, value in hashes.items()},
        # Stored with the record, which verification needs; never on chain, and stripped from every outward
        # representation (services.redmesh_registry.strip_plaintext, public_attestation for the timeline).
        "commitment_plaintext": {
          "job_id": job_id, "tenant_id": tenant_id, "execution_salt": registry._hex(execution_salt),
          "worker_eth_addresses": worker_addresses, "node_eth_address": node_eth_address,
          "engagement_hash": registry._hex(engagement_hash), "operation_digest": registry._hex(bytes(32)),
          "test_mode": test_mode, "node_count": node_count,
        },
      }
      self._attestation_store_inputs(job_id, job_specs, "jobStarted", entry)
    plaintext = entry["commitment_plaintext"]
    message = self._attestation_message(entry)
    test_mode, node_count, node_eth_address = plaintext["test_mode"], plaintext["node_count"], plaintext["node_eth_address"]
    node_hash, tenant_hash, execution_hash = (
      message["nodeAddressHash"], message["tenantIdHash"], message["executionIdHash"])

    worker_addrs = list(workers.keys()) if isinstance(workers, dict) else []
    self.P(
      f"[ATTESTATION] Submitting job-start attestation: job={job_id}, mode={'CONTINUOUS' if test_mode else 'SINGLEPASS'}, "
      f"nodes={node_count}, registry={registry_address}, workers={worker_addrs}, sender={node_eth_address}"
    )
    retries = max(int(attestation_cfg["RETRIES"] or 1), 1)
    sent = self._attestation_send_to_registry(
      "jobStarted", message, key=key, registry_address=registry_address, retries=retries,
      scope_hash=tenant_hash, identity_hash=execution_hash, job_specs=job_specs)
    if not sent:
      self.P(f"[ATTESTATION] Job-start attestation failed after {retries} attempts.", color='y')
      return None

    result = {
      "job_id": job_id,
      **self._attestation_record(sent, "jobStarted", registry_address, node_hash),
      "test_mode": "C" if test_mode == 1 else "S",
      "node_count": node_count,
      "execution_id": execution_id,
      "node_hashes": node_hashes,
      "ip_obfuscated": self._attestation_pack_ip_obfuscated(job_specs.get("target")),
      "node_eth_address": node_eth_address,
      # The network was attached only to the timeline event, so the archived
      # record could not say which explorer resolves its tx_hash; the client's
      # PDF linked a base-sepolia attestation to mainnet (RM-086 item 3).
      "network": getattr(self, "REDMESH_ATTESTATION_NETWORK", None),
      "commitments": dict(entry["commitments"]),
      "commitment_plaintext": dict(plaintext),
    }
    self.P(
      "Submitted RedMesh job-start attestation for "
      f"{job_id} (tx: {sent['tx_hash']}, node: {node_eth_address}, node_count: {node_count})",
      color='g'
    )
    return result

  def _attestation_job_records(self, job_id, job_record):
    """`(records, mismatch)`: the job's attestation records, wherever its state keeps them.

    A running job keeps the start attestation on the job record and each pass's end attestation in
    its pass report. A finished job's stub may hold a retried end attestation; the archive holds the
    start attestation and the passes' end attestations. The stub's own fields win over the archive's.
    `mismatch` names why no record is used: the stub's or the archive's job id is not the requested job's,
    or the archive the stub names cannot be read.
    """
    records = {field: job_record.get(field) for field in ("redmesh_job_start_attestation", "redmesh_test_attestation")}
    if job_record.get("job_id") not in (None, job_id):
      return records, "job_record_mismatch"

    def _fill(source):
      if not isinstance(source, dict):
        return
      records["redmesh_job_start_attestation"] = (
        records["redmesh_job_start_attestation"] or source.get("redmesh_job_start_attestation")
        or source.get("start_attestation"))
      records["redmesh_test_attestation"] = records["redmesh_test_attestation"] or source.get("redmesh_test_attestation")

    def _read(cid):
      return self._get_artifact_repository().get_json(cid)

    if job_record.get("job_cid"):
      try:
        archive = _read(job_record["job_cid"])
      except Exception:  # R1FS stopped or unreachable: nothing is vouched for
        return records, "archive_unavailable"
      if not isinstance(archive, dict):
        return records, "archive_unavailable"  # the stub names an archive that cannot be read: nothing is vouched for
      if archive.get("job_id") != job_id:
        return records, "archive_job_mismatch"  # a stub pointing at another job's archive
      _fill(archive)
      for pass_report in reversed((archive or {}).get("passes") or []):
        _fill(pass_report)
    if not records["redmesh_test_attestation"]:
      for ref in reversed(job_record.get("pass_reports") or []):
        try:
          _fill(_read(ref.get("report_cid")) if isinstance(ref, dict) else None)
        except Exception:
          return records, "archive_unavailable"
    return records, None

  def _v2_aggregate_cid(self, job_record):
    """The report CID the end entry hashed (a scan's aggregate of its pass, a model test's worker report), read from the job's archive; None when the job has no archive or end entry
    (the workers' report is then the only one). Raises LookupError when the readable archive lacks it (checked and wrong), any other error when
    the archive or entry cannot be read now or its kind is unknown (pending)."""
    pointer = (job_record.get("chain_entries") or {}).get("test_ended")
    if not (job_record.get("job_cid") and isinstance(pointer, dict) and type(pointer.get("seq")) is int):
      return None
    entry = self._audit_store().raw_entry(pointer["seq"])
    archive = self._get_artifact_repository().get_json(job_record["job_cid"])
    if not (isinstance(entry, dict) and isinstance(archive, dict)):
      raise RuntimeError("the end entry or the archive cannot be read")
    model_test = job_record.get("job_type") == MODEL_TEST_JOB_TYPE or archive.get("job_type") == MODEL_TEST_JOB_TYPE
    if not model_test and not isinstance(archive.get("passes"), list):
      raise RuntimeError("the archive is neither a scan nor a model-test archive")  # kind unknown: pending, never checked
    cid = self._archive_report_cid(archive, model_test, entry.get("job_pass"))
    if isinstance(cid, str) and cid.strip():
      return cid
    raise LookupError("the archive holds no report for the end entry")

  def _v2_report_bytes(self, job_record):
    """The report bytes of a V2 job's end entry check, or None when they cannot be read now (the check is then pending, never passed). The
    archived aggregate of the entry's pass is the report the entry committed to; the workers' own report CID is the fallback of a job with no archive."""
    try:
      try:
        preferred = self._v2_aggregate_cid(job_record)
      except LookupError:
        return b"no aggregate report of the end entry's pass"  # a readable archive that lacks it: no report can match, so the digest check fails (an empty report is refused)
      cid = self._resolve_attestation_report_cid(job_record.get("workers") or {}, preferred_cid=preferred)
      return self._attestation_report_bytes(cid)
    except Exception:
      return None

  def verify_attestation(self, job_id: str, job_record: dict = None):
    """Recompute every commitment of a job's stored attestations and compare them with the chain.

    Takes the job record (read from the job store when not given) and resolves the start attestation
    and the end attestation from it, its archive and its pass reports. Returns `{"job_id", "ok",
    "attestations": {kind: {"ok", "checks"}}, "linkage": {...}}`. Fails closed:
    - a record or archive of another job: `ok: False, reason: "job_record_mismatch"` or `"archive_job_mismatch"`;
    - an archive the stub names that cannot be read: `ok: False, reason: "archive_unavailable"`;
    - a proof committed to another job than the requested one fails its own `plaintext_is_requested_job` check;
    - an attestation with `commitments` and no `commitment_plaintext`: `ok: False, reason: "preimage_missing"`;
    - no `ATTESTATION.REGISTRY_ADDRESS` pinned: `ok: False, reason: "unpinned"`, because a record never
      names the contract that vouches for it.
    A job with no registry attestation, and an old shared-registry attestation (neither `commitments`
    nor `commitment_plaintext`), is `ok: None`. A test attestation's result says `report_bytes_checked`:
    false when the report file could not be read and only the stored digest was recomputed.
    """
    if job_record is None:
      job_record = self._get_job_state_repository().get_job(job_id) or {}
    records, mismatch = self._attestation_job_records(job_id, job_record)
    if mismatch:
      return {"job_id": job_id, "ok": False, "reason": mismatch, "attestations": {}}
    kinds = (("job_start", "redmesh_job_start_attestation"), ("test", "redmesh_test_attestation"))
    # RM-313 Thin V2: a side of the job that is an audit entry on the chain service is verified from the entry; a V1 side as before.
    v2 = {}
    if isinstance(job_record.get("chain_entries"), dict):
      try:
        v2 = job_chain.verify_entries(self, job_id, job_record, self._v2_report_bytes(job_record))
      except Exception:
        v2 = {}
    # A side whose entry was written with recording off (pointer `audit_only`) has no chain row: it is judged by its V1 record, if any. A
    # pointer without the mark expects a row: one that cannot be read now is pending, never a reason to fall back to V1.
    pointers = job_record.get("chain_entries") if isinstance(job_record.get("chain_entries"), dict) else {}
    names = {"job_start": "test_started", "test": "test_ended"}

    def audit_only(kind):
      return isinstance(pointers.get(names[kind]), dict) and pointers[names[kind]].get("audit_only") is True
    # No V1-to-V2 migration: a start and an end written on different versions (recording switched between them) never verify, whatever
    # the rows say. Decided from the pointers alone, so a lagging row read cannot change the answer.
    has_end = isinstance(pointers.get("test_ended"), dict)
    v1_end = audit_only("test") or (not has_end and isinstance(records.get("redmesh_test_attestation"), dict))
    if (job_chain.started_v2(job_record) and v1_end) or (audit_only("job_start") and has_end and not audit_only("test")):
      return {"job_id": job_id, "ok": False, "reason": "mixed_versions", "attestations": v2}
    v2 = {kind: result for kind, result in v2.items()
          if not (audit_only(kind) and result["chain"]["state"] is None and isinstance(records.get(dict(kinds)[kind]), dict))}
    if v2 and all(audit_only(kind) and result["chain"]["state"] is None for kind, result in v2.items()):
      v2 = {}  # audit-only pointers on every side (recording off): V1 rules exactly, whatever a failed V1 submit left
    if v2:  # a V2 job is judged by its entries alone; a V1 record beside them (no V1-to-V2 migration) is not read
      oks = [r["ok"] for r in v2.values()]
      linked = job_chain.linkage(v2, job_record.get("chain_entries"))
      ok = False if False in oks else (None if None in oks else True)
      if not linked["ok"]:
        ok = False  # the sides do not link (one is missing, or they name other jobs, or the order is wrong): never `ok`
      elif "test" not in v2 and ok:
        ok = None  # the end is still to come: pending, never `ok`
      return {"job_id": job_id, "ok": ok, "attestations": v2, "linkage": linked}
    checked = {kind: records[field] for kind, field in kinds
               if isinstance(records[field], dict)
               and (records[field].get("commitment_plaintext") or records[field].get("commitments"))}
    if not checked:
      return {"job_id": job_id, "ok": None, "attestations": {}}
    # A record without its preimage is classified first: it needs neither a pinned registry nor the chain.
    results = {kind: {"ok": False, "reason": "preimage_missing", "checks": {"preimage_present": False}}
               for kind, record in checked.items() if not record.get("commitment_plaintext")}
    verifiable = {kind: record for kind, record in checked.items() if kind not in results}
    configured = get_attestation_config(self)["REGISTRY_ADDRESS"] or None
    w3 = None
    if verifiable and configured is None and not results:
      return {"job_id": job_id, "ok": False, "reason": "unpinned", "attestations": {}}
    if verifiable and configured is not None:
      try:
        w3 = self._attestation_web3()
      except Exception:
        if not results:
          raise
    for kind, record in (verifiable.items() if w3 is not None else ()):
      report_bytes = None
      if kind == "test":
        try:
          report_bytes = self._attestation_report_bytes(record["commitment_plaintext"].get("report_cid"))
        except ValueError:
          report_bytes = None  # the file is gone; the stored digest still recomputes the commitment
      results[kind] = registry.verify_attestation_record(
        w3, kind, record, configured_registry=configured, report_bytes=report_bytes, job_id=job_id)
      if kind == "test":
        results[kind]["report_bytes_checked"] = report_bytes is not None
    report = {"job_id": job_id, "attestations": results}
    ok = all(r["ok"] for r in results.values())
    if any(r.get("reason") == "preimage_missing" for r in results.values()):
      report["reason"] = "preimage_missing"
    if len(checked) == 2 and not report.get("reason"):
      linkage = registry.verify_linkage(checked["job_start"], checked["test"])
      report["linkage"] = linkage
      ok = ok and linkage["ok"]
    report["ok"] = ok
    return report
