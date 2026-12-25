"""
dauth_mixin.py
==============

This module contains the dAuth mixin class that handles the decentralized authentication process.
This mixin is responsible for processing dAuth requests and performin various checks such as:
- default verification of the request signature (via de public key empeddedn in the rrquester node address)
- checking using EVM smart-contract if the node is linked to a valid on-chain license
- checking the version of the node that is sending the request
- checking if the node is a oracle node (including a seed node)
- other heuristic checks
This module is part of the Ratio1e ecosystem and is used in conjunction with the dAuth manager
plugin to provide a complete decentralized authentication solution.

"""

import hashlib
import json
import re
from base64 import urlsafe_b64encode
# A private download folder for the helper-thread read of an old-style document (see _load_legacy_pipeline).
import tempfile
# Old-style pipeline documents are read on a helper thread (see _load_legacy_pipeline), so a
# slow or missing R1FS document no longer holds the single dAuth request thread.
import threading

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from naeural_core.config.runtime_dauth_credentials import STARTUP_CREDENTIAL_ENV_NAMES
from naeural_core.constants import CONST_ADMIN_PIPELINE_NAME
from .dauth_grants import (
  DAUTH_TUNNEL_KEY,
  MQTT_JWT_SIGNING_KEY,
  MQTT_JWT_TTL,
  NODE_CREDENTIAL_KEYS,
  ORACLE_CREDENTIAL_KEYS,
  SHARED_CREDENTIAL_KEYS,
  STOCK_CREDENTIAL_KEYS,
)
from .dauth_registry import (
  DAUTH_SECRET_PIPELINE_CID_KEY,
  dauth_registry_write_kwargs,
)
# BCctbase names the sender fields of a signed request, which a refusal line reports.
from ratio1.const.base import BCct, BCctbase, dAuth
# The SDK engine class holds this process's oracle-only secret in memory; dAuth hands it to oracles.
from ratio1.bc.base import BaseBlockEngine
from extensions.business.deeploy.deployment_operations import replacement_license_binding, replacement_paid_slots
from extensions.business.deeploy.r1db_tunnel_rotation import R1DB_SCOPED_PIPELINES, saved_r1db_tunnel_slots
from extensions.utils.per_node_config import PER_NODE_CONFIG_KEYS
# dAuth reads both deployment-copy formats without multiple downloads.
from extensions.business.deeploy.r1fs_documents import read_r1fs_document
from extensions.utils.runtime_dauth import runtime_dauth_credentials


DAUTH_JOB_SECRETS_CSTORE_HKEY = "DAUTH_JOB_SECRETS"
DAUTH_JOB_SECRET_REVISIONS_CSTORE_HKEY = "DAUTH_JOB_SECRET_REVISIONS"
DEEPLOY_JOBS_CSTORE_HKEY = "DEEPLOY_DEPLOYED_JOBS"
DAUTH_SECRET_REQUEST_MAX_AGE_SECONDS = 120
DAUTH_SECRET_REVEAL_ACTION = "reveal_job_secrets"
DAUTH_VIEW_SECRETS_PERMISSION = 1 << 4
DEEPLOY_WALLET_MESSAGE_PREFIX = "Please sign this message for Deeploy: "
# The P-256 group order. Some crypto backends accept larger integers than the configured scalar format allows.
_P256_ORDER = int("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", 16)
_MQTT_JWT_DEFAULT_TTL = 60
_MQTT_JWT_HEADER = urlsafe_b64encode(b'{"alg":"ES256","typ":"JWT"}').rstrip(b"=")
_MQTT_JWT_KEY_CAPABILITY = getattr(dAuth, "DAUTH_SENDER_MQTT_JWT_KEY", "sender_mqtt_jwt_key")
_MQTT_RENEWAL = getattr(dAuth, "DAUTH_MQTT_RENEWAL", "mqtt_renewal")  # Older SDKs lack this wire constant.
# A metadata override must not redirect the broker account or change its transport trust settings.
DAUTH_BROKER_PROFILE_KEYS = frozenset({
  "EE_MQTT_HOST", "EE_MQTT_HOSTS", "EE_MQTT_HOST_SEED", "EE_MQTT_USER", "EE_MQTT_PORT",
  "EE_MQTT_CERT", "EE_MQTT_SECURED", "EE_MQTT_SUBTOPIC",
  # Standalone SDK sessions also read these operator-provisioned aliases.
  "EE_HOSTNAME", "EE_HOST", "EE_USERNAME", "EE_USER", "EE_PASSWORD", "EE_PASS", "EE_PWD", "EE_PORT",
  "EE_CERT_PATH", "EE_SECURED", "EE_SUBTOPIC",
})


def version_to_int(version):
  """
  Convert a version string to an integer.
  """
  val = 0
  if version is not None:
    try:
      parts = version.strip().split('.')
      for i, part in enumerate(reversed(parts)):
        val += int(part) * (1000 ** i)
    except:
      pass
  return val

def dauth_request_label(body):
  """
  Say who a dAuth request names as its sender and which job it is about, for a log line.

  A refusal line of a secrets endpoint carries this label, so the log shows which node asked
  for which job. Before, the line had only the source address and the reason, and a refused
  node behind a shared address could not be told from another.

  Parameters
  ----------
  body : dict
    The request body. Anything else, and a body without the fields, gives ``None`` values.

  Returns
  -------
  str
    ``sender <node address> ETH <ETH address> job <job id>``, each value as its ``repr`` cut
    to 60, 50 and 40 characters.

  Notes
  -----
  The values are what the request says, read before or after its signature is checked: for a
  request refused over its signature they are a claim, not a verified identity. They are
  written as ``repr``, so a line break in a value cannot start a log line of its own, and
  cut, so a value cannot grow the line. Only these three fields are read: never a secret
  value, a configuration or an error text.

  Examples
  --------
  >>> dauth_request_label({"EE_SENDER": "0xai_Node", "EE_ETH_SENDER": "0xE7h", "job_id": 7})
  "sender '0xai_Node' ETH '0xE7h' job 7"
  >>> dauth_request_label(None)
  'sender None ETH None job None'
  """
  # A body that is not a dictionary names nothing: the label then says None three times.
  fields = body if isinstance(body, dict) else {}
  # repr() escapes line breaks and the precision cuts each value: the request controls this text.
  return "sender {!r:.60} ETH {!r:.50} job {!r:.40}".format(
    fields.get(BCctbase.SENDER), fields.get(BCctbase.ETH_SENDER), fields.get("job_id"),
  )


class DauthRefused(ValueError):
  """
  A request dAuth refuses as its verdict on the requester.

  Raised where a correctly signed request is refused because of who asks: a revoked key, a node
  that is not in the job's placement or in the revision's plan, a revoked secret revision. It
  is a ``ValueError``, so every handler that treats a ``ValueError`` as a final answer still
  does; the type only lets the endpoint log such a refusal in yellow and keep red for what it
  could not judge (a bad signature, a missing or inconsistent record, a failed dependency).
  """


class _DotDict(dict):
  __getattr__ = dict.__getitem__
  __setattr__ = dict.__setitem__
  __delattr__ = dict.__delitem__
  
  
class VersionCheckData(_DotDict):
  """
  Data class for version check.
  """
  def __init__(self, result=False, message="", requester_type=None):
    self.result = result
    self.message = message
    self.requester_type = requester_type
    return
  
### START OF MIXIN ###

class _DauthMixin(object):

  # A non-issuing plugin has no signing key. Only the admin issuer initializes this state.
  _mqtt_jwt_private_key = None
  _mqtt_jwt_key_invalid = False
  _mqtt_jwt_ttl_minutes = _MQTT_JWT_DEFAULT_TTL

  def __init__(self):
    super(_DauthMixin, self).__init__()    
    return

  def Pd(self, s, *args, **kwargs):
    """
    Print a message to the console.
    """
    if self.cfg_dauth_verbose:
      s = "[dDBG] " + s
      self.P(s, *args, **kwargs)
    return  
  
  def is_seed_node(self):
    """
    Check if this is a seed node via a heuristic.
    """
    url = self.os_environ.get(self.const.BASE_CT.dAuth.EvmNetData.DAUTH_URL_KEY)
    if isinstance(url, str) and not url.startswith("http"):
      # if the url is not a http url, we assume this is a seed node
      return True
    return False

  
  def version_check(
    self, 
    sender_app_version : str,
    sender_core_version : str,
    sender_sdk_version : str
  ):
    """
    Check the versions a dAuth requester declares.

    Classify the request using the declared components. An Edge sender can lag
    this seed by up to nine builds. Standalone SDK clients declare only the SDK version.

    Parameters
    ----------
    sender_app_version : str
      The app (edge node) version the requester declares; None for an SDK client.
    sender_core_version : str
      The core version the requester declares; None for an SDK client.
    sender_sdk_version : str
      The SDK version the requester declares.

    Returns
    -------
    VersionCheckData
      `result` (False when the request must be refused), `message` (notes and warnings; for a
      refusal it starts with the reason) and `requester_type`.

    Notes
    -----
    Version comparisons use the existing weighted major, minor and build numbers.
    Identity verification and authorization take place on the regular request path.

    Examples
    --------
    >>> self.ee_ver, self.ee_core_ver, self.ee_sdk_ver = "2.10.861", "7.7.365", "3.5.74"
    >>> self.version_check("2.10.852", "7.7.365", "3.5.74").result
    True
    >>> self.version_check("2.10.851", "7.7.365", "3.5.74").result
    False
    """
    #
    output = VersionCheckData(result=True, message="")
    dAuthCt = self.const.BASE_CT.dAuth
    int_sender_app_version = version_to_int(sender_app_version)
    int_sender_core_version = version_to_int(sender_core_version)
    int_sender_sdk_version = version_to_int(sender_sdk_version)
    int_server_app_version = version_to_int(self.ee_ver)
    int_server_core_version = version_to_int(self.ee_core_ver)
    int_server_sdk_version = version_to_int(self.ee_sdk_ver)
    
    if int_sender_app_version == 0 and int_sender_core_version == 0 and int_sender_sdk_version > 0:
      output.requester_type = dAuthCt.DAUTH_SENDER_TYPE_SDK
      output.message += f"INFO: SDK v{sender_sdk_version} accepted for dAuth request."
    elif int_sender_app_version == 0 and int_sender_core_version >0 and int_sender_sdk_version > 0:
      output.requester_type = dAuthCt.DAUTH_SENDER_TYPE_CORE
      output.result = False # we should block this
      output.message = "FAIL: Invalid sender version data - core and sdk only not allowed for dAuth"
    elif int_sender_app_version > 0 and int_sender_core_version > 0 and int_sender_sdk_version > 0:
      output.requester_type = dAuthCt.DAUTH_SENDER_TYPE_NODE
      output.message += f"INFO: Edge Node v{sender_app_version} pre-accepted for dAuth request."
    else:
      output.requester_type = "unknown"
      output.result = False
      output.message = "FAIL: Invalid sender version data: {} {} {} vs this server: {} {} {}".format(
        sender_app_version, sender_core_version, sender_sdk_version,
        self.ee_ver, self.ee_core_ver, self.ee_sdk_ver
      )
    
    if int_sender_app_version > 0 and int_sender_app_version < int_server_app_version:
      output.message += f" WARNING: Sender app version {sender_app_version} is lower than server app version {self.ee_ver}."
      diff = int_server_app_version - int_sender_app_version
      if diff >= 10:
        output.result = False
        output.message = f" FAIL: Sender app version {sender_app_version} is too old (diff: {diff})."
    #end app version check
      
    if int_sender_core_version > 0 and int_sender_core_version < int_server_core_version:
      output.message += f" WARNING: Sender core version {sender_core_version} is lower than server core version {self.ee_core_ver}."
      # maybe we should block below a certain level
      
    if int_sender_sdk_version > 0 and int_sender_sdk_version < int_server_sdk_version:
      output.message += f" WARNING: Sender sdk version {sender_sdk_version} is lower than server sdk version {self.ee_sdk_ver}."
    elif int_sender_sdk_version != int_server_sdk_version:
      output.message += f" INFO: Sender sdk version {sender_sdk_version} is different from server sdk version {self.ee_sdk_ver}."
      # maybe we should block below a certain level
    return output
  
  def check_if_node_allowed(
    self, 
    node_address : str, 
    node_address_eth : str, 
    version_check_data : VersionCheckData,
    body : dict = None,
    dauth_data : dict = None,
  ):
    """
    Check if the node address is allowed to request authentication data.

    A requester is allowed when its version check passed, its key is not revoked and the
    chain says it holds a license. A revoked requester is also named in
    `dauth_data[dAuth.DAUTH_REVOKED]`, which tells the node to replace its key. The license
    answer comes through `_is_dauth_requester_licensed`, which reuses a recent "not
    licensed" verdict instead of making one on-chain call per refused request.

    Parameters
    ----------
    node_address : str
      The requester's internal node address (the key that signed the request).
    node_address_eth : str
      The ETH address derived from that key.
    version_check_data : VersionCheckData
      The verdict of `version_check` for this request.
    body : dict, optional
      The request body; a revoked requester's declared versions and alias are recorded from it.
    dauth_data : dict, optional
      The `auth` part of the answer; receives `dAuth.DAUTH_REVOKED` for a revoked requester.

    Returns
    -------
    tuple
      `(allowed, message)`: `allowed` is True, False for a verdict (version, revoked key, no
      license) or None when the check itself failed; `message` says why, as text for the
      answer's error field.

    Notes
    -----
    An exception in the revocation check or in the license lookup refuses the request with
    the exception text in `message`; it is never treated as "allowed". None and False are
    both falsy, so a caller that tests `not allowed` refuses in both cases.

    Examples
    --------
    >>> self.check_if_node_allowed("0xai_A...", "0xUnlinked", version_check_data)
    (False, 'node 0xUnlinked not allowed on mainnet')
    """
    self.Pd(f"Checking if node {node_address} (ETH: {node_address_eth}) is allowed")
    msg = ""
    result = True
    if not version_check_data.result:
      result = False
      msg = "Version check failed: {}".format(version_check_data.message)
    else:
      try:
        revoked = self._is_dauth_node_revoked(
          endpoint="get_auth_data", node_address=node_address,
          requester_type=version_check_data.requester_type, body=body,
        )
        if revoked and dauth_data is not None:
          dauth_data[self.const.BASE_CT.dAuth.DAUTH_REVOKED] = node_address
        # The license answer of a requester that is not revoked comes through the short memo of
        # "not licensed" verdicts: a node that keeps asking costs one on-chain call per 300 s.
        result = not revoked and self._is_dauth_requester_licensed(node_address_eth)
        str_allowed = "allowed" if result else "not allowed"
        msg = f"{version_check_data.requester_type} {node_address_eth} {str_allowed} on {self.evm_network}"
      except Exception as e:
        # None, not False: the request is refused all the same, but this is a check that failed
        # on this server and not a verdict on the node, so its refusal line stays red.
        result = None
        msg = "Error checking if node is allowed ({} on {}): {} ".format(
          node_address_eth, self.evm_network, e
        )
    return result, msg

  def _verify_signed_dauth_body(self, body, endpoint, log_hash_sign_fails=True):
    """
    Check who signed a dAuth request and that the signer is not revoked.

    The sender's ETH address in the body must be the one derived from its node address, the
    signature must be valid, and the signing key must not be on the denylist of revoked keys.

    Parameters
    ----------
    body : dict
      The request body, with the sender's node address, its ETH address and the signature.
    endpoint : str
      The endpoint name, recorded with a revoked sender's try.
    log_hash_sign_fails : bool
      Passed to the signature check: whether it logs a hash or signature failure itself.

    Returns
    -------
    tuple
      `(requester, requester_eth)`: the verified node address and its ETH address.

    Raises
    ------
    ValueError
      When the body is not a dict, a sender field is missing, the ETH address does not match
      the node address, or the signature is invalid.
    DauthRefused
      When the signer's key is revoked: a verdict on the requester, also a ``ValueError``.
    RuntimeError
      When the denylist of revoked keys is not loaded.

    Examples
    --------
    >>> self._verify_signed_dauth_body(body, endpoint="get_secrets")
    ('0xai_A...', '0x37379B80c7657620E5631832c4437B51D67A88cB')
    """
    if not isinstance(body, dict):
      raise ValueError("Invalid request body.")

    bcct = self.const.BASE_CT.BCctbase
    requester = body.get(bcct.SENDER)
    requester_send_eth = body.get(bcct.ETH_SENDER)
    if not requester:
      raise ValueError("No sender address in request.")
    if not requester_send_eth:
      raise ValueError("No sender ETH address in request.")

    requester_eth = self.bc.node_address_to_eth_address(requester)
    if requester_eth.lower() != requester_send_eth.lower():
      raise ValueError("Sender ETH address and recovered ETH address do not match.")

    verify_data = self.bc.verify(
      body, return_full_info=True, log_hash_sign_fails=log_hash_sign_fails,
    )
    if not verify_data.valid:
      raise ValueError("Invalid request signature: {}".format(verify_data.message))

    if self._is_dauth_node_revoked(
      endpoint=endpoint, node_address=requester, body=body,
    ):
      # A verdict on the requester (its key is revoked): typed, so the endpoint logs it in yellow.
      raise DauthRefused(f"Sender {requester_eth} not allowed on {self.evm_network}.")
    return requester, requester_eth

  def _is_protocol_oracle_eth(self, node_address_eth):
    eth_oracles = self.bc.get_eth_oracles()
    if len(eth_oracles) == 0:
      raise ValueError("No oracles found - this is a critical issue!")
    return node_address_eth.lower() in [addr.lower() for addr in eth_oracles]

  def _validate_dauth_secret_request_nonce(self, body):
    """Validate the signed hex-millisecond timestamp nonce."""
    nonce = body.get(self.const.BASE_CT.dAuth.DAUTH_NONCE)
    if not isinstance(nonce, str) or not nonce:
      raise ValueError("dAuth request nonce is required.")
    try:
      request_time = int(nonce, 16) / 1000
    except (TypeError, ValueError) as exc:
      raise ValueError("dAuth request nonce is invalid.") from exc

    request_age = self.time() - request_time
    if request_age < 0:
      raise ValueError("dAuth request nonce is from the future.")
    if request_age > DAUTH_SECRET_REQUEST_MAX_AGE_SECONDS:
      raise ValueError("dAuth request nonce is expired.")
    return nonce

  def _normalize_dauth_job_id(self, job_id):
    if job_id in [None, ""]:
      raise ValueError("Job ID is required.")
    return str(job_id)

  def _build_secret_bundle_from_request(self, body, job_id, pipeline_cid):
    job_secrets = body.get("job_secrets")
    if not isinstance(job_secrets, dict):
      raise ValueError("job_secrets must be a dictionary.")
    return {
      "job_id": job_id,
      "job_secrets": self.deepcopy(job_secrets),
      DAUTH_SECRET_PIPELINE_CID_KEY: pipeline_cid,
    }

  def _save_dauth_job_secret_bundle(self, job_id, secret_bundle):
    result = self.chainstore_hset(
      hkey=DAUTH_JOB_SECRETS_CSTORE_HKEY,
      key=job_id,
      value=secret_bundle,
      **dauth_registry_write_kwargs(self),
    )
    if not result:
      raise ValueError(f"Failed to store dAuth secrets for job {job_id}.")
    return result

  def _load_dauth_job_secret_bundle(self, job_id):
    return self.chainstore_hget(
      hkey=DAUTH_JOB_SECRETS_CSTORE_HKEY,
      key=job_id,
    )

  def _load_dauth_pipeline_cid(self, job_id):
    """Read the active CID from the versioned canonical deployment pointer."""
    record = self.chainstore_hget(hkey=DEEPLOY_JOBS_CSTORE_HKEY, key=job_id)
    return record.get("pipeline_cid") if isinstance(record, dict) else record

  def _load_dauth_job_pipeline_record(self, job_id):
    """
    Load a job's active pipeline CID and the pipeline document it names.

    Resolves the active CID from the job's deployment pointer and reads that
    document from R1FS. It serves the wallet reveal, the old-style secret
    reconciliation and the lifecycle preparation requests, all of which run on the
    single dAuth request thread, so the read is bounded: ``pin=False`` keeps
    ``ipfs pin add`` out of the request, which makes the 10 s ``timeout`` the
    real bound.

    Parameters
    ----------
    job_id : str
      The normalized Deeploy job ID (see ``_normalize_dauth_job_id``).

    Returns
    -------
    tuple
      ``(cid, pipeline)``: ``cid`` is the active pipeline CID (str) and
      ``pipeline`` is the deserialized document, or None when the R1FS read
      failed or timed out. ``(None, None)`` when the job has no active CID.

    Notes
    -----
    The read does not pin because this node does not need its own pin of the
    document: the writer and the relays keep theirs.

    Examples
    --------
    >>> self._load_dauth_job_pipeline_record("7")
    ('cid-active', {'NAME': 'app', 'DEEPLOY_SPECS': {'job_id': 7}, ...})
    >>> self._load_dauth_job_pipeline_record("unknown-job")
    (None, None)
    """
    cid = self._load_dauth_pipeline_cid(job_id)
    if not cid:
      return None, None
    # Read within the 10 s timeout and without pinning: this node does not need its own pin of
    # the document, because the writer and the relays keep theirs.
    # Try the locally held key and the historical default in the same fetch.
    return cid, read_r1fs_document(self.r1fs, cid, timeout=10, pin=False)

  def _load_dauth_job_pipeline(self, job_id):
    _, pipeline = self._load_dauth_job_pipeline_record(job_id)
    return pipeline

  def _load_legacy_pipeline(self, cid):
    """
    Return the R1FS document `cid`, read once per CID and never on the request thread.

    The CID comes from this node's own pointer and names immutable content; callers only
    read the document. The read runs on a helper thread; the request waits at most 0.25 s,
    otherwise fails as retryable, and the retry is answered from memory. A document that
    could not be read is read again 30 s after that read ended. At most four documents are
    read at the same time; a request that would start a fifth read fails as retryable and
    starts it on a later try.

    Before this memo every refused old-style ``get_secrets`` request fetched and pinned
    the same immutable document on the single dAuth thread (0.25-0.9 s when the document
    was present, 90-212 s when it was missing), queueing every other dAuth request
    behind it until they ended in 503 responses.

    Parameters
    ----------
    cid : str
      The pipeline CID taken from the job's raw-CID deployment pointer
      (``DEEPLOY_DEPLOYED_JOBS``).

    Returns
    -------
    dict
      The deserialized pipeline document. Every caller for this CID gets the same
      cached dict object, so callers must only read it.

    Raises
    ------
    RuntimeError
      "Existing pipeline configuration is unavailable." when the helper read is still
      running after 0.25 s, when the last read failed or did not return a dict and its
      30 s retry delay has not passed yet, when this request's read failed, or when four
      reads of other documents are already running. The
      ``RuntimeError`` from ``Thread.start`` is re-raised when the helper thread cannot
      start; the cache entry is removed first so a later request tries again.

    Notes
    -----
    The memo is ``self._dauth_legacy_pipelines`` (created in the plugin's ``__init__``),
    mapping ``cid -> (retry_at, document)``. ``retry_at`` is None while a read is running,
    so a retried request never starts a second read of the same CID. A document that was
    read is kept for the life of the plugin. The helper read is bounded like the other
    dAuth reads (``timeout=10``, ``pin=False``): with the SDK defaults a missing document
    held a thread and an ``ipfs pin add`` for minutes, once per missing CID.

    The limit of four reads exists because the nodes that run a job are listed inside its
    document: the read has to start before the sender can be checked, so any signed request
    that names an existing old-style job starts one. Without the limit a caller asking for
    many such jobs whose documents are slow or missing ran one ``ipfs get`` per job at the
    same time. A document that reads quickly ends within the 0.25 s wait and frees its place
    before the next request, so only slow or missing documents ever reach the limit.

    Examples
    --------
    >>> self._load_legacy_pipeline("QmLegacyPipeline")  # read finished within 0.25 s
    {'NAME': 'app', 'DEEPLOY_SPECS': {'job_id': 7}, ...}
    >>> self._load_legacy_pipeline("QmSlowPipeline")  # read still running
    Traceback (most recent call last):
      ...
    RuntimeError: Existing pipeline configuration is unavailable.
    """
    # Per-CID memo created with the plugin: cid -> (retry_at, document). It lets a retried
    # request be answered from memory instead of fetching the same document again.
    cache = self._dauth_legacy_pipelines
    # An unknown CID reads as "no document, retry time already passed", so the first
    # request starts the read.
    retry_at, document = cache.get(cid, (0, None))
    # At most four reads at once (the sender can only be checked against the document, so the
    # number of downloads a caller can start is limited here): a request over the limit starts
    # nothing, leaves no entry in the memo and gets the retryable error below, so its read starts
    # on a later try. The running reads (their retry time is None) are counted last, only when
    # this request would start one: a request answered from the memo never scans it.
    if (document is None and retry_at is not None and self.time() >= retry_at
        and sum(1 for at, _ in cache.values() if at is None) < 4):
      def read():
        """
        Read the pipeline document on the helper thread and record the result in the memo.

        Runs off the request thread so a slow or missing R1FS document cannot queue the
        other dAuth requests behind it. The document is downloaded into a private temporary
        folder, because the default download folder is one per CID and shared by every
        reader on the node. Any read error, or a result that is not a dict, is recorded as
        unavailable; either way the next read is allowed 30 s after this one ended.

        Parameters
        ----------
        None

        Returns
        -------
        None
          The result is stored in ``cache[cid]`` as ``(retry_at, document)``, where
          ``document`` is the dict that was read or None.

        Notes
        -----
        The private download supports both legacy and protected copies by
        trying the applicable passphrases locally. Pinning is disabled.

        Examples
        --------
        >>> read()  # runs as the target of the "dauth-r1fs-read" thread
        >>> cache[cid]
        (1731320430.0, {'NAME': 'app', 'DEEPLOY_SPECS': {'job_id': 7}, ...})
        """
        try:
          # A private folder for this read, removed when it ends. Now that this read runs beside the
          # request thread, a reveal or reconcile of the same job could read the same CID at the same
          # time, and in the shared per-CID folder each read deletes the other's files.
          with tempfile.TemporaryDirectory() as folder:
            # Bounded like the other dAuth reads by the 10 s timeout, and without pinning: this node
            # does not need its own pin of the document, because the writer and the relays keep theirs.
            # Both formats work with the same private download and local key attempts.
            doc = read_r1fs_document(self.r1fs, cid, local_folder=folder, timeout=10, pin=False)
        except Exception:
          # Any read error means "not available"; it is retried after the delay below.
          doc = None
        # Store the result and allow the next read 30 s after this one ended (was 300 s, so
        # one transient failure blocked the job's secrets for five minutes).
        cache[cid] = (self.time() + 30, doc if isinstance(doc, dict) else None)
      # The R1FS read runs on a daemon helper thread, off the single dAuth request thread.
      reader = threading.Thread(target=read, name="dauth-r1fs-read", daemon=True)
      # Mark the read as running before it starts, so a retried request does not start a
      # second read of the same CID while this one is still going.
      cache[cid] = (None, None)
      try:
        # Start the helper read; the request thread only waits for it below.
        reader.start()
      except RuntimeError:
        # The thread could not start: free the entry, otherwise the CID would stay marked as
        # "reading" forever and never be read.
        cache.pop(cid, None)
        # Fail this request with the thread error; a later request starts a fresh read.
        raise
      # Wait at most 0.25 s on the request thread; a slower read finishes in the background
      # and the retried request is answered from the memo.
      reader.join(0.25)
      # Take what the helper recorded so far; (None, None) means the read is still running.
      retry_at, document = cache[cid]
    if document is None:
      # The same retryable error as before the memo, so callers simply ask again later.
      raise RuntimeError("Existing pipeline configuration is unavailable.")
    # Return the memoized document; the CID names immutable content, so it never goes stale.
    return document

  def _load_current_dauth_secret_bundle(self, job_id, pipeline_cid, pipeline, require_unversioned=False):
    """Load the exact current CID's secrets, binding pre-CID records if needed.

    ``require_unversioned`` rejects lifecycle bundles before that binding can
    remove their version metadata. Wallet reveal retains its existing behavior.
    """
    secret_bundle = self._load_dauth_job_secret_bundle(job_id)
    if not isinstance(secret_bundle, dict):
      raise ValueError(f"No dAuth secret bundle found for job {job_id}.")
    if require_unversioned and (
      any(key in secret_bundle for key in ("revision", "deployment_revision", "operation_id"))
      or secret_bundle.get("deleted") or secret_bundle.get("revoked")
    ):
      raise ValueError("Secret revision is required for this job.")
    if DAUTH_SECRET_PIPELINE_CID_KEY not in secret_bundle:
      secret_bundle = self._bind_legacy_secret_bundle(
        job_id=job_id,
        pipeline_cid=pipeline_cid,
        pipeline=pipeline,
        secret_bundle=secret_bundle,
      )
    if secret_bundle.get(DAUTH_SECRET_PIPELINE_CID_KEY) != pipeline_cid:
      raise ValueError(f"dAuth secret bundle generation mismatch for job {job_id}.")
    current_pipeline_cid = self._load_dauth_pipeline_cid(job_id)
    if current_pipeline_cid != pipeline_cid:
      raise ValueError(f"dAuth pipeline generation changed for job {job_id}.")
    return secret_bundle

  def _verify_dauth_reveal_wallet_request(self, wallet_request, job_id, pipeline_cid, pipeline):
    if not isinstance(wallet_request, dict):
      raise ValueError("Wallet reveal request is required.")

    bcct = self.const.BASE_CT.BCctbase
    claimed_sender = wallet_request.get(bcct.ETH_SENDER)
    if not isinstance(claimed_sender, str) or not self.bc.is_valid_eth_address(claimed_sender):
      raise ValueError("Wallet reveal sender is invalid.")
    recovered_sender = self.bc.eth_verify_payload_signature(
      payload=wallet_request,
      message_prefix=DEEPLOY_WALLET_MESSAGE_PREFIX,
      no_hash=True,
      indent=1,
      verify_safe=True,
    )
    if not isinstance(recovered_sender, str) or recovered_sender.lower() != claimed_sender.lower():
      raise ValueError("Wallet reveal signature is invalid.")
    self._validate_dauth_secret_request_nonce(wallet_request)

    if wallet_request.get("action") != DAUTH_SECRET_REVEAL_ACTION:
      raise ValueError("Wallet reveal action is invalid.")
    if self._normalize_dauth_job_id(wallet_request.get("job_id")) != job_id:
      raise ValueError("Wallet reveal job ID does not match the relay request.")
    escrow_details = self.bc.get_user_escrow_details(claimed_sender)
    if not isinstance(escrow_details, dict) or not escrow_details.get("isActive"):
      raise ValueError("Wallet reveal sender has no active escrow.")
    escrow_owner = escrow_details.get("escrowOwner")
    if not isinstance(escrow_owner, str):
      raise ValueError("Wallet reveal escrow owner is invalid.")
    is_owner = escrow_owner.lower() == claimed_sender.lower()
    permissions = escrow_details.get("permissions", 0)
    try:
      can_view_secrets = bool(int(permissions) & DAUTH_VIEW_SECRETS_PERMISSION)
    except (TypeError, ValueError):
      can_view_secrets = False
    if not is_owner and not can_view_secrets:
      raise ValueError("Wallet reveal sender lacks view-secrets permission.")

    pipeline_owner = pipeline.get("OWNER", pipeline.get("owner")) if isinstance(pipeline, dict) else None
    if not isinstance(pipeline_owner, str) or pipeline_owner.lower() != escrow_owner.lower():
      raise ValueError("Wallet reveal sender does not own the persisted pipeline.")
    job = self.bc.get_job_details(job_id=int(job_id))
    job_owner = job.get("escrowOwner") if isinstance(job, dict) else None
    if not isinstance(job_owner, str) or job_owner.lower() != escrow_owner.lower():
      raise ValueError("Wallet reveal sender does not own the on-chain job.")
    return claimed_sender

  def _pipeline_runner_nodes(self, pipeline):
    if not isinstance(pipeline, dict):
      return []
    specs = pipeline.get("DEEPLOY_SPECS") or pipeline.get("deeploy_specs") or {}
    if not isinstance(specs, dict):
      return []
    nodes = specs.get("current_target_nodes") or specs.get("CURRENT_TARGET_NODES") or []
    if isinstance(nodes, str):
      nodes = [nodes]
    if not isinstance(nodes, list):
      return []
    return [node for node in nodes if isinstance(node, str) and len(node) > 0]

  def _normalize_node_address_for_compare(self, node_address):
    try:
      return self.bc.maybe_add_prefix(node_address)
    except Exception:
      return node_address

  def _is_node_running_dauth_job(self, job_id, node_address):
    pipeline = self._load_dauth_job_pipeline(job_id)
    runner_nodes = self._pipeline_runner_nodes(pipeline)
    requester = self._normalize_node_address_for_compare(node_address)
    runner_nodes = [
      self._normalize_node_address_for_compare(node)
      for node in runner_nodes
    ]
    return requester in runner_nodes

  def _extract_current_legacy_secret_paths(self, pipeline, secret_bundle):
    """Rebuild legacy secrets using only current exact placeholder paths."""
    if not isinstance(pipeline, dict) or not isinstance(secret_bundle, dict):
      raise ValueError("Legacy dAuth pipeline or bundle is invalid.")
    job_secrets = secret_bundle.get("job_secrets")
    if not isinstance(job_secrets, dict):
      raise ValueError("Legacy dAuth job_secrets is invalid.")
    plugins_key = "PLUGINS" if "PLUGINS" in pipeline else "plugins"
    redacted_plugins = pipeline.get(plugins_key)
    secret_plugins = job_secrets.get(
      plugins_key,
      job_secrets.get("plugins" if plugins_key == "PLUGINS" else "PLUGINS"),
    )

    def contains_placeholder(value):
      if value == dAuth.DAUTH_SECRET_PLACEHOLDER:
        return True
      if isinstance(value, dict):
        return any(contains_placeholder(item) for item in value.values())
      if isinstance(value, list):
        return any(contains_placeholder(item) for item in value)
      return False

    def extract(redacted, secret):
      if redacted == dAuth.DAUTH_SECRET_PLACEHOLDER:
        if secret is None or isinstance(secret, (dict, list)):
          raise ValueError("Legacy dAuth secret path is incomplete.")
        return self.deepcopy(secret)
      if not contains_placeholder(redacted):
        return None
      if isinstance(redacted, dict):
        if not isinstance(secret, dict):
          raise ValueError("Legacy dAuth secret structure is incomplete.")
        return {
          key: extract(value, secret.get(key))
          for key, value in redacted.items()
          if contains_placeholder(value)
        }
      if isinstance(redacted, list):
        if not isinstance(secret, list) or len(secret) < len(redacted):
          raise ValueError("Legacy dAuth secret structure is incomplete.")
        return [
          extract(value, secret[idx]) if contains_placeholder(value) else None
          for idx, value in enumerate(redacted)
        ]
      raise ValueError("Legacy dAuth secret structure is incomplete.")

    if not contains_placeholder(redacted_plugins):
      raise ValueError("Current pipeline has no dAuth secret placeholders.")
    return {plugins_key: extract(redacted_plugins, secret_plugins)}

  def _bind_legacy_secret_bundle(self, job_id, pipeline_cid, pipeline, secret_bundle):
    """Bind a structurally complete pre-CID bundle to the current pipeline."""
    if str(secret_bundle.get("job_id")) != str(job_id):
      raise ValueError(f"Legacy dAuth secret bundle job mismatch for job {job_id}.")
    try:
      current_job_secrets = self._extract_current_legacy_secret_paths(
        pipeline,
        secret_bundle,
      )
    except ValueError as exc:
      raise ValueError(
        f"Legacy dAuth secret bundle is incomplete for job {job_id}."
      ) from exc
    current_pipeline_cid = self._load_dauth_pipeline_cid(job_id)
    if current_pipeline_cid != pipeline_cid:
      raise ValueError(f"dAuth pipeline generation changed for job {job_id}.")
    bound_bundle = {
      "job_id": str(job_id),
      "job_secrets": current_job_secrets,
      DAUTH_SECRET_PIPELINE_CID_KEY: pipeline_cid,
    }
    self._save_dauth_job_secret_bundle(job_id, bound_bundle)
    return bound_bundle

  def process_dauth_add_secrets_request(self, body):
    requester, requester_eth = self._verify_signed_dauth_body(body, endpoint="add_secrets")
    request_nonce = self._validate_dauth_secret_request_nonce(body)
    if not self._is_protocol_oracle_eth(requester_eth):
      raise ValueError(f"Sender {requester_eth} is not an oracle.")

    job_id = self._normalize_dauth_job_id(body.get("job_id"))
    if not isinstance(body.get("job_secrets"), dict):
      raise ValueError("job_secrets must be a dictionary.")
    pointer = self.chainstore_hget(hkey=DEEPLOY_JOBS_CSTORE_HKEY, key=job_id)
    pipeline_cid = pointer.get("pipeline_cid") if isinstance(pointer, dict) else pointer
    if not pipeline_cid:
      raise ValueError(f"No persisted pipeline found for job {job_id}.")
    secret_bundle = self._build_secret_bundle_from_request(
      body,
      job_id,
      pipeline_cid,
    )
    # Core already rejects unversioned overwrites of a signed canonical bundle. Its pointer may arrive first.
    if ((isinstance(pointer, dict) and type(pointer.get("revision")) is int)
        or self.chainstore_hget(hkey=DAUTH_JOB_SECRET_REVISIONS_CSTORE_HKEY, key=job_id + "|repair_hold|" + pipeline_cid)):
      raise ValueError("This job requires lifecycle secret reconciliation.")
    if self.chainstore_hget(hkey=DEEPLOY_JOBS_CSTORE_HKEY, key=job_id) != pointer:
      raise ValueError("The job changed during secret reconciliation.")
    self._save_dauth_job_secret_bundle(job_id, secret_bundle)
    self.Pd(f"dAuth stored secret bundle for job {job_id} from oracle {requester}.")
    return {
      "status": "success",
      "job_id": job_id,
      self.const.BASE_CT.dAuth.DAUTH_NONCE: request_nonce,
    }

  def process_dauth_reconcile_secrets_request(self, body):
    """Merge and store secrets locally; return only redacted configs and CID."""
    requester, requester_eth = self._verify_signed_dauth_body(
      body, endpoint="reconcile_job_secrets", log_hash_sign_fails=False,
    )
    nonce = self._validate_dauth_secret_request_nonce(body)
    if not self._is_protocol_oracle_eth(requester_eth):
      raise ValueError("Secret reconciliation requires a protocol oracle.")
    if "operation" in body:
      return self.process_dauth_deployment_secrets_request(body, requester, nonce)
    job_id = self._normalize_dauth_job_id(body.get("job_id"))
    pipeline_cid, prior_pipeline = self._load_dauth_job_pipeline_record(job_id)
    if (
      not pipeline_cid or not isinstance(prior_pipeline, dict)
      or pipeline_cid != body.get("expected_pipeline_cid")
    ):
      raise ValueError("Persisted pipeline changed or is unavailable.")
    if prior_pipeline.get("DEEPLOY_SPECS", {}).get("secret_revision"):
      raise ValueError("Versioned jobs require lifecycle secret reconciliation.")
    if self._plugins_have_cockroachdb_instance(prior_pipeline.get("PLUGINS")):
      slots = saved_r1db_tunnel_slots(self._saved_r1db_allocation(prior_pipeline))
      if slots:
        scope = dict(job_id=job_id, app_id=prior_pipeline.get("NAME"), owner=prior_pipeline.get("OWNER"),
                     network=self.evm_network, previous_pipeline_cid=pipeline_cid, coordinator=requester,
                     previous_revision=prior_pipeline.get("DEEPLOY_SPECS", {}).get("revision", 0))
        self._failed_r1db_tunnel_fences(scope, slots, {})  # A legacy writer cannot republish an already-fenced slot.
    configs = body.get("pipeline_configs")
    if not isinstance(configs, dict) or not configs:
      raise ValueError("Target pipeline configs are required.")
    for config in configs.values():
      if (
        not isinstance(config, dict)
        or str(config.get("DEEPLOY_SPECS", {}).get("job_id")) != job_id
        or config.get("NAME") != prior_pipeline.get("NAME")
        or str(config.get("OWNER", "")).lower() != str(prior_pipeline.get("OWNER", "")).lower()
      ):
        raise ValueError("Pipeline job identity does not match persisted metadata.")
    aliases = {}
    for current, source in body.get("identity_aliases", []):
      if len(current) != 2 or len(source) != 2:
        raise ValueError("Invalid scale-up identity alias.")
      aliases[tuple(current)] = tuple(source)
    prior_bundle = self._load_dauth_job_secret_bundle(job_id)
    if prior_bundle is not None:
      prior_bundle = self._load_current_dauth_secret_bundle(job_id, pipeline_cid, prior_pipeline)
    configs, bundle = self._redact_pipeline_configs_and_build_secret_bundle(
      job_id, configs, prior_bundle, prior_pipeline=prior_pipeline,
      current_identity_aliases=aliases, issue_cstore_auth=False,  # Custody accepts already-authorized runner values.
    )
    if self._get_pipeline_from_cstore(job_id) != pipeline_cid:
      raise ValueError("Persisted pipeline changed during secret reconciliation.")
    # An old-style writer can be on a dAuth replica that has never seen the coordinator's repair.
    # Its authoritative old placement must still be licensed immediately before publication.
    if (self.chainstore_hget(hkey=DAUTH_JOB_SECRET_REVISIONS_CSTORE_HKEY, key=job_id + "|repair_hold|" + pipeline_cid)
        or any(self.bc.is_node_licensed(node_address=node) is not True for node in self._pipeline_runner_nodes(prior_pipeline))):
      raise ValueError("The previous placement requires a versioned deployment operation.")
    state = self.stage_job_pipeline_and_secrets(
      pipeline=next(iter(configs.values())), job_id=job_id, secret_bundle=bundle,
    )
    # Publication is final in this path; cleanup stays on the node that has
    # the bound bundle, without waiting for coordinator replica convergence.
    self.commit_staged_job_pipeline_and_secrets(state)
    return {
      "status": "success", "job_id": job_id,
      self.const.BASE_CT.dAuth.DAUTH_NONCE: nonce,
      "pipeline_configs": configs, "pipeline_cid": state["staged_cid"],
    }

  def _load_unversioned_runner_secret_bundle(self, job_id, requester):
    """
    Authorize a pre-lifecycle pipeline against its current CID and placement.

    Only the original raw-CID metadata format qualifies. Read local metadata and
    protected bundles, reject versioned/tombstoned records, and
    retain the existing exact-CID binding and generation-change checks.

    The pipeline document is read through ``_load_legacy_pipeline``: once per CID,
    on a helper thread, with the request waiting at most 0.25 s. Before that, every
    refused old-style request fetched and pinned the same immutable document on the
    single dAuth thread and queued every other dAuth request behind it.

    Parameters
    ----------
    job_id : str
      The normalized Deeploy job ID of a ``get_secrets`` request that carries no
      ``revision``.
    requester : str
      The verified node address that signed the request; it must be one of the
      nodes that run the existing pipeline.

    Returns
    -------
    dict
      The job's current dAuth secret bundle (``job_id``, ``job_secrets`` and the
      ``pipeline_cid`` it is bound to).

    Raises
    ------
    DauthRefused
      When the requester is not one of the nodes that run the pipeline: a verdict on the
      requester, also a ``ValueError``.
    ValueError
      When the job has no raw-CID pointer, the pipeline is versioned or belongs to
      another job, the stored bundle is missing,
      versioned, deleted or revoked, or does not match the job or the CID, a
      pre-CID bundle cannot be bound to the current placeholders or stored, or the
      pointer changed while the bundle was being bound.
    RuntimeError
      When the pipeline document is not available yet (retryable), the helper read
      thread cannot start, or the job's pointer changed after the bundle was loaded.

    Examples
    --------
    >>> self._load_unversioned_runner_secret_bundle("7", "0xai_RunnerNodeAddress")
    {'job_id': '7', 'job_secrets': {'ENV': {'TOKEN': '...'}}, 'pipeline_cid': 'QmLegacyPipeline'}
    """
    pipeline_cid = self.chainstore_hget(hkey=DEEPLOY_JOBS_CSTORE_HKEY, key=job_id)
    if not isinstance(pipeline_cid, str) or not pipeline_cid:
      raise ValueError("Secret revision is required or the existing pipeline is unavailable.")
    # Read the immutable document once per CID, off the request thread: refused old-style
    # requests used to fetch and pin it on the single dAuth thread every time.
    pipeline = self._load_legacy_pipeline(pipeline_cid)
    specs = pipeline.get("DEEPLOY_SPECS", {})
    if (not isinstance(specs, dict) or str(specs.get("job_id")) != job_id
        or "secret_revision" in specs or specs.get("revision", 0) != 0
        or pipeline.get("DEEPLOY_OPERATION") is not None):
      raise ValueError("Secret revision is required for this pipeline.")
    nodes = [self._normalize_node_address_for_compare(node) for node in self._pipeline_runner_nodes(pipeline)]
    if self._normalize_node_address_for_compare(requester) not in nodes:
      # A verdict on the requester (not in the job's placement), not a fault of this server.
      raise DauthRefused("Sender is not running the existing job.")
    bundle = self._load_current_dauth_secret_bundle(
      job_id, pipeline_cid, pipeline, require_unversioned=True,
    )
    if bundle.get("job_id") != job_id:
      raise ValueError("Existing secret bundle job identity mismatch.")
    # A versioned pointer must not become eligible merely by retaining its CID.
    if self.chainstore_hget(hkey=DEEPLOY_JOBS_CSTORE_HKEY, key=job_id) != pipeline_cid:
      raise RuntimeError("Existing pipeline generation changed during secret resolution.")
    return bundle

  def process_dauth_get_secret_request(self, body):
    requester, _ = self._verify_signed_dauth_body(body, endpoint="get_secrets")
    request_nonce = self._validate_dauth_secret_request_nonce(body)
    job_id = self._normalize_dauth_job_id(body.get("job_id"))

    if "revision" not in body:
      secret_bundle = self._load_unversioned_runner_secret_bundle(job_id, requester)
      revision = None
    else:
      revision = body["revision"]
      secret_bundle = self._load_revision_runner_secret_bundle(job_id, revision, requester)
      revision = revision.strip()
    encrypted_secret_bundle = self.bc.encrypt_str(
      str_data=self.json_dumps(secret_bundle),
      str_recipient=requester,
    )
    if not isinstance(encrypted_secret_bundle, str) or not encrypted_secret_bundle:
      raise ValueError(f"Failed to encrypt dAuth secrets for job {job_id}.")
    result = {
      "status": "success",
      "job_id": job_id,
      self.const.BASE_CT.dAuth.DAUTH_NONCE: request_nonce,
      "encrypted_secret_bundle": encrypted_secret_bundle,
    }
    if revision is not None:
      result["revision"] = revision
    return result

  def _load_revision_runner_secret_bundle(self, job_id, revision, requester):
    """
    Authorize one exact immutable revision without a current-bundle fallback.

    Reads the stored record of the job's secret revision and returns it to a requester that
    the revision's plan names. Nothing else is tried when the record is missing: the job's
    current bundle is never served in its place.

    Parameters
    ----------
    job_id : str
      The normalized Deeploy job ID.
    revision : str
      The secret revision the request names.
    requester : str
      The verified node address that signed the request.

    Returns
    -------
    dict
      The revision record without its `pipelines` plan.

    Raises
    ------
    DauthRefused
      When the revision was revoked, or the requester is not in the revision's plan: verdicts
      on the request, also ``ValueError``.
    ValueError
      When no revision is given, or the stored record is not a dict, names another job or
      revision, or has no plan.
    RuntimeError
      When this server holds no record for the revision (the requester may retry).

    Examples
    --------
    >>> self._load_revision_runner_secret_bundle("7", "op:deploy", "0xai_RunnerNodeAddress")
    {'job_id': '7', 'revision': 'op:deploy', 'job_secrets': {...}, 'pipeline_cid': 'Qm...'}
    """
    if not isinstance(revision, str) or not revision.strip():
      raise ValueError("Secret revision is required.")
    revision = revision.strip()
    key = "{}|{}".format(job_id, revision)
    revoked_key = key + "|revoked"
    if self.chainstore_hget(hkey=DAUTH_JOB_SECRET_REVISIONS_CSTORE_HKEY, key=revoked_key):
      # A verdict on the request (the revision was revoked on purpose), not a fault of this server.
      raise DauthRefused("dAuth secret revision has been revoked.")
    secret_bundle = self.chainstore_hget(
      hkey=DAUTH_JOB_SECRET_REVISIONS_CSTORE_HKEY, key=key,
    )
    if isinstance(secret_bundle, dict) and secret_bundle.get("revoked"):
      # The same verdict, read from the revoked record itself.
      raise DauthRefused("dAuth secret revision has been revoked.")
    if secret_bundle is None:
      raise RuntimeError("No dAuth secret bundle found for the requested revision.")
    if not isinstance(secret_bundle, dict):
      raise ValueError("Invalid dAuth secret revision record.")
    if secret_bundle.get("job_id") != job_id or secret_bundle.get("revision") != revision:
      raise ValueError("dAuth secret bundle revision identity mismatch.")
    repair = ":repair_v1:" in revision
    placements = "repair_pipelines" if repair else "pipelines"
    paid_create = "failed_create_pipelines" in secret_bundle
    r1db_scoped = R1DB_SCOPED_PIPELINES in secret_bundle
    replacing = paid_create or "replacement_pipelines" in secret_bundle or (
      r1db_scoped and "replacement_licenses" in secret_bundle
    )
    if replacing:
      placements = "failed_create_pipelines" if paid_create else "replacement_pipelines"
    if r1db_scoped:
      placements = R1DB_SCOPED_PIPELINES  # An older custodian cannot treat this grant as a whole-job bundle.
    if paid_create:
      source_id = secret_bundle.get("failed_create_source")
      if not isinstance(source_id, str) or not source_id:
        raise ValueError("The recovered grant has no failed source.")
      abandoned = source_id + ":deploy"
      key = job_id + "|" + abandoned
      marker = dict(job_id=job_id, revision=abandoned)
      if (self.chainstore_hget(hkey=DAUTH_JOB_SECRET_REVISIONS_CSTORE_HKEY, key=key + "|revoked") != marker
          or self.chainstore_hget(hkey=DAUTH_JOB_SECRET_REVISIONS_CSTORE_HKEY, key=key) != dict(marker, revoked=True)):
        raise ValueError("The recovered grant is awaiting verified source revocation.")
    pipelines = secret_bundle.get(placements)
    if not isinstance(pipelines, dict):
      raise ValueError("dAuth secret revision has no authorized pipeline plan.")
    normalized_requester = self._normalize_node_address_for_compare(requester)
    recipient = next((node for node in pipelines if self._normalize_node_address_for_compare(node) == normalized_requester), None)
    if recipient is None:
      raise DauthRefused("Sender is not authorized for the requested job revision.")
    if repair:
      # A previously staged replica must not release a renewed credential after another license or job transfer.
      grant = secret_bundle.get("repair_grant") or {}
      eth = self.bc.node_address_to_eth_address(requester)
      prior = grant.get("slots", {}).get(eth.lower())
      if (not prior or (prior.lower() != eth.lower() and self.bc.is_node_licensed(node_address_eth=prior) is not False)
          or self._current_repair_license(eth) != grant.get("licenses", {}).get(eth.lower())):
        raise ValueError("The recipient no longer owns the reviewed repair license.")
      self._check_repair_paid_job(job_id, grant["owner"], grant["slots"])
    if replacing:
      licenses = secret_bundle.get("replacement_licenses") or {}
      binding = licenses.get(recipient)
      if not binding or replacement_license_binding(self.bc, recipient) != binding:
        raise ValueError("The recipient no longer owns the reviewed replacement license.")
      owner = secret_bundle.get("replacement_owner")
      paid = replacement_paid_slots(self, job_id, owner, require_started=paid_create) if isinstance(owner, str) and owner else 0
      if paid < len(licenses):
        raise ValueError("The reviewed replacement no longer has its paid placement.")
      if paid > len(licenses):
        # Only the already published revision keeps its grant when capacity exceeds its reviewed placement.
        pointer = self.chainstore_hget(hkey=DEEPLOY_JOBS_CSTORE_HKEY, key=job_id)
        coordinator = pointer.get("coordinator") if isinstance(pointer, dict) else None
        specs = pipelines[recipient].get("DEEPLOY_SPECS", {})
        if (not isinstance(coordinator, str) or not coordinator or pointer.get("EE_SENDER") != coordinator
            or not revision.startswith(hashlib.sha256(coordinator.encode()).hexdigest()[:16] + "-")
            or pointer.get("job_id") != job_id or pointer.get("deleted") is not False
            or not revision.endswith(":deploy") or pointer.get("operation_id") != revision.removesuffix(":deploy")
            or pointer.get("revision") != specs.get("revision")
            or not self.bc.verify(pointer, return_full_info=True, log_hash_sign_fails=False).valid):
          raise ValueError("The reviewed replacement no longer has its paid placement.")
    result = {key: value for key, value in secret_bundle.items()
              if key not in (placements, "repair_grant", "repair_plan_cid", "replacement_licenses", "replacement_owner",
                             "failed_create_source", "r1db_rotation_plan_cid")}
    if r1db_scoped:
      result["job_secrets"] = self._r1db_recipient_secrets(pipelines[recipient], recipient, result["job_secrets"])
    return result

  def _r1db_recipient_secrets(self, config, recipient, secrets):
    """Keep another managed R1DB slot's connector out of this worker's response.

    Parameters
    ----------
    config, recipient, secrets
      The recipient's authenticated canonical config, exact address and custodied secret tree.

    Returns
    -------
    dict
      A detached response with all placeholder paths intact for runtime hydration.

    Examples
    --------
    >>> scoped = dauth._r1db_recipient_secrets(config, worker, bundle)  # doctest: +SKIP
    """
    scoped = self.deepcopy(secrets)  # Keep the canonical stored bundle intact for edits and other recipients.
    nodes = config["DEEPLOY_SPECS"]["current_target_nodes"]
    for path in self._iter_deeploy_dauth_placeholder_paths(config):
      if (len(path) != 9 or path[0] != "PLUGINS" or path[2] != "INSTANCES" or path[4] not in PER_NODE_CONFIG_KEYS
          or path[-2:] != ["ENV", "CF_TUNNEL_TOKEN"]
          or not self._is_cockroachdb_plugin_instance(config["PLUGINS"][path[1]]["INSTANCES"][path[3]])):
        continue
      if path[5] in ("byNode", "BY_NODE"):
        peer = self._normalize_node_address_for_compare(path[6])
      elif path[5] in ("byIndex", "BY_INDEX") and str(path[6]).isdigit() and int(path[6]) < len(nodes):
        peer = self._normalize_node_address_for_compare(nodes[int(path[6])])
      else:
        continue  # Scoped R1DB connectors use a worker or slot overlay.
      if peer != self._normalize_node_address_for_compare(recipient):
        self._set_dauth_secret_fragment_value(scoped, path, "")  # Core resolves the full shape before applying this worker's overlay.
    return scoped

  def process_dauth_reveal_secret_request(self, body):
    requester, requester_eth = self._verify_signed_dauth_body(body, endpoint="reveal_job_secrets")
    request_nonce = self._validate_dauth_secret_request_nonce(body)
    if not self._is_protocol_oracle_eth(requester_eth):
      raise ValueError(f"Sender {requester_eth} is not an oracle.")

    wallet_request = body.get("wallet_request")
    job_id = self._normalize_dauth_job_id(
      wallet_request.get("job_id") if isinstance(wallet_request, dict) else None
    )
    pipeline_cid, pipeline = self._load_dauth_job_pipeline_record(job_id)
    if not pipeline_cid or not isinstance(pipeline, dict):
      raise ValueError(f"No persisted pipeline found for job {job_id}.")
    self._verify_dauth_reveal_wallet_request(
      wallet_request=wallet_request,
      job_id=job_id,
      pipeline_cid=pipeline_cid,
      pipeline=pipeline,
    )
    secret_bundle = self._load_current_dauth_secret_bundle(
      job_id=job_id,
      pipeline_cid=pipeline_cid,
      pipeline=pipeline,
    )
    encrypted_secret_bundle = self.bc.encrypt_str(
      str_data=self.json_dumps(secret_bundle),
      str_recipient=requester,
    )
    if not isinstance(encrypted_secret_bundle, str) or not encrypted_secret_bundle:
      raise ValueError(f"Failed to encrypt dAuth secrets for job {job_id}.")
    return {
      "status": "success",
      "job_id": job_id,
      self.const.BASE_CT.dAuth.DAUTH_NONCE: request_nonce,
      "encrypted_secret_bundle": encrypted_secret_bundle,
    }

  def chainstore_store_dauth_request(
    self, 
    node_address : str, 
    node_address_eth : str, 
    dauth_data : dict,
    sender_nonce : str,
  ):
    """
    Set the chainstore data for the requester.
    
    
    """
    self.Pd("CSTORE dAuth request '{}' data for node {} ({})".format(
      sender_nonce, node_address, node_address_eth)
    )
    return
  
  def get_comms_hosts(self):
    """
    Return broker candidates starting with the next round-robin primary.

    Returns
    -------
    list of str
      Unique hosts in seed order, rotated to distribute primary allocations.
      An empty seed falls back to the configured single host.
    """
    key = self.cfg_comms_host_key
    seed_key = self.cfg_comms_host_seed_key
    if not hasattr(self, "mqtt_seed_index"):
      self.mqtt_seed_index = -1
    raw_comms_seed = self.os_environ.get(seed_key, "") or ""
    comms_seed = list(dict.fromkeys(raw_comms_seed.split()))

    if not comms_seed:
      return_value = (self.os_environ.get(key, "") or "").strip()
      self.P(f"No {seed_key} found, returning env {key}: {return_value}", color='r')
      return [return_value] if return_value else []
    # Preserve round-robin allocation while exposing the remaining seed order.
    self.mqtt_seed_index = (self.mqtt_seed_index + 1) % len(comms_seed)
    comms_seed = comms_seed[self.mqtt_seed_index:] + comms_seed[:self.mqtt_seed_index]
    if self.cfg_dauth_log_response:
      self.P(f"Comms seed for {seed_key}: {comms_seed}. Selected '{comms_seed[0]}' ({self.mqtt_seed_index})")
    return comms_seed


  def _init_dauth_mqtt_jwt(self):
    """Load the MQTT signing configuration for this issuer at startup.

    Use the node's scoped holder when available. Keep only the parsed key and
    refuse credential requests if a configured key cannot be loaded.

    Parameters
    ----------
    None

    Returns
    -------
    None
      The issuer retains the signing configuration in memory.

    Examples
    --------
    >>> plugin._init_dauth_mqtt_jwt()  # Called before the dAuth HTTP app starts.
    """
    if not self._is_admin_dauth_issuer():
      return  # Workload-local dAuth apps cannot use the signing key.
    environment = self.os_environ
    credentials = (runtime_dauth_credentials.get_dauth_credentials(self.global_shmem)
                   if runtime_dauth_credentials is not None else None)
    raw_key = credentials.get(MQTT_JWT_SIGNING_KEY) if credentials is not None else environment.get(MQTT_JWT_SIGNING_KEY)
    # Strip leading zeros before converting so even very long malformed values are bounded.
    minutes = (environment.get(MQTT_JWT_TTL) or "").strip().lstrip("0")
    ttl = int(minutes) if len(minutes) <= 2 and minutes.isascii() and minutes.isdecimal() else 0
    self._mqtt_jwt_ttl_minutes = ttl if 5 <= ttl <= _MQTT_JWT_DEFAULT_TTL else _MQTT_JWT_DEFAULT_TTL
    self._mqtt_jwt_private_key = None
    self._mqtt_jwt_key_invalid = False
    if raw_key not in (None, "", "null"):
      try:
        # Refuse the wrong encoding, zero and scalars outside the P-256 group.
        scalar = int(raw_key, 16) if isinstance(raw_key, str) and re.fullmatch(r"[0-9a-fA-F]{64}", raw_key) else 0
        if not 0 < scalar < _P256_ORDER:
          raise ValueError("Invalid P-256 scalar")
        self._mqtt_jwt_private_key = ec.derive_private_key(scalar, ec.SECP256R1())
      except ValueError:
        self._mqtt_jwt_key_invalid = True  # Never fall back to the seed password on a malformed key.
    if self._mqtt_jwt_key_invalid:
      status = "not issuing (invalid signing key)"
    else:
      status = "issuing" if self._mqtt_jwt_private_key is not None else "not issuing"
    self.P(f"dAuth MQTT JWT: {status}, TTL {self._mqtt_jwt_ttl_minutes} minutes.")


  def _issue_dauth_mqtt_login(self, requester_node_address, private_key):
    """Issue a broker login for a verified dAuth requester.

    Startups and renewals use the same case-sensitive username, expiry and signing key.

    Parameters
    ----------
    requester_node_address : str
      Verified requester address from a signed and admitted request.
    private_key : EllipticCurvePrivateKey
      Issuer's snapshotted P-256 signing key.

    Returns
    -------
    dict
      The broker username and its ES256 JWT password.

    Examples
    --------
    >>> # Issue a login only after the normal dAuth admission checks.
    """
    username = self.bc.maybe_add_prefix(requester_node_address)  # Keep the verified key's case and canonical prefix.
    if not re.fullmatch(r"0xai_[A-Za-z0-9_-]{44}", username):
      raise ValueError("The dAuth requester has no canonical MQTT identity.")
    expire = int(self.time()) + self._mqtt_jwt_ttl_minutes * 60  # JWT NumericDate is in seconds since the epoch.
    payload = json.dumps({"username": username, "exp": expire}, separators=(",", ":")).encode("ascii")
    signing_input = _MQTT_JWT_HEADER + b"." + urlsafe_b64encode(payload).rstrip(b"=")
    # cryptography emits DER, while JWT ES256 uses fixed-width, concatenated ECDSA components.
    r, s = decode_dss_signature(private_key.sign(signing_input, ec.ECDSA(hashes.SHA256())))
    signature = urlsafe_b64encode(r.to_bytes(32, "big") + s.to_bytes(32, "big")).rstrip(b"=")
    return {"EE_MQTT_USER": username, "EE_MQTT": (signing_input + b"." + signature).decode("ascii")}


  def fill_dauth_data(
    self,
    dauth_data,
    requester_node_address,
    is_node=False,
    sender_eth_address=None,
    requester_memory_secrets=False,
    requester_mqtt_jwt_key=False,
  ):
    """
    Fill data: put the settings of a served dAuth answer into its ``auth`` part.

    Adds the broker candidates, the universal env keys and the predefined keys. For a node it also
    adds the allowed senders (the oracles, then the whitelist), the node-only keys and the node tags.
    A protocol oracle (a node in the oracle registry that ``bc.get_oracles`` reads) also gets
    ``EE_SUPERVISOR=True`` and the supervisor keys; the dAuth-only keys go to it only when it is in
    the dAuth registry. When its request says that its client keeps memory-only secrets, and this node
    holds one, the oracle also gets the oracle-only secret, encrypted to its node key. Every other
    requester gets ``EE_SUPERVISOR=False`` and none of these.

    Parameters
    ----------
    dauth_data : dict
      The ``auth`` part of the answer, filled in place.
    requester_node_address : str
      The requester's node address.
    is_node : bool, optional
      True when the requester declared app, core and SDK versions (an edge node). Default False.
    sender_eth_address : str, optional
      The requester's ETH address, used for the dAuth registry check and the node tags.
    requester_memory_secrets : bool, optional
      True when the signed request carries ``sender_memory_secrets: true``, which means its client
      keeps memory-only secrets out of its environment and logs. Default False.
    requester_mqtt_jwt_key : bool, optional
      True when the signed startup request supports private intake of an encrypted MQTT signing key.

    Returns
    -------
    dict
      ``dauth_data``, filled.

    Raises
    ------
    TypeError
      When a configured auth key collection cannot be merged with the defaults, including a null value.

    Notes
    -----
    The stock issuer reads eligible credentials from one node-private grant snapshot when it is available.
    Other settings and the released environment-backed path use the configured environment sources.

    The oracle-only secret is read from this node's process memory (``BaseBlockEngine.oracle_secret``),
    not from its environment. A seed deleted it from its environment at start; any other dAuth server
    received it in its own start-up dAuth. A server that holds none sends no field at all, not None.
    The value is encrypted to the requester's node key, the key that signed the request, so only that
    oracle can read it: a replayed request, the network path and a client that logs the answer see
    ciphertext only. The field has no ``EE_`` prefix, so no client writes it to its environment. A
    client of an earlier release does not send the flag and so never receives the field: some earlier
    clients logged the whole answer.

    Examples
    --------
    >>> data = self.fill_dauth_data(
    ...   {}, "0xai_Oracle", is_node=True, sender_eth_address="0xE7h", requester_memory_secrets=True,
    ... )
    >>> data["EE_SUPERVISOR"], "oracle_r1fs_secret" in data   # an oracle, on a server that holds the secret
    (True, True)
    """
    dAuthCt = self.const.BASE_CT.dAuth
    
    ## TODO: review this section:
    ##         maybe we should NOT use the default values or maybe we should just use the default values
    lst_auth_env_keys = self.cfg_auth_env_keys
    lst_auth_node_only_keys = self.cfg_auth_node_env_keys
    dct_auth_predefined_keys = self.cfg_auth_predefined_keys
    
    default_env_keys = self.const.ADMIN_PIPELINE["DAUTH_MANAGER"]["AUTH_ENV_KEYS"]
    default_node_only_keys = self.const.ADMIN_PIPELINE["DAUTH_MANAGER"]["AUTH_NODE_ENV_KEYS"]
    default_predefined_keys = self.const.ADMIN_PIPELINE["DAUTH_MANAGER"]["AUTH_PREDEFINED_KEYS"]

    lst_auth_env_keys = list(set(lst_auth_env_keys + default_env_keys))
    lst_auth_node_only_keys = list(set(lst_auth_node_only_keys + default_node_only_keys))
    dct_auth_predefined_keys = {**dct_auth_predefined_keys, **default_predefined_keys}
    
    if lst_auth_env_keys is None:
      raise ValueError("No auth env keys defined (AUTH_ENV_KEYS==null). Please check the configuration!")
    
    if dct_auth_predefined_keys is None:
      raise ValueError("No predefined keys defined (AUTH_PREDEFINED_KEYS==null). Please check the configuration")
    
    full_whitelist = []
    oracles = []
    if is_node:
      ### get the mandatory oracles whitelist and populate answer  ###  
      oracles, oracles_names, oracles_eth = self.bc.get_oracles(include_eth_addrs=True)   
      if len(oracles_eth) > 0 and len(oracles) == 0:
        self.P(f"Oracle check failed: found ETH oracles {oracles_eth} but conversion to nodes failed.", color='r')
      else:
        self.Pd(f"Oracles on {self.evm_network}: {oracles_eth}")
      full_whitelist = [
        a + (f"  {b}" if len(b) > 0 else "") 
        for a, b in zip(oracles, oracles_names)
      ]
    
      # normally this used to be ran only if the current node is a seed oracle however
      # this means that auto-oracles will NOT send their whitelist (which where receved
      # from the seed oracle) to the other nodes thus creating a problem
      wl, aliases = self.bc.get_whitelist_with_names()
      for _node, _alias in zip(wl, aliases):
        if _node not in oracles:
          full_whitelist.append(_node + (f"  {_alias}" if len(_alias) > 0 else ""))
    # end if is_node
    
    dauth_data[dAuthCt.DAUTH_WHITELIST] = full_whitelist

    #####  finally prepare the env auth data #####

    environment = self.os_environ  # Use one snapshot for the ordinary grant settings.
    comm_key = self.cfg_comms_host_key
    comms_hosts = self.get_comms_hosts()
    comm_value = comms_hosts[0] if comms_hosts else None
    str_allocation_log = None
    if comm_key is not None and comm_value is not None:
      str_allocation_log = f"{comm_key}={comm_value}"
      dauth_data[comm_key] = comm_value
      dauth_data[self.cfg_comms_hosts_key] = comms_hosts
    else:
      self.P("No comms host pair found!", color='r')
    
    # first set is the universal (node, sdk, core) keys
    for key in lst_auth_env_keys:
      if key.startswith(dAuthCt.DAUTH_ENV_KEYS_PREFIX) and key not in lst_auth_node_only_keys:
        dauth_data[key] = environment.get(key)
        
    if is_node:
      # then set the node-only keys
      for key in lst_auth_node_only_keys:
        if key.startswith(dAuthCt.DAUTH_ENV_KEYS_PREFIX):
          dauth_data[key] = environment.get(key)
      # end for
    
    # overwrite the predefined keys
    for key in dct_auth_predefined_keys:
      dauth_data[key] = dct_auth_predefined_keys[key]

    omit_git_token = False  # A node override can suppress the optional grant without providing credential material.
    if is_node:
      tags = self.fetch_node_tags(node_address_eth=sender_eth_address)
      if isinstance(tags, dict):
        protected = STOCK_CREDENTIAL_KEYS | DAUTH_BROKER_PROFILE_KEYS | {
          comm_key, self.cfg_comms_hosts_key, self.cfg_comms_host_seed_key,  # Include configured routing aliases.
          MQTT_JWT_TTL,  # The issuer's startup setting takes precedence over requester tags.
        }
        for key, value in tags.items():
          if key == "EE_GITVER" and (value is None or isinstance(value, str) and not value.strip()):
            omit_git_token = True  # Preserve explicit per-node withholding after the private read below.
          if isinstance(key, str) and key.startswith(dAuthCt.DAUTH_ENV_KEYS_PREFIX) and key not in protected:
            dauth_data[key] = value

    # set supervisor secrets if this is a protocol oracle; dAuth-only secrets
    # are additionally gated by the dAuth oracle registry.
    requester_is_protocol_oracle = is_node and requester_node_address in oracles
    requester_is_dauth_oracle = False
    if requester_is_protocol_oracle:
      try:
        requester_is_dauth_oracle = self.bc.is_dauth_oracle(node_address_eth=sender_eth_address)
      except Exception as e:
        self.P(
          f"dAuth oracle check failed for {sender_eth_address}; omitting supervisor keys: {e}",
          color='r'
        )
      # end try

      dauth_data["EE_SUPERVISOR"] = True
      for key in self.cfg_supervisor_keys:
        if isinstance(key, str) and len(key) > 0:
          if key in (MQTT_JWT_SIGNING_KEY, MQTT_JWT_TTL):
            continue  # These settings are derived from the issuer's startup state below.
          if key in self.cfg_dauth_oracle_only_supervisor_keys and not requester_is_dauth_oracle:
            continue
          dauth_data[key] = environment.get(key)
        # end if
      # end for
      # The oracle-only secret, from this node's process memory and not from its environment (a seed deleted
      # it there at start). Sent only when the requester's client keeps it in memory too and this node holds one.
      oracle_secret = BaseBlockEngine.oracle_secret()
      if requester_memory_secrets and oracle_secret is not None:
        # Encrypted to the key that signed the request, so a replayed request or a copy of the answer gives no one
        # else the value; under a field without the EE_ prefix, which no client writes to its environment.
        dauth_data[dAuth.DAUTH_ORACLE_SECRET] = self.bc.encrypt_str(oracle_secret, requester_node_address)
    else:
      dauth_data["EE_SUPERVISOR"] = False
    # end set supervisor flag

    # Apply the fixed stock recipient tiers even when an override mentioned a more privileged key.
    allowed_credential_keys = SHARED_CREDENTIAL_KEYS
    if is_node:
      allowed_credential_keys |= NODE_CREDENTIAL_KEYS
    if requester_is_protocol_oracle:
      allowed_credential_keys |= ORACLE_CREDENTIAL_KEYS
    if requester_is_dauth_oracle:
      allowed_credential_keys |= {DAUTH_TUNNEL_KEY}
    for key in STOCK_CREDENTIAL_KEYS - allowed_credential_keys:
      dauth_data.pop(key, None)  # Keep fields outside the recipient's tier off the signed reply.

    # Registry-enabled dAuth managers on the admin pipeline may re-serve node-private credentials.
    if runtime_dauth_credentials is not None and self._is_admin_dauth_issuer():
      credentials = runtime_dauth_credentials.get_dauth_credentials(self.global_shmem)
      if credentials is not None:
        # Snapshot one grant generation. An absent value must never fall back to a stale local copy or tag.
        selected_keys = dauth_data.keys() & allowed_credential_keys
        values = credentials.snapshot(selected_keys)
        dauth_data.update({key: values.get(key) for key in selected_keys})

    git_token = dauth_data.get("EE_GITVER")
    if omit_git_token or not isinstance(git_token, str) or not git_token.strip():
      dauth_data.pop("EE_GITVER", None)  # Leave a recipient's local update configuration intact.
    # Keep local-only credentials and case variants out of configurable grant paths.
    for key in tuple(dauth_data):
      if not isinstance(key, str):
        continue
      canonical_key = key.upper()  # A configurable field cannot bypass the grant tier by changing case.
      if (canonical_key in STARTUP_CREDENTIAL_ENV_NAMES and key not in allowed_credential_keys
          or canonical_key.startswith("EE_MINIO_")):
        del dauth_data[key]  # Retain the existing exclusion of ordinary MinIO deployment settings too.

    # Apply the MQTT identity and signing grant after all configurable and private reply settings.
    dauth_data.pop(MQTT_JWT_TTL, None)
    if self._mqtt_jwt_key_invalid:
      raise ValueError("The dAuth MQTT signing key is invalid.")
    private_key = self._mqtt_jwt_private_key
    if private_key is not None:
      dauth_data.update(self._issue_dauth_mqtt_login(requester_node_address, private_key))
      if requester_is_protocol_oracle and MQTT_JWT_TTL in self.cfg_supervisor_keys:
        dauth_data[MQTT_JWT_TTL] = str(self._mqtt_jwt_ttl_minutes)
    else:
      # A non-seed without its signing grant must never forward its own node-specific password.
      broker_users = (environment.get("EE_MQTT_USER"), dauth_data.get("EE_MQTT_USER"))
      if any(isinstance(user, str) and user.startswith(BCct.ADDR_PREFIX) for user in broker_users):
        raise ValueError("The dAuth MQTT signing key is required for a per-node broker login.")
    if (requester_is_dauth_oracle and requester_mqtt_jwt_key is True
        and MQTT_JWT_SIGNING_KEY in self.cfg_supervisor_keys
        and MQTT_JWT_SIGNING_KEY in self.cfg_dauth_oracle_only_supervisor_keys):
      # The signed request names the only recipient that can decrypt the signing key.
      signing_grant = "null"
      if private_key is not None:
        raw_key = f"{private_key.private_numbers().private_value:064x}"
        try:
          signing_grant = self.bc.encrypt_str(str_data=raw_key, str_recipient=requester_node_address)
        except Exception:
          raise ValueError("Could not encrypt the dAuth MQTT signing key.") from None
        if not isinstance(signing_grant, str) or not signing_grant or signing_grant in (raw_key, "null"):
          raise ValueError("Could not encrypt the dAuth MQTT signing key.")
      dauth_data[MQTT_JWT_SIGNING_KEY] = signing_grant
    if self.cfg_dauth_log_response:
      self.P(f"DAuth returning comm server {dauth_data.get(comm_key)}, {str_allocation_log}")
    return dauth_data


  def _is_admin_dauth_issuer(self):
    """Check whether this plugin belongs to the node's administration pipeline.

    An administrator can configure an additional manager instance on the same pipeline.
    The endpoint also checks the node's dAuth registry membership.

    Parameters
    ----------
    None

    Returns
    -------
    bool
      True for a dAuth manager on the administration pipeline.

    Examples
    --------
    >>> # An instance of DAUTH_MANAGER in admin_pipeline is eligible.
    """
    identity = getattr(self, "unique_identification", None)  # Core supplies the pipeline, signature and instance ID.
    return identity is not None and identity[:2] == (CONST_ADMIN_PIPELINE_NAME, "DAUTH_MANAGER")  # The instance ID may vary.


  def fill_extra_info(
    self, 
    data : dict, 
    sender_eth_address : str, 
    body : dict,
    version_check_data : VersionCheckData
  ):
    """
    Fill the data with the extra information.
    """
    dAuthConst = self.const.BASE_CT.dAuth
    requester = body.get(self.const.BASE_CT.BCctbase.SENDER)

      
    data[dAuthConst.DAUTH_SERVER_INFO] = {
      dAuthConst.DAUTH_SENDER_ETH : sender_eth_address,
      dAuthConst.DAUTH_SENDER_TYPE : version_check_data.requester_type,
      dAuthConst.DAUTH_SERVER_IS_SEED : self.is_seed_node(),
      # "info" : str(version_check_data), 
    }

    if self.cfg_dauth_verbose:
      data[dAuthConst.DAUTH_REQUEST] = body

    return data
  
  
  def process_dauth_request(self, body):
    """
    Process a request for authentication data (`get_auth_data`).

    Checks, in this order and stopping at the first failure: the sender address and its ETH
    address, the signature, the declared versions, then whether the node is allowed (not
    revoked and licensed). An allowed requester gets the dAuth settings; any other gets an
    answer with `error` and no settings. A served answer can carry a non-critical note in
    `error` too, such as a version warning. A protocol oracle whose signed request carries
    ``sender_memory_secrets: true`` also gets the oracle-only secret this node holds in memory,
    encrypted to the key that signed the request (see `fill_dauth_data`).

    Parameters
    ----------
    body : dict
      The signed request: sender address and ETH address, nonce, alias and declared versions.

    Returns
    -------
    dict
      The answer: the `auth` part (the settings, or `error`) and the server information.

    Notes
    -----
    A refusal writes one line with the nonce, the shortened sender address, the alias, the
    shortened ETH address, the source address and the reason. The line is yellow when the
    reason is the server's verdict on the requester (declared versions the gate refuses, no
    license, revoked key) and red when the request could not be judged (wrong ETH address,
    bad signature, a check that failed on this server). Red lines are also copied to the
    error log.

    Examples
    --------
    >>> self.process_dauth_request(body)["auth"]["error"]   # a node without a license
    'Node not allowed to request auth data. node 0xUnlinked not allowed on mainnet'
    """
    error = None
    # A refusal is logged in red unless it is the server's verdict on the requester (set below).
    refusal_color = 'r'
    _non_critical_error = None
    requester_eth = None
    version_check_data = VersionCheckData(result=False, message="", requester_type=None)
        
    dAuthConst = self.const.BASE_CT.dAuth
    
    data = {
      dAuthConst.DAUTH_SUBKEY : {
        'error' : None,
      },
    }
    dct_dauth = data[dAuthConst.DAUTH_SUBKEY]
    
    sender_nonce = body.get(dAuthConst.DAUTH_NONCE)
    
    requester = body.get(self.const.BASE_CT.BCctbase.SENDER)
    requester_send_eth = body.get(self.const.BASE_CT.BCctbase.ETH_SENDER)
    requester_alias = body.get("sender_alias")
    
    sender_app_version = body.get(dAuthConst.DAUTH_SENDER_APP_VER)
    sender_core_version = body.get(dAuthConst.DAUTH_SENDER_CORE_VER)
    sender_sdk_version = body.get(dAuthConst.DAUTH_SENDER_SDK_VER)            
                
    if requester is None:
      error = 'No sender address in request.'
      
    if error is None:
      try:
        requester_eth = self.bc.node_address_to_eth_address(requester)
        if requester_eth != requester_send_eth:
          error = 'Sender eth address and recovered eth address do not match.'  
        else:
          self.Pd("dAuth req from '{}' <{}> | <{}>, app:{}, core:{}, sdk:{}".format(
            requester_alias, requester, requester_eth,
            sender_app_version, sender_core_version, sender_sdk_version
          ))
      except Exception as e:
        error = 'Error converting node address to eth address: {}'.format(e)
    
    ###### verify the request signature ######
    if error is None:
      verify_data = self.bc.verify(body, return_full_info=True)
      if not verify_data.valid:
        error = 'Invalid request signature: {}'.format(verify_data.message)

    ###### basic version checks ######
    if error is None:
      version_check_data : VersionCheckData = self.version_check(
        sender_app_version=sender_app_version,
        sender_core_version=sender_core_version,
        sender_sdk_version=sender_sdk_version
      )
      if not version_check_data.result:
        # not None means we have a error message
        error = 'Version check failed: {}'.format(version_check_data.message)
        # Yellow: a verdict on the versions a correctly signed request declares. The gate refuses below
        # a named minimum (or version data it cannot type), not at a distance from this server's release.
        refusal_color = 'y'
      elif version_check_data.message not in [None, '']:
        _non_critical_error = version_check_data.message

    is_requester_a_node = version_check_data.requester_type == dAuthConst.DAUTH_SENDER_TYPE_NODE
    
    ###### check if node_address is allowed ######   
    if error is None:
      allowed_to_dauth, message = self.check_if_node_allowed(
        node_address=requester, node_address_eth=requester_eth, 
        version_check_data=version_check_data, body=body, dauth_data=dct_dauth,
      )
      if not allowed_to_dauth:
        error = 'Node not allowed to request auth data. ' + message
        # No license or a revoked key is a correct verdict, logged in yellow so that the red
        # lines, which are copied to the error log, are left to faults. A check that failed
        # (None) stays red.
        refusal_color = 'r' if allowed_to_dauth is None else 'y'
    
    if False and hasattr(self, "DEBUG_BYPASS") and self.DEBUG_BYPASS:
      # this is a debug flag that allows us to bypass the node check
      # this is useful for testing
      if not allowed_to_dauth:
        self.Pd("DEBUG: Bypassing node check")
        allowed_to_dauth = True
        _non_critical_error = error + " (DEBUG: Bypassing node check)"
        error = None
    # end if DEBUG_BYPASS
    
    # Only an admitted signed request can select the MQTT-only response.
    mqtt_renewal = error is None and body.get(_MQTT_RENEWAL) is True
    if mqtt_renewal and self._mqtt_jwt_private_key is None:
      error = "MQTT JWT renewal is unavailable."  # A JWT renewal must never return a static password.

    ####### now we prepare env variables ########
    short_requester = requester[:8] + '...' + requester[-4:]
    short_eth = requester_eth[:6] + '...' + requester_eth[-4:]
    source_ip = self.get_request_client_ip()
    if error is not None:
      dct_dauth['error'] = error
      self.P("dAuth request '{}' failed for <{}>  '{}' (ETH: {}) from {}: {}".format(
        sender_nonce, short_requester, requester_alias, short_eth, source_ip, error), color=refusal_color
      )
    else:
      if mqtt_renewal:
        # Renewal uses the existing broker assignment and needs only the newly signed password and its username.
        data[dAuthConst.DAUTH_SUBKEY] = self._issue_dauth_mqtt_login(requester, self._mqtt_jwt_private_key)
      else:
        if _non_critical_error is not None:
          dct_dauth['error'] = _non_critical_error
          self.Pd("Non-critical error on request from {}: {}".format(requester, _non_critical_error))
        self.fill_dauth_data(
          dauth_data=dct_dauth, requester_node_address=requester, is_node=is_requester_a_node,
          # Only clients with private memory intake may receive the corresponding protected credential.
          requester_memory_secrets=body.get(dAuth.DAUTH_SENDER_MEMORY_SECRETS) is True,
          requester_mqtt_jwt_key=body.get(_MQTT_JWT_KEY_CAPABILITY) is True,
          sender_eth_address=requester_eth
        )
      self.P("dAuth req '{}' success for <{}> '{}' (ETH: {}) from {}".format(
        sender_nonce, short_requester, requester_alias, short_eth, source_ip)
      )
      if not mqtt_renewal:
        self.chainstore_store_dauth_request(
          node_address=requester, node_address_eth=requester_eth,
          dauth_data=data, sender_nonce=sender_nonce
        )

    if not mqtt_renewal:
      # Startups and pre-admission refusals retain the existing response metadata.
      self.fill_extra_info(
        data=data, body=body, sender_eth_address=requester_eth,
        version_check_data=version_check_data
      )
    return data


if __name__ == '__main__':
  import json
  import os

  import naeural_core.constants as ct
  from ratio1._ver import __VER__ as sdk_ver
  from naeural_core.main.ver import __VER__ as core_ver
  from constants import ADMIN_PIPELINE
  from naeural_core.utils.plugins_base.bc_wrapper import BCWrapper
  
    
  from ratio1.bc import DefaultBlockEngine
  from ratio1 import Logger
  from ver import __VER__ as ee_ver
  
  os.environ[ct.BASE_CT.dAuth.EvmNetData.DAUTH_URL_KEY] = 'N/A'
  
  l = Logger("DAUTH", base_folder=".", app_folder="_local_cache")
  bc_eng = DefaultBlockEngine(
    log=l, name="dr1s-db-1",
    config={"PEM_FILE" : "dr1s-db-1.pem"},
  )
  
  bc = BCWrapper(bc_eng, owner=l)
  
  
  # os.environ['EE_EVM_NET'] = 'testnet'
  eng = _DauthMixin()
  eng.DEBUG_BYPASS = True
  eng.const = ct
  eng.bc = bc
  eng.evm_network = bc.get_evm_network()
  eng.cfg_dauth_verbose = True
  eng.P = l.P
  eng.json_dumps = json.dumps
  eng.ee_ver = ee_ver
  eng.ee_core_ver = core_ver
  eng.ee_sdk_ver = sdk_ver
  eng.os_environ = os.environ
  eng.cfg_auth_env_keys = ADMIN_PIPELINE["DAUTH_MANAGER"]["AUTH_ENV_KEYS"]
  eng.cfg_auth_predefined_keys = ADMIN_PIPELINE["DAUTH_MANAGER"]["AUTH_PREDEFINED_KEYS"]
  eng.cfg_auth_node_env_keys = ADMIN_PIPELINE["DAUTH_MANAGER"]["AUTH_NODE_ENV_KEYS"]
  
  l.P("Starting dAuth Mixin. is_seed_node: {}".format(eng.is_seed_node()))
  
  request_sdk = {
      "sender_alias": "test1",
      "nonce": "a14473a1",
      "sender_app_ver": None,
      "sender_sdk_ver": "2.6.29",
      "sender_core_ver": None,
      "EE_SIGN": "MEQCIAnXNWxcskr_2zj5kGRFQobJdDVovA57J_WMphFIOCf7AiAkDE7P446N4mQCAO2OAnQvW7PCdLNsRsHvGkBEz-BL4Q==",
      "EE_SENDER": "0xai_AjcIThkOqrPlp35-S8czHUOV-y4mnhksnLs8NGjTbmty",
      "EE_ETH_SENDER": "0x13Dc6Ee23D45D1e4bF0BDBDf58BFdF24bB077e69",
      "EE_ETH_SIGN": "0xBEEF",
      "EE_HASH": "e6a3f87d035b632c119cf1cacf02fcda79887fa24b3fa6355f6ec26b6c6cae70"
  }
  
  request_bad_node = {
      "nonce": "74c4629f",
      "sender_app_ver": "2.7.27",
      "sender_sdk_ver": "2.7.27",
      "sender_core_ver": "7.6.61",
      "sender_alias": "test1",
      "EE_SIGN": "MEUCIEmnPjCNwsSAlGANkT16IWMV4clYY4RoistByxIBIqJaAiEAsVSFSa3gip4TtiV-35PAjYZLVAdcIjJOJIT7_L4BxUI=",
      "EE_SENDER": "0xai_AlgFNEkQMDvLLKW4EzxPN038XCH3vAC8ClO73LbG7N8K",
      "EE_ETH_SENDER": "0x2f7B47edF44a1eD1ED04099F1beaf1aCb8176498",
      "EE_ETH_SIGN": "0xBEEF",
      "EE_HASH": "6e8b5267f163d7bdb476cbb75d305c755bfb9534be7aee9083c142d9d371de9c"
    }
  
  good_request = {
    "nonce": "a780cbf5",
    "sender_app_ver": "2.8.90",
    "sender_sdk_ver": "3.3.7",
    "sender_core_ver": "7.7.1",
    "sender_alias": "aid01",
    "EE_SIGN": "MEQCIDm0tMGaXCbd27cvy8Yv6u1PRXbE869C7ae-lT57H3V6AiBBkNJPJgdgHzESvaoRmR8WQeunALkicWsIigfxb0to_Q==",
    "EE_SENDER": "0xai_A74xZKZJa4LekjvJ6oJz29qxOOs5nLClXAZEhYv59t3Z",
    "EE_ETH_SENDER": "0x37379B80c7657620E5631832c4437B51D67A88cB",
    "EE_ETH_SIGN": "0xBEEF",
    "EE_HASH": "850c7a12fa7e6d3fe4216613bc8fea67c8d94721d5e18aa3f944f2df970c0c36"
  }

  
  
  request_faulty = {
    "EE_SENDER" : "0xai_AjcIThkOqrPlp35-S8czHUOV-y4mnhksnLs8NGjTbmty",
  }
  
  # res = eng.process_dauth_request(request_faulty)
  res = eng.process_dauth_request(request_sdk)
  # res = eng.process_dauth_request(request_bad)
  l.P(f"Result:\n{json.dumps(res, indent=2)}")
