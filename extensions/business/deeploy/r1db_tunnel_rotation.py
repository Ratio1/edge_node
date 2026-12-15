"""Fence a moved R1DB slot with its existing provider tunnel."""

import base64
import binascii
import hashlib
import json
import re


R1DB_TUNNEL_ROTATION = "r1db_tunnel_rotation_v1"
R1DB_TUNNEL_ROTATION_PHASE = R1DB_TUNNEL_ROTATION + "_"
R1DB_TUNNEL_GUARDED_PHASE = "r1db_tunnel_guarded_v1_"
R1DB_TUNNEL_ROTATIONS = "r1db_tunnel_rotations"
R1DB_TUNNELS_DISCONNECTED = "r1db_tunnels_disconnected"
R1DB_TUNNEL_FINGERPRINTS = "r1db_tunnel_fingerprints"
R1DB_TUNNEL_WRITE_INTENT = "r1db_tunnel_write_intent"
R1DB_SCOPED_PIPELINES = "r1db_scoped_pipelines"
_REGISTRY = "tunnels_manager_secrets"
_ACCOUNT = re.compile(r"[0-9a-f]{32}")
_UUID = re.compile(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}")


class R1DBTunnelPreflightError(ValueError):
  """A definite, credential-free refusal of the R1DB provider prerequisites."""


class R1DBTunnelStageObserved(RuntimeError):
  """A read found the operation's staged secret already active at the provider."""


def saved_r1db_tunnel_slots(allocation):
  """Project stable provider identities from a stored R1DB allocation.

  Parameters
  ----------
  allocation : dict or None
    Authenticated saved slot allocation, including older allocation formats.

  Returns
  -------
  dict
    Public tunnel identities keyed by provider ID.

  Examples
  --------
  >>> saved_r1db_tunnel_slots(None)
  {}
  """
  tunnels = (allocation or {}).get("internalTunnels") or ()
  return {row.get("tunnelId") or row.get("id"): dict(index=row["index"], alias=row.get("alias"),
          hostname=row.get("originHostname"), public_endpoint=row.get("publicEndpoint"))
          for row in tunnels if isinstance(row, dict) and type(row.get("index")) is int
          and isinstance(row.get("tunnelId") or row.get("id"), str)}


def failed_r1db_tunnel_fences(records, scope, slots, read_plan, authenticate):
  """Find the newest verified failed cutover for each slot of the current publication.

  Parameters
  ----------
  records, scope, slots, read_plan, authenticate
    Operation snapshots, current publication identity, saved slot identities and history accessors.

  Returns
  -------
  dict
    Affected provider IDs mapped to signed operation and credential digest.

  Examples
  --------
  >>> failed_r1db_tunnel_fences([], {}, {}, None, None)
  {}
  """
  identity = ("app_id", "network", "previous_pipeline_cid", "previous_revision", "previous_secret_revision")
  candidates = [row for row in records if isinstance(row, dict) and row.get("phase") == "completed"
                and row.get("outcome") == "failed" and row.get("replacement_mode") == "force_edit_v1"
                and row.get(R1DB_TUNNEL_ROTATION) is True and row.get(R1DB_TUNNELS_DISCONNECTED) is True
                and isinstance(row.get(R1DB_TUNNEL_FINGERPRINTS), dict)
                and slots.keys() & row[R1DB_TUNNEL_FINGERPRINTS].keys()
                and type(row.get("target_revision")) is int and str(row.get("job_id")) == str(scope["job_id"])
                and str(row.get("owner", "")).lower() == str(scope.get("owner", "")).lower()
                and all(row.get(field) == scope.get(field) for field in identity)]
  fences = {}
  for row in sorted(candidates, key=lambda value: value["target_revision"], reverse=True):
    relevant = slots.keys() & (row[R1DB_TUNNEL_FINGERPRINTS].keys() - fences.keys())
    if not relevant or not authenticate(row):
      continue
    plan = read_plan(row)  # Only authenticated rows can cause a private plan lookup.
    if not isinstance(plan, dict):
      raise RuntimeError("The preceding R1DB cutover plan is unavailable.")
    for provider_id in relevant:
      prior = (plan.get(R1DB_TUNNEL_ROTATIONS) or {}).get(provider_id)
      digest = row[R1DB_TUNNEL_FINGERPRINTS][provider_id]
      if (isinstance(prior, dict) and all(prior.get(key) == value for key, value in slots[provider_id].items() if key != "node")
          and isinstance(digest, str) and re.fullmatch(r"[0-9a-f]{64}", digest)):
        fences[provider_id] = (row, digest)
  return fences


def require_r1db_fence_coverage(fences, rotations, slots):
  """Require a fresh Force edit to replace every already-fenced slot.

  Parameters
  ----------
  fences, rotations, slots : dict
    Verified failed cutovers, proposed moves and current cluster slot identities.

  Returns
  -------
  None
    Raises if the proposed operation would leave a known slot unavailable.

  Examples
  --------
  >>> require_r1db_fence_coverage({}, {}, {})
  """
  missing = sorted(slots[provider_id]["index"] for provider_id in fences.keys() - rotations.keys())
  if missing:
    listed = ", ".join(map(str, missing))
    raise ValueError(f"Review a Force edit that replaces the fenced R1DB cluster slot(s) {listed} before updating this job.")


def moved_r1db_tunnels(allocation, previous):
  """Select the saved internal tunnels whose ordered worker slots change.

  Parameters
  ----------
  allocation, previous
    Validated target allocation and previous ordered nodes.

  Returns
  -------
  dict
    Provider IDs mapped to the signed plan's public slot identities.

  Examples
  --------
  >>> moved_r1db_tunnels({'nodeOrder': ['a'], 'internalTunnels': []}, ['a'])
  {}
  """
  saved = saved_r1db_tunnel_slots(allocation)
  changed = {}
  used_ids = []
  for tunnel in allocation["internalTunnels"]:
    provider_id = tunnel.get("tunnelId") or tunnel.get("id")
    used_ids.append(provider_id)  # Check the whole allocation for a shared provider resource.
    index = tunnel["index"]
    node = allocation["nodeOrder"][index - 1]
    if node == previous[index - 1]:
      continue
    alias = tunnel.get("alias")
    if (not isinstance(provider_id, str) or not _UUID.fullmatch(provider_id)
        or tunnel.get("id") not in (None, provider_id) or not isinstance(alias, str)
        or not alias or len(alias) > 256  # Older aliases can embed the dashboard's draft ID, which is not the paid job ID.
        or not isinstance(tunnel["originHostname"], str)):
      raise ValueError("The saved R1DB slot has no verified internal tunnel identity for this job.")
    changed[provider_id] = dict(saved[provider_id], node=node)
  for provider_id in changed:
    if used_ids.count(provider_id) != 1 or any(
        provider_id in (item.get("tunnelId"), item.get("id"))
        for item in (allocation.get("clientTunnel") or {}, allocation.get("dashboardTunnel") or {})
    ):
      raise ValueError("R1DB Force edit requires a dedicated internal tunnel for each moved slot.")
  return changed


def r1db_tunnel_access(plugin, owner):
  """Read the job owner's existing oracle-only provider settings.

  Parameters
  ----------
  plugin, owner
    Oracle plugin and authenticated escrow owner.

  Returns
  -------
  tuple
    Provider account ID and private management credential.

  Examples
  --------
  >>> account, credential = r1db_tunnel_access(oracle, owner)  # doctest: +SKIP
  """
  wallet = plugin.bc.eth_addr_to_checksum_address(owner)  # The Tunnel Manager keys by the recovered wallet.
  settings = plugin.chainstore_hget(hkey=_REGISTRY, key=wallet)
  account = settings.get("cloudflare_account_id") if isinstance(settings, dict) else None
  key = settings.get("cloudflare_api_key") if isinstance(settings, dict) else None
  if (not isinstance(account, str) or not _ACCOUNT.fullmatch(account)
      or not isinstance(key, str) or not re.fullmatch(r"[!-~]{1,256}", key)):
    raise R1DBTunnelPreflightError("Save the job owner's Cloudflare tunnel management credentials in Tunnels before moving an R1DB slot.")
  return account, key


def tunnel_token_secret(token, account, provider_id):
  """Extract the stable secret from a token for the exact provider resource.

  Parameters
  ----------
  token, account, provider_id : str
    Provider-issued connector token and the expected account and tunnel IDs.

  Returns
  -------
  bytes
    Binary tunnel secret for an identity match.

  Examples
  --------
  >>> raw_secret = tunnel_token_secret(token, account_id, tunnel_id)  # doctest: +SKIP
  """
  try:
    claims = json.loads(base64.b64decode(token, validate=True))  # cloudflared's provider token uses fields a, t and s.
    if claims["a"] == account and claims["t"] == provider_id:
      secret = base64.b64decode(claims["s"], validate=True)
      if len(secret) >= 32:
        return secret
  except (TypeError, ValueError, UnicodeError, KeyError, binascii.Error):
    pass
  raise ValueError("The R1DB connector credential does not match the saved provider tunnel.")


def provider_call(requests, method, url, key, payload=None):
  """Require a successful provider reply without exposing request or response data.

  Parameters
  ----------
  requests, method, url, key, payload
    HTTP client, method, exact resource URL, management credential and optional JSON body.

  Returns
  -------
  object
    Cloudflare result after an explicit success acknowledgement.

  Examples
  --------
  >>> row = provider_call(requests, 'get', provider_url, management_key)  # doctest: +SKIP
  """
  try:
    response = getattr(requests, method)(url, headers={"Authorization": f"Bearer {key}", "Accept": "application/json"},
                                         json=payload, timeout=(3, 8), allow_redirects=False)
    status = response.status_code
  except Exception:
    raise RuntimeError("Cloudflare could not confirm the R1DB tunnel operation.") from None
  if method == "get" and status in (400, 401, 403, 404, 410):
    # A refused read is conclusive before cutover. The caller still accounts for earlier writes.
    if status in (401, 403):
      raise R1DBTunnelPreflightError("Cloudflare denied access to the saved R1DB tunnel. Check the job owner's Cloudflare credentials and permissions in Tunnels.")
    if status in (404, 410):
      raise R1DBTunnelPreflightError("Cloudflare could not find the saved R1DB tunnel in the owner's account. Check the saved tunnel in Tunnels.")
    raise R1DBTunnelPreflightError("Cloudflare refused the saved R1DB tunnel lookup. Check the job owner's account and tunnel in Tunnels.")
  try:
    result = response.json()  # HTTP and envelope success are both required, even when DELETE has no result.
    if 200 <= status < 300 and isinstance(result, dict) and result.get("success") is True:
      return result.get("result")
  except Exception:
    pass  # Lower-level errors could contain credential-bearing bodies or headers.
  raise RuntimeError("Cloudflare could not confirm the R1DB tunnel operation.")


def rotate_r1db_tunnels(requests, base_url, access, moves, secrets, previous, *, disconnected=False, stopping=None,
                        preflight_only=False, preflight=None):
  """Preflight the whole allocation, revoke old connectors, and read new tokens.

  Parameters
  ----------
  requests, base_url, access, moves, secrets, previous
    HTTP client, provider URL, owner account/key, verified moves, staged secrets and saved credential digests.
  disconnected : bool, optional
    A durable completion proof permits only read-only token recovery.
  stopping : callable, optional
    Check whether the owning coordinator is stopping before each provider request.
  preflight_only : bool, optional
    Validate every moved slot and return the checked provider state for the first cutover.
  preflight : tuple, optional
    Checked provider state from the immediately preceding read-only attempt.

  Returns
  -------
  dict or tuple
    Replacement tokens keyed by verified tunnel ID, or checked state for a read-only preflight.

  Examples
  --------
  >>> tokens = rotate_r1db_tunnels(requests, url, access, moves, secrets, fingerprints)  # doctest: +SKIP
  """
  account, key = access
  if not isinstance(secrets, dict) or set(secrets) != set(moves) or not isinstance(previous, dict) or set(previous) != set(moves):
    raise R1DBTunnelPreflightError("R1DB rotation does not have the complete staged slot credentials.")

  def request(method, url, payload=None):
    # Graceful shutdown leaves no provider attempt running behind a new coordinator instance.
    if stopping and stopping():
      raise RuntimeError("The R1DB tunnel coordinator is stopping.")
    return provider_call(requests, method, url, key, payload)

  if preflight is None:
    urls, rows, expected = {}, {}, {}

    def check_slot(provider_id, move):
      url = f"{base_url.rstrip('/')}/client/v4/accounts/{account}/cfd_tunnel/{provider_id}"
      row = request("get", url)
      meta = row.get("metadata") if isinstance(row, dict) else None
      aliases = [item.get("name") for item in (meta.get("aliases") or []) if isinstance(item, dict)] if isinstance(meta, dict) else []
      if (not isinstance(meta, dict) or row.get("id") != provider_id or row.get("deleted_at") is not None
          or row.get("config_src") != "local" or not isinstance(row.get("name"), str)
          or not row["name"].startswith(("r1db-internal-", "cockroachdb-internal-"))
          or meta.get("creator") != "ratio1" or meta.get("type") != "tcp"
          or (move["alias"] != meta.get("alias") and move["alias"] not in aliases)
          or move["hostname"] != meta.get("dns_name")
          or (move.get("public_endpoint") and move["public_endpoint"] not in (meta.get("tcp_public_endpoint"), meta.get("dns_name")))):
        raise R1DBTunnelPreflightError("The provider tunnel does not match the saved R1DB slot.")
      try:
        expected[provider_id] = base64.b64decode(secrets[provider_id], validate=True)
        if len(expected[provider_id]) != 32:
          raise ValueError("Invalid staged credential length.")
      except (TypeError, ValueError):
        raise R1DBTunnelPreflightError("The staged R1DB tunnel credential is invalid.") from None
      token = request("get", f"{url}/token")
      try:
        current = tunnel_token_secret(token, account, provider_id)
      except ValueError:
        raise R1DBTunnelPreflightError("Cloudflare returned a credential for a different R1DB tunnel.") from None
      if preflight_only and current == expected[provider_id]:
        raise R1DBTunnelStageObserved("The staged R1DB credential is already active at Cloudflare.")
      # Prove the saved job held this credential, or that this exact operation rotated it already.
      if current != expected[provider_id] and (disconnected or hashlib.sha256(current).hexdigest() not in previous[provider_id]):
        raise R1DBTunnelPreflightError("The provider credential differs from the saved R1DB slot and its staged rotation.")
      urls[provider_id], rows[provider_id] = url, meta

    failure = None
    for provider_id, move in moves.items():
      try:
        check_slot(provider_id, move)
      except R1DBTunnelStageObserved:
        raise  # Evidence of any earlier write takes precedence over a refused read on another slot.
      except Exception as exc:
        if not preflight_only:
          raise
        if failure is None or isinstance(exc, R1DBTunnelPreflightError):
          failure = exc
    if failure is not None:
      raise failure
    if preflight_only:
      return urls, rows, expected  # The coordinator persists the write intent before consuming this state.
  else:
    urls, rows, expected = preflight
  tokens = {}
  for provider_id, url in urls.items():
    if not disconnected:
      request("patch", url, {"tunnel_secret": secrets[provider_id]})  # Retry the same secret.
      token = request("get", f"{url}/token")
      if tunnel_token_secret(token, account, provider_id) != expected[provider_id]:
        raise RuntimeError("Cloudflare did not return the staged R1DB credential.")
      request("patch", url, {"metadata": dict(rows[provider_id], tunnel_token=token)})
      request("delete", f"{url}/connections")  # Drop all old connectors before releasing any token.
    token = request("get", f"{url}/token")
    if tunnel_token_secret(token, account, provider_id) != expected[provider_id]:
      raise RuntimeError("The confirmed R1DB tunnel credential changed at the provider.")
    tokens[provider_id] = token
  return tokens
