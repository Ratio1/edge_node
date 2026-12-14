"""Fence a moved R1DB slot with its existing provider tunnel."""

import base64
import binascii
import hashlib
import json
import re


R1DB_TUNNEL_ROTATION = "r1db_tunnel_rotation_v1"
R1DB_TUNNEL_ROTATION_PHASE = R1DB_TUNNEL_ROTATION + "_"
R1DB_TUNNEL_ROTATIONS = "r1db_tunnel_rotations"
R1DB_TUNNELS_DISCONNECTED = "r1db_tunnels_disconnected"
R1DB_TUNNEL_FINGERPRINTS = "r1db_tunnel_fingerprints"
R1DB_SCOPED_PIPELINES = "r1db_scoped_pipelines"
_REGISTRY = "tunnels_manager_secrets"
_ACCOUNT = re.compile(r"[0-9a-f]{32}")
_UUID = re.compile(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}")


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
    changed[provider_id] = dict(index=index, node=node, alias=alias, hostname=tunnel["originHostname"],
                                public_endpoint=tunnel.get("publicEndpoint"))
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
    raise ValueError("Save the job owner's Cloudflare tunnel management credentials in Tunnels before moving an R1DB slot.")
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
    result = response.json()  # HTTP and envelope success are both required, even when DELETE has no result.
    if 200 <= response.status_code < 300 and isinstance(result, dict) and result.get("success") is True:
      return result.get("result")
  except Exception:
    pass  # Lower-level errors could contain credential-bearing bodies or headers.
  raise RuntimeError("Cloudflare could not confirm the R1DB tunnel operation.")


def rotate_r1db_tunnels(requests, base_url, access, moves, secrets, previous, *, disconnected=False):
  """Preflight the whole allocation, revoke old connectors, and read new tokens.

  Parameters
  ----------
  requests, base_url, access, moves, secrets, previous
    HTTP client, provider URL, owner account/key, verified moves, staged secrets and saved credential digests.
  disconnected : bool, optional
    A durable completion proof permits only read-only token recovery.

  Returns
  -------
  dict
    Provider-issued replacement tokens, keyed by their verified tunnel IDs.

  Examples
  --------
  >>> tokens = rotate_r1db_tunnels(requests, url, access, moves, secrets, fingerprints)  # doctest: +SKIP
  """
  account, key = access
  if not isinstance(secrets, dict) or set(secrets) != set(moves) or not isinstance(previous, dict) or set(previous) != set(moves):
    raise ValueError("R1DB rotation does not have the complete staged slot credentials.")
  urls, rows, expected = {}, {}, {}
  for provider_id, move in moves.items():
    url = f"{base_url.rstrip('/')}/client/v4/accounts/{account}/cfd_tunnel/{provider_id}"
    row = provider_call(requests, "get", url, key)
    meta = row.get("metadata") if isinstance(row, dict) else None
    aliases = [item.get("name") for item in (meta.get("aliases") or []) if isinstance(item, dict)] if isinstance(meta, dict) else []
    if (not isinstance(meta, dict) or row.get("id") != provider_id or row.get("deleted_at") is not None
        or row.get("config_src") != "local" or not isinstance(row.get("name"), str)
        or not row["name"].startswith(("r1db-internal-", "cockroachdb-internal-"))
        or meta.get("creator") != "ratio1" or meta.get("type") != "tcp"
        or (move["alias"] != meta.get("alias") and move["alias"] not in aliases)
        or move["hostname"] != meta.get("dns_name")
        or (move.get("public_endpoint") and move["public_endpoint"] not in (meta.get("tcp_public_endpoint"), meta.get("dns_name")))):
      raise ValueError("The provider tunnel does not match the saved R1DB slot.")
    expected[provider_id] = base64.b64decode(secrets[provider_id], validate=True)
    if len(expected[provider_id]) != 32:
      raise ValueError("The staged R1DB tunnel secret is invalid.")
    # Prove the saved job actually held this provider credential, or that this exact operation rotated it already.
    current = tunnel_token_secret(provider_call(requests, "get", f"{url}/token", key), account, provider_id)
    if current != expected[provider_id] and (disconnected or hashlib.sha256(current).hexdigest() not in previous[provider_id]):
      raise ValueError("The provider credential differs from the saved R1DB slot and its staged rotation.")
    urls[provider_id], rows[provider_id] = url, meta
  tokens = {}
  for provider_id, url in urls.items():
    if not disconnected:
      provider_call(requests, "patch", url, key, {"tunnel_secret": secrets[provider_id]})  # Retry the same secret.
      token = provider_call(requests, "get", f"{url}/token", key)
      if tunnel_token_secret(token, account, provider_id) != expected[provider_id]:
        raise RuntimeError("Cloudflare did not return the staged R1DB credential.")
      provider_call(requests, "patch", url, key, {"metadata": dict(rows[provider_id], tunnel_token=token)})
      provider_call(requests, "delete", f"{url}/connections", key)  # Drop all old connectors before releasing any token.
    token = provider_call(requests, "get", f"{url}/token", key)
    if tunnel_token_secret(token, account, provider_id) != expected[provider_id]:
      raise RuntimeError("The confirmed R1DB tunnel credential changed at the provider.")
    tokens[provider_id] = token
  return tokens
