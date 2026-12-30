"""RM-095 phase 2, RM-107: the engagement a tenant job runs inside; strict values and stored records.

An engagement is immutable: the only change after creation is a revoke. Its hash covers every
field a launch will rely on, with documents by SHA-256 (never by reference, so a re-upload of the
same bytes is the same engagement). RM-107 (`redmesh.engagement/2`): the tenant contract is the
permission, so there is no separate authorization document or typed signer; the engagement carries
a set of titled documents (RM-125: every test and both run modes are allowed, so it picks neither). The on-chain anchor is not part of the
row: until a registry function exists every engagement's anchor is `pending`, and the follow-up
keeps it in its own record so an anchor write can never race a revoke.
"""
from datetime import datetime, timezone
from ipaddress import IPv4Address, IPv4Network
import re
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from .assets import (_normalize_host, canonical_digest, canonical_uuid, cidr_hosts, is_ipv4, normalize_cidr,
                     normalize_ipv4, normalize_name, normalize_target, target_hosts, valid_digest)
from .contacts import valid_email, valid_phone
from .identity import canonical_account_id
from ..constants import FEATURE_CATALOG, GRAYBOX_PROBE_REGISTRY
from ..models.engagement import Contact, EngagementContext

# `agreement`: signed between the client and the Super-Tenant (RoE, SOW, contract annex, permission
# letter; the title says which). `third_party_consent`: a hosting, cloud or MSSP consent.
DOCUMENT_KINDS = ("agreement", "other", "third_party_consent")
MAX_ENGAGEMENT_DOCUMENTS = 20
_DOCUMENT_TITLE_MAX = 200
_DOCUMENT_COMMENT_MAX = 2000
SCAN_MODES = ("connect", "syn")  # launch vocabulary; an engagement no longer picks (RM-125)
# The asset kinds an engagement owns (RM-107). Scan categories mirror
# `services.scan_strategy.SCAN_STRATEGIES` (not imported: it loads the workers); a model asset's
# tests are the Model Testing question sets.
_KIND_CATEGORIES = {"network": ("service", "web", "correlation"), "webapp": ("graybox",)}
ENGAGEMENT_ASSET_KINDS = ("model", "network", "webapp")
MAX_ENGAGEMENT_ASSETS = 64
_ASSET_NAME_MAX = 200
# RM-125: /3 drops the per-engagement test, scan-mode and run-mode picks (every test, both run modes).
# RM-128: /4 drops the rules of engagement and the network assets' authorized ports.
# RM-251: /5 brought the authorized ports and tests back, one pair on the engagement. RM-277: /6 puts them on
# each asset entry. The schema follows the keys a row holds (D-10): none anywhere is `/4`, read as scope
# "all"; both on the engagement is `/5` (legacy, read-only: each asset's scope is derived from it); the keys
# on every asset is `/6`, and every new row. Engagement-level plus asset keys, or a mix of assets, is refused.
HASH_SCHEMA = "redmesh.engagement/6"
HASH_SCHEMA_V5 = "redmesh.engagement/5"
HASH_SCHEMA_V4 = "redmesh.engagement/4"
MAX_SCOPE_ENTRIES = 64
_TEST_ID = re.compile(r"[a-z0-9][a-z0-9_.-]{0,63}")
# v1 fields a v2 row can never carry: their presence means a v1 record (refused, never migrated).
_V1_FIELDS = ("engagement_kind", "roe_document", "authorization_document")

_CONTEXT_TEXT = ("client_name", "engagement_code", "primary_objective", "secondary_objective",
                 "scope_rationale", "data_classification", "asset_exposure", "methodology")
_CONTACT_FIELDS = ("name", "email", "phone", "role")
_CONTEXT_TEXT_MAX = 500
_DOC_TEXT = ("store", "ref", "filename", "mime", "uploaded_at", "uploaded_by")
_DOCUMENT_LABELS = ("document_id", "kind", "title", "comment")
_INSTANT = "%Y-%m-%dT%H:%M:%SZ"


class EngagementInvalid(ValueError):
  """A refused engagement value; `code` is the 400 error the caller sees."""

  def __init__(self, code):
    super().__init__(code)
    self.code = code


def feature_ids_for_kind(kind):
  if kind == "model":
    # Imported here: the catalog loads the probe cases, which the record validator never needs.
    from ..model_testing.catalog import MODEL_TEST_CATALOG
    return tuple(test_set["id"] for test_set in MODEL_TEST_CATALOG)
  if kind == "webapp":
    # RM-277: the graybox probe families (the probe methods, without the leading underscore).
    return tuple(entry["key"].lstrip("_") for entry in GRAYBOX_PROBE_REGISTRY) + ("graybox_weak_auth",)
  categories = _KIND_CATEGORIES.get(kind, ())
  return tuple(item["id"] for item in FEATURE_CATALOG if item["category"] in categories)


def normalize_authorized_ports(value):
  """RM-251: `"all"` or the ranges as stored: `[start, end]` within 1-65535, sorted and merged."""
  if value == "all":
    return value
  if not isinstance(value, list) or not 1 <= len(value) <= MAX_SCOPE_ENTRIES:
    raise EngagementInvalid("authorized_ports_invalid")
  merged = []
  for entry in value:
    if (not isinstance(entry, (list, tuple)) or len(entry) != 2 or any(type(port) is not int for port in entry)
        or not 1 <= entry[0] <= entry[1] <= 65535):
      raise EngagementInvalid("authorized_ports_invalid")
  for start, end in sorted(tuple(entry) for entry in value):
    if merged and start <= merged[-1][1] + 1:
      merged[-1][1] = max(merged[-1][1], end)
    else:
      merged.append([start, end])
  return merged


def normalize_authorized_tests(value, kinds=None):
  """RM-251: `"all"` or the catalogue ids, sorted. With `kinds` (the asset kind) each id must be valid
  for one of them; without, the shape only (a catalogue change never makes a record unreadable)."""
  if value == "all":
    return value
  if (not isinstance(value, list) or not 1 <= len(value) <= MAX_SCOPE_ENTRIES
      or any(not isinstance(test, str) or not _TEST_ID.fullmatch(test) for test in value)):
    raise EngagementInvalid("authorized_tests_invalid")
  if kinds is not None and not set(value) <= {test for kind in kinds for test in feature_ids_for_kind(kind)}:
    raise EngagementInvalid("authorized_tests_unknown")
  return sorted(set(value))


_SCOPE_KEYS = ("authorized_ports", "authorized_tests")
# RM-281: a rules-of-engagement key of an asset entry. Stored only when not the default (`allowed`).
CREDENTIAL_ATTEMPTS = "credential_attempts"
_CREDENTIAL_VALUES = ("allowed", "auth_only")
# RM-281 Phase 2: webapp entries only; stored only as `true` (absent = false).
ALLOW_UNAUTHENTICATED = "allow_unauthenticated"
# RM-281 launcher refusal, kept by RM-164 for the rollout (`ROE_ENFORCEMENT_ROLLED_OUT`).
ROE_ENFORCEMENT_UNAVAILABLE = "roe_enforcement_unavailable"
# RM-164: the one safety profile a launch may name (absent = none); `roe_strict` is the whole RoE profile.
ROE_STRICT = "roe_strict"
SAFETY_PROFILES = ("", ROE_STRICT)


# RM-165: an asset entry named in the engagement but not launchable until a superseding engagement clears it.
# Stored only as `true` (absent = false).
CONDITIONAL = "conditional"
# RM-165: the engagement-level RoE keys, each absent at its default and hashed only when present (`/6` rows only).
ROE_RECORD_KEYS = ("exclusions", "window_tz", "declared_source_ips")
EXCLUSION_KINDS = ("cidrs", "domains", "hosts")
MAX_EXCLUSIONS = 256
MAX_DECLARED_SOURCE_IPS = 32
_EXCLUSION_CIDR_PREFIXES = (8, 32)
# UTC itself is the absent default; its aliases are refused so the zone the client signed is never ambiguous.
_UTC_ALIASES = ("Etc/UTC", "Etc/UCT", "Etc/Universal", "Etc/Zulu", "UCT", "Universal", "Zulu", "GMT", "GMT0",
                "GMT+0", "GMT-0", "Greenwich", "Etc/GMT", "Etc/GMT0", "Etc/GMT+0", "Etc/GMT-0", "Etc/Greenwich")
_LOCAL_TIME = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}")


def normalize_exclusions(value):
  """RM-165: `{hosts?, domains?, cidrs?}` sorted and unique, empty lists dropped; None when nothing is excluded
  (the absent default). `hosts` are exact IPv4 or hostnames, `domains` DNS names (each with its subdomains),
  `cidrs` canonical IPv4 networks /8 to /32; at most 256 entries in total."""
  if value is None:
    return None
  if not isinstance(value, dict) or not set(value) <= set(EXCLUSION_KINDS) or any(
      not isinstance(entries, list) for entries in value.values()):
    raise EngagementInvalid("exclusions_invalid")
  if sum(len(entries) for entries in value.values()) > MAX_EXCLUSIONS:
    raise EngagementInvalid("exclusions_invalid")
  rules = {}
  try:
    for kind in EXCLUSION_KINDS:
      entries = value.get(kind) or []
      if any(not isinstance(entry, str) for entry in entries):
        raise ValueError("Invalid exclusion")
      if kind == "cidrs":
        entries = [normalize_cidr(entry, _EXCLUSION_CIDR_PREFIXES) for entry in entries]
      else:
        entries = [_normalize_host(entry) for entry in entries]
        if kind == "domains" and any(is_ipv4(entry) for entry in entries):
          raise ValueError("Invalid exclusion")
      if entries:
        rules[kind] = sorted(set(entries))
  except (ValueError, UnicodeError):
    raise EngagementInvalid("exclusions_invalid") from None
  return rules or None


def host_excluded(host, exclusions):
  """RM-165: whether `host` (an IPv4 or a lowercase name) is excluded; `domains` match on a label boundary."""
  if not exclusions:
    return False
  host = host.lower()
  if host in exclusions.get("hosts", ()):
    return True
  if is_ipv4(host):
    address = IPv4Address(host)
    return any(address in IPv4Network(cidr) for cidr in exclusions.get("cidrs", ()))
  return any(host == domain or host.endswith("." + domain) for domain in exclusions.get("domains", ()))


def cidr_expansion(cidr, exclusions):
  """RM-165: the hosts a CIDR asset scans: its usable hosts minus every excluded one, in address order."""
  return [host for host in cidr_hosts(cidr) if not host_excluded(host, exclusions)]


def target_excluded(target, exclusions):
  """RM-165 write check: an address, pin, vhost or URL host that is excluded, or a CIDR wholly excluded."""
  if "cidr" in target:
    return not cidr_expansion(target["cidr"], exclusions)
  return any(host_excluded(host, exclusions) for host in target_hosts(target))


def normalize_window_tz(value):
  """RM-165: an IANA zone name, None for the absent default (`UTC`, or nothing). UTC aliases are refused."""
  if value in (None, "", "UTC"):
    return None
  if (not isinstance(value, str) or len(value) > 64 or value in _UTC_ALIASES
      or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_+-]*(?:/[A-Za-z0-9_+-]+){0,2}", value)):
    raise EngagementInvalid("window_tz_invalid")
  try:
    ZoneInfo(value)
  except (ZoneInfoNotFoundError, ValueError, OSError):
    raise EngagementInvalid("window_tz_invalid") from None
  return value


def _local_instant(value, zone):
  """A `Z` instant as `normalize_instant`; with a zone, a local wall time converted to UTC, refused when the
  DST change makes it not exist (gap) or exist twice (fold)."""
  if zone is None or not isinstance(value, str) or not _LOCAL_TIME.fullmatch(value):
    return normalize_instant(value)
  try:
    naive = datetime.strptime(value, "%Y-%m-%dT%H:%M:%S")
  except ValueError:
    raise EngagementInvalid("window_invalid") from None
  first, second = naive.replace(tzinfo=zone, fold=0), naive.replace(tzinfo=zone, fold=1)
  instant = first.astimezone(timezone.utc)
  if first.utcoffset() != second.utcoffset() or instant.astimezone(zone).replace(tzinfo=None) != naive:
    raise EngagementInvalid("window_local_time_invalid")
  return instant.strftime(_INSTANT)


def normalize_local_window(valid_from, valid_until, window_tz):
  """RM-165: `normalize_window` where, with `window_tz` (normalized), each end may be a local wall time."""
  zone = ZoneInfo(window_tz) if window_tz else None
  start, end = _local_instant(valid_from, zone), _local_instant(valid_until, zone)
  return normalize_window(start, end)


def normalize_declared_source_ips(value):
  """RM-165: 1-32 canonical global IPv4 addresses in address order; None (no source check) when empty."""
  if value is None or value == []:
    return None
  try:
    if not isinstance(value, list) or len(value) > MAX_DECLARED_SOURCE_IPS or len(set(value)) != len(value):
      raise ValueError("Invalid source IPs")
    addresses = [normalize_ipv4(entry) for entry in value]
    if not all(IPv4Address(entry).is_global for entry in addresses):
      raise ValueError("Invalid source IPs")
  except (ValueError, TypeError):
    raise EngagementInvalid("declared_source_ips_invalid") from None
  return sorted(addresses, key=IPv4Address)


_ROE_NORMALIZERS = {"exclusions": normalize_exclusions, "window_tz": normalize_window_tz,
                    "declared_source_ips": normalize_declared_source_ips}


def _roe_keys_valid(row):
  """RM-165: the engagement RoE keys only on a `/6` row, each in its stored (never default) form."""
  present = [key for key in ROE_RECORD_KEYS if key in row]
  if not present:
    return True
  if "authorized_tests" in row or not all("authorized_tests" in entry for entry in row["assets"]):
    return False
  try:
    return all(row[key] is not None and _ROE_NORMALIZERS[key](row[key]) == row[key] for key in present)
  except EngagementInvalid:
    return False


def is_conditional(entry):
  """RM-165: whether an engagement asset entry waits for a confirmation; absent is false."""
  return entry.get(CONDITIONAL) is True


def check_conditional_cleared(assets, superseded, documents):
  """RM-165: an entry the superseded engagement held conditional may drop the flag only when `documents` carry
  an `agreement` whose SHA-256 the superseded engagement does not hold (the recorded confirmation)."""
  held = {entry["asset_id"] for entry in superseded.get("assets", ()) if is_conditional(entry)}
  if not any(entry["asset_id"] in held and not is_conditional(entry) for entry in assets):
    return
  known = {document["sha256"] for document in superseded.get("documents", ())}
  if not any(document["kind"] == "agreement" and document["sha256"] not in known for document in documents):
    raise EngagementInvalid("confirmation_document_required")


def scope_keys(kind):
  """RM-277: the scope keys an asset entry of `kind` carries; only a network asset has ports."""
  return _SCOPE_KEYS if kind == "network" else _SCOPE_KEYS[1:]


def scope_of(entry):
  """RM-277: `(authorized_ports, authorized_tests)` of an asset entry; a `/4` entry (no scope keys) is `all`."""
  return entry.get("authorized_ports", "all"), entry.get("authorized_tests", "all")


def credential_attempts_of(entry):
  """RM-281: the credential attempts an asset entry allows, `allowed` when it does not name the key."""
  return entry.get(CREDENTIAL_ATTEMPTS, "allowed")


def asset_allows_unauthenticated(entry):
  """RM-281: whether an asset entry allows an unauthenticated scan; absent is false (RM-273 Phase 3 calls this)."""
  return entry.get(ALLOW_UNAUTHENTICATED) is True


def effective_credential_attempts(safety_profile, auth_mode, asset_value):
  """RM-164: `auth_only` under `roe_strict` or `auth_mode none`; else the asset key; else `allowed`.

  The stricter source wins. Fail closed: a value this node does not know reads as `auth_only`.
  """
  if safety_profile == ROE_STRICT or auth_mode == "none":
    return "auth_only"
  return "allowed" if asset_value in (None, "allowed") else "auth_only"


def roe_of(entry):
  """RM-281: the non-default rules-of-engagement keys of an asset entry (the pack's third scope element).
  RM-165: `conditional` too, so the pack binds it and a draft passes it on to activation."""
  return {key: entry[key] for key in (CREDENTIAL_ATTEMPTS, ALLOW_UNAUTHENTICATED, CONDITIONAL) if key in entry}


def derive_scope(ports, tests, kind):
  """RM-251 legacy: one asset's `(authorized_ports, authorized_tests)` from the engagement-level pair.
  Ports bind network assets only. The tests are the listed ids valid for the kind (the old `graybox`
  id is every webapp family); a restricted list holding none for the kind is `[]`: nothing authorized."""
  if tests != "all":
    ids = set(feature_ids_for_kind(kind))
    tests = sorted(({test for test in tests if test in ids} | (ids if kind == "webapp" and "graybox" in tests else set())))
  return (ports if kind == "network" else "all"), tests


def asset_scope(row, entry):
  """The scope of `entry` in the engagement `row`: its own keys, or (a `/5` row) derived from the row's."""
  if "authorized_tests" in row:
    return derive_scope(row["authorized_ports"], row["authorized_tests"], entry["kind"])
  return scope_of(entry)


def with_scope(entry, scope=None):
  """RM-277: the entry with the scope keys its kind carries: `scope` (`(ports, tests)`) if given, else its own, `all` where it had none."""
  scope = scope_of(entry) if scope is None else scope
  return {**entry, **dict(zip(_SCOPE_KEYS, scope))} if entry["kind"] == "network" else {
    **{key: value for key, value in entry.items() if key != "authorized_ports"}, "authorized_tests": scope[1]}


def _legacy_scope_valid(row):
  """RM-251: the engagement-level pair, both keys or neither, in the stored form."""
  if ("authorized_ports" in row) != ("authorized_tests" in row):
    return False
  try:
    ports, tests = row.get("authorized_ports", "all"), row.get("authorized_tests", "all")
    return normalize_authorized_ports(ports) == ports and normalize_authorized_tests(tests) == tests
  except EngagementInvalid:
    return False


def _row_scope_valid(row):
  """The schema rule: the pair on the engagement (`/5`) or the keys on every asset (`/6`), never both."""
  assets = row["assets"]
  return _legacy_scope_valid(row) and _scope_uniform(assets) and not (
    "authorized_tests" in row and any("authorized_tests" in entry for entry in assets))


def _scope_uniform(assets):
  """Every asset carries its scope keys or none does (the schema follows them)."""
  return len({"authorized_tests" in entry for entry in assets}) <= 1


def ports_outside(ports, authorized):
  """RM-251: the `[start, end]` ranges of `ports` (a set) that `authorized` (ranges) does not cover."""
  stray = sorted(port for port in ports if not any(start <= port <= end for start, end in authorized))
  ranges = []
  for port in stray:
    if ranges and port == ranges[-1][1] + 1:
      ranges[-1][1] = port
    else:
      ranges.append([port, port])
  return ranges


def engagement_id_for(request_id):
  return "en_" + canonical_uuid(request_id)


def valid_engagement_id(value):
  if not isinstance(value, str) or not value.startswith("en_"):
    return False
  try:
    return engagement_id_for(value[3:]) == value
  except ValueError:
    return False


def _context_text(value):
  if not isinstance(value, str):
    raise EngagementInvalid("context_invalid")
  value = value.strip()
  if len(value) > _CONTEXT_TEXT_MAX or any(ord(ch) < 32 and ch not in "\n\t" for ch in value):
    raise EngagementInvalid("context_invalid")
  return value


def _contact(value):
  if value is None:
    return None
  if not isinstance(value, dict) or not set(value) <= set(_CONTACT_FIELDS):
    raise EngagementInvalid("context_invalid")
  contact = Contact(**{key: _context_text(value.get(key, "")) for key in _CONTACT_FIELDS})
  # RM-132: a contact's e-mail and phone have a format; the code stays `context_invalid`.
  if (contact.email and not valid_email(contact.email)) or (contact.phone and not valid_phone(contact.phone)):
    raise EngagementInvalid("context_invalid")
  return None if contact.is_empty() else contact


def normalize_context(value):
  """Today's `EngagementContext`, strictly: known keys, strings only (never `str(None)`), bounded."""
  if value is None:
    value = {}
  if (not isinstance(value, dict)
      or not set(value) <= {*_CONTEXT_TEXT, "point_of_contact", "emergency_contact", "allow_private_targets"}
      or not isinstance(value.get("allow_private_targets", False), bool)):
    raise EngagementInvalid("context_invalid")
  text = {key: _context_text(value[key]) for key in _CONTEXT_TEXT if key in value}
  context = EngagementContext(**text, allow_private_targets=value.get("allow_private_targets", False))
  context.point_of_contact = _contact(value.get("point_of_contact"))
  context.emergency_contact = _contact(value.get("emergency_contact"))
  if context.validate():
    raise EngagementInvalid("context_invalid")
  return context.to_dict()


def normalize_instant(value):
  """A UTC instant in one canonical form, seconds precision, so equal windows hash equally."""
  if not isinstance(value, str) or not re.fullmatch(
      r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,6})?(Z|\+00:00)", value):
    raise EngagementInvalid("window_invalid")
  try:
    instant = datetime.fromisoformat(value.replace("Z", "+00:00"))
  except ValueError:
    raise EngagementInvalid("window_invalid") from None
  return instant.astimezone(timezone.utc).strftime(_INSTANT)


def normalize_window(valid_from, valid_until):
  start, end = normalize_instant(valid_from), normalize_instant(valid_until)
  if not start < end:
    raise EngagementInvalid("window_invalid")
  return start, end


def normalize_document_labels(kind, title, comment):
  """A document's kind, title and comment as stored and hashed; every refusal is `document_invalid`."""
  if kind not in DOCUMENT_KINDS:
    raise EngagementInvalid("document_invalid")
  try:
    title = normalize_name(title, _DOCUMENT_TITLE_MAX)
  except (ValueError, TypeError):
    raise EngagementInvalid("document_invalid") from None
  if not isinstance(comment, str):
    raise EngagementInvalid("document_invalid")
  # Line breaks and tabs are allowed in a comment; every other control is refused, as in a title
  # (checked before the strip, which would silently drop a leading or trailing one).
  if any((ord(ch) < 32 and ch not in "\n\t\r") or 127 <= ord(ch) <= 159 or ch == "\ufeff" for ch in comment):
    raise EngagementInvalid("document_invalid")
  comment = comment.strip()
  if len(comment) > _DOCUMENT_COMMENT_MAX:
    raise EngagementInvalid("document_invalid")
  return {"kind": kind, "title": title, "comment": comment}


def signed_flag(ref):
  """RM-410. `{"changed_after_signing": True}` when a file reference or row carries the label, else nothing: a clean
  file and one stored before the label carry no key."""
  return {"changed_after_signing": True} if ref.get("changed_after_signing") is True else {}


def valid_doc_ref(value, *, labels=False, stored=False):
  """`labels`: the RM-107 kind, title and comment ride on the reference (an uploaded document, not
  yet numbered). `stored` accepts extra keys: a later release (RM-068) may add some to a document it
  wrote."""
  keys = {*_DOC_TEXT, "sha256", "size_bytes", *(_DOCUMENT_LABELS[1:] if labels else ())}
  if isinstance(value, dict):
    keys |= set(signed_flag(value))
  if not (isinstance(value, dict) and (set(value) >= keys if stored else set(value) == keys)
          and all(isinstance(value[key], str) and value[key] for key in _DOC_TEXT)
          and valid_digest(value["sha256"])
          and type(value["size_bytes"]) is int and value["size_bytes"] > 0):
    return False
  if not labels:
    return True
  try:
    return normalize_document_labels(value["kind"], value["title"], value["comment"]) == {
      key: value[key] for key in _DOCUMENT_LABELS[1:]}
  except EngagementInvalid:
    return False


def engagement_asset_id_for(index):
  """`ea_<n>`, numbered from 1 in the order the assets were given at creation (as documents are)."""
  return "ea_%d" % (index + 1)


def valid_asset_id(value):
  """`ta_<uuid>`, as `tenant_assets.valid_asset_id` (not imported: that module imports this one)."""
  try:
    return isinstance(value, str) and value.startswith("ta_") and canonical_uuid(value[3:]) == value[3:]
  except ValueError:
    return False


def normalize_asset_requests(value, keep_all=False):
  """RM-125 phase 2b: the public request form, each entry `{asset_id}` and, RM-277, the asset's
  `authorized_ports` and `authorized_tests` (shape only, kept when restricted, so an "all" request
  replays as before the scope; `keep_all`: an explicit "all" stays, a draft's reset of a held asset).
  RM-281: `credential_attempts` follows the same rule (`allowed` is its default). RM-300: an explicit
  `allow_unauthenticated` is always kept (`false` opts a newly picked webapp asset out of the write-time default).

  Pure (no store read): this is what the replay intent covers. The target, name and kind are never
  sent; `build_engagement_assets` copies them from the registered asset at write time.
  """
  if not isinstance(value, list) or not 1 <= len(value) <= MAX_ENGAGEMENT_ASSETS:
    raise EngagementInvalid("engagement_asset_invalid")
  requests = []
  for entry in value:
    if (not isinstance(entry, dict) or "asset_id" not in entry or not set(entry) <= {"asset_id", *_SCOPE_KEYS, CREDENTIAL_ATTEMPTS, ALLOW_UNAUTHENTICATED, CONDITIONAL}
        or not valid_asset_id(entry["asset_id"])):
      raise EngagementInvalid("engagement_asset_invalid")
    request = {"asset_id": entry["asset_id"]}
    if CREDENTIAL_ATTEMPTS in entry:
      if entry[CREDENTIAL_ATTEMPTS] not in _CREDENTIAL_VALUES:
        raise EngagementInvalid("credential_attempts_invalid")
      if keep_all or entry[CREDENTIAL_ATTEMPTS] != "allowed":
        request[CREDENTIAL_ATTEMPTS] = entry[CREDENTIAL_ATTEMPTS]
    if ALLOW_UNAUTHENTICATED in entry:
      if not isinstance(entry[ALLOW_UNAUTHENTICATED], bool):
        raise EngagementInvalid("allow_unauthenticated_invalid")
      request[ALLOW_UNAUTHENTICATED] = entry[ALLOW_UNAUTHENTICATED]
    if CONDITIONAL in entry:  # RM-165: the same rule, `false` its default
      if not isinstance(entry[CONDITIONAL], bool):
        raise EngagementInvalid("conditional_invalid")
      if keep_all or entry[CONDITIONAL]:
        request[CONDITIONAL] = entry[CONDITIONAL]
    for key, normalize in zip(_SCOPE_KEYS, (normalize_authorized_ports, normalize_authorized_tests)):
      if key in entry and (keep_all or normalize(entry[key]) != "all"):
        request[key] = normalize(entry[key])
    requests.append(request)
  if len({request["asset_id"] for request in requests}) != len(requests):
    raise EngagementInvalid("engagement_asset_invalid")
  return requests


def build_engagement_assets(requests, lookup):
  """The stored entries for normalized `requests`, in order. `lookup(asset_id)` answers the
  registered asset row or raises (the administration's `asset_not_found` / `asset_archived`).

  The kind is the target's. RM-277: each entry carries the scope keys of its kind (`all` unless the
  request restricts them); ports on a non-network asset and tests outside the kind are refused.
  """
  assets = []
  for index, request in enumerate(requests):
    row = lookup(request["asset_id"])
    target = row["target"]
    if "authorized_ports" in request and target["kind"] != "network":
      raise EngagementInvalid("authorized_ports_invalid")
    if CREDENTIAL_ATTEMPTS in request and target["kind"] == "model":
      raise EngagementInvalid("credential_attempts_invalid")
    if ALLOW_UNAUTHENTICATED in request and target["kind"] != "webapp":
      raise EngagementInvalid("allow_unauthenticated_invalid")
    # RM-300: a newly picked webapp asset (a registered row, no `engagement_asset_id`) allows an anonymous scan unless
    # the request says `false`; a held entry keeps what it stores, so a pre-release row keeps no key = not allowed.
    allow_default = row.get(ALLOW_UNAUTHENTICATED, target["kind"] == "webapp" and "engagement_asset_id" not in row)
    assets.append({
      "engagement_asset_id": engagement_asset_id_for(index), "asset_id": row["asset_id"],
      "display_name": row["display_name"], "kind": target["kind"], "target": target,
      "target_digest": row["target_digest"],
      # A held draft entry keeps its stored scope unless the request names it; a registered asset starts "all".
      **{key: request.get(key, row.get(key, "all")) for key in scope_keys(target["kind"])},
      # RM-281: the same, stored only when not `allowed`.
      **({CREDENTIAL_ATTEMPTS: "auth_only"} if request.get(CREDENTIAL_ATTEMPTS, credential_attempts_of(row)) == "auth_only" else {}),
      **({ALLOW_UNAUTHENTICATED: True} if request.get(ALLOW_UNAUTHENTICATED, allow_default) is True else {}),
      # RM-165: a held copy keeps `conditional` unless the request clears it.
      **({CONDITIONAL: True} if request.get(CONDITIONAL, row.get(CONDITIONAL)) is True else {})})
    normalize_authorized_tests(assets[-1]["authorized_tests"], {target["kind"]})
  if len({entry["target_digest"] for entry in assets}) != len(assets):
    raise EngagementInvalid("engagement_asset_invalid")
  return assets


def check_credential_attempts(raw, assets, held=()):
  """RM-281: no silent default on a newly picked asset. `raw` is the validated request entries and `assets`
  their copies (the request has no kind, and the normal form drops `allowed`). Each network or webapp entry
  must name the key unless its asset is in `held` (a draft keeps a held copy); a model entry must not.
  `allow_unauthenticated`, even `false`, is refused on any entry that is not a webapp."""
  kinds = {entry["asset_id"]: entry["kind"] for entry in assets}
  for entry in raw:
    if ALLOW_UNAUTHENTICATED in entry and kinds[entry["asset_id"]] != "webapp":
      raise EngagementInvalid("allow_unauthenticated_invalid")
    if kinds[entry["asset_id"]] == "model":
      if CREDENTIAL_ATTEMPTS in entry:
        raise EngagementInvalid("credential_attempts_invalid")
    elif CREDENTIAL_ATTEMPTS not in entry and entry["asset_id"] not in held:
      raise EngagementInvalid("credential_attempts_required")


def normalize_engagement_assets(value):
  """Stored (snapshot) entries as the draft keeps them; the engagement keeps exactly these."""
  if (not isinstance(value, list) or not 1 <= len(value) <= MAX_ENGAGEMENT_ASSETS
      or not all(_asset_entry_valid(index, entry, empty_tests=True) for index, entry in enumerate(value))
      or len({entry["target_digest"] for entry in value}) != len(value)
      or len({entry["asset_id"] for entry in value}) != len(value) or not _scope_uniform(value)):
    raise EngagementInvalid("engagement_asset_invalid")
  # RM-277: the ids are checked against the asset's kind here (the record check is shape only); `[]` is
  # what an RM-251 draft derives when its list held no id for the kind, never a valid write.
  for entry in value:
    normalize_authorized_tests(scope_of(entry)[1], {entry["kind"]})
  return [dict(entry) for entry in value]


def document_id_for(index):
  """`ed_<n>`, numbered from 1 in the order the documents were given at creation."""
  return "ed_%d" % (index + 1)


def _documents_valid(documents):
  if not isinstance(documents, list) or len(documents) > MAX_ENGAGEMENT_DOCUMENTS:
    return False
  for index, document in enumerate(documents):
    if (not isinstance(document, dict) or document.get("document_id") != document_id_for(index)
        or not valid_doc_ref({key: value for key, value in document.items() if key != "document_id"},
                             labels=True, stored=True)):
      return False
  # RM-128: unique per kind, so the generated pack (`other`) may also be the signed copy (`agreement`).
  return len({(document["kind"], document["sha256"]) for document in documents}) == len(documents)


def _asset_entry_valid(index, entry, empty_tests=False):
  if not isinstance(entry, dict) or not isinstance(entry.get("kind"), str):
    return False
  kind = entry["kind"]
  base = {"engagement_asset_id", "asset_id", "display_name", "kind", "target", "target_digest"}
  # RM-277: the scope keys of its kind, or none (a `/4` entry). RM-281: and `credential_attempts` on a scoped
  # network or webapp entry, stored only as `auth_only`.
  if kind not in ENGAGEMENT_ASSET_KINDS or set(entry) - {CREDENTIAL_ATTEMPTS, ALLOW_UNAUTHENTICATED, CONDITIONAL} not in (base, base | set(scope_keys(kind))):
    return False
  if CREDENTIAL_ATTEMPTS in entry and (
      kind == "model" or "authorized_tests" not in entry or entry[CREDENTIAL_ATTEMPTS] != "auth_only"):
    return False
  # RM-281 Phase 2: `allow_unauthenticated` on a scoped webapp entry, stored only as `true`.
  if ALLOW_UNAUTHENTICATED in entry and (
      kind != "webapp" or "authorized_tests" not in entry or entry[ALLOW_UNAUTHENTICATED] is not True):
    return False
  # RM-165: `conditional` on a scoped entry, stored only as `true`.
  if CONDITIONAL in entry and ("authorized_tests" not in entry or entry[CONDITIONAL] is not True):
    return False
  try:
    ports, tests = scope_of(entry)
    # `empty_tests`: a draft derived from an RM-251 scope may hold `[]` (nothing authorized); completeness flags it.
    if normalize_authorized_ports(ports) != ports or (
        not (empty_tests and tests == []) and normalize_authorized_tests(tests) != tests):
      return False
    if (entry["engagement_asset_id"] != engagement_asset_id_for(index) or not valid_asset_id(entry["asset_id"])
        or normalize_name(entry["display_name"], _ASSET_NAME_MAX) != entry["display_name"]
        or normalize_target(entry["target"]) != entry["target"] or entry["target"]["kind"] != kind
        or canonical_digest(entry["target"]) != entry["target_digest"]):
      return False
  except (ValueError, TypeError, EngagementInvalid):
    return False
  return True


def hashed_fields(record):
  """The exact content the engagement hash commits to (and RM-068 will later sign)."""
  legacy = "authorized_tests" in record
  scoped = any("authorized_tests" in entry for entry in record["assets"])
  return {
    "schema": HASH_SCHEMA_V5 if legacy else HASH_SCHEMA if scoped else HASH_SCHEMA_V4, "tenant_id": record["tenant_id"], "engagement_id": record["engagement_id"],
    "display_name": record["display_name"],
    "valid_from": record["valid_from"], "valid_until": record["valid_until"],
    "contract_sha256": record["contract_sha256"],
    # Content, never position: the same files with the same labels are the same engagement.
    "documents": sorted([document["kind"], document["sha256"], document["title"], document["comment"]]
                        for document in record["documents"]),
    "supersedes": record.get("supersedes"),
    # In stored order: `ea_<n>` is positional, and launches and reports name assets by it.
    "context": record["context"], "assets": record["assets"],
    **({"authorized_ports": record["authorized_ports"], "authorized_tests": record["authorized_tests"]} if legacy else {}),
    # RM-165: each only when the row has it, so a row without them hashes exactly as before.
    **{key: record[key] for key in ROE_RECORD_KEYS if key in record},
  }


def engagement_hash(record):
  return canonical_digest(hashed_fields(record))


def _utc(value):
  return isinstance(value, str) and datetime.fromisoformat(value).tzinfo == timezone.utc


# RM-248: suspend is a state like revoke, outside the hash. `suspended` is absent on a legacy row.
SUSPEND_FIELDS = ("suspended_by", "suspended_at", "suspend_reason")
RESUME_FIELDS = ("resumed_by", "resumed_at")
SUSPEND_STATE_KEYS = ("suspended", *SUSPEND_FIELDS, *RESUME_FIELDS)


def _valid_attribution(row, by, at):
  return (bool(row.get(by)) and canonical_account_id(row[by]) == row[by] and _utc(row.get(at)))


def _suspend_state_valid(row):
  """RM-248: the shape of the suspend and resume fields; a revoked row carries none of them."""
  if not row["active"]:
    return not any(key in row for key in SUSPEND_STATE_KEYS)
  if "suspended" in row and type(row["suspended"]) is not bool:
    return False
  if row.get("suspended") is True:
    return (_valid_attribution(row, "suspended_by", "suspended_at")
            and normalize_name(row.get("suspend_reason"), 500) == row["suspend_reason"]
            and not any(key in row for key in RESUME_FIELDS))
  if any(key in row for key in SUSPEND_FIELDS):
    return False
  return not any(key in row for key in RESUME_FIELDS) or _valid_attribution(row, "resumed_by", "resumed_at")


# RM-165 (contracts/roe-targeting-and-reach.md, stop-all): the stop-all marker, outside the hash; all five keys
# or none, allowed on a revoked row. Every write path rebuilds the row from a fresh read and keeps them.
STOP_ALL_KEYS = ("stop_all_generation", "stop_all_at", "stop_all_by", "stop_all_reason", "stop_all_request_id")


def _stop_all_state_valid(row):
  present = [key in row for key in STOP_ALL_KEYS]
  if not any(present):
    return True
  if not all(present):
    return False
  try:
    canonical_uuid(row["stop_all_request_id"])
    reason_valid = normalize_name(row["stop_all_reason"], 500) == row["stop_all_reason"]
  except (ValueError, TypeError):
    return False
  generation = row["stop_all_generation"]
  return (type(generation) is int and generation >= 1 and reason_valid
          and _valid_attribution(row, "stop_all_by", "stop_all_at"))


def stop_all_generation(row):
  """The engagement's stop-all generation; 0 when it was never stopped."""
  return row.get("stop_all_generation", 0)


# RM-167 Phase 2 (design/scanning/credentialed-host-audit.md): a network asset's host credential, outside the
# hash like suspend, as `host_credentials: {engagement_asset_id: entry}` on the row (absent when none). The entry
# holds the public part and the secret store reference; the password or private key is in the secret store
# alone (`R1fsSecretStore.save_host_credentials`). WinRM is accepted here and refused at launch until Phase 5.
HOST_CREDENTIALS = "host_credentials"
HOST_CREDENTIAL_KINDS = ("ssh", "winrm")
WINRM_UNSUPPORTED = "host_credential_winrm_unsupported"
_HOST_CREDENTIAL_PUBLIC = ("kind", "username", "host_key_sha256")
# `secret_store_unsafe_fallback`: the file is under the shared built-in key (storage D-07), so the data-maintenance
# backup withholds it (`fallback_key_files` reads the flag beside `secret_ref`). Never in a read.
HOST_SECRET_FALLBACK = "secret_store_unsafe_fallback"
_HOST_CREDENTIAL_STORED = frozenset({"kind", "username", "secret_ref", HOST_SECRET_FALLBACK, "set_by", "set_at"})
# A POSIX or Windows account name (`DOMAIN\user`, `user@realm` included); never an option-like `-x`.
_HOST_USERNAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._@\\$-]{0,127}")
# OpenSSH's `SHA256:` fingerprint: 32 bytes as unpadded base64.
_HOST_KEY_SHA256 = re.compile(r"SHA256:[A-Za-z0-9+/]{43}")
_HOST_SECRET_MAX = 16384
_SECRET_REF_MAX = 512


def _host_credential_public_valid(value):
  """The public part shared by a request and a stored entry; `host_key_sha256` only on SSH."""
  return (value.get("kind") in HOST_CREDENTIAL_KINDS
          and isinstance(value.get("username"), str) and _HOST_USERNAME.fullmatch(value["username"]) is not None
          and ("host_key_sha256" not in value or (
            value["kind"] == "ssh" and isinstance(value["host_key_sha256"], str)
            and _HOST_KEY_SHA256.fullmatch(value["host_key_sha256"]) is not None)))


# The secrets a host credential can hold; the model-input mask must learn each (`llm_secret_mask`).
HOST_SECRET_FIELDS = ("password", "private_key")


def normalize_host_credential_request(value):
  """A host credential request, `{kind, username, password | private_key, host_key_sha256?}`, split into the
  public part the row stores and the secret payload the secret store takes. Every refusal is
  `host_credential_invalid` and names no value. A private key is SSH only and looks like a PEM or OpenSSH key."""
  if not isinstance(value, dict) or not set(value) <= {*_HOST_CREDENTIAL_PUBLIC, *HOST_SECRET_FIELDS}:
    raise EngagementInvalid("host_credential_invalid")
  secrets = [key for key in HOST_SECRET_FIELDS if key in value]
  if len(secrets) != 1 or not _host_credential_public_valid(value):
    raise EngagementInvalid("host_credential_invalid")
  secret = value[secrets[0]]
  if not isinstance(secret, str) or not secret.strip() or len(secret) > _HOST_SECRET_MAX:
    raise EngagementInvalid("host_credential_invalid")
  if secrets[0] == "private_key" and (value["kind"] != "ssh" or not secret.lstrip().startswith("-----BEGIN ")
                                      or "PRIVATE KEY-----" not in secret):
    raise EngagementInvalid("host_credential_invalid")
  public = {key: value[key] for key in _HOST_CREDENTIAL_PUBLIC if key in value}
  return public, {secrets[0]: secret}


def normalize_host_credential_entry(value):
  """The stored shape the administration writes, before `set_by` and `set_at`: the public part plus `secret_ref`
  and its key flag `secret_store_unsafe_fallback` (both required)."""
  if (not isinstance(value, dict) or not {"secret_ref", HOST_SECRET_FALLBACK} <= set(value)
      or not set(value) <= {*_HOST_CREDENTIAL_PUBLIC, "secret_ref", HOST_SECRET_FALLBACK}
      or type(value[HOST_SECRET_FALLBACK]) is not bool
      or not _host_credential_public_valid(value) or not isinstance(value.get("secret_ref"), str)
      or not value["secret_ref"].strip() or len(value["secret_ref"]) > _SECRET_REF_MAX):
    raise EngagementInvalid("host_credential_invalid")
  return dict(value)


def host_credential_of(row, entry):
  """The stored host credential of an asset entry, or None."""
  return row.get(HOST_CREDENTIALS, {}).get(entry["engagement_asset_id"])


def host_credential_view(row, entry):
  """The read of an asset's host credential: never the secret or its reference."""
  stored = host_credential_of(row, entry)
  if stored is None:
    return {"set": False}
  return {"kind": stored["kind"], "username": stored["username"],
          "hostKeySha256": stored.get("host_key_sha256"), "set": True}


def _host_credentials_valid(row):
  if HOST_CREDENTIALS not in row:
    return True
  credentials = row[HOST_CREDENTIALS]
  network = {entry["engagement_asset_id"] for entry in row["assets"] if entry["kind"] == "network"}
  if not isinstance(credentials, dict) or not credentials or not set(credentials) <= network:
    return False
  for stored in credentials.values():
    if not isinstance(stored, dict) or set(stored) - {"host_key_sha256"} != _HOST_CREDENTIAL_STORED:
      return False
    try:
      normalize_host_credential_entry({key: stored[key] for key in stored if key not in ("set_by", "set_at")})
    except EngagementInvalid:
      return False
    if not _valid_attribution(stored, "set_by", "set_at"):
      return False
  return True


def validate_engagement(row, ids):
  """Refuse any stored engagement that creation and revoke could not have written.

  Values that live code may later change (the test catalog, `EngagementContext`, the document-ref
  keys) are checked for shape only: the record is immutable and its hash covers the content, so a
  catalog change must not make a tenant's engagements unreadable. Unknown fields are kept (as
  assets keep them) for the same reason during a mixed deploy.
  """
  assets = row.get("assets")
  if any(key in row for key in _V1_FIELDS):
    raise ValueError("Engagement record is v1")
  if (len(ids) != 2 or row.get("tenant_id") != ids[0] or row.get("engagement_id") != ids[1]
      or ids[1] != engagement_id_for(row.get("request_id"))
      or type(row.get("active")) is not bool
      or normalize_name(row.get("display_name")) != row["display_name"]
      or normalize_window(row.get("valid_from"), row.get("valid_until"))
         != (row["valid_from"], row["valid_until"])
      or not valid_digest(row.get("contract_sha256"))
      or not _documents_valid(row.get("documents"))
      or not ("supersedes" not in row
              or (valid_engagement_id(row["supersedes"]) and row["supersedes"] != ids[1]))
      # RM-248: the replacement link, outside the hash like revoke; `revoke_superseded` rides on a replacement.
      or not ("superseded_by" not in row
              or (valid_engagement_id(row["superseded_by"]) and row["superseded_by"] != ids[1]))
      or not ("revoke_superseded" not in row
              or (type(row["revoke_superseded"]) is bool and "supersedes" in row))
      # Shape only for the context: `EngagementContext` may gain fields; the hash covers the content.
      or not isinstance(row.get("context"), dict)
      or not isinstance(assets, list) or not 1 <= len(assets) <= MAX_ENGAGEMENT_ASSETS
      or not all(_asset_entry_valid(index, entry) for index, entry in enumerate(assets))
      or len({entry["target_digest"] for entry in assets}) != len(assets)
      or len({entry["asset_id"] for entry in assets}) != len(assets)
      or not valid_digest(row.get("create_intent_digest"))
      or not _row_scope_valid(row)
      or not _roe_keys_valid(row)
      or row.get("engagement_hash") != engagement_hash(row)):
    raise ValueError("Invalid engagement")
  if not row.get("created_by") or canonical_account_id(row["created_by"]) != row["created_by"]:
    raise ValueError("Invalid engagement attribution")
  if not _utc(row.get("created_at")):
    raise ValueError("Invalid engagement timestamp")
  revoke = ("revoked_by", "revoked_at", "revoke_reason")
  if row["active"]:
    if any(key in row for key in revoke):
      raise ValueError("Invalid engagement revoke")
  elif (not row.get("revoked_by") or canonical_account_id(row["revoked_by"]) != row["revoked_by"]
        or not _utc(row.get("revoked_at"))
        or normalize_name(row.get("revoke_reason"), 500) != row["revoke_reason"]):
    raise ValueError("Invalid engagement revoke")
  if not _suspend_state_valid(row):
    raise ValueError("Invalid engagement suspend state")
  if not _stop_all_state_valid(row):
    raise ValueError("Invalid engagement stop-all state")
  if not _host_credentials_valid(row):
    raise ValueError("Invalid engagement host credential")
  canonical_digest(row)
