"""RM-368: anchor what was stored before anchoring was on.

`plan` reads every stored document and activation of the deployment and lists the ones without an outbox row; `run`
writes those rows and the sender sends them. A backfilled row is marked `anchored_later` and keeps the event's own
dates (`anchor_event`). Never rewrites a row: an activation anchored before RM-366 by its body hash gets a
second row, at `second_anchor_key`, whose hash is the signed file's. Scan events and lifecycle steps (suspend, resume,
revoke, withdrawal) are not backfilled.

simplicity: an item stored while the deployment had no key is also written by the normal anchor passes once a key is
set. They mark it by its age only (`LATE_SECONDS`), so one they anchor sooner is unmarked, and it is no longer listed
here. No store records when a key was set; revisit if one does.
"""
from datetime import timezone

from ..repositories import JobStateRepository
from ..tenancy import account_profile
from ..tenancy.ports import TenantStoreError, TenantStoreUnavailable
from .body import _utc, agreement_events, build_payload, file_sha256, link_hash
from .outbox import (ANCHORED, FAILED, QUEUED, SENT, _HASH_HEX, _confirmed, _is_row, _needs_file_hash, account_erased,
                     anchor_event, is_owed, row_file_sha256)

_KINDS = ("activated", "uploaded")  # documents and their activations
# R1FS answers None for a lost file and for most outages alike: after this many different unreadable files in a row the
# storage is checked (`_storage_answers`), and the run stops unless it answers.
UNREADABLE_FILES_CHECK = 3
_DAMAGED_ROW = (TenantStoreError, AttributeError, KeyError, TypeError, ValueError)  # what using a damaged row raises


class _UnreadableFile(Exception):
  """The signed file of one event cannot be read: the run skips that event."""


def _unconfirmed(owner):
  """{(tenant, event key)} of the writes a run of this process could not confirm: such a row may be on this node only,
  so it stays listed until its write is confirmed. A restart forgets them; the anchor passes then confirm the row."""
  return owner.__dict__.setdefault("_attest_backfill_unconfirmed", set())


def _storage_answers(owner):
  """True when this node's IPFS daemon is linked to its relay now, so an unreadable file is lost, not out of reach.
  simplicity: a relay that is linked but serves no data counts as up; revisit when R1FS names why a read failed."""
  from ..services.data_maintenance import MaintenanceError, _ipfs  # late: the services package imports this one
  _, found, relay = str(getattr(owner.r1fs, "ipfs_relay", None) or "").rstrip("/").rpartition("/p2p/")
  if not found:
    return False  # nothing to check against
  try:
    peers = _ipfs(["swarm", "peers"], getattr(owner.r1fs, "ipfs_home", None))  # R1FS's repository, not the default
  except MaintenanceError:
    return False
  return any(line.strip().endswith("/p2p/" + relay) for line in peers.splitlines())  # a direct link ends with the id


def second_anchor_key(event_key):
  """The key of the file-hash anchor of an event whose first anchor holds its body hash."""
  return f"{event_key}:file"


def _body_hash_anchor(row, sha256):
  """True when `row` went to the chain with the body hash of an event that names the file `sha256`."""
  return (row.get("status") in (QUEUED, SENT, ANCHORED) and row_file_sha256(row) == sha256 and row.get("hash") != sha256
          and bool(_HASH_HEX.fullmatch(sha256 or "")) and not row.get("erasing")
          and not _needs_file_hash(row))  # a row never broadcast takes the file hash when it is sent


def _event(at, tenant_id, key, category, kind, item_type, subject_id, write, sha256=None, **about):
  moment = _utc(at).astimezone(timezone.utc)
  line = {"eventKey": key, "category": category, "kind": kind, "itemType": item_type, "subjectId": subject_id,
          "occurredAt": moment.strftime("%Y-%m-%dT%H:%M:%SZ"), **({"fileSha256": sha256} if sha256 else {}),
          **{name: value for name, value in about.items() if value is not None}}
  # `order` is the one the sender sends in (`outbox.drain`): whole seconds, as a row stores them
  return {"order": (moment.replace(microsecond=0), tenant_id, key), "field": (tenant_id, key), "line": line, "sha256": sha256, "write": write}


def plan(owner, service, certificate_tenant):
  """`{events, transactions, unreadable}`: the events that have no confirmed anchor row, oldest first, and how many
  transactions they need (identical file bytes are attested once). Writes nothing; raises when a store cannot be read.
  `service` reads with the lenient store. A tenant with a row that cannot be read is left out whole; an account profile
  that cannot be read leaves out the certificates of its account only, which belong to no tenant. `unreadable` names
  both as `{tenant_id, record_kind}`, `tenant_id` null for an account without a tenant."""
  from ..services.tenant_contract import ContractRefused, document_signer  # late: the services package imports this one
  store = JobStateRepository(owner)
  rows = store.list_all_attest()
  events, unconfirmed, damaged, profiles = [], _unconfirmed(owner), set(), set()  # (tenant, record kind) of each

  def found(tenant_id, key):
    value = rows.get(store.attest_field(tenant_id, key))
    if (tenant_id, key) in unconfirmed and _is_row(value) and value["status"] == QUEUED \
       and not _is_row(_confirmed(owner).get((tenant_id, key))):
      return None
    return None if value is None or is_owed(value) else value

  tenants = {tenant["tenant_id"]: tenant for tenant in service.store.list_tenants()
             if not isinstance(tenant.get("deleting"), dict)}  # a tenant being deleted takes no new anchor

  def live(tenant_id):  # asked again before each write: a delete may have begun since the plan
    tenant = service.store.get("tenant", tenant_id)
    return isinstance(tenant, dict) and not isinstance(tenant.get("deleting"), dict)

  documents, unreadable = [], set()  # `unreadable`: the files that could not be read since the last one that could

  def signer_of(ref):
    documents[:] = documents or [owner._document_store()]
    try:
      signer = document_signer(documents[0], ref)
    except ContractRefused:  # a store that reports an outage raises `DocumentStoreError`, which stops the run
      if ref.get("store") != documents[0].name:
        raise
      unreadable.add(ref["ref"])  # several events may name one file
      if len(unreadable) >= UNREADABLE_FILES_CHECK:
        if not _storage_answers(owner):
          raise
        unreadable.clear()
      raise _UnreadableFile() from None
    unreadable.clear()
    return signer

  def agreement_writer(tenant_id, event, key):
    def write():
      if live(tenant_id):
        return anchor_event(owner, tenant_id=tenant_id, event_key=key, subject_id=event["subject_id"],
                            category="agreement", event_type=event["event_type"], item_type=event["item_type"],
                            payload=build_payload(event["spec"], None, signer_of), occurred_at=event["at"],
                            stored_at=event["stored_at"], later=True)
    return write

  def add_agreements(tenant_id, tenant):
    for event in agreement_events(service.attestation_facts(tenant_id), backfill=True):
      if event["event_type"] not in _KINDS:
        continue
      key, sha256, ref = event["key"], file_sha256(event["spec"]), event["spec"].get("ref") or {}
      row, second = found(tenant_id, key), False
      if row is not None:
        if event["event_type"] != "activated" or not _body_hash_anchor(row, sha256):
          continue
        key, second = second_anchor_key(key), True
        if found(tenant_id, key) is not None:
          continue
      events.append(_event(
        event["at"], tenant_id, key, "agreement", event["event_type"], event["item_type"], event["subject_id"],
        agreement_writer(tenant_id, event, key), sha256, tenantId=tenant_id, tenantName=tenant.get("display_name"),
        parentId=event["spec"].get("parent_id"), name=ref.get("title") or ref.get("filename"),
        secondAnchor=True if second else None))

  for tenant_id, tenant in tenants.items():
    try:
      add_agreements(tenant_id, tenant)
    except TenantStoreUnavailable:
      raise
    except _DAMAGED_ROW:
      damaged.add((tenant_id, "tenant"))
  events += _signed_reports(owner, tenants, found, live, damaged)
  damaged |= {(ids[0], kind) for kind, ids in service.store.refused}
  skipped = {tenant_id for tenant_id, _ in damaged}
  events = [event for event in events if event["field"][0] not in skipped]
  events += _certificates(owner, service, certificate_tenant, found, profiles)
  events.sort(key=lambda event: event["order"])
  # a hash another row sent or will send costs nothing more; a failed row is never sent
  listed = {store.attest_field(*event["field"]) for event in events}
  sending = [row for field, row in rows.items() if field not in listed and _is_row(row) and row["status"] != FAILED]
  sent = {row["hash"] for row in sending} | {row_file_sha256(row) for row in sending if _needs_file_hash(row)}
  files = {event["sha256"] for event in events if event["sha256"]}
  transactions = len(files - sent) + sum(1 for event in events if not event["sha256"])
  left_out = [{"tenant_id": tenant_id, "record_kind": kind}
              for tenant_id, kind in sorted(damaged | profiles, key=lambda entry: (entry[0] or "", entry[1]))]
  return {"events": events, "transactions": transactions, "unreadable": left_out}


def _signed_reports(owner, tenants, found, live, damaged):
  from ..services.report_upload import _hkeys  # late: the services package imports this one
  hkey = _hkeys(owner)[1]

  def writer(key, tenant_id):
    def write():
      if live(tenant_id):
        row = owner.chainstore_hget(hkey=hkey, key=key)  # not the planned one: its file may have been replaced since
        if not isinstance(row, dict):
          if key not in owner.chainstore_hkeys(hkey=hkey):
            return None  # purged since the plan; a row whose read failed is still listed and stops the run
          raise RuntimeError("Signed report row cannot be read")
        # the same event `services.report_upload` anchors; its sweep records the row's `anchor_state`
        return anchor_event(
          owner, tenant_id=tenant_id, subject_id=key, event_key=key, category="signed_report",
          event_type="uploaded", item_type="assessment_report", occurred_at=row["uploaded_at"],
          payload={"job_id": row["job_id"], "pass_nr": row["pass_nr"], "file_sha256": row["sha256"],
                   "signer": [{"fingerprint": signer.get("fingerprint")} for signer in row.get("signers") or ()],
                   "link_hash": link_hash(tenant_id, row["job_id"], str(row["pass_nr"]))},
          display={"pass": row["pass_nr"], "revision": row["revision"]}, later=True)
    return write

  events = []
  for key, row in (owner.chainstore_hgetall(hkey=hkey) or {}).items():
    if not isinstance(row, dict) or row.get("tenant_id") not in tenants or found(row["tenant_id"], str(key)) is not None:
      continue
    try:
      events.append(_event(
        row["uploaded_at"], row["tenant_id"], str(key), "signed_report", "uploaded", "assessment_report", str(key),
        writer(str(key), row["tenant_id"]), row["sha256"], tenantId=row["tenant_id"],
        tenantName=tenants[row["tenant_id"]].get("display_name"), jobId=row["job_id"], revision=row["revision"],
        name=row.get("filename"), **{"pass": row["pass_nr"]}))
    except _DAMAGED_ROW:
      damaged.add((row["tenant_id"], "signed_report"))
  return events


def _certificates(owner, service, tenant_id, found, damaged):
  from ..services.rulebook_assessment import _submission_lock  # late: the services package imports this one
  store = JobStateRepository(owner)

  def writer(account_id, facts):
    def write():
      with _submission_lock(owner, tenant_id, "cert:" + account_id):  # one step against a purge and the anchor pass
        if not account_erased(owner, tenant_id, account_id, _utc(facts["uploaded_at"]).timestamp()):
          owner._anchor_certificate(account_id, facts, later=True)
          return store.get_attest(tenant_id, facts["document_id"])
    return write

  events = []
  for account in service.accounts.list_accounts():
    if account.state == "deleting":
      continue
    try:
      row = service.store.get(account_profile.KIND, account.account_id)
    except TenantStoreUnavailable:
      raise
    except TenantStoreError:
      tenants = {membership.tenant_id for membership in account.tenant_memberships} or {None}
      damaged |= {(tenant, account_profile.KIND) for tenant in tenants}
      continue
    profile = account_profile.row_for(row, account.created_at)
    for qualification in (profile or {}).get("qualifications", []):
      certificate = qualification.get("certificate")
      if not certificate:
        continue
      key = certificate["document_id"]
      owed = store.get_attest(tenant_id, key)
      if found(tenant_id, key) is not None or (is_owed(owed) and owed.get("attached") is not True):
        continue  # anchored already, or an attach nobody confirmed (CERT-1)
      if account_erased(owner, tenant_id, account.account_id, _utc(certificate["uploaded_at"]).timestamp()):
        continue
      facts = {"qualification_id": qualification["qualification_id"],
               **{name: certificate[name] for name in ("document_id", "sha256", "uploaded_at")}}
      events.append(_event(
        certificate["uploaded_at"], tenant_id, key, "qualification", "uploaded", "qualification_certificate", key,
        writer(account.account_id, facts), certificate["sha256"], accountId=account.account_id,
        name=certificate.get("filename")))
  return events


def run(owner, plan, counts):
  """Write the planned rows in order, counting into `counts` as it goes. The first write that fails stops the run
  (`stoppedOnFailure`), so no later event is sent before it; it and the rest are left for the next run. An event whose
  signed file cannot be read is counted in `skipped` (absent when none) and the run goes on: it has no row, so it stays
  listed. When the storage itself does not answer (`signer_of`), that is a failure. `created` leaves out a row another
  writer made since the plan."""
  store, unconfirmed = JobStateRepository(owner), _unconfirmed(owner)
  for event in plan["events"]:
    field = event["field"]
    try:
      there = _is_row(store.get_attest(*field)) and field not in unconfirmed
      if event["write"]() is not None and not there:
        counts["created"] += 1
      unconfirmed.discard(field)
    except _UnreadableFile:
      counts["skipped"] = counts.get("skipped", 0) + 1
      owner._log_audit_event("attestation_backfill_skipped", {"event_key": field[1], "error": "unreadable_file"})
    except Exception as exc:
      counts["failed"] += 1
      unconfirmed.add(field)
      owner._log_audit_event("attestation_anchor_failed", {"event_key": field[1], "error": type(exc).__name__})
      counts["stoppedOnFailure"] = True
      break
  owner._log_audit_event("attestation_backfill_finished", dict(counts))
