"""RM-341 phase 2: `get_job_anchors` lists one job's scan anchors from the tenant outbox, behind the status guard."""
import pytest

from extensions.business.cybersec.red_mesh.attestation_v2 import codes
from extensions.business.cybersec.red_mesh.attestation_v2.body import _utc, build_body, canonical_bytes, event_salt, hash_body
from extensions.business.cybersec.red_mesh.attestation_v2 import scan_events
from extensions.business.cybersec.red_mesh.repositories import JobStateRepository
from extensions.business.cybersec.red_mesh.services import report_upload

from .read_endpoint_fixtures import as_role, read_endpoint_fixture

HASH_CHARS = "0123456789abcdef"


def _seed(fixture, job_id, event_key, event_type, payload, *, status="anchored", tx_hash=None, tenant_id=None,
          item_type="blackbox", occurred_at="2026-12-20T10:00:00Z"):
  """Store one anchor as `anchor_event` would: R1FS body and the outbox row under its event key, display fields on it."""
  tenant_id = tenant_id or fixture.tenant_id
  body = build_body(category=codes.CATEGORY["review" if event_type == "verdict" else "scan"],
                    event_type=codes.EVENT_TYPE[event_type], item_type=codes.ITEM_TYPE[item_type],
                    tenant_id=tenant_id, subject_id=job_id, payload=payload, occurred_at=occurred_at,
                    salt=event_salt("key", tenant_id, event_key))
  hash_hex = hash_body(canonical_bytes(body))
  cid = f"cid-{hash_hex[:8]}"
  fixture.artifacts[cid] = body
  JobStateRepository(fixture.owner).put_attest(tenant_id, event_key, {
    "hash": hash_hex, "cid": cid, "tx_hash": tx_hash, "status": status, "attempts": 0, "last_error": None,
    "tenant_id": tenant_id, "event_key": event_key, "subject_id": job_id, "category": body["category"],
    "event_type": body["event_type"], "item_type": body["item_type"], "account_id": None,
    "created_at": int(_utc(occurred_at).timestamp()),
    "display": {wire: payload[field] for wire, field in scan_events._BODY_FIELDS.get(event_type, {}).items()}})
  return hash_hex


def _call(fixture, *, job_id="job-1", tenant_id=None):
  if not hasattr(fixture.owner, "cfg_attestation"):  # the deployment key, unless the test set its own
    fixture.owner.cfg_attestation = {"PRIVATE_KEY": "0x" + "11" * 32}
  fixture.owner.P = lambda *args, **kwargs: None
  return fixture.Plugin.get_job_anchors(fixture.owner, job_id, request_actor=fixture.actor,
                                        tenant_id=tenant_id or fixture.tenant_id)


def _seed_report(fixture, key, sha, *, stored=None, status="anchored", tx_hash="0xrep", tenant_id=None, **overrides):
  """One signed report anchor as the upload writes it (the report id is key and subject, the hash is the file's), and the
  stored revision it names, holding `stored` (default: the same file)."""
  tenant_id = tenant_id or fixture.tenant_id
  JobStateRepository(fixture.owner).put_attest(tenant_id, key, {
    "hash": sha, "content_sha256": sha, "cid": "c", "tx_hash": tx_hash, "status": status, "tenant_id": tenant_id,
    "event_key": key, "subject_id": key, "category": codes.CATEGORY["signed_report"],
    "event_type": codes.EVENT_TYPE["uploaded"], "item_type": codes.ITEM_TYPE["assessment_report"],
    "created_at": int(_utc("2026-12-22T10:00:00Z").timestamp()), "display": {"pass": 9, "revision": 9}, **overrides})
  fixture.owner.chainstore_hset(hkey=report_upload._hkeys(fixture.owner)[1], key=key,
                                value={"tenant_id": tenant_id, "sha256": stored or sha})


def test_signed_report_revisions_follow_the_verdicts_by_pass_then_revision():
  with read_endpoint_fixture() as fixture:
    _seed_report(fixture, "job-1:1:10", "a" * 64, status="queued", tx_hash=None)
    _seed_report(fixture, "job-1:2:1", "b" * 64)
    _seed_report(fixture, "job-1:1:2", "c" * 64)
    _seed(fixture, "job-1", "scan:job-1:verdict:2:1", "verdict", {"job_id": "job-1", "pass": 2, "verdict": "approved", "revision": 1})
    verdict, *reports = _call(fixture)["scanAnchors"]
    assert verdict["eventType"] == "verdict"
    assert [(r["pass"], r["revision"]) for r in reports] == [(1, 2), (1, 10), (2, 1)]
    assert reports[0] == {"eventType": "signed_report", "eventKey": "job-1:1:2", "status": "anchored", "hash": "c" * 64,
                          "txHash": "0xrep", "createdAt": "2026-12-22T10:00:00Z", "pass": 1, "revision": 2,
                          "fileSha256": "c" * 64}
    assert reports[1]["status"] == "queued" and "txHash" not in reports[1]


def test_signed_report_of_another_file_than_the_stored_revision_is_a_mismatch():
  with read_endpoint_fixture() as fixture:
    _seed_report(fixture, "job-1:1:1", "a" * 64, stored="b" * 64)
    [report] = _call(fixture)["scanAnchors"]
    assert report["status"] == "mismatch" and "txHash" not in report
    assert report["fileSha256"] == "a" * 64


def test_an_unreadable_stored_revision_list_answers_unavailable():
  with read_endpoint_fixture() as fixture:
    _seed_report(fixture, "job-1:1:1", "a" * 64)
    hgetall, revisions = fixture.owner.chainstore_hgetall, report_upload._hkeys(fixture.owner)[1]

    def failing(hkey):
      if hkey == revisions:
        raise TimeoutError("unreachable")
      return hgetall(hkey=hkey)

    fixture.owner.chainstore_hgetall = failing
    result = _call(fixture)
    assert (result["error"], result["status_code"]) == ("unavailable", 503)


def test_a_signed_report_whose_stored_revision_is_not_read_carries_no_file_hash_or_tx():
  with read_endpoint_fixture() as fixture:
    _seed_report(fixture, "job-1:1:1", "a" * 64)  # tombstoned, or the getter failed: listed with None
    _seed_report(fixture, "job-1:1:2", "b" * 64)  # not replicated here yet: not listed
    _seed_report(fixture, "job-1:1:3", "c" * 64)
    hkey = report_upload._hkeys(fixture.owner)[1]
    hgetall = fixture.owner.chainstore_hgetall

    def partial(**kwargs):
      rows = hgetall(**kwargs)
      if kwargs["hkey"] == hkey:
        rows = {**rows, "job-1:1:1": None}
        del rows["job-1:1:2"]
      return rows

    fixture.owner.chainstore_hgetall = partial
    unread, unlisted, read = _call(fixture)["scanAnchors"]
    for report in (unread, unlisted):
      assert report["status"] == "anchored" and "txHash" not in report and "fileSha256" not in report
    assert (read["txHash"], read["fileSha256"]) == ("0xrep", "c" * 64)


def test_only_the_jobs_own_signed_report_upload_rows_are_listed():
  with read_endpoint_fixture() as fixture:
    sha = "a" * 64
    for key in ("job-10:1:1", "xjob-1:1:1", "job-1:1", "job-1:1:1:1", "job-1:x:1", "job-1:0:1", "job-1:1:0"):  # other jobs and other key shapes
      _seed_report(fixture, key, sha)
    _seed_report(fixture, "job-1:2:1", sha, subject_id="job-1")
    _seed_report(fixture, "job-1:3:1", sha, category=codes.CATEGORY["agreement"])
    _seed_report(fixture, "job-1:4:1", sha, event_type=codes.EVENT_TYPE["launched"])
    _seed_report(fixture, "job-1:5:1", sha, tenant_id="foreign")
    assert _call(fixture)["scanAnchors"] == []


def test_own_tenant_job_lists_its_scan_anchors_in_order_with_body_fields():
  with read_endpoint_fixture() as fixture:
    # stored out of order on purpose; another job of the same tenant must not leak in
    verdict = _seed(fixture, "job-1", "scan:job-1:verdict:2:2", "verdict", {"job_id": "job-1", "pass": 2, "verdict": "rejected", "revision": 2})
    verdict10 = _seed(fixture, "job-1", "scan:job-1:verdict:2:10", "verdict", {"job_id": "job-1", "pass": 2, "verdict": "approved", "revision": 10})
    completed2 = _seed(fixture, "job-1", "scan:job-1:completed:2", "completed", {"job_id": "job-1", "pass": 2, "report_cid": "QmR2", "report_sha256": "b" * 64}, status="sent", tx_hash="0xtx")
    stopped = _seed(fixture, "job-1", "scan:job-1:stopped:SOFT:1", "stopped", {"job_id": "job-1", "pass": 1, "stop_type": "SOFT"})
    completed1 = _seed(fixture, "job-1", "scan:job-1:completed:1", "completed", {"job_id": "job-1", "pass": 1, "report_cid": "QmR1", "report_sha256": "a" * 64})
    repo = JobStateRepository(fixture.owner)  # a row written before `reportCid` was displayed
    legacy = repo.get_attest(fixture.tenant_id, "scan:job-1:completed:1")
    repo.put_attest(fixture.tenant_id, "scan:job-1:completed:1",
                    {**legacy, "display": {"pass": 1, "reportSha256": "a" * 64}})
    launched = _seed(fixture, "job-1", "scan:job-1:launched", "launched", {"job_id": "job-1", "engagement_hash": "", "scan_type": "network", "nodes": [], "ips": []}, status="queued")
    _seed(fixture, "job-2", "scan:job-2:launched", "launched", {"job_id": "job-2"})
    # a foreign subject filed under this job's index, and a foreign-prefix key with this job's subject, are each dropped
    foreign_subject = _seed(fixture, "job-2", "scan:job-1:stopped:HARD:9", "stopped", {"job_id": "job-2", "pass": 9, "stop_type": "HARD"})
    foreign_prefix = _seed(fixture, "job-1", "scan:job-2:stopped:HARD:8", "stopped", {"job_id": "job-1", "pass": 8, "stop_type": "HARD"})
    result = _call(fixture)
    assert result["job_id"] == "job-1"
    anchors = result["scanAnchors"]
    assert [(a["eventType"], a.get("pass"), a.get("revision")) for a in anchors] == [
      ("launched", None, None), ("stopped", 1, None), ("completed", 1, None), ("completed", 2, None), ("verdict", 2, 2), ("verdict", 2, 10)]
    by_hash = {a["hash"]: a for a in anchors}
    assert foreign_subject not in by_hash and foreign_prefix not in by_hash
    assert set(by_hash) == {launched, stopped, completed1, completed2, verdict, verdict10}
    assert by_hash[launched]["status"] == "queued" and "txHash" not in by_hash[launched]
    assert by_hash[launched]["eventKey"] == "scan:job-1:launched"
    assert by_hash[launched]["createdAt"] == "2026-12-20T10:00:00Z"
    assert by_hash[stopped]["stopType"] == "SOFT"
    assert by_hash[completed2] == {**by_hash[completed2], "status": "sent", "txHash": "0xtx", "reportSha256": "b" * 64}
    assert by_hash[completed2]["reportCid"] == "QmR2"  # Navigator's raw-download link
    assert "reportCid" not in by_hash[completed1] and by_hash[completed1]["reportSha256"] == "a" * 64
    assert result["execution_binding"] == fixture.job["execution_binding"]
    assert by_hash[verdict]["verdict"] == "rejected" and by_hash[verdict]["revision"] == 2


def test_job_without_anchors_has_an_empty_list():
  with read_endpoint_fixture() as fixture:
    assert _call(fixture) == {"job_id": "job-1", "execution_binding": fixture.job["execution_binding"], "scanAnchors": []}


def test_other_tenant_job_is_not_found_like_status_and_leaks_nothing():
  with read_endpoint_fixture() as fixture:
    _seed(fixture, "job-1", "scan:job-1:launched", "launched", {"job_id": "job-1"})
    fixture.job["execution_binding"]["tenant_id"] = "foreign"
    status = fixture.Plugin.get_job_status(fixture.owner, "job-1", request_actor=fixture.actor, tenant_id=fixture.tenant_id)
    result = _call(fixture)
    assert result == status == {"success": False, "error": "not_found", "status_code": 404}


def test_anchors_of_another_tenant_outbox_are_never_listed():
  with read_endpoint_fixture() as fixture:
    _seed(fixture, "job-1", "scan:job-1:launched", "launched", {"job_id": "job-1"}, tenant_id="foreign")
    assert _call(fixture)["scanAnchors"] == []


def test_view_only_caller_reads_anchors_when_status_is_allowed():
  with read_endpoint_fixture() as fixture:
    _seed(fixture, "job-1", "scan:job-1:launched", "launched", {"job_id": "job-1"})
    tenant_id = as_role(fixture, "tenant_user")
    status = fixture.Plugin.get_job_status(fixture.owner, "job-1", request_actor=fixture.actor, tenant_id=tenant_id)
    assert "error" not in status
    assert len(_call(fixture, tenant_id=tenant_id)["scanAnchors"]) == 1


@pytest.mark.parametrize("job_id", (None, "", " "))
def test_missing_job_id_is_a_bad_request(job_id):
  with read_endpoint_fixture() as fixture:
    assert _call(fixture, job_id=job_id)["status_code"] == 400


def test_listing_makes_no_r1fs_read():
  with read_endpoint_fixture() as fixture:
    _seed(fixture, "job-1", "scan:job-1:completed:1", "completed", {"job_id": "job-1", "pass": 1, "report_cid": "QmR", "report_sha256": "a" * 64})
    reads = len(fixture.artifact_reads)
    [anchor] = _call(fixture)["scanAnchors"]
    assert anchor["reportSha256"] == "a" * 64
    assert len(fixture.artifact_reads) == reads


def test_sweep_stores_the_display_fields_that_the_listing_reads():
  from .test_scan_event_anchors import _job, _owner, _store_job, TENANT
  owner = _owner()
  job = _job()
  scan_events.record_stopped(owner, job, stop_type="SOFT", pass_nr=3)
  _store_job(owner, job)
  assert scan_events.sweep(owner) == 1
  [anchor] = scan_events.job_anchors(owner, TENANT, "job-1")
  assert (anchor["eventType"], anchor["stopType"], anchor["pass"], anchor["status"]) == ("stopped", "SOFT", 3, "queued")
  assert anchor["createdAt"].endswith("Z")


def test_listing_is_one_outbox_read_whatever_the_number_of_anchors():
  with read_endpoint_fixture() as fixture:
    repo = JobStateRepository(fixture.owner)
    for n in range(10_000):  # other jobs' anchors in the same tenant
      repo.put_attest(fixture.tenant_id, f"scan:other-{n}:launched", {"hash": f"{n:064x}", "cid": "c", "status": "queued",
                                                                    "subject_id": f"other-{n}", "event_type": 7})
    for key in ("launched", "stopped:SOFT:1", "completed:1"):
      _seed(fixture, "job-1", f"scan:job-1:{key}", key.split(":")[0], {"job_id": "job-1", "pass": 1, "stop_type": "SOFT", "report_cid": "Q", "report_sha256": "a" * 64})
    fixture.store.reads.clear()
    assert len(_call(fixture)["scanAnchors"]) == 3
    outbox_reads = [read for read in fixture.store.reads if ":attest:" in read[1]]
    assert outbox_reads == [("list", repo.attest_hkey())]  # one listing, no read per anchor


def test_a_caller_supplied_stop_type_is_anchored_as_unknown_in_the_display_and_the_body():
  from .test_scan_event_anchors import _job, _owner, _store_job, TENANT, _anchors, _body
  owner = _owner()
  job = _job()
  scan_events.record_stopped(owner, job, stop_type="X" * 5000, pass_nr=1)
  _store_job(owner, job)
  assert scan_events.sweep(owner) == 1
  [anchor] = scan_events.job_anchors(owner, TENANT, "job-1")
  assert anchor["stopType"] == "UNKNOWN"
  assert _body(owner, _anchors(owner)[0])["stop_type"] == "UNKNOWN"


@pytest.mark.parametrize("stop_type", ["ACCT-DEMO:SOFT", "acct-9f3:HARD", "plain-text"])
def test_a_stopped_row_not_in_the_recorded_shape_is_not_listed(stop_type):
  with read_endpoint_fixture() as fixture:
    _seed(fixture, "job-1", f"scan:job-1:stopped:{stop_type}:3", "stopped",
          {"stop_type": stop_type, "pass": 3})
    assert _call(fixture)["scanAnchors"] == []


def test_a_deployment_without_an_attestation_key_answers_anchor_status_disabled_and_lists_none():
  with read_endpoint_fixture() as fixture:
    _seed(fixture, "job-1", "scan:job-1:launched", "launched", {"job_id": "job-1"})  # anchored before the key was removed
    _seed_report(fixture, "job-1:1:1", "a" * 64)
    fixture.owner.cfg_attestation = {"PRIVATE_KEY": ""}
    result = _call(fixture)
    assert (result["anchorStatus"], result["scanAnchors"]) == ("disabled", [])


def test_a_deployment_with_a_key_carries_no_anchor_status():
  with read_endpoint_fixture() as fixture:
    assert "anchorStatus" not in _call(fixture)
