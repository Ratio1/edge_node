"""RM-346: `list_attestation_log` lists every anchor row of one tenant, newest first, behind the tenant read admission."""
import re
from uuid import uuid4

import pytest

from extensions.business.cybersec.red_mesh.attestation_v2 import codes
from extensions.business.cybersec.red_mesh.repositories import JobStateRepository

from .read_endpoint_fixtures import as_role, read_endpoint_fixture

ENGAGEMENT = "en_" + str(uuid4())
OTHER_ENGAGEMENT = "en_" + str(uuid4())
TX = "0x" + "ab" * 32
ENGAGEMENT_ID = re.compile(r"^en_[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
REQUIRED = ("eventKey", "category", "kind", "itemType", "subjectId", "status", "hash", "createdAt")
FORBIDDEN = ("salt", "body", "cid", "account_id", "accountId", "last_error", "attempts")


def _seed(fixture, event_key, category, event, item, subject, *, created=1_766_000_000, status="anchored",
          tenant_id=None, display=None, tx_hash=TX, code=None):
  tenant_id = tenant_id or fixture.tenant_id
  row = {"hash": "%064x" % (abs(hash(event_key)) % 16 ** 12), "cid": "QmSecret", "tx_hash": tx_hash, "status": status,
         "attempts": 2, "last_error": "Boom", "tenant_id": tenant_id, "event_key": event_key, "subject_id": subject,
         "category": codes.CATEGORY[category], "event_type": codes.EVENT_TYPE[event],
         "item_type": codes.ITEM_TYPE[item] if code is None else code, "account_id": "acct-secret", "created_at": created,
         **({"display": display} if display else {})}
  JobStateRepository(fixture.owner).put_attest(tenant_id, event_key, row)
  return event_key


def _seed_every_kind(fixture):
  doc, t = f"{ENGAGEMENT}:sd_1", fixture.tenant_id
  keys = [
    _seed(fixture, f"{t}:c_1:activated:1", "agreement", "activated", "contract", "c_1", created=100),
    _seed(fixture, f"{t}:{ENGAGEMENT}:activated:1", "agreement", "activated", "engagement", ENGAGEMENT, created=110),
    _seed(fixture, f"{ENGAGEMENT}:pack:activated:1", "agreement", "activated", "framework_agreement", "pack", created=111),
    _seed(fixture, f"{doc}:uploaded:1", "agreement", "uploaded", "other", "sd_1", created=120),
    _seed(fixture, f"{ENGAGEMENT}:sd_1:withdrawn:1", "agreement", "withdrawn", "other", "sd_1", created=130),
    _seed(fixture, f"{t}:{ENGAGEMENT}:suspended:7", "agreement", "suspended", "engagement", ENGAGEMENT, created=140),
    _seed(fixture, f"{t}:{ENGAGEMENT}:resumed:8", "agreement", "resumed", "engagement", ENGAGEMENT, created=150),
    _seed(fixture, f"{t}:{ENGAGEMENT}:revoked:1", "agreement", "revoked", "engagement", ENGAGEMENT, created=160),
    _seed(fixture, "job-1:1:1", "signed_report", "uploaded", "assessment_report", "job-1:1:1", created=170,  # the report id, as the upload writes it
          display={"pass": 1, "revision": 2}),
    _seed(fixture, "scan:job-1:launched", "scan", "launched", "blackbox", "job-1", created=180, status="queued", tx_hash=None),
    _seed(fixture, "scan:job-1:stopped:SOFT:1", "scan", "stopped", "blackbox", "job-1", created=190, display={"stopType": "SOFT", "pass": 1}),
    _seed(fixture, "scan:job-1:completed:1", "scan", "completed", "greybox", "job-1", created=200, status="sent",
          display={"pass": 1, "reportSha256": "ab" * 32}),
  ]
  return keys


def _call(fixture, tenant_id=None, **query):
  if not hasattr(fixture.owner, "cfg_attestation"):  # the deployment key, unless the test set its own
    fixture.owner.cfg_attestation = {"PRIVATE_KEY": "0x" + "11" * 32}
  return fixture.Plugin.list_attestation_log(fixture.owner, actor=fixture.actor,
                                             tenant_id=tenant_id or fixture.tenant_id, **query)


def _bind_job(fixture, engagement_id):
  fixture.job["execution_binding"]["engagement_id"] = engagement_id


def _parses(row):
  """What Navigator's `projectAttestationLog` demands of one row (it answers 503 for the whole page otherwise)."""
  assert all(isinstance(row.get(field), str) and row[field] for field in REQUIRED), row
  assert row["category"] in ("agreement", "signed_report", "scan", "qualification")
  assert row["kind"] in codes.EVENT_TYPE and row["itemType"] in codes.ITEM_TYPE and codes.ITEM_TYPE[row["itemType"]] < 100
  assert re.fullmatch(r"[0-9a-f]{64}", row["hash"].removeprefix("0x"))
  assert row["status"] in ("queued", "sent", "anchored", "failed")
  assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", row["createdAt"])
  assert "txHash" not in row or re.fullmatch(r"0x[0-9a-f]{64}", row["txHash"])
  assert "engagementId" not in row or ENGAGEMENT_ID.match(row["engagementId"])
  assert not set(row) & set(FORBIDDEN)
  display = row.get("display", {})  # Navigator's parseDisplay: a flat object of the known keys, whole numbers and enums
  assert isinstance(display, dict) and set(display) <= {"pass", "revision", "stopType"}, row
  assert all(type(display[k]) is int and display[k] >= 0 for k in ("pass", "revision") if k in display)
  assert display.get("stopType", "SOFT") in ("SOFT", "HARD")


def test_every_event_kind_is_listed_newest_first_as_a_row_the_navigator_accepts():
  with read_endpoint_fixture() as fixture:
    _bind_job(fixture, ENGAGEMENT)
    keys = _seed_every_kind(fixture)
    result = _call(fixture)
    data = result["data"]
    assert result["success"] is True and (data["total"], data["offset"], data["limit"]) == (12, 0, 25)
    assert [row["eventKey"] for row in data["rows"]] == keys[::-1]
    assert {(row["category"], row["kind"]) for row in data["rows"]} == {
      ("agreement", kind) for kind in ("activated", "uploaded", "withdrawn", "suspended", "resumed", "revoked")
    } | {("signed_report", "uploaded"), ("scan", "launched"), ("scan", "stopped"), ("scan", "completed")}
    for row in data["rows"]:
      _parses(row)
      assert not set(row) & {"storedAt", "anchoredAt", "anchoredLater"}  # written before the row held them: unmarked
    by_key = {row["eventKey"]: row for row in data["rows"]}
    stopped = by_key["scan:job-1:stopped:SOFT:1"]
    assert (stopped["jobId"], stopped["engagementId"], stopped["display"]) == ("job-1", ENGAGEMENT, {"pass": 1, "stopType": "SOFT"})
    report = by_key["job-1:1:1"]
    assert (report["jobId"], report["engagementId"], report["subjectId"]) == ("job-1", ENGAGEMENT, "job-1:1:1")
    assert report["display"] == {"pass": 1, "revision": 2}
    assert by_key["scan:job-1:completed:1"]["display"] == {"pass": 1}  # the report hash is the row's hash column
    assert "display" not in by_key["scan:job-1:launched"]
    assert "txHash" not in by_key["scan:job-1:launched"] and by_key["scan:job-1:launched"]["status"] == "queued"
    assert by_key[f"{ENGAGEMENT}:sd_1:withdrawn:1"]["engagementId"] == ENGAGEMENT
    assert "engagementId" not in by_key[f"{fixture.tenant_id}:c_1:activated:1"]


def test_pages_report_the_total_and_bound_the_limit():
  with read_endpoint_fixture() as fixture:
    keys = _seed_every_kind(fixture)
    page = _call(fixture, offset=2, limit=3)["data"]
    assert [row["eventKey"] for row in page["rows"]] == keys[::-1][2:5]
    assert (page["total"], page["offset"], page["limit"]) == (12, 2, 3)
    assert _call(fixture, offset=50)["data"]["rows"] == []
    assert _call(fixture, limit=10_000)["data"]["limit"] == 100


@pytest.mark.parametrize("query", ({"offset": -1}, {"limit": 0}, {"limit": -5}, {"offset": "1"}, {"limit": True},
                                   {"category": "cra"}, {"category": "review"}, {"engagement_id": "en_x"}))
def test_a_bad_page_or_filter_is_a_bad_request(query):
  with read_endpoint_fixture() as fixture:
    assert _call(fixture, **query) == {"success": False, "error": "invalid_request", "status_code": 400}


def test_filters_keep_the_engagement_and_category_asked_for():
  with read_endpoint_fixture() as fixture:
    _bind_job(fixture, ENGAGEMENT)
    _seed_every_kind(fixture)
    _seed(fixture, f"{OTHER_ENGAGEMENT}:pack:activated:1", "agreement", "activated", "framework_agreement", "pack")
    engaged = _call(fixture, engagement_id=ENGAGEMENT)["data"]
    assert engaged["total"] == 11 and all(row["engagementId"] == ENGAGEMENT for row in engaged["rows"])
    scans = _call(fixture, category="scan", engagement_id=ENGAGEMENT)["data"]
    assert {row["category"] for row in scans["rows"]} == {"scan"} and scans["total"] == 3


def test_another_tenants_rows_and_unlisted_rows_never_appear():
  with read_endpoint_fixture() as fixture:
    _seed(fixture, "scan:job-9:launched", "scan", "launched", "blackbox", "job-9", tenant_id="foreign")
    _seed(fixture, "cra:1", "agreement", "activated", "cra_report", "x", code=codes.ITEM_TYPE["cra_report"])
    JobStateRepository(fixture.owner).put_attest(fixture.tenant_id, "erased:acct", {"erased_at": 1.0})
    JobStateRepository(fixture.owner).put_attest(fixture.tenant_id, "owed", {"pending": True, "account_id": "a"})
    mine = _seed(fixture, "scan:job-1:launched", "scan", "launched", "blackbox", "job-1")
    assert [row["eventKey"] for row in _call(fixture)["data"]["rows"]] == [mine]


def test_a_foreign_or_unadmitted_tenant_is_refused_like_a_job_read():
  with read_endpoint_fixture() as fixture:
    _seed_every_kind(fixture)
    refused = fixture.Plugin.get_job_status(fixture.owner, "job-1", request_actor=fixture.actor, tenant_id="foreign")
    result = _call(fixture, tenant_id="foreign")
    assert result == refused and result["success"] is False
    assert _call(fixture, tenant_id=" ")["status_code"] == 400
    as_role(fixture, "tenant_user")
    assert _call(fixture)["data"]["total"] == 12  # reports:view is enough to read


def test_no_attestation_key_answers_an_empty_disabled_page_without_reading_the_outbox():
  with read_endpoint_fixture() as fixture:
    _seed_every_kind(fixture)
    fixture.owner.cfg_attestation = {}
    assert _call(fixture, offset=3)["data"] == {"rows": [], "total": 0, "offset": 3, "limit": 25, "anchorStatus": "disabled",
                                                  "v1Enabled": False}


@pytest.mark.parametrize("cfg, v1_enabled", [
  ({"PRIVATE_KEY": "0x" + "11" * 32}, True),
  ({"PRIVATE_KEY": "0x" + "11" * 32, "ENABLED": False}, False),
  ({"PRIVATE_KEY": "  ", "ENABLED": True}, False),
])
def test_the_page_reports_whether_v1_receipt_attestation_is_enabled_without_the_key(cfg, v1_enabled):
  with read_endpoint_fixture() as fixture:
    fixture.owner.cfg_attestation = cfg
    data = _call(fixture)["data"]
    assert data["v1Enabled"] is v1_enabled
    assert "11" * 32 not in repr(data)


def test_file_event_rows_carry_the_file_sha256_and_other_rows_do_not():
  with read_endpoint_fixture() as fixture:
    _bind_job(fixture, ENGAGEMENT)
    _seed_every_kind(fixture)
    rows = JobStateRepository(fixture.owner)
    upload_key = f"{ENGAGEMENT}:sd_1:uploaded:1"
    rows.put_attest(fixture.tenant_id, upload_key, {**rows.get_attest(fixture.tenant_id, upload_key),
                                                    "hash": "cd" * 32, "content_sha256": "cd" * 32, "duplicate": True})
    completed_key = "scan:job-1:completed:1"
    rows.put_attest(fixture.tenant_id, completed_key, {**rows.get_attest(fixture.tenant_id, completed_key), "hash": "ab" * 32})
    by_key = {row["eventKey"]: row for row in _call(fixture)["data"]["rows"]}
    assert by_key[upload_key]["fileSha256"] == by_key[upload_key]["hash"] == "cd" * 32
    assert by_key[upload_key]["fileAlreadyAttested"] is True
    assert by_key[completed_key]["fileSha256"] == "ab" * 32  # the stored report's SHA-256, the record hash
    assert "fileAlreadyAttested" not in by_key[completed_key]
    assert all("fileSha256" not in by_key[key] for key in ("scan:job-1:launched", "scan:job-1:stopped:SOFT:1",
                                                            f"{ENGAGEMENT}:sd_1:withdrawn:1"))


def test_a_file_row_anchored_by_its_body_hash_before_the_ruling_shows_no_file_sha256():
  with read_endpoint_fixture() as fixture:
    _bind_job(fixture, ENGAGEMENT)
    _seed(fixture, "scan:job-1:completed:1", "scan", "completed", "greybox", "job-1",
          display={"pass": 1, "reportSha256": "ab" * 32})  # its hash is the body hash
    store = JobStateRepository(fixture.owner)
    contract = _seed(fixture, f"{fixture.tenant_id}:c_9:activated:1", "agreement", "activated", "contract", "c_9")
    store.put_attest(fixture.tenant_id, contract,
                     {**store.get_attest(fixture.tenant_id, contract), "content_sha256": "cd" * 32})
    rows = _call(fixture)["data"]["rows"]
    assert [row["status"] for row in rows] == ["anchored", "anchored"]
    assert not any("fileSha256" in row or "fileAlreadyAttested" in row for row in rows)


def test_a_stored_display_outside_the_known_keys_and_values_is_left_out():
  with read_endpoint_fixture() as fixture:
    _bind_job(fixture, ENGAGEMENT)
    _seed(fixture, "scan:job-1:stopped:HARD:2", "scan", "stopped", "blackbox", "job-1", created=1_766_000_001,
          display={"stopType": "ACCT-secret", "pass": True, "revision": 1, "verdict": "approved", "extra": "x"})
    [row] = _call(fixture)["data"]["rows"]
    assert row["display"] == {"pass": 2, "stopType": "HARD"}  # stop type and pass come from the key
    assert "ACCT" not in str(row)


@pytest.mark.parametrize("stop_type", ["ACCT-DEMO:SOFT", "acct-9f3:HARD", "plain-text", "", "X"])
def test_a_stopped_row_not_in_the_recorded_shape_is_not_listed(stop_type):
  with read_endpoint_fixture() as fixture:
    _bind_job(fixture, ENGAGEMENT)
    _seed(fixture, f"scan:job-1:stopped:{stop_type}:3", "scan", "stopped", "blackbox", "job-1",
          display={"stopType": stop_type, "pass": 3})
    assert _call(fixture)["data"]["rows"] == []


def test_an_owed_event_is_listed_pending_until_its_anchor_row_replaces_it():
  with read_endpoint_fixture() as fixture:
    key = f"{fixture.tenant_id}:{ENGAGEMENT}:suspended:7"
    event = {"key": key, "scope": ENGAGEMENT, "subject_id": ENGAGEMENT, "event_type": "suspended",
             "item_type": "engagement", "depends": f"{fixture.tenant_id}:{ENGAGEMENT}:activated:1",
             "spec": {"kind": "follow"}, "at": "2026-12-21T07:49:00Z"}
    JobStateRepository(fixture.owner).put_attest(fixture.tenant_id, key, {
      "pending": True, "account_id": "acct-secret", "created_at": 1_797_839_340, "facts": {"event": event},
      "attached": True})
    [row] = _call(fixture)["data"]["rows"]
    assert row == {"eventKey": key, "category": "agreement", "kind": "suspended", "itemType": "engagement",
                   "subjectId": ENGAGEMENT, "engagementId": ENGAGEMENT, "status": "pending",
                   "createdAt": "2026-12-21T07:49:00Z", "storedAt": "2026-12-21T07:49:00Z"}
    _seed(fixture, key, "agreement", "suspended", "engagement", ENGAGEMENT, created=1_797_839_340)
    [row] = _call(fixture)["data"]["rows"]
    _parses(row)
    assert row["status"] == "anchored"
