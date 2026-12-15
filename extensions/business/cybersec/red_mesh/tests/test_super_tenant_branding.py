"""RM-134 phase 1: the super-tenant branding through the real plugin endpoints, service and adapters."""
import base64
import copy
import hashlib
import struct
import unittest
from uuid import uuid4

from .contract_fixture import CONTRACT_PDF, FakeDocumentStore, contract_b64
from .test_tenant_administration import FakeAdministrationStore
from .test_tenant_drafts import TENANCY_HKEY, ok, refused

BRANDING_KEY = (TENANCY_HKEY, '["super_tenant_branding","deployment","deployment"]')
NAME_OFF = {"title": False, "header": False}
EMPTY = {"theme": "dark", "logo": None, "display_name": "", "name_in": NAME_OFF, "report_footer": ""}


def png(width=300, height=80, size=2048):
  """A PNG header with an IHDR of the given size, padded to `size` bytes (the sniffer and the
  dimension parse read the first 24)."""
  head = b"\x89PNG\r\n\x1a\n" + struct.pack(">I", 13) + b"IHDR" + struct.pack(">II", width, height) + b"\x08\x02\x00\x00\x00"
  return head + b"\x00" * (size - len(head))


def jpeg(width=400, height=100):
  return (b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"
          + b"\xff\xc0\x00\x11\x08" + struct.pack(">HH", height, width) + b"\x03" + b"\x00" * 9 + b"\xff\xd9")


def upload(raw, filename="logo.png"):
  return {"filename": filename, "content_b64": base64.b64encode(raw).decode("ascii")}


class _BrandingCase(unittest.TestCase):
  @classmethod
  def setUpClass(cls):
    from .conftest import mock_plugin_modules
    mock_plugin_modules()
    from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin
    cls.Plugin = PentesterApi01Plugin

  def setUp(self):
    self.store = FakeAdministrationStore()
    self.store.account("pentester", memberships=[{"role": "super_pentester", "tenant_id": None}])
    self.store.account("scoped-sta", memberships=[{"role": "super_tenant_admin", "tenant_id": "tn_" + str(uuid4())}])
    self.documents = FakeDocumentStore()
    self.plugin = object.__new__(self.Plugin)
    self.plugin._stream_id = "deployment"
    self.plugin.P = lambda *args, **kwargs: None
    self.plugin._document_store = lambda: self.documents
    for name in ("chainstore_hget", "chainstore_hgetall", "chainstore_hset"):
      setattr(self.plugin, name, getattr(self.store, name))
    self.events = []
    self.plugin._log_audit_event = lambda event, details, **kwargs: (self.events.append((event, details)) or {"seq": len(self.events)})
    self.actor = {"account_id": "creator"}
    # RM-314: branding is locked by default; these tests run on a deployment that unlocked it.
    self.plugin.cfg_super_tenant_permissions = {"edit_branding": True}
    # A tenant member: an active account without a platform role.
    self.member = {"account_id": "initial"}

  def get(self, actor=None):
    return self.plugin.get_super_tenant_branding(actor or self.actor)

  def update(self, changes, actor=None):
    return self.plugin.update_super_tenant_branding(actor or self.actor, changes)

  def download(self, actor=None):
    return self.plugin.download_super_tenant_branding_logo(actor or self.actor)


class TestBrandingRecord(_BrandingCase):
  def test_the_default_branding_is_answered_to_any_active_account_without_a_write(self):
    for actor in (self.actor, self.member, {"account_id": "pentester"}):
      with self.subTest(actor=actor["account_id"]):
        self.assertEqual(ok(self, self.get(actor)), EMPTY)
    self.assertEqual((self.store.writes, self.events), ([], []))
    refused(self, self.download(self.member), 404, "not_found")

  def test_unknown_and_no_actor_are_refused(self):
    for actor in ({"account_id": "nobody"}, None):
      with self.subTest(actor=actor):
        self.assertEqual(self.plugin.get_super_tenant_branding(actor)["status_code"], 404)

  def test_a_theme_is_written_attributed_audited_by_key_and_read_by_a_tenant_member(self):
    self.assertEqual(ok(self, self.update({"theme": "navy"})), {**EMPTY, "theme": "navy"})
    row = self.store.data[BRANDING_KEY]
    self.assertEqual((row["kind"], row["ids"], row["updated_by"]), ("super_tenant_branding", ["deployment"], "creator"))
    self.assertEqual(self.events, [("super_tenant_branding_updated", {"actor": "creator", "changed": ["theme"]})])
    self.assertEqual(ok(self, self.get(self.member))["theme"], "navy")
    # The same theme again writes and audits nothing.
    writes = len(self.store.writes)
    ok(self, self.update({"theme": "navy"}))
    self.assertEqual((len(self.store.writes), len(self.events)), (writes, 1))
    for theme in ("midnight", "dark", "umber", "light"):
      self.assertEqual(ok(self, self.update({"theme": theme}))["theme"], theme)

  def test_malformed_changes_are_refused_without_a_write_or_a_file(self):
    cases = {"not a dict": None, "empty": {}, "unknown key": {"color": "red"}, "unknown theme": {"theme": "pink"},
             "theme type": {"theme": 3}, "logo as a ref": {"logo": {"ref": "doc-1"}},
             "logo string": {"logo": "x"}, "logo extra key": {"logo": {**upload(png()), "mime": "image/png"}},
             "name type": {"display_name": 3}, "name none": {"display_name": None}, "name too long": {"display_name": "x" * 81},
             "name newline": {"display_name": "a\nb"}, "name tab": {"display_name": "a\tb"}, "name nul": {"display_name": "a\x00"},
             "name bidi override": {"display_name": "a\u202eb"}, "name zero width": {"display_name": "a\u200bb"},
             "name bom": {"display_name": "a\ufeffb"}, "name surrogate": {"display_name": "a\ud800b"},
             "name private use": {"display_name": "a\ue000b"}, "name line separator": {"display_name": "a\u2028b"},
             "name paragraph separator": {"display_name": "a\u2029b"}, "name unassigned": {"display_name": "a\u0378b"},
             "name marks only": {"display_name": "\u0301\u0302"},
             "name_in not dict": {"name_in": True}, "name_in partial": {"name_in": {"title": True}},
             "name_in extra": {"name_in": {"title": True, "header": True, "x": True}},
             "name_in non-bool": {"name_in": {"title": 1, "header": False}}}
    for label, changes in cases.items():
      with self.subTest(label):
        refused(self, self.update(changes), 400, "invalid_request")
    self.assertEqual((self.store.writes, self.documents.puts, self.events), ([], [], []))


class TestBrandingName(_BrandingCase):
  def test_the_name_and_where_it_shows_are_written_stripped_audited_and_read_by_a_member(self):
    where = {"title": True, "header": False}
    data = ok(self, self.update({"display_name": "  Acme Cyber  ", "name_in": where}))
    self.assertEqual(data, {**EMPTY, "display_name": "Acme Cyber", "name_in": where})
    self.assertEqual(self.events, [("super_tenant_branding_updated", {"actor": "creator", "changed": ["display_name", "name_in"]})])
    self.assertEqual(ok(self, self.get(self.member)), data)
    self.assertEqual(ok(self, self.plugin.get_public_branding()), data)
    # Same values again: nothing written or audited; the theme alone keeps the name.
    writes = len(self.store.writes)
    ok(self, self.update({"display_name": "Acme Cyber", "name_in": dict(where)}))
    self.assertEqual((len(self.store.writes), len(self.events)), (writes, 1))
    self.assertEqual(ok(self, self.update({"theme": "navy"}))["display_name"], "Acme Cyber")
    # name_in is replaced whole, and a blank name clears it.
    both = ok(self, self.update({"name_in": {"title": True, "header": True}}))
    self.assertEqual(both["name_in"], {"title": True, "header": True})
    self.assertEqual(ok(self, self.update({"display_name": "   "}))["display_name"], "")

  def test_a_name_is_stored_in_nfc_and_the_limit_counts_the_normalized_form(self):
    self.assertEqual(ok(self, self.update({"display_name": "Cafe\u0301"}))["display_name"], "Caf\u00e9")
    self.assertEqual(self.store.data[BRANDING_KEY]["display_name"], "Caf\u00e9")
    # 80 decomposed pairs are 160 code points but 80 after NFC.
    self.assertEqual(len(ok(self, self.update({"display_name": "e\u0301" * 80}))["display_name"]), 80)
    refused(self, self.update({"display_name": "e\u0301" * 81}), 400, "invalid_request")

  def test_the_longest_name_is_accepted_and_the_limit_counts_after_the_strip(self):
    self.assertEqual(ok(self, self.update({"display_name": " " + "x" * 80 + " "}))["display_name"], "x" * 80)

  def test_a_row_stored_before_the_name_existed_reads_with_the_defaults_and_still_updates(self):
    self.store.data[BRANDING_KEY] = {"schemaVersion": 1, "namespace": "deployment", "kind": "super_tenant_branding", "ids": ["deployment"], "theme": "navy", "logo": None,
                                    "updated_by": "creator", "updated_at": "2026-10-13T00:00:00Z"}
    self.assertEqual(ok(self, self.get(self.member)), {**EMPTY, "theme": "navy"})
    self.assertEqual(ok(self, self.plugin.get_public_branding()), {**EMPTY, "theme": "navy"})
    # An unchanged default name writes nothing; a theme change keeps the row valid.
    ok(self, self.update({"display_name": "", "name_in": NAME_OFF}))
    self.assertEqual(self.store.writes, [])
    self.assertEqual(ok(self, self.update({"theme": "light"})), {**EMPTY, "theme": "light"})


class TestBrandingLogo(_BrandingCase):
  def test_a_png_is_stored_bound_by_hash_and_downloaded_by_a_tenant_member(self):
    raw = png(size=300 * 1024)
    data = ok(self, self.update({"logo": upload(raw), "theme": "navy"}))
    sha = hashlib.sha256(raw).hexdigest()
    self.assertEqual(data, {**EMPTY, "theme": "navy", "logo": {"sha256": sha, "mime": "image/png", "size_bytes": len(raw)}})
    envelope = self.documents.puts[0]
    self.assertEqual((envelope["kind"], envelope["document_kind"]), ("redmesh_tenant_contract", "branding_logo"))
    self.assertNotIn("draft_id", envelope)
    self.assertEqual([event for event, _ in self.events],
                     ["document_uploaded", "super_tenant_branding_updated"])
    self.assertEqual(self.events[-1][1], {"actor": "creator", "changed": ["logo", "theme"]})
    # The member's read names the logo by hash only, never its reference or filename.
    self.assertEqual(ok(self, self.get(self.member)), data)
    got = ok(self, self.download(self.member))
    self.assertEqual(set(got), {"mime", "sha256", "content_b64"})
    self.assertEqual(hashlib.sha256(base64.b64decode(got["content_b64"])).hexdigest(), sha)

  def test_a_jpeg_is_accepted(self):
    self.assertEqual(ok(self, self.update({"logo": upload(jpeg(), "logo.jpg")}))["logo"]["mime"], "image/jpeg")

  def test_a_jpeg_with_its_tables_before_the_frame_header_is_accepted(self):
    # DQT and DHT before SOF0 is a legal layout some encoders write; DHT (0xC4) is not a frame coding.
    raw = jpeg()
    tables = b"\xff\xdb\x00\x43\x00" + b"\x01" * 64 + b"\xff\xc4\x00\x14\x00" + b"\x00" * 17
    at = raw.index(b"\xff\xc0")
    data = ok(self, self.update({"logo": upload(raw[:at] + tables + raw[at:], "logo.jpg")}))
    self.assertEqual(data["logo"]["mime"], "image/jpeg")

  def test_bad_logos_are_refused_logo_invalid_and_leave_no_file(self):
    svg = b'<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>'
    cases = {"2.5 MB": png(size=2560 * 1024), "4000x600": png(4000, 600), "2048x513": png(2048, 513),
             "zero width": png(0, 10), "svg": svg, "pdf": CONTRACT_PDF, "truncated png": png()[:20],
             "lossless jpeg (SOF3)": jpeg().replace(b"\xff\xc0", b"\xff\xc3")}
    for label, raw in cases.items():
      with self.subTest(label):
        refused(self, self.update({"logo": upload(raw)}), 400, "logo_invalid")
    refused(self, self.update({"logo": {"filename": "x.png", "content_b64": "%%%"}}), 400, "logo_invalid")
    self.assertEqual((self.documents.puts, self.store.writes, self.events), ([], [], []))

  def test_the_largest_accepted_logo(self):
    ok(self, self.update({"logo": upload(png(2048, 512, size=2 * 1024 * 1024))}))

  def test_replace_and_remove_delete_the_old_file_after_the_write(self):
    ok(self, self.update({"logo": upload(png(size=1000))}))
    ok(self, self.update({"logo": upload(png(size=2000))}))
    self.assertEqual(self.documents.deleted, ["doc-1"])
    self.assertEqual(ok(self, self.get())["logo"]["size_bytes"], 2000)
    self.assertEqual(ok(self, self.update({"logo": None})), EMPTY)
    self.assertEqual(self.documents.deleted, ["doc-1", "doc-2"])
    refused(self, self.download(), 404, "not_found")
    # Removing when nothing is set changes nothing.
    events = len(self.events)
    ok(self, self.update({"logo": None}))
    self.assertEqual((self.documents.deleted, len(self.events)), (["doc-1", "doc-2"], events))

  def test_invalid_settings_with_a_valid_logo_leave_no_new_file_or_decision(self):
    ok(self, self.update({"logo": upload(png())}))
    before = copy.deepcopy(self.store.data)
    before_events = list(self.events)
    refused(self, self.update({"logo": upload(png(size=4096)), "theme": "pink"}), 400, "invalid_request")
    self.assertEqual((len(self.documents.puts), self.documents.deleted, self.events), (1, [], before_events))
    self.assertEqual(self.store.data, before)

  def test_a_failed_delete_is_logged_and_the_write_stands(self):
    ok(self, self.update({"logo": upload(png())}))
    self.documents.fail_delete.add("doc-1")
    self.assertEqual(ok(self, self.update({"logo": upload(png(size=4096))}))["logo"]["size_bytes"], 4096)
    self.assertIn("doc-1", self.documents.envelopes)

  def test_a_tampered_file_answers_integrity_and_a_lost_one_not_found(self):
    ok(self, self.update({"logo": upload(png())}))
    self.documents.envelopes["doc-1"]["content_b64"] = base64.b64encode(png(size=4096)).decode("ascii")
    refused(self, self.download(), 409, "contract_integrity")
    self.documents.envelopes["doc-1"]["document_kind"] = "contract"
    refused(self, self.download(), 409, "contract_integrity")
    del self.documents.envelopes["doc-1"]
    refused(self, self.download(), 404, "not_found")
    self.documents.fail = True
    refused(self, self.download(), 503, "unavailable")

  def test_a_logo_envelope_never_resolves_as_a_contract_and_a_contract_still_refuses_a_png(self):
    from extensions.business.cybersec.red_mesh.services.tenant_contract import (
      ContractRefused, resolve_contract, store_contract)
    ok(self, self.update({"logo": upload(png())}))
    with self.assertRaises(ContractRefused) as caught:
      resolve_contract(self.documents, "doc-1")
    self.assertEqual(caught.exception.error, "contract_invalid")
    with self.assertRaises(ContractRefused) as caught:
      store_contract(self.documents, filename="c.png", content_b64=upload(png())["content_b64"], uploaded_by="creator")
    self.assertEqual(caught.exception.error, "bad_mime")
    self.assertEqual(store_contract(self.documents, filename="c.pdf", content_b64=contract_b64(),
                                    uploaded_by="creator")["mime"], "application/pdf")


class TestBrandingReportFooter(_BrandingCase):
  def test_the_footer_is_written_stripped_and_read_and_a_bad_one_is_refused(self):
    self.assertEqual(ok(self, self.update({"report_footer": "  Acme Cyber, Confidential  "}))["report_footer"],
                     "Acme Cyber, Confidential")
    self.assertEqual(ok(self, self.get(self.member))["report_footer"], "Acme Cyber, Confidential")
    self.assertEqual(len(ok(self, self.update({"report_footer": "x" * 120}))["report_footer"]), 120)
    writes = len(self.store.writes)
    for label, value in {"too long": "x" * 121, "newline": "a\nb", "carriage return": "a\rb", "line separator": "a\u2028b",
                         "trailing newline": "Acme\n", "leading newline": "\nAcme", "newline alone": "\n",
                         "trailing line separator": "Acme\u2028", "line separator alone": "\u2028",
                         "paragraph separator alone": "\u2029", "interior tab": "A\tB", "many interior tabs": "A" + "\t" * 27 + "B", "leading FS": "\x1cAcme", "trailing RS": "Acme\x1e",
                         "next line": "a\x85b", "vertical tab": "Acme\x0b", "form feed": "\x0cAcme", "trailing carriage return": "Acme\r",
                         "type": 3, "none": None}.items():
      with self.subTest(label):
        refused(self, self.update({"report_footer": value}), 400, "invalid_request")
    self.assertEqual(len(self.store.writes), writes)
    self.assertEqual(ok(self, self.update({"report_footer": "  Acme\t "}))["report_footer"], "Acme")
    for raw in (" Acme\u3000", "\t Acme \t", "\tAcme\t", "\u00a0Acme\u00a0"):
      self.assertEqual(ok(self, self.update({"report_footer": raw}))["report_footer"], "Acme")
    self.assertEqual(ok(self, self.update({"report_footer": "\u3000"}))["report_footer"], "")
    self.assertEqual(ok(self, self.update({"report_footer": ""}))["report_footer"], "")
    ok(self, self.update({"report_footer": "Acme"}))
    refused(self, self.update({"report_footer": "\n"}), 400, "invalid_request")
    self.assertEqual(ok(self, self.get())["report_footer"], "Acme")
    self.assertEqual(ok(self, self.update({"report_footer": "   "}))["report_footer"], "")

  def test_a_locked_deployment_answers_no_logo_and_an_empty_footer_even_when_both_are_stored(self):
    raw = png()
    data = ok(self, self.update({"logo": upload(raw), "report_footer": "Acme", "theme": "navy"}))
    self.assertEqual((data["logo"] is None, data["report_footer"]), (False, "Acme"))
    self.plugin.cfg_super_tenant_permissions = {"edit_branding": False}
    expected = {**EMPTY, "theme": "navy"}
    self.assertEqual(ok(self, self.get(self.member)), expected)
    self.assertEqual(ok(self, self.plugin.get_public_branding()), expected)
    refused(self, self.update({"report_footer": "Other"}), 403, "branding_locked")
    # Locked, neither download serves the stored file; the cleanup's own read still sees the reference.
    refused(self, self.download(), 404, "not_found")
    refused(self, self.plugin.download_public_branding_logo(), 404, "not_found")
    self.assertEqual(self.plugin._execution_service().public_super_tenant_branding_logo()["data"]["sha256"],
                     hashlib.sha256(raw).hexdigest())
    self.plugin.cfg_super_tenant_permissions = {"edit_branding": True}
    self.assertEqual(ok(self, self.get(self.member))["report_footer"], "Acme")
    self.assertEqual(base64.b64decode(ok(self, self.download())["content_b64"]), raw)
    self.assertEqual(base64.b64decode(ok(self, self.plugin.download_public_branding_logo())["content_b64"]), raw)

  def test_the_default_deployment_is_locked(self):
    del self.plugin.cfg_super_tenant_permissions
    refused(self, self.update({"report_footer": "Acme"}), 403, "branding_locked")
    self.assertEqual(self.store.writes, [])


class TestBrandingGates(_BrandingCase):
  def test_only_a_full_portfolio_super_tenant_admin_writes_and_no_file_is_stored_first(self):
    actors = {"tenant member": self.member, "super pentester": {"account_id": "pentester"},
              "tenant-scoped STA": {"account_id": "scoped-sta"}, "unknown": {"account_id": "nobody"}, "no actor": None}
    for label, actor in actors.items():
      with self.subTest(label):
        result = self.plugin.update_super_tenant_branding(actor, {"logo": upload(png()), "theme": "navy"})
        self.assertFalse(result["success"])
        self.assertEqual(result["status_code"], 403 if label in ("tenant member", "super pentester") else 404)
    self.assertEqual((self.documents.puts, self.store.writes, self.events), ([], [], []))

  def test_a_locked_deployment_refuses_branding_locked_before_any_file_and_still_reads(self):
    ok(self, self.update({"theme": "umber"}))
    before = copy.deepcopy(self.store.data)
    self.plugin.cfg_super_tenant_permissions = {"edit_branding": False}
    for changes in ({"theme": "navy"}, {"logo": upload(png())}, {"logo": None}):
      with self.subTest(changes=list(changes)):
        refused(self, self.update(changes), 403, "branding_locked")
    self.assertEqual((self.documents.puts, self.store.data), ([], before))
    self.assertEqual(ok(self, self.get(self.member))["theme"], "umber")
    profile = ok(self, self.plugin.get_super_tenant_profile(self.actor))
    self.assertEqual(profile["permissions"], {"edit_company_details": True, "edit_branding": False})
    # The company-details lock leaves branding as its own flag says.
    self.plugin.cfg_super_tenant_permissions = {"edit_company_details": False, "edit_branding": True}
    self.assertEqual(ok(self, self.update({"theme": "navy"}))["theme"], "navy")

  def test_no_namespace_means_unavailable_before_any_storage_access(self):
    self.plugin._stream_id = None
    for name in ("get_super_tenant_branding", "update_super_tenant_branding", "download_super_tenant_branding_logo"):
      with self.subTest(name):
        self.assertEqual(getattr(self.Plugin, name).__http_method__, "post")
        kwargs = {"changes": {"theme": "navy"}} if name.startswith("update") else {}
        self.assertEqual(getattr(self.plugin, name)(actor=self.actor, **kwargs)["status_code"], 503)
    self.assertEqual((self.store.writes, self.documents.puts), ([], []))


class TestPublicBranding(_BrandingCase):
  """The sign-in page's reads: no actor, the same answers as the actor-bound reads."""

  def test_the_default_is_read_without_an_actor_or_a_write_and_no_logo_is_not_found(self):
    self.assertEqual(ok(self, self.plugin.get_public_branding()), EMPTY)
    refused(self, self.plugin.download_public_branding_logo(), 404, "not_found")
    self.assertEqual((self.store.writes, self.events), ([], []))

  def test_a_set_theme_and_logo_read_as_the_actor_bound_reads_do(self):
    raw = png()
    data = ok(self, self.update({"logo": upload(raw), "theme": "light"}))
    self.assertEqual(ok(self, self.plugin.get_public_branding()), data)
    got = ok(self, self.plugin.download_public_branding_logo())
    self.assertEqual(got, ok(self, self.download()))
    self.assertEqual(base64.b64decode(got["content_b64"]), raw)

  def test_a_tampered_file_answers_integrity_and_a_lost_one_not_found(self):
    ok(self, self.update({"logo": upload(png())}))
    self.documents.envelopes["doc-1"]["content_b64"] = base64.b64encode(png(size=4096)).decode("ascii")
    refused(self, self.plugin.download_public_branding_logo(), 409, "contract_integrity")
    del self.documents.envelopes["doc-1"]
    refused(self, self.plugin.download_public_branding_logo(), 404, "not_found")

  def test_no_namespace_means_unavailable(self):
    self.plugin._stream_id = None
    for name in ("get_public_branding", "download_public_branding_logo"):
      with self.subTest(name):
        self.assertEqual(getattr(self.Plugin, name).__http_method__, "post")
        self.assertEqual(getattr(self.plugin, name)()["status_code"], 503)


class TestBrandingStoredRow(unittest.TestCase):
  def test_the_validator_refuses_rows_the_operations_could_not_write(self):
    from extensions.business.cybersec.red_mesh.tenancy.super_tenant_branding import validate_super_tenant_branding
    logo = {"store": "fake", "ref": "doc-1", "sha256": "a" * 64, "filename": "logo.png", "mime": "image/png",
            "size_bytes": 10, "uploaded_at": "2026-10-13T00:00:00Z", "uploaded_by": "creator"}
    good = {"theme": "navy", "logo": logo, "updated_by": "creator", "updated_at": "2026-10-13T00:00:00Z"}
    self.assertIs(validate_super_tenant_branding(good, ["deployment"]), good)
    named = {**good, "display_name": "Acme", "name_in": {"title": True, "header": False}, "report_footer": "Acme, Confidential"}
    self.assertIs(validate_super_tenant_branding(named, ["deployment"]), named)
    bad = {"id": ({}, ["other"]), "theme": ({"theme": "pink"}, None), "mime": ({"logo": {**logo, "mime": "image/svg+xml"}}, None),
           "size": ({"logo": {**logo, "size_bytes": 2 * 1024 * 1024 + 1}}, None), "logo keys": ({"logo": {"ref": "doc-1"}}, None),
           "attribution": ({"updated_by": ""}, None),
           "name type": ({"display_name": 3}, None), "name long": ({"display_name": "x" * 81}, None),
           "name unstripped": ({"display_name": " Acme"}, None), "name control": ({"display_name": "a\nb"}, None),
           "name bidi": ({"display_name": "a\u202eb"}, None), "name not nfc": ({"display_name": "Cafe\u0301"}, None),
           "name marks only": ({"display_name": "\u0301"}, None), "name surrogate": ({"display_name": "a\ud800"}, None),
           "footer long": ({"report_footer": "x" * 121}, None), "footer newline": ({"report_footer": "a\nb"}, None),
           "footer type": ({"report_footer": 3}, None), "footer unstripped": ({"report_footer": " a"}, None),
           "name_in keys": ({"name_in": {"title": True}}, None), "name_in type": ({"name_in": {"title": 1, "header": 0}}, None)}
    for label, (change, ids) in bad.items():
      with self.subTest(label), self.assertRaises(ValueError):
        validate_super_tenant_branding({**good, **change}, ids or ["deployment"])
  # Data maintenance: `test_data_maintenance.test_the_super_tenant_branding_is_current_with_its_logo_and_cleanup_keeps_it`.


if __name__ == "__main__":
  unittest.main()


class TestBrandingWriteAhead(_BrandingCase):
  def test_settings_and_logo_add_replace_remove(self):
    from .audit_fixtures import AdministrativeAuditProbe
    probe = AdministrativeAuditProbe(self.plugin)
    state = lambda: (self.store.data.get(BRANDING_KEY), self.documents.envelopes,
                     len(self.documents.puts), list(self.documents.deleted))
    for changes in ({"theme": "navy", "display_name": "Example", "name_in": NAME_OFF},
                    {"logo": upload(png())}, {"logo": upload(png(size=4096))}, {"logo": None}):
      probe.check_change(self, lambda: self.update(changes), "super_tenant_branding_updated", state,
                         object_kind="branding", object_id="deployment")
      if changes.get("logo"):
        entries = probe.entries()
        self.assertEqual([row["action"] for row in entries[-2:]], [
          "document_uploaded", "super_tenant_branding_updated"])

  def test_unconfirmed_bind_never_discards_the_referenced_logo(self):
    from .audit_fixtures import AdministrativeAuditProbe
    probe = AdministrativeAuditProbe(self.plugin)
    self.store.fail_write = len(self.store.writes) + 1
    self.store.fail_after_write = True
    refused(self, self.update({"logo": upload(png())}), 503, "unavailable")
    ref = self.store.data[BRANDING_KEY]["logo"]["ref"]
    self.assertIn(ref, self.documents.envelopes)
    self.assertEqual(self.documents.deleted, [])
    decisions = probe.entries()
    self.assertEqual([(row["action"], row.get("ref_seq")) for row in decisions], [
      ("document_uploaded", None), ("super_tenant_branding_updated", None),
      ("super_tenant_branding_updated_failed", decisions[1]["seq"])])

  def test_permission_lost_before_bind_removes_only_the_new_logo(self):
    from .audit_fixtures import AdministrativeAuditProbe
    ok(self, self.update({"logo": upload(png())}))
    old = copy.deepcopy(self.store.data[BRANDING_KEY])
    probe = AdministrativeAuditProbe(self.plugin)
    put = self.documents.put
    def lose_permission(envelope):
      ref = put(envelope)
      self.store.account("creator", memberships=[])
      return ref
    self.documents.put = lose_permission
    refused(self, self.update({"logo": upload(png(size=4096))}), 403, "forbidden")
    self.assertEqual(self.store.data[BRANDING_KEY], old)
    self.assertEqual(set(self.documents.envelopes), {old["logo"]["ref"]})
    self.assertEqual([row["action"] for row in probe.entries()], [
      "document_uploaded", "super_tenant_branding_updated", "super_tenant_branding_updated_failed"])
