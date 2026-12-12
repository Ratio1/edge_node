"""RM-311: the mock tail of the shipped Demo audit sample.

`seed_v1.json` holds, after the 40 entries anchored on Base Sepolia by `seed.py`, a scripted tail of mock entries for the
three Demo tenants (Example Corp, Harborpine Logistics, Lumina Care Group): logins, settings, members, scans, reports and
exports over the 30 days before `END_MS`, some by a scan node (`source: system`, role `node`) instead of a person.
The tail is on the same hash chain but in no checkpoint: it is never anchored, has no transaction and no explorer link, and
`entry_anchor` reads None ("Not anchored") for each of its entries. Offline and deterministic; it reads no key, no network.

    python -m tools.demo_audit_seed.mock_tail            # rewrites the shipped file (keeps entries 1-40 and their anchors)
    python -m tools.demo_audit_seed.mock_tail --check    # exit 1 when the shipped file is not what this script writes

The pin `SEED_SHA256` in `services/demo_audit.py` follows the file; `--check` prints the digest.
"""
import argparse
import hashlib
import json
import random
import sys
from datetime import datetime, timezone

from extensions.business.cybersec.red_mesh.tenancy.audit import entry_hash, new_body, validate_entry
from tools.demo_audit_seed import seed

ANCHORED = len(seed.SCRIPT)  # entries 1..40 are the anchored seed; the tail starts at seq 41
END_MS = int(datetime(2026, 12, 12, 17, 0, tzinfo=timezone.utc).timestamp() * 1000)
WINDOW_DAYS = 30
NODE_ID = "demo-seed-node"
SCAN_NODE = {"account_id": "node_demo_scan_01", "role": "node", "source": "system"}
SCAN_NODE_2 = {"account_id": "node_demo_scan_02", "role": "node", "source": "system"}
HARBORPINE, LUMINA = "tn_00000000-0000-4000-8000-de0000000011", "tn_00000000-0000-4000-8000-de0000000012"


def person(account_id, role):
  return {"account_id": account_id, "role": role, "source": "console"}


# tenant -> (entries wanted in the tail, admin, pentester, member, engagements, assets, people added)
TENANTS = {
  seed.TENANT: (20, seed.ADMIN, seed.ANALYST, seed.VIEWER, ["eng_demo_network", "eng_demo_webapp", "eng_demo_retest"],
                ["as_demo_edge_gateway", "as_demo_portal", "as_demo_api"], ["acc_demo_contractor", "acc_demo_auditor"]),
  HARBORPINE: (46, person("hp.admin", "tenant_admin"), person("hp.pentester", "tenant_pentester"), person("hp.analyst", "tenant_user"),
               ["en_hp_depot_perimeter", "en_hp_tracking_portal", "en_hp_vpn_review"],
               ["as_hp_depot_gw", "as_hp_tracking", "as_hp_vpn"], ["hp.contractor", "hp.intern"]),
  LUMINA: (40, person("lc.admin", "tenant_admin"), person("lc.pentester", "tenant_pentester"), person("lc.user", "tenant_user"),
           ["en_lc_clinic_edge", "en_lc_scheduling_app", "en_lc_imaging_gw"],
           ["as_lc_clinic_fw", "as_lc_scheduling", "as_lc_imaging"], ["lc.locum", "lc.auditor"]),
}


def _episode(rng, tenant, when):
  """One short story: a list of `(ms, actor, action, kind, id, outcome, reason, payload)`, times at or after `when`."""
  _, admin, pentester, member, engagements, assets, newcomers = TENANTS[tenant]
  hour = 3_600_000
  engagement, node = rng.choice(engagements), rng.choice([SCAN_NODE, SCAN_NODE_2])
  kind = rng.choices(["login", "failed_login", "settings", "member", "role", "scan", "scan_failed", "report", "export", "asset"],
                     [10, 3, 3, 2, 2, 8, 2, 6, 3, 3])[0]
  who = rng.choice([admin, pentester, member])
  if kind == "login":
    return [(when, who, "login_succeeded", "account", who["account_id"], "allowed", None, {"method": "password"})]
  if kind == "failed_login":
    return [(when, who, "login_failed", "account", who["account_id"], "refused", "invalid_credentials", {"attempt": rng.randint(1, 3)})]
  if kind == "settings":
    return [(when, admin, "tenant_settings_updated", "tenant", tenant, "allowed", None,
             rng.choice([{"timezone": "UTC"}, {"notifications": True}, {"retention_days": 90}, {"report_footer": "Confidential"}]))]
  if kind == "member":
    new = rng.choice(newcomers)
    return [(when, admin, "member_added", "account", new, "allowed", None, {"role": rng.choice(["tenant_user", "tenant_pentester"])})]
  if kind == "role":
    return [(when, admin, "member_role_changed", "account", member["account_id"], "allowed", None, {"role": "tenant_user"})]
  if kind == "asset":
    return [(when, admin, rng.choice(["asset_created", "asset_updated"]), "asset", rng.choice(assets), "allowed", None, {"environment": "prod"})]
  if kind == "scan_failed":
    return [(when, pentester, "engagement_launched", "engagement", engagement, "allowed", None, {"scan": "network"}),
            (when + hour // 4, node, "engagement_launch_failed", "engagement", engagement, "failed", "worker_unreachable", {"attempt": 1}),
            (when + hour, pentester, "engagement_launched", "engagement", engagement, "allowed", None, {"scan": "network"}),
            (when + 3 * hour, node, "pass_completed", "engagement", engagement, "allowed", None, {"findings": rng.randint(2, 14)})]
  if kind == "scan":
    return [(when, pentester, "engagement_launched", "engagement", engagement, "allowed", None, {"scan": rng.choice(["network", "webapp"])}),
            (when + rng.randint(1, 4) * hour, node, "pass_completed", "engagement", engagement, "allowed", None, {"findings": rng.randint(1, 15)})]
  if kind == "report":
    return [(when, admin, "report_approved", "engagement", engagement, "allowed", None, {"report": "final"}),
            (when + hour // 2, pentester, "report_exported", "engagement", engagement, "allowed", None, {"format": rng.choice(["pdf", "json"])})]
  return [(when, rng.choice([admin, pentester]), rng.choice(["audit_exported", "evidence_exported"]), "tenant", tenant, "allowed", None, {"format": "json"})]


def tail_script():
  """The tail's rows, in time order, `(ms, tenant, actor, action, kind, id, outcome, reason, payload)`."""
  rows = []
  for tenant, spec in TENANTS.items():
    rng, mine = random.Random(f"{seed.CHAIN_ID}:tail:{tenant}"), []
    episodes = max(1, spec[0] * 2 // 3)  # about 1.5 entries an episode: one episode per stretch of the window, so no tenant has a gap
    while len(mine) < spec[0]:
      stretch = min(len(mine) * episodes // spec[0], episodes - 1)
      day, minute = min(WINDOW_DAYS - 1, stretch * WINDOW_DAYS // episodes + rng.randrange(max(1, WINDOW_DAYS // episodes))), rng.randrange(7 * 60, 17 * 60)
      when = END_MS - (day + 1) * 86_400_000 + minute * 60_000
      mine += _episode(rng, tenant, when)
    rows += [(ms, tenant, *rest) for ms, *rest in mine[:spec[0]]]
  return sorted(rows, key=lambda row: row[0])


def build_tail(previous_entry):
  """The tail's entries, chained after `previous_entry` (the 40th seed entry)."""
  entries, previous, number = [], previous_entry["entry_hash"], previous_entry["seq"]
  last_ms = previous_entry["occurred_at"]
  for ms, tenant, actor, action, kind, object_id, outcome, reason, payload in tail_script():
    number += 1
    last_ms = max(last_ms + 1, ms)  # the chain's clock never runs backwards
    body = new_body(tenant_id=tenant, actor=actor, action=action, object_kind=kind, object_id=object_id, outcome=outcome,
                    reason=reason, requested_id=seed._request_id(number), occurred_at=last_ms, payload=payload)
    body.update({"seq": number, "chain_id": seed.CHAIN_ID, "node": NODE_ID})
    entry = {**body, "prev_hash": previous, "entry_hash": entry_hash(body, previous)}
    validate_entry(entry, seed.CHAIN_ID)
    entries.append(entry)
    previous = entry["entry_hash"]
  return entries


def extend(document):
  """`document` with entries 1..40 and its checkpoints kept as they are, and the mock tail after them."""
  anchored = document["entries"][:ANCHORED]
  entries = anchored + build_tail(anchored[-1])
  return {**document, "entries": entries, "seq_to": len(entries), "head_seq": len(entries),
          "exported_at": datetime.fromtimestamp(entries[-1]["occurred_at"] / 1000, timezone.utc).isoformat()}


def main(argv=None):
  parser = argparse.ArgumentParser(prog="demo_audit_seed.mock_tail", description=__doc__.split("\n")[0])
  parser.add_argument("--check", action="store_true", help="exit 1 when the shipped file differs; write nothing")
  args = parser.parse_args(argv)
  document = json.loads(seed.DEFAULT_OUT.read_text())
  text = json.dumps(extend(document), indent=2, sort_keys=True) + "\n"
  print("sha256: " + hashlib.sha256(text.encode()).hexdigest())
  if args.check:
    return 0 if seed.DEFAULT_OUT.read_text() == text else 1
  seed.DEFAULT_OUT.write_text(text)
  return 0


if __name__ == "__main__":
  sys.exit(main())
