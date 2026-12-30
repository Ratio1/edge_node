"""RM-407: who operates each node. One deployment-wide declaration per node address, written and read by the Provider
(a full-portfolio Super-Tenant Admin). Nothing is defaulted: a node with no row is undeclared, and an undeclared node,
or a third party's without the date of its data-processing agreement, takes no contract pack, activation or assignment.
A node's role and transfer basis are contract terms (`contract_terms.node_terms`), not part of this record. The record
says who operates a node, not where job data is: CStore replicates job records beyond the nodes that run the tests.
"""
from .drafts import LEGAL_MAX, DraftInvalid, _effective_date, nonempty_text, normalize_note, text
from .nodes import valid_node_address

OPERATORS = ("provider", "third_party")
_PARTY_FIELDS = ("name", "address", "contact")
_FIELDS = ("node_address", "operator", *_PARTY_FIELDS, "agreement_date", "declared_by", "declared_at")
_ENVELOPE = {"schemaVersion", "namespace", "kind", "ids"}


def declaration(node_address, operator, name, address, contact, agreement_date):
  """The declared fields of one node, or `DraftInvalid`. A third party is named (name, address, contact); its
  agreement date may be blank, which the gate refuses. A Provider node carries no third-party field."""
  if not valid_node_address(node_address) or operator not in OPERATORS:
    raise DraftInvalid()
  given = dict(zip(_PARTY_FIELDS, (name, address, contact)))
  if operator == "provider":
    if any(value is not None for value in (*given.values(), agreement_date)):
      raise DraftInvalid()
    party = given
  else:
    # One line each, as the RM-404 reference: no controls, no invisible or direction marks.
    party = {key: normalize_note(text(value, LEGAL_MAX)) for key, value in given.items()}
    if None in party.values():
      raise DraftInvalid()
  return {"node_address": node_address, "operator": operator, **party,
          "agreement_date": _effective_date(agreement_date)}


def printed_name(value):
  """The third party a pack's snapshot node names, or None for the Provider. `value` is its `operator`:
  `{"kind", "name"}`, absent for a pack that prints the Provider. Any other shape is `DraftInvalid`."""
  if value is None:
    return None
  if isinstance(value, dict) and set(value) <= {"kind", "name"}:
    kind, name = value.get("kind"), value.get("name")
    if (kind == "provider" and name is None) or (kind == "third_party" and nonempty_text(name)):
      return name
  raise DraftInvalid()


def differences(addresses, printed, read):
  """`[{nodeAddress, reason}]` of the `addresses` whose recorded operator is not the one a document prints:
  `printed` is `{address: third party name}`, every other address printed as the Provider. The agreement date is
  not printed, so not compared."""
  found = []
  for address in addresses:
    row = read(address)
    if row is None:
      found.append({"nodeAddress": address, "reason": "undeclared"})
    elif row["name"] != printed.get(address):  # a Provider's row has no name, a third party's always has one
      found.append({"nodeAddress": address, "reason": "operator_changed"})
  return found


def validate_node_operator(row, ids):
  """A stored row is exactly what `declaration` answers, with its stamps; anything else fails closed."""
  if len(ids) != 1 or set(row) - _ENVELOPE != set(_FIELDS) or row["node_address"] != ids[0]:
    raise DraftInvalid()
  declared = declaration(*(row[key] for key in _FIELDS[:-2]))
  if (any(row[key] != value for key, value in declared.items())
      or not all(nonempty_text(row[key]) for key in ("declared_by", "declared_at"))):
    raise DraftInvalid()


def declaration_dto(row):
  return {"nodeAddress": row["node_address"], "operator": row["operator"],
          **{key: row[key] for key in _PARTY_FIELDS}, "agreementDate": row["agreement_date"],
          "declaredBy": row["declared_by"], "declaredAt": row["declared_at"]}


def refusals(addresses, read):
  """`[{nodeAddress, reason}]` of the `addresses` that may not take client work, in order; `read(address)` is the
  stored row or None."""
  found = []
  for address in addresses:
    row = read(address)
    if row is None:
      found.append({"nodeAddress": address, "reason": "undeclared"})
    elif row["operator"] == "third_party" and row["agreement_date"] is None:
      found.append({"nodeAddress": address, "reason": "agreement_date_missing"})
  return found
