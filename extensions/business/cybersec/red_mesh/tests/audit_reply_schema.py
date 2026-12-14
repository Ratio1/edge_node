"""The audit verify reply schema (`schemas/audit_verify_reply.schema.json`) and a small validator for the subset of JSON
Schema it uses: `jsonschema` is not in the edge image. Keywords: type, enum, const, required, properties,
additionalProperties (false), items, minimum, maximum, minLength, pattern, minItems, maxItems, oneOf, anyOf, allOf, if/then, not, $ref."""
import json
import os
import re

SCHEMA_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "schemas", "audit_verify_reply.schema.json")
with open(SCHEMA_PATH, encoding="utf-8") as handle:
  SCHEMA = json.load(handle)

_TYPES = {"null": type(None), "boolean": bool, "object": dict, "array": list, "string": str}


def _type_ok(value, name):
  if name == "integer":
    return type(value) is int
  if name == "number":
    return type(value) in (int, float)
  return isinstance(value, _TYPES[name]) and not (name != "boolean" and isinstance(value, bool))


def errors(value, schema=None, root=None, path="$"):
  """The list of violations of `schema` by `value`; empty when it conforms."""
  schema, root = SCHEMA if schema is None else schema, SCHEMA if root is None else root
  if "$ref" in schema:
    target = root
    for part in schema["$ref"][2:].split("/"):
      target = target[part]
    return errors(value, target, root, path)
  found = []
  if "type" in schema and not _type_ok(value, schema["type"]):
    return [f"{path}: not {schema['type']}"]
  if "const" in schema and (value != schema["const"] or type(value) is not type(schema["const"])):
    found.append(f"{path}: not {schema['const']!r}")
  if "enum" in schema and value not in schema["enum"]:
    found.append(f"{path}: {value!r} not in {schema['enum']}")
  if isinstance(value, int) and not isinstance(value, bool) and value < schema.get("minimum", value):
    found.append(f"{path}: below {schema['minimum']}")
  if isinstance(value, int) and not isinstance(value, bool) and value > schema.get("maximum", value):
    found.append(f"{path}: above {schema['maximum']}")
  if isinstance(value, str) and len(value) < schema.get("minLength", 0):
    found.append(f"{path}: shorter than {schema['minLength']}")
  if isinstance(value, str) and "pattern" in schema and not re.search(schema["pattern"], value):
    found.append(f"{path}: does not match {schema['pattern']}")
  if isinstance(value, list):
    if len(value) < schema.get("minItems", 0) or len(value) > schema.get("maxItems", len(value)):
      found.append(f"{path}: {len(value)} items out of bounds")
    for index, item in enumerate(value):
      found += errors(item, schema.get("items", {}), root, f"{path}[{index}]")
  if isinstance(value, dict):
    found += [f"{path}: missing {name}" for name in schema.get("required", []) if name not in value]
    properties = schema.get("properties", {})
    for name, item in value.items():
      if name in properties:
        found += errors(item, properties[name], root, f"{path}.{name}")
      elif schema.get("additionalProperties") is False:
        found.append(f"{path}: unexpected {name}")
  for sub in schema.get("allOf", []):
    found += errors(value, sub, root, path)
  if "anyOf" in schema and not any(not errors(value, sub, root, path) for sub in schema["anyOf"]):
    found.append(f"{path}: matches none of anyOf")
  if "oneOf" in schema and sum(not errors(value, sub, root, path) for sub in schema["oneOf"]) != 1:
    found.append(f"{path}: does not match exactly one of oneOf")
  if "not" in schema and not errors(value, schema["not"], root, path):
    found.append(f"{path}: matches a forbidden shape")
  if "if" in schema and not errors(value, schema["if"], root, path) and "then" in schema:
    found += errors(value, schema["then"], root, path)
  return found
