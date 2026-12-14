"""RFC 8785 (JCS) canonical JSON for the report content hash (RM-292 phase 3, contract §1).

Not `tenancy/audit.py::canonical`: that one rejects floats, and an archive holds some. This one
serialises numbers as ECMAScript `Number.prototype.toString` does and rejects what JCS cannot
represent, so two implementations hash the same bytes.

Rejected, with `JcsError`: a lone surrogate (invalid Unicode) in a string or key, NaN and
infinities, an integer outside +-(2^53-1) (not exactly an IEEE double), a non-string key and any
type JSON has no value for.
"""
from decimal import Decimal

MAX_SAFE_INTEGER = 2**53 - 1

_ESCAPES = {'"': '\\"', "\\": "\\\\", "\b": "\\b", "\f": "\\f", "\n": "\\n", "\r": "\\r", "\t": "\\t"}


class JcsError(ValueError):
  """The value has no RFC 8785 serialisation."""


def _string(value):
  parts = ['"']
  for char in value:
    code = ord(char)
    if 0xD800 <= code <= 0xDFFF:
      raise JcsError("lone surrogate")
    if char in _ESCAPES:
      parts.append(_ESCAPES[char])
    elif code < 0x20:
      parts.append("\\u%04x" % code)
    else:
      parts.append(char)
  parts.append('"')
  return "".join(parts)


def _float(value):
  if value != value or value in (float("inf"), float("-inf")):
    raise JcsError("non-finite number")
  if value == 0:
    return "0"
  sign = "-" if value < 0 else ""
  # `repr` is the shortest digit string that round-trips, the digits ES Number::toString uses.
  _, digits, exponent = Decimal(repr(abs(value))).as_tuple()
  text = "".join(map(str, digits)).rstrip("0")
  exponent += len(digits) - len(text)
  k = len(text)
  n = k + exponent
  if k <= n <= 21:
    body = text + "0" * (n - k)
  elif 0 < n <= 21:
    body = text[:n] + "." + text[n:]
  elif -6 < n <= 0:
    body = "0." + "0" * -n + text
  else:
    e = n - 1
    mantissa = text if k == 1 else text[0] + "." + text[1:]
    body = mantissa + "e" + ("+" if e >= 0 else "-") + str(abs(e))
  return sign + body


def _value(value):
  if value is None:
    return "null"
  if value is True:
    return "true"
  if value is False:
    return "false"
  if isinstance(value, str):
    return _string(value)
  if isinstance(value, int):
    if abs(value) > MAX_SAFE_INTEGER:
      raise JcsError("integer beyond 2^53-1")
    return str(value)
  if isinstance(value, float):
    return _float(value)
  if isinstance(value, (list, tuple)):
    return "[" + ",".join(_value(item) for item in value) + "]"
  if isinstance(value, dict):
    if not all(isinstance(key, str) for key in value):
      raise JcsError("non-string key")
    for key in value:
      _string(key)  # rejects a lone surrogate before the UTF-16 encode below
    keys = sorted(value, key=lambda key: key.encode("utf-16-be"))
    return "{" + ",".join(_string(key) + ":" + _value(value[key]) for key in keys) + "}"
  raise JcsError("unsupported type")


def canonicalize(value):
  """The RFC 8785 text of `value`; hash `.encode("utf-8")` of it."""
  try:
    return _value(value)
  except RecursionError:
    raise JcsError("nesting too deep") from None
