"""RFC 8785 (JCS) serialiser used for the report content hash (RM-292 phase 3, contract §1, §13)."""
import struct

import pytest

from extensions.business.cybersec.red_mesh.services.jcs import JcsError, canonicalize


EURO = chr(0x20ac)
BS = chr(92)


def _double(bits_hex):
  return struct.unpack(">d", bytes.fromhex(bits_hex))[0]


# RFC 8785 Appendix B: IEEE 754 bit pattern -> ES number text.
APPENDIX_B = (
  ("0000000000000000", "0"),
  ("8000000000000000", "0"),
  ("0000000000000001", "5e-324"),
  ("8000000000000001", "-5e-324"),
  ("7fefffffffffffff", "1.7976931348623157e+308"),
  ("ffefffffffffffff", "-1.7976931348623157e+308"),
  ("4340000000000000", "9007199254740992"),
  ("c340000000000000", "-9007199254740992"),
  ("4430000000000000", "295147905179352830000"),
  ("44b52d02c7e14af5", "9.999999999999997e+22"),
  ("44b52d02c7e14af6", "1e+23"),
  ("44b52d02c7e14af7", "1.0000000000000001e+23"),
  ("444b1ae4d6e2ef4e", "999999999999999700000"),
  ("444b1ae4d6e2ef4f", "999999999999999900000"),
  ("444b1ae4d6e2ef50", "1e+21"),
  ("3eb0c6f7a0b5ed8c", "9.999999999999997e-7"),
  ("3eb0c6f7a0b5ed8d", "0.000001"),
  ("41b3de4355555553", "333333333.3333332"),
  ("41b3de4355555554", "333333333.33333325"),
  ("41b3de4355555555", "333333333.3333333"),
  ("41b3de4355555556", "333333333.3333334"),
  ("41b3de4355555557", "333333333.33333343"),
  ("becbf647612f3696", "-0.0000033333333333333333"),
  ("43143ff3c1cb0959", "1424953923781206.2"),
)


@pytest.mark.parametrize("bits,text", APPENDIX_B)
def test_rfc8785_appendix_b_numbers(bits, text):
  assert canonicalize(_double(bits)) == text


@pytest.mark.parametrize("value,text", (
  (1e-7, "1e-7"), (1e20, "100000000000000000000"), (0, "0"), (-12, "-12"), (2.0, "2"), (True, "true"), (False, "false"),
  (None, "null"), (2**53 - 1, "9007199254740991"), (-(2**53 - 1), "-9007199254740991"),
))
def test_number_thresholds_and_scalars(value, text):
  assert canonicalize(value) == text


def test_rfc8785_section_3_2_2_example():
  value = {"numbers": [333333333.33333329, 1E30, 4.50, 2e-3, 0.000000000000000000000000001],
           "string": EURO + "$" + chr(15) + chr(10) + "A'B" + chr(34) + chr(92) + chr(92) + chr(34) + "/",
           "literals": [None, True, False]}
  assert canonicalize(value) == (
    '{"literals":[null,true,false],"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27],'
    '"string":"' + EURO + '$' + BS + 'u000f' + BS + "nA'B" + BS + '"' + BS * 4 + BS + '"/"}')


def test_keys_sort_by_utf16_code_units_not_code_points():
  # U+1F600 is the surrogate pair D83D DE00; it sorts below U+FB33 and U+E000 although its code point is higher.
  keys = [EURO, "\r", chr(0xfb33), "1", chr(0x1f600), chr(0x80), chr(0xf6), chr(0xe000)]
  out = canonicalize({key: 0 for key in keys})
  order = ["\r", "1", chr(0x80), chr(0xf6), EURO, chr(0x1f600), chr(0xe000), chr(0xfb33)]
  assert out == "{" + ",".join(f'"{key}":0'.replace("\r", "\\r") for key in order) + "}"


def test_string_escaping():
  assert canonicalize('"\\\b\f\n\r\t') == '"\\"\\\\\\b\\f\\n\\r\\t"'
  assert canonicalize("\x00\x01\x1f\x0b") == '"\\u0000\\u0001\\u001f\\u000b"'
  literal = "\x7f" + chr(0x2028) + chr(0x2029) + "/"
  assert canonicalize(literal) == '"' + literal + '"'


def test_nesting_and_no_whitespace():
  assert canonicalize({"b": [1, {"d": None, "c": []}], "a": {}}) == '{"a":{},"b":[1,{"c":[],"d":null}]}'


@pytest.mark.parametrize("value", (
  "a\ud800b", {"k\udc00": 1}, float("nan"), float("inf"), float("-inf"),
  2**53, -(2**53), 10**30, b"bytes", {1: "x"}, {"a": {1, 2}}, object(),
))
def test_rejected_values(value):
  with pytest.raises(JcsError):
    canonicalize(value)


def test_runaway_nesting_is_rejected_not_crashing():
  value = []
  for _ in range(5000):
    value = [value]
  with pytest.raises(JcsError):
    canonicalize(value)
