from datetime import datetime, timedelta, timezone
from math import ceil, floor, log2
from struct import pack
from typing import Optional, Union

EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


def bytes_to_int(value: bytes, signed: bool = False) -> int:
  return int.from_bytes(value, "big", signed=signed)


def int_to_bytes(value: int, length: int = 1, signed: bool = False) -> bytes:
  return int(value).to_bytes(length, byteorder="big", signed=signed)


def linear_map(
  src_value: float, src_domain: tuple[float, float], dst_range: tuple[float, float]
) -> float:
  """
  Maps a value from its source range to the destination range.

  Raises:
    ValueError: If the source value is outside the source range.
  """
  src_min, src_max = src_domain
  dst_min, dst_max = dst_range

  if not (src_min <= src_value <= src_max):
    raise ValueError(f"Value must be between {src_min} and {src_max}")

  result = (src_value - src_min) * (dst_max - dst_min) / (src_max - src_min) + dst_min
  # Clamp floating point rounding at the end points.
  return min(max(result, dst_min), dst_max)


def bytes_to_float(
  value: bytes,
  _domain: tuple[int, int],
  _range: tuple[float, float],
  _error: Optional[int] = None,
) -> Union[float, None]:
  src_value = bytes_to_int(value, signed=min(_domain) < 0)
  if src_value == _error:
    return None

  return linear_map(src_value, _domain, _range)


def float_to_bytes(
  value: Optional[float],
  _domain: tuple[int, int],
  _range: tuple[float, float],
  _error: Optional[int] = None,
) -> bytes:
  length = ((_domain[1] - _domain[0]).bit_length() + 7) // 8
  if value is None:
    if _error is None:
      raise ValueError("Error value must be specified if value is None")
    dst_value = _error
  else:
    dst_value = round(linear_map(value, _range, _domain))

  return int_to_bytes(dst_value, length, signed=min(_domain) < 0)


def imapb_to_float(value: bytes, minimum: float, maximum: float) -> Optional[float]:
  """
  Decode a MISB ST 1201 IMAPB value. Special values (NaN, infinity,
  out-of-range markers) decode to None.
  """
  if not value:
    return None

  raw = bytes_to_int(value)
  top_bit = 1 << (8 * len(value) - 1)
  if raw > top_bit:  # only exactly the top bit alone is a normal value
    return None

  b_pow = ceil(log2(maximum - minimum))
  d_pow = 8 * len(value) - 1
  scale = 2.0 ** (d_pow - b_pow)
  offset = 0.0
  if minimum < 0 < maximum:
    offset = scale * minimum - floor(scale * minimum)

  result = (raw - offset) / scale + minimum
  if not minimum <= result <= maximum:
    return None
  return result


def hexstr_to_bytes(value: str) -> bytes:
  return bytes.fromhex("".join(filter(str.isalnum, value)))


def bytes_to_hexstr(value: bytes, start: str = "", sep: str = " ") -> str:
  return start + sep.join(["{:02X}".format(byte) for byte in bytes(value)])


def ber_encode(value: int) -> bytes:
  """Encode a non-negative integer as a BER length field."""
  if value < 0:
    raise ValueError("value must be non-negative")

  if value < 128:  # BER short form
    return int_to_bytes(value)

  num_bytes = (value.bit_length() + 7) // 8
  return int_to_bytes(0x80 | num_bytes) + int_to_bytes(value, num_bytes)


def ber_decode(value: bytes) -> int:
  """Decode a complete BER length field."""
  if not value:
    raise ValueError("Empty BER field")

  if value[0] < 128:  # BER short form
    if len(value) != 1:
      raise ValueError("Invalid BER short form with more than one byte")
    return value[0]

  if value[0] == 0x80 or len(value) != (value[0] & 0x7F) + 1:
    raise ValueError("Invalid BER long form with incorrect length")

  return bytes_to_int(value[1:])


def ber_oid_encode(value: int) -> bytes:
  """Encode a local set tag number as BER-OID."""
  if value < 0:
    raise ValueError("value must be non-negative")

  result = [value & 0x7F]
  while value := value >> 7:
    result.append(0x80 | (value & 0x7F))
  return bytes(reversed(result))


def checksum_16(data: bytes) -> int:
  """MISB ST 0601 checksum: 16-bit running sum of big-endian words."""
  return ((sum(data[0::2]) << 8) + sum(data[1::2])) & 0xFFFF


def datetime_to_bytes(value: datetime) -> bytes:
  return pack(">Q", (value - EPOCH) // timedelta(microseconds=1))


def bytes_to_datetime(value: bytes) -> datetime:
  # Integer arithmetic keeps full microsecond precision.
  return EPOCH + timedelta(microseconds=bytes_to_int(value))


def bytes_to_str(value: bytes) -> str:
  return value.decode("utf-8")


def str_to_bytes(value: str) -> bytes:
  return value.encode("utf-8")
