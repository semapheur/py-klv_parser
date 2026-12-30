from abc import ABC, abstractmethod
from datetime import datetime
from typing import ClassVar

from .klv_item import KLVItem
from .utils import (
  bytes_to_datetime,
  bytes_to_float,
  bytes_to_hexstr,
  bytes_to_int,
  bytes_to_str,
  imapb_to_float,
)

type DecodedValue = bytes | int | float | str | datetime | None


def _require_length(raw_value: bytes, length: int) -> None:
  if len(raw_value) != length:
    raise ValueError(f"expected {length} byte(s), got {len(raw_value)}")


class BaseValue(ABC):
  __slots__ = ("raw_value",)

  def __init__(self, raw_value: bytes) -> None:
    self.raw_value = raw_value

  def __bytes__(self) -> bytes:
    return self.raw_value

  @abstractmethod
  def decode(self) -> DecodedValue:
    pass

  def __str__(self) -> str:
    return str(self.decode())


class KLVTagParser(KLVItem[DecodedValue], ABC):
  """
  Abstract base class for KLV tag parsers.

  A zero-length item means "value unknown" in ST 0601 and decodes to None.
  """

  key: ClassVar[bytes]
  TAG: ClassVar[int]
  LDSName: ClassVar[str]
  units: ClassVar[str | None] = None

  def __init__(self, value_wrapper: BaseValue):
    super().__init__(self.key, value_wrapper.raw_value)
    self.value: DecodedValue = (
      value_wrapper.decode() if value_wrapper.raw_value else None
    )

  def __str__(self) -> str:
    return f"{self.name}(value={self.value!r})"

  def __repr__(self) -> str:
    return str(self)


class BytesValue(BaseValue):
  def decode(self) -> bytes:
    return self.raw_value

  def __str__(self) -> str:
    return bytes_to_hexstr(self.raw_value, start="0x", sep="")


class BytesTagParser(KLVTagParser, ABC):
  def __init__(self, value: bytes):
    super().__init__(BytesValue(value))


class DateTimeValue(BaseValue):
  def decode(self) -> datetime:
    _require_length(self.raw_value, 8)
    return bytes_to_datetime(self.raw_value)


class DateTimeTagParser(KLVTagParser, ABC):
  def __init__(self, value: bytes):
    super().__init__(DateTimeValue(value))


class StringValue(BaseValue):
  def decode(self) -> str:
    return bytes_to_str(self.raw_value)


class StringTagParser(KLVTagParser, ABC):
  def __init__(self, value: bytes):
    super().__init__(StringValue(value))


class IntValue(BaseValue):
  __slots__ = ("_length", "_signed")

  def __init__(self, raw_value: bytes, length: int, signed: bool):
    super().__init__(raw_value)
    self._length = length
    self._signed = signed

  def decode(self) -> int:
    _require_length(self.raw_value, self._length)
    return bytes_to_int(self.raw_value, self._signed)


class IntTagParser(KLVTagParser, ABC):
  _length: ClassVar[int] = 1
  _signed: ClassVar[bool] = False

  def __init__(self, value: bytes):
    super().__init__(IntValue(value, self._length, self._signed))


class MappedValue(BaseValue):
  """A fixed-point integer linearly mapped onto a floating point range."""

  __slots__ = ("_domain", "_error", "_range")

  def __init__(
    self,
    raw_value: bytes,
    _domain: tuple[int, int],
    _range: tuple[float, float],
    _error: int | None,
  ):
    super().__init__(raw_value)
    self._domain = _domain
    self._range = _range
    self._error = _error

  def decode(self) -> float | None:
    span = self._domain[1] - self._domain[0]
    _require_length(self.raw_value, (span.bit_length() + 7) // 8)
    return bytes_to_float(self.raw_value, self._domain, self._range, self._error)


class MappedTagParser(KLVTagParser, ABC):
  _domain: ClassVar[tuple[int, int]]
  _range: ClassVar[tuple[float, float]]
  _error: ClassVar[int | None] = None

  def __init__(self, value: bytes):
    super().__init__(MappedValue(value, self._domain, self._range, self._error))


class IMAPBValue(BaseValue):
  """A variable-length MISB ST 1201 IMAPB floating point value."""

  __slots__ = ("_range",)

  def __init__(self, raw_value: bytes, _range: tuple[float, float]):
    super().__init__(raw_value)
    self._range = _range

  def decode(self) -> float | None:
    return imapb_to_float(self.raw_value, *self._range)


class IMAPBTagParser(KLVTagParser, ABC):
  _range: ClassVar[tuple[float, float]]

  def __init__(self, value: bytes):
    super().__init__(IMAPBValue(value, self._range))
