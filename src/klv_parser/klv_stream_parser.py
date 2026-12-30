from __future__ import annotations

import warnings
from collections.abc import Iterator
from io import BytesIO
from typing import TYPE_CHECKING, BinaryIO, ClassVar

from .errors import KLVError
from .klv_item import UnknownKLVItem
from .utils import bytes_to_int

if TYPE_CHECKING:
  from .klv_set_parser import KLVSetParser


class KLVParser(Iterator[tuple[bytes, bytes]]):
  """
  Iterator that yields (key, value) pairs parsed from an SMPTE ST 336 source.

  Each record consists of:
    - A key: `key_length` bytes, or a BER-OID tag if `key_length` is None
      (as used inside MISB local sets)
    - A BER-encoded length field
    - A value of the given length

  After each step, `record` holds the exact bytes of the whole record.
  A clean end of data stops iteration; a partial record raises KLVError.
  """

  __slots__ = ("key_length", "record", "source")

  def __init__(self, source: bytes | bytearray | BinaryIO, key_length: int | None):
    if key_length is not None and key_length < 1:
      raise ValueError("key_length must be a positive integer or None")

    if isinstance(source, (bytes, bytearray)):
      self.source: BinaryIO = BytesIO(source)
    elif hasattr(source, "read"):
      self.source = source
    else:
      raise TypeError("source must be bytes or bytearray, or a binary file-like object")

    self.key_length = key_length
    self.record = b""

  def __iter__(self) -> KLVParser:
    return self

  def __next__(self) -> tuple[bytes, bytes]:
    first = self.source.read(1)
    if not first:
      raise StopIteration

    key = self._read_key(first)
    length_field, length = self._read_ber_length()
    value = self._read(length)
    self.record = key + length_field + value
    return key, value

  def _read_key(self, first: bytes) -> bytes:
    if self.key_length is not None:
      return first + self._read(self.key_length - 1)

    key = first
    while key[-1] & 0x80:  # BER-OID: high bit means another byte follows
      key += self._read(1)
    return key

  def _read_ber_length(self) -> tuple[bytes, int]:
    first = self._read(1)
    if first[0] < 128:  # BER short form
      return first, first[0]

    num_bytes = first[0] & 0x7F  # BER long form
    if not 1 <= num_bytes <= 8:
      raise KLVError(f"Invalid BER length byte 0x{first[0]:02X}")

    length_bytes = self._read(num_bytes)
    return first + length_bytes, bytes_to_int(length_bytes)

  def _read(self, size: int) -> bytes:
    data = bytearray()
    while len(data) < size:  # pipes and sockets may return short reads
      chunk = self.source.read(min(size - len(data), 65536))
      if not chunk:
        raise KLVError("Unexpected end of data")
      data += chunk
    return bytes(data)


class KLVStreamParser:
  """
  Iterates over the top-level packets of a KLV stream.

  Packets with a registered key are parsed by that set parser; others are
  returned as UnknownKLVItem.

  By default a corrupt packet (bad checksum or structure) is skipped with a
  warning, and a truncated tail ends iteration with a warning. With
  strict=True these raise KLVError / ChecksumError instead.
  """

  __slots__ = ("iter_stream", "strict", "verify_checksum")
  parsers: ClassVar[dict[bytes, type[KLVSetParser]]] = {}

  def __init__(
    self,
    source: bytes | bytearray | BinaryIO,
    key_length: int = 16,
    strict: bool = False,
    verify_checksum: bool = True,
  ) -> None:
    self.iter_stream = KLVParser(source, key_length)
    self.strict = strict
    self.verify_checksum = verify_checksum

  def __iter__(self) -> KLVStreamParser:
    return self

  def __next__(self) -> KLVSetParser | UnknownKLVItem:
    while True:
      try:
        key, value = next(self.iter_stream)
      except KLVError as error:
        if self.strict:
          raise
        warnings.warn(f"Stopped at truncated or malformed data: {error}")
        raise StopIteration from None

      parser_cls = self.parsers.get(key)
      if parser_cls is None:
        return UnknownKLVItem(key, value)

      try:
        packet = self.iter_stream.record if self.verify_checksum else None
        return parser_cls(value, packet=packet)
      except KLVError as error:
        if self.strict:
          raise
        warnings.warn(f"Skipped invalid packet: {error}")

  @classmethod
  def add_parser(cls, parser_cls: type[KLVSetParser]) -> type[KLVSetParser]:
    """Register a set parser for its universal key."""
    if not hasattr(parser_cls, "key"):
      raise AttributeError(f"{parser_cls.__name__} has no 'key' attribute")

    cls.parsers[parser_cls.key] = parser_cls
    return parser_cls
