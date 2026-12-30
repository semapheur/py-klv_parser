from __future__ import annotations

import warnings
from abc import ABC
from collections import OrderedDict
from collections.abc import Callable
from datetime import datetime
from pprint import pformat
from typing import Any, ClassVar, cast

from .klv_item import KLVItem, UnknownKLVItem
from .klv_stream_parser import KLVParser
from .klv_tag_parser import DecodedValue, KLVTagParser


class KLVSetParser(KLVItem[OrderedDict[bytes, KLVItem[Any]]], ABC):
  key: ClassVar[bytes]
  key_length: ClassVar[int | None] = None  # None: BER-OID tags
  parsers: ClassVar[dict[bytes, type[KLVSetParser | KLVTagParser]]] = {}

  def __init_subclass__(cls, **kwargs) -> None:
    super().__init_subclass__(**kwargs)
    cls.parsers = {}  # each set type has its own tag registry

  def __init__(self, raw_value: bytes, packet: bytes | None = None) -> None:
    """
    Args:
      raw_value: The value field of the set.
      packet: The complete packet (key, length, value) exactly as received.
          When given, the set is validated against it (e.g. checksum).
    """
    class_key = getattr(self.__class__, "key", None)
    if class_key is None:
      raise ValueError(f"{self.__class__.__name__} must define a 'key' class attribute")

    super().__init__(class_key, raw_value)
    if packet is not None:
      self.validate(packet)

    self.value: OrderedDict[bytes, KLVItem[Any]] = OrderedDict()
    self._parse_klv_items()

  def validate(self, packet: bytes) -> None:
    """Hook for set-specific integrity checks."""

  def __getitem__(self, key: bytes) -> KLVItem[Any]:
    return self.value[key]

  def _parse_klv_items(self) -> None:
    for key, raw_value in KLVParser(self._raw_value, self.key_length):
      parser_cls = self.parsers.get(key)
      if parser_cls is None:
        self.value[key] = UnknownKLVItem(key, raw_value)
        continue

      try:
        # Every registered (concrete) parser is constructed from the raw bytes.
        factory = cast(Callable[[bytes], KLVItem[Any]], parser_cls)
        self.value[key] = factory(raw_value)
      except (ValueError, OverflowError, OSError) as error:
        # One bad item should not discard the rest of the packet.
        warnings.warn(f"Could not decode {parser_cls.__name__}: {error}")
        self.value[key] = UnknownKLVItem(key, raw_value)

  @classmethod
  def add_parser(cls, parser_cls):
    if not hasattr(parser_cls, "key"):
      raise AttributeError(f"{parser_cls} has no 'key' attribute")

    cls.parsers[parser_cls.key] = parser_cls
    return parser_cls

  def __repr__(self) -> str:
    return pformat(self.value, indent=2)

  def __str__(self) -> str:
    return "\n".join([str(item) for item in self.value.values()])

  def to_dict(
    self,
    datetime_format: Callable[[datetime], str | int] | None = None,
  ) -> dict[str, DecodedValue]:
    """
    Convert the parsed KLV set into a flat dictionary of decoded values.

    Unknown or undecodable items are omitted.

    Args:
      datetime_format: Optional callable applied to all datetime values.
    """
    metadata: dict[str, DecodedValue] = {}

    def recurse(items: OrderedDict[bytes, KLVItem[Any]]):
      for item in items.values():
        if isinstance(item, KLVSetParser):
          recurse(item.value)
        elif isinstance(item, KLVTagParser):
          value = item.value
          if datetime_format is not None and isinstance(value, datetime):
            value = datetime_format(value)
          metadata[item.name] = value

    recurse(self.value)
    return metadata

  def print_structure(self) -> None:
    def recurse(items: OrderedDict[bytes, KLVItem[Any]], indent: int = 1):
      for item in items.values():
        print(indent * "\t" + str(type(item)))
        if isinstance(item, KLVSetParser):
          recurse(item.value, indent + 1)
        else:
          print((indent + 1) * "\t" + str(item.value))

    print(str(type(self)))
    recurse(self.value)
