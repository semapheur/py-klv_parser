import io
import unittest
import warnings

from klv_parser import ChecksumError, KLVError, KLVStreamParser
from klv_parser import misb_st_0601 as st
from klv_parser.utils import ber_encode, ber_oid_encode, checksum_16


def item(tag, value):
  return ber_oid_encode(tag) + ber_encode(len(value)) + value


def packet(*items):
  body = b"".join(items) + b"\x01\x02"
  head = st.UASLocalMetadataSet.key + ber_encode(len(body) + 2) + body
  return head + checksum_16(head).to_bytes(2, "big")


def parse(data, **kwargs):
  return list(KLVStreamParser(data, **kwargs))


class DecodingTests(unittest.TestCase):
  def test_values(self):
    cases = [
      (st.PlatformHeadingAngle, "71C2", 159.974365),
      (st.PlatformPitchAngle, "FD3D", -0.4315317),
      (st.PlatformRollAngle, "08B8", 3.4058657),
      (st.SensorLatitude, "5595B66D", 60.176822967),
      (st.SensorLongitude, "5B5360C4", 128.426759042),
      (st.OutsideAirTemperature, "F6", -10),
      (st.TargetTrackGateWidth, "03", 6),
      (st.OperationalMode, "01", 1),
    ]
    for cls, raw, expected in cases:
      with self.subTest(cls.__name__):
        self.assertAlmostEqual(cls(bytes.fromhex(raw)).value, expected, places=5)

  def test_error_marker_and_zero_length(self):
    self.assertIsNone(st.SensorLatitude(bytes.fromhex("80000000")).value)
    self.assertIsNone(st.SensorLatitude(b"").value)

  def test_timestamp_keeps_microseconds(self):
    value = st.PrecisionTimeStamp((1_700_000_000_123_457).to_bytes(8, "big")).value
    self.assertEqual(value.microsecond, 123457)


class StreamTests(unittest.TestCase):
  def test_round_trip_with_multibyte_tag_and_bad_item(self):
    data = packet(item(65, b"\x11"), item(130, b"ab"), item(5, b"\x00"))
    with warnings.catch_warnings(record=True) as caught:
      warnings.simplefilter("always")
      (result,) = parse(io.BytesIO(data))
    self.assertEqual(result.to_dict()["UASLSVersionNumber"], 17)
    self.assertEqual(result[ber_oid_encode(130)].value, b"ab")
    self.assertEqual(len(caught), 1)

  def test_corrupt_packet_is_skipped(self):
    good = packet(item(3, b"ok"))
    bad = good.replace(b"ok", b"no")
    with warnings.catch_warnings():
      warnings.simplefilter("ignore")
      self.assertEqual(len(parse(bad + good)), 1)
    with self.assertRaises(ChecksumError):
      parse(bad, strict=True)

  def test_truncation(self):
    with self.assertRaises(KLVError):
      parse(packet(item(3, b"ok"))[:-1], strict=True)


if __name__ == "__main__":
  unittest.main()
