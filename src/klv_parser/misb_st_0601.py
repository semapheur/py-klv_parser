"""
MISB ST 0601 UAS Datalink Local Set.

Items without a class here (e.g. most tags above 96) are kept as
UnknownKLVItem with their raw bytes. Nested local sets are returned as bytes.
"""

from .errors import ChecksumError
from .klv_set_parser import KLVSetParser
from .klv_stream_parser import KLVStreamParser
from .klv_tag_parser import (
  BytesTagParser,
  DateTimeTagParser,
  IMAPBTagParser,
  IntTagParser,
  MappedTagParser,
  StringTagParser,
)
from .utils import ber_oid_encode, bytes_to_int, checksum_16, hexstr_to_bytes


@KLVStreamParser.add_parser
class UASLocalMetadataSet(KLVSetParser):
  key = hexstr_to_bytes("06 0E 2B 34 - 02 0B 01 01 - 0E 01 03 01 - 01 00 00 00")
  label = "UAS Datalink Local Set"

  def validate(self, packet: bytes) -> None:
    # The checksum (tag 1, length 2) must be the last item of the packet.
    if len(self._raw_value) < 4 or self._raw_value[-4:-2] != b"\x01\x02":
      raise ChecksumError("Packet does not end with a checksum item")

    expected = bytes_to_int(packet[-2:])
    actual = checksum_16(packet[:-2])
    if actual != expected:
      raise ChecksumError(
        f"Checksum mismatch: packet says {expected:04X}, computed {actual:04X}"
      )


def _register(cls):
  cls.key = ber_oid_encode(cls.TAG)
  return UASLocalMetadataSet.add_parser(cls)


# Shared encodings. The most negative integer is the "error" marker.
class _Signed16(MappedTagParser):
  _domain = (-(2**15 - 1), 2**15 - 1)
  _error = -(2**15)


class _Signed32(MappedTagParser):
  _domain = (-(2**31 - 1), 2**31 - 1)
  _error = -(2**31)
  units = "degrees"


class _Unsigned8(MappedTagParser):
  _domain = (0, 2**8 - 1)


class _Unsigned16(MappedTagParser):
  _domain = (0, 2**16 - 1)


class _Unsigned32(MappedTagParser):
  _domain = (0, 2**32 - 1)


class _Latitude(_Signed32):
  _range = (-90, 90)


class _Longitude(_Signed32):
  _range = (-180, 180)


class _Angle16(_Unsigned16):
  _range = (0, 360)
  units = "degrees"


class _Altitude(_Unsigned16):
  _range = (-900, 19000)
  units = "meters"


class _Pressure(_Unsigned16):
  _range = (0, 5000)
  units = "millibar"


class _CornerOffset(_Signed16):
  _range = (-0.075, 0.075)
  units = "degrees"


class _Velocity(_Signed16):
  _range = (-327, 327)
  units = "meters/second"


class _ExtendedAltitude(IMAPBTagParser):
  _range = (-900, 40000)
  units = "meters"


class _Speed(IntTagParser):
  units = "meters/second"


class _Pixels(IntTagParser):
  units = "pixels"

  def __init__(self, value: bytes):
    super().__init__(value)
    if isinstance(self.value, int):  # None when the item is zero-length
      self.value *= 2  # encoded in steps of 2 pixels


@_register
class Checksum(BytesTagParser):
  TAG, LDSName = 1, "Checksum"


@_register
class PrecisionTimeStamp(DateTimeTagParser):
  TAG, LDSName = 2, "Precision Time Stamp"


@_register
class MissionID(StringTagParser):
  TAG, LDSName = 3, "Mission ID"


@_register
class PlatformTailNumber(StringTagParser):
  TAG, LDSName = 4, "Platform Tail Number"


@_register
class PlatformHeadingAngle(_Angle16):
  TAG, LDSName = 5, "Platform Heading Angle"


@_register
class PlatformPitchAngle(_Signed16):
  TAG, LDSName = 6, "Platform Pitch Angle"
  _range = (-20, 20)
  units = "degrees"


@_register
class PlatformRollAngle(_Signed16):
  TAG, LDSName = 7, "Platform Roll Angle"
  _range = (-50, 50)
  units = "degrees"


@_register
class PlatformTrueAirspeed(_Speed):
  TAG, LDSName = 8, "Platform True Airspeed"


@_register
class PlatformIndicatedAirspeed(_Speed):
  TAG, LDSName = 9, "Platform Indicated Airspeed"


@_register
class PlatformDesignation(StringTagParser):
  TAG, LDSName = 10, "Platform Designation"


@_register
class ImageSourceSensor(StringTagParser):
  TAG, LDSName = 11, "Image Source Sensor"


@_register
class ImageCoordinateSystem(StringTagParser):
  TAG, LDSName = 12, "Image Coordinate System"


@_register
class SensorLatitude(_Latitude):
  TAG, LDSName = 13, "Sensor Latitude"


@_register
class SensorLongitude(_Longitude):
  TAG, LDSName = 14, "Sensor Longitude"


@_register
class SensorTrueAltitude(_Altitude):
  TAG, LDSName = 15, "Sensor True Altitude"


@_register
class SensorHorizontalFieldOfView(_Unsigned16):
  TAG, LDSName = 16, "Sensor Horizontal Field of View"
  _range = (0, 180)
  units = "degrees"


@_register
class SensorVerticalFieldOfView(_Unsigned16):
  TAG, LDSName = 17, "Sensor Vertical Field of View"
  _range = (0, 180)
  units = "degrees"


@_register
class SensorRelativeAzimuthAngle(_Unsigned32):
  TAG, LDSName = 18, "Sensor Relative Azimuth Angle"
  _range = (0, 360)
  units = "degrees"


@_register
class SensorRelativeElevationAngle(_Longitude):
  TAG, LDSName = 19, "Sensor Relative Elevation Angle"


@_register
class SensorRelativeRollAngle(_Unsigned32):
  TAG, LDSName = 20, "Sensor Relative Roll Angle"
  _range = (0, 360)
  units = "degrees"


@_register
class SlantRange(_Unsigned32):
  TAG, LDSName = 21, "Slant Range"
  _range = (0, 5_000_000)
  units = "meters"


@_register
class TargetWidth(_Unsigned16):
  TAG, LDSName = 22, "Target Width"
  _range = (0, 10_000)
  units = "meters"


@_register
class FrameCenterLatitude(_Latitude):
  TAG, LDSName = 23, "Frame Center Latitude"


@_register
class FrameCenterLongitude(_Longitude):
  TAG, LDSName = 24, "Frame Center Longitude"


@_register
class FrameCenterElevation(_Altitude):
  TAG, LDSName = 25, "Frame Center Elevation"


@_register
class OffsetCornerLatitudePoint1(_CornerOffset):
  TAG, LDSName = 26, "Offset Corner Latitude Point 1"


@_register
class OffsetCornerLongitudePoint1(_CornerOffset):
  TAG, LDSName = 27, "Offset Corner Longitude Point 1"


@_register
class OffsetCornerLatitudePoint2(_CornerOffset):
  TAG, LDSName = 28, "Offset Corner Latitude Point 2"


@_register
class OffsetCornerLongitudePoint2(_CornerOffset):
  TAG, LDSName = 29, "Offset Corner Longitude Point 2"


@_register
class OffsetCornerLatitudePoint3(_CornerOffset):
  TAG, LDSName = 30, "Offset Corner Latitude Point 3"


@_register
class OffsetCornerLongitudePoint3(_CornerOffset):
  TAG, LDSName = 31, "Offset Corner Longitude Point 3"


@_register
class OffsetCornerLatitudePoint4(_CornerOffset):
  TAG, LDSName = 32, "Offset Corner Latitude Point 4"


@_register
class OffsetCornerLongitudePoint4(_CornerOffset):
  TAG, LDSName = 33, "Offset Corner Longitude Point 4"


@_register
class IcingDetected(IntTagParser):
  TAG, LDSName = 34, "Icing Detected"


@_register
class WindDirection(_Angle16):
  TAG, LDSName = 35, "Wind Direction"


@_register
class WindSpeed(_Unsigned8):
  TAG, LDSName = 36, "Wind Speed"
  _range = (0, 100)
  units = "meters/second"


@_register
class StaticPressure(_Pressure):
  TAG, LDSName = 37, "Static Pressure"


@_register
class DensityAltitude(_Altitude):
  TAG, LDSName = 38, "Density Altitude"


@_register
class OutsideAirTemperature(IntTagParser):
  TAG, LDSName = 39, "Outside Air Temperature"
  _signed = True
  units = "celsius"


@_register
class TargetLocationLatitude(_Latitude):
  TAG, LDSName = 40, "Target Location Latitude"


@_register
class TargetLocationLongitude(_Longitude):
  TAG, LDSName = 41, "Target Location Longitude"


@_register
class TargetLocationElevation(_Altitude):
  TAG, LDSName = 42, "Target Location Elevation"


@_register
class TargetTrackGateWidth(_Pixels):
  TAG, LDSName = 43, "Target Track Gate Width"


@_register
class TargetTrackGateHeight(_Pixels):
  TAG, LDSName = 44, "Target Track Gate Height"


@_register
class TargetErrorEstimateCE90(_Unsigned16):
  TAG, LDSName = 45, "Target Error Estimate - CE90"
  _range = (0, 4095)
  units = "meters"


@_register
class TargetErrorEstimateLE90(_Unsigned16):
  TAG, LDSName = 46, "Target Error Estimate - LE90"
  _range = (0, 4095)
  units = "meters"


@_register
class GenericFlagData01(IntTagParser):
  TAG, LDSName = 47, "Generic Flag Data 01"


@_register
class SecurityLocalSet(BytesTagParser):
  TAG, LDSName = 48, "Security Local Set"


@_register
class DifferentialPressure(_Pressure):
  TAG, LDSName = 49, "Differential Pressure"


@_register
class PlatformAngleOfAttack(_Signed16):
  TAG, LDSName = 50, "Platform Angle of Attack"
  _range = (-20, 20)
  units = "degrees"


@_register
class PlatformVerticalSpeed(_Signed16):
  TAG, LDSName = 51, "Platform Vertical Speed"
  _range = (-180, 180)
  units = "meters/second"


@_register
class PlatformSideslipAngle(_Signed16):
  TAG, LDSName = 52, "Platform Sideslip Angle"
  _range = (-20, 20)
  units = "degrees"


@_register
class AirfieldBarometricPressure(_Pressure):
  TAG, LDSName = 53, "Airfield Barometric Pressure"


@_register
class AirfieldElevation(_Altitude):
  TAG, LDSName = 54, "Airfield Elevation"


@_register
class RelativeHumidity(_Unsigned8):
  TAG, LDSName = 55, "Relative Humidity"
  _range = (0, 100)
  units = "%"


@_register
class PlatformGroundSpeed(_Speed):
  TAG, LDSName = 56, "Platform Ground Speed"


@_register
class GroundRange(_Unsigned32):
  TAG, LDSName = 57, "Ground Range"
  _range = (0, 5_000_000)
  units = "meters"


@_register
class PlatformFuelRemaining(_Unsigned16):
  TAG, LDSName = 58, "Platform Fuel Remaining"
  _range = (0, 10_000)
  units = "kilograms"


@_register
class PlatformCallSign(StringTagParser):
  TAG, LDSName = 59, "Platform Call Sign"


@_register
class WeaponLoad(IntTagParser):
  TAG, LDSName = 60, "Weapon Load"
  _length = 2


@_register
class WeaponFired(IntTagParser):
  TAG, LDSName = 61, "Weapon Fired"


@_register
class LaserPRFCode(IntTagParser):
  TAG, LDSName = 62, "Laser PRF Code"
  _length = 2


@_register
class SensorFieldOfViewName(IntTagParser):
  TAG, LDSName = 63, "Sensor Field of View Name"


@_register
class PlatformMagneticHeading(_Angle16):
  TAG, LDSName = 64, "Platform Magnetic Heading"


@_register
class UASLSVersionNumber(IntTagParser):
  TAG, LDSName = 65, "UAS Datalink LS Version Number"


@_register
class AlternatePlatformLatitude(_Latitude):
  TAG, LDSName = 67, "Alternate Platform Latitude"


@_register
class AlternatePlatformLongitude(_Longitude):
  TAG, LDSName = 68, "Alternate Platform Longitude"


@_register
class AlternatePlatformAltitude(_Altitude):
  TAG, LDSName = 69, "Alternate Platform Altitude"


@_register
class AlternatePlatformName(StringTagParser):
  TAG, LDSName = 70, "Alternate Platform Name"


@_register
class AlternatePlatformHeading(_Angle16):
  TAG, LDSName = 71, "Alternate Platform Heading"


@_register
class EventStartTime(DateTimeTagParser):
  TAG, LDSName = 72, "Event Start Time - UTC"


@_register
class RVTLocalSet(BytesTagParser):
  TAG, LDSName = 73, "RVT Local Set"


@_register
class VMTILocalSet(BytesTagParser):
  TAG, LDSName = 74, "VMTI Local Set"


@_register
class SensorEllipsoidHeightConversion(_Altitude):
  TAG, LDSName = 75, "Sensor Ellipsoid Height"


@_register
class AlternatePlatformEllipsoidHeight(_Altitude):
  TAG, LDSName = 76, "Alternate Platform Ellipsoid Height"


@_register
class OperationalMode(IntTagParser):
  TAG, LDSName = 77, "Operational Mode"


@_register
class FrameCenterHeightAboveEllipsoid(_Altitude):
  TAG, LDSName = 78, "Frame Center Height Above Ellipsoid"


@_register
class SensorNorthVelocity(_Velocity):
  TAG, LDSName = 79, "Sensor North Velocity"


@_register
class SensorEastVelocity(_Velocity):
  TAG, LDSName = 80, "Sensor East Velocity"


@_register
class ImageHorizonPixelPack(BytesTagParser):
  TAG, LDSName = 81, "Image Horizon Pixel Pack"


@_register
class CornerLatitudePoint1Full(_Latitude):
  TAG, LDSName = 82, "Corner Latitude Point 1 (Full)"


@_register
class CornerLongitudePoint1Full(_Longitude):
  TAG, LDSName = 83, "Corner Longitude Point 1 (Full)"


@_register
class CornerLatitudePoint2Full(_Latitude):
  TAG, LDSName = 84, "Corner Latitude Point 2 (Full)"


@_register
class CornerLongitudePoint2Full(_Longitude):
  TAG, LDSName = 85, "Corner Longitude Point 2 (Full)"


@_register
class CornerLatitudePoint3Full(_Latitude):
  TAG, LDSName = 86, "Corner Latitude Point 3 (Full)"


@_register
class CornerLongitudePoint3Full(_Longitude):
  TAG, LDSName = 87, "Corner Longitude Point 3 (Full)"


@_register
class CornerLatitudePoint4Full(_Latitude):
  TAG, LDSName = 88, "Corner Latitude Point 4 (Full)"


@_register
class CornerLongitudePoint4Full(_Longitude):
  TAG, LDSName = 89, "Corner Longitude Point 4 (Full)"


@_register
class PlatformPitchAngleFull(_Latitude):
  TAG, LDSName = 90, "Platform Pitch Angle (Full)"


@_register
class PlatformRollAngleFull(_Latitude):
  TAG, LDSName = 91, "Platform Roll Angle (Full)"


@_register
class PlatformAngleOfAttackFull(_Latitude):
  TAG, LDSName = 92, "Platform Angle of Attack (Full)"


@_register
class PlatformSideslipAngleFull(_Latitude):
  TAG, LDSName = 93, "Platform Sideslip Angle (Full)"


@_register
class MIISCoreIdentifier(BytesTagParser):
  TAG, LDSName = 94, "MIIS Core Identifier"


@_register
class SARMotionImageryLocalSet(BytesTagParser):
  TAG, LDSName = 95, "SAR Motion Imagery Local Set"


@_register
class TargetWidthExtended(IMAPBTagParser):
  TAG, LDSName = 96, "Target Width Extended"
  _range = (0, 1_500_000)
  units = "meters"


@_register
class DensityAltitudeExtended(_ExtendedAltitude):
  TAG, LDSName = 103, "Density Altitude Extended"


@_register
class SensorEllipsoidHeightExtended(_ExtendedAltitude):
  TAG, LDSName = 104, "Sensor Ellipsoid Height Extended"


@_register
class AlternatePlatformEllipsoidHeightExtended(_ExtendedAltitude):
  TAG, LDSName = 105, "Alternate Platform Ellipsoid Height Extended"
