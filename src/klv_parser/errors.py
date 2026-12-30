class KLVError(ValueError):
  """Malformed or truncated KLV data."""


class ChecksumError(KLVError):
  """A packet's checksum is missing or does not match its contents."""
