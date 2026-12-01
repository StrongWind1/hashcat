#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

# PKZIP traditional PKWARE encryption (ZipCrypto) for the test modules that need the cipher.
#
# The key schedule is the one the kernels use: keys start at 0x12345678, 0x23456789 and
# 0x34567890, and a byte decrypts with ((key2 & 0xffff) | 3).

def _table():
  table = []

  for i in range(256):
    c = i

    for _ in range(8):
      c = (c >> 1) ^ (0xedb88320 if (c & 1) else 0)

    table.append(c)

  return table


TABLE = _table()


def _crc32(x, c):
  return ((x >> 8) ^ TABLE[(x ^ c) & 0xff]) & 0xffffffff


class ZipCrypto:
  def __init__(self, password):
    self.k = [0x12345678, 0x23456789, 0x34567890]

    for b in password:
      self.update(b)

  def update(self, c):
    self.k[0] = _crc32(self.k[0], c)
    self.k[1] = ((self.k[1] + (self.k[0] & 0xff)) * 0x08088405 + 1) & 0xffffffff
    self.k[2] = _crc32(self.k[2], (self.k[1] >> 24) & 0xff)

  def stream_byte(self):
    t = (self.k[2] & 0xffff) | 3

    return ((t * (t ^ 1)) >> 8) & 0xff

  def encrypt(self, data):
    out = bytearray()

    for p in data:
      out.append(p ^ self.stream_byte())
      self.update(p)

    return bytes(out)

  def decrypt(self, data):
    out = bytearray()

    for c in data:
      p = c ^ self.stream_byte()
      self.update(p)
      out.append(p)

    return bytes(out)
