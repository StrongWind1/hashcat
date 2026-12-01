#!/usr/bin/env python3
# /// script
# requires-python = ">=3.8"
# dependencies = []
# ///

#
# Author......: See docs/credits.txt
# License.....: MIT
#

"""Read a password protected ZIP archive and write the hash lines for hashcat modes 46100 to 46320.

The lines are the ones ArchiveWolf writes, field for field:

    $zip$1$*N*check_1*...*check_N*method*crc32*unpacked*packed*data$/zip$   traditional (ZipCrypto)   -m 46100
    $zip$2$*strength*salt*verifier*auth*method*packed*data$/zip$            WinZip AES                -m 46200
    $zip$3$*algorithm*bits*flags*iv*erd*vdata$/zip$                         PKWARE strong encryption  -m 46300 (AES-128), 46310 (AES-192), 46320 (AES-256)

Which entry is picked, and how much of it goes into the line, follows ArchiveWolf:

  * Traditional encryption. The entries are ranked: one whose stream proves the password by
    decoding (deflate, bzip2, xz) first, then a stored one, whose CRC-32 does, then a stored one under
    four bytes, whose CRC-32 says no more than the bytes do, then one that offers nothing but the
    check byte of its 12 byte header. Within a rank the smaller entry wins. A
    deflate stream of up to a megabyte goes in whole, a longer one is cut there, and a megabyte
    that still inflates under a wrong key does not happen. A stored entry goes in whole up to
    4 MiB.
  * The entries of an archive are taken to share one password, so a line also carries the
    header of up to seven other entries. hashcat tests the headers before the data, and every
    header keeps wrong passwords away from the data test. An entry whose check names one value
    comes before one whose check names two. Once the checks of a line test 56 bits, which
    eight headers can come to, mode 46100 tests the headers alone and leaves out the data of a
    deflate, bzip2 or xz stream. A stored entry keeps its test.
    --no-shared-checks writes every line with the header of its own entry and no other, for
    an archive whose entries may not share one password.
  * The check of a header is its last byte, which every writer fills, and never the byte in
    front of it. Some writers put a second check byte there (PKZIP before 2.0, Info-ZIP zip)
    and others a random one (7-Zip), and the central directory does not say which for
    certain: a program can name the version of another. A line that tests a byte its writer
    left random rejects the right password, which is worse than a line that is slow.
  * WinZip AES. The entry with the least data wins, and a line holds all of it up to 4 MiB, which
    is checked against the authentication code. A longer entry gives the start of its stream when
    that is deflate, bzip2 or xz, and nothing but the two verifier bytes otherwise.
  * Strong encryption. Only the AES ciphers have a line. No password recovery tool reads the
    others, and an entry that is encrypted to certificates has no password.
  * --all-hashes writes a line for every encrypted entry. Each carries the headers of other
    entries as the one line of the default does, unless --no-shared-checks is given.

An entry that claims to be encrypted and unpacks to its CRC-32 as it is has no password and no
line. A self-extracting archive is read from wherever its central directory is.
"""

from __future__ import annotations

import argparse
import struct
import sys
import zlib
from dataclasses import dataclass, field

EOCD_SIG = 0x06054B50
EOCD_SIZE = 22
EOCD_MAX_SEARCH = EOCD_SIZE + 65535
ZIP64_LOCATOR_SIG = 0x07064B50
ZIP64_LOCATOR_SIZE = 20
ZIP64_EOCD_SIG = 0x06064B50
ZIP64_EOCD_SIZE = 56
CD_SIG = 0x02014B50
LOCAL_SIG = 0x04034B50

ZIP64_SENTINEL_32 = 0xFFFFFFFF

FLAG_ENCRYPTED = 0x0001
FLAG_DATA_DESCRIPTOR = 0x0008
FLAG_STRONG_ENCRYPTION = 0x0040
FLAG_CD_ENCRYPTED = 0x2000

EXTRA_ZIP64 = 0x0001
EXTRA_PKWARE_SES = 0x0017
EXTRA_WINZIP_AES = 0x9901
EXTRA_PKWARE_SES_SIZE = 8
EXTRA_WINZIP_AES_SIZE = 7

AES_STRENGTHS = (1, 2, 3)

CRYPT_NONE = 0
CRYPT_ZIPCRYPTO = 1
CRYPT_WINZIP_AES = 2
CRYPT_PKWARE_SES = 3
CRYPT_CD_ENCRYPTED = 4

METHOD_STORED = 0
METHOD_DEFLATE = 8
METHOD_BZIP2 = 12
METHOD_XZ = 95
METHOD_WINZIP_AES = 99

# What a line can prove, best first.

PROOF_STREAM = 0
PROOF_CHECKSUM = 1
PROOF_HEADER_ONLY = 2

ZIPCRYPTO_HEADER = 12
ZIP1_MAX_CHECKS = 8

MAX_INLINE_DATA = 4 * 1024 * 1024
ZIP_DEFLATE_DATA = 1024 * 1024
# a CRC-32 settles nothing beyond the data it covers until that data is this long
CRC32_FULL_BYTES = 4
# a stored line that tests fewer bits than this gets a weak hash note
WEAK_HASH_BITS = 40
ZIP_MAGIC_DATA = 32
BZIP2_MIN_STREAM = 10
XZ_MIN_STREAM = 8

MAX_DECOMPRESS_SIZE = 10_000_000

SES_AES = (0x660E, 0x660F, 0x6610)
SES_RC4 = 0x6801
SES_UNKNOWN = 0xFFFF
SES_HEADER_FORMAT = 3
CRC32_SIZE = 4
SES_VERSIONS = (51, 52)
SES_VERSIONS_FROM = 61

SES_NAMES = {
    0x6601: "DES",
    0x6602: "RC2 (pre-5.2)",
    0x6603: "3DES-168",
    0x6609: "3DES-112",
    0x6702: "RC2",
    0x6720: "Blowfish",
    0x6721: "Twofish",
    0x6801: "RC4",
    0xFFFF: "an unknown algorithm",
}


class ZipError(Exception):
    """The file is not a ZIP archive this tool can read."""


@dataclass
class Entry:
    """One entry of the central directory."""

    name: bytes = b""
    version_made_by: int = 0
    version_needed: int = 0
    flags: int = 0
    method: int = 0
    mod_time: int = 0
    crc32: int = 0
    packed: int = 0
    unpacked: int = 0
    offset: int = 0
    encryption: int = CRYPT_NONE
    aes_strength: int = 0
    aes_method: int = 0
    ses_alg: int = 0
    ses_bits: int = 0
    ses_flags: int = 0
    extra: list[bytes] = field(default_factory=list)


def u16(buf: bytes, off: int) -> int:
    """Read a little endian 16 bit number."""
    if off < 0 or off + 2 > len(buf):
        msg = "truncated"
        raise ZipError(msg)
    return int(struct.unpack_from("<H", buf, off)[0])


def u32(buf: bytes, off: int) -> int:
    """Read a little endian 32 bit number."""
    if off < 0 or off + 4 > len(buf):
        msg = "truncated"
        raise ZipError(msg)
    return int(struct.unpack_from("<I", buf, off)[0])


def u64(buf: bytes, off: int) -> int:
    """Read a little endian 64 bit number."""
    if off < 0 or off + 8 > len(buf):
        msg = "truncated"
        raise ZipError(msg)
    return int(struct.unpack_from("<Q", buf, off)[0])


def find_eocd(data: bytes) -> int:
    """Find the end of central directory record: the one whose comment ends the file."""
    if len(data) < EOCD_SIZE:
        msg = "file too small for a ZIP archive"
        raise ZipError(msg)

    stop = max(len(data) - EOCD_MAX_SEARCH, 0)
    sig = struct.pack("<I", EOCD_SIG)
    pos = len(data) - 4

    while True:
        if data[pos : pos + 4] == sig and pos + EOCD_SIZE <= len(data) and pos + EOCD_SIZE + u16(data, pos + 20) == len(data):
            return pos
        if pos == stop:
            break
        pos -= 1

    msg = "not a ZIP archive"
    raise ZipError(msg)


def set_encryption(entry: Entry, aes: tuple[int, int] | None, ses: tuple[int, int, int] | None) -> None:
    """Set how an entry is encrypted, from its flags and its WinZip AES and strong encryption fields."""
    if entry.flags & FLAG_CD_ENCRYPTED:
        entry.encryption = CRYPT_CD_ENCRYPTED
    elif entry.flags & (FLAG_ENCRYPTED | FLAG_STRONG_ENCRYPTION) == 0:
        entry.encryption = CRYPT_NONE
    else:
        version = entry.version_needed & 0xFF
        ses_by_version = version in SES_VERSIONS or version >= SES_VERSIONS_FROM

        if entry.flags & FLAG_ENCRYPTED and entry.method == METHOD_WINZIP_AES and aes is not None:
            entry.encryption = CRYPT_WINZIP_AES
            entry.aes_strength, entry.aes_method = aes
        elif (entry.flags & FLAG_STRONG_ENCRYPTION or (entry.flags & FLAG_ENCRYPTED and ses_by_version)) and ses is not None:
            entry.encryption = CRYPT_PKWARE_SES
            entry.ses_alg, entry.ses_bits, entry.ses_flags = ses
        elif entry.flags & FLAG_ENCRYPTED:
            entry.encryption = CRYPT_ZIPCRYPTO
        else:
            entry.encryption = CRYPT_NONE


def parse_extra(raw: bytes, entry: Entry, cd_packed: int, cd_unpacked: int, cd_offset: int) -> dict[str, int]:
    """Read the extra fields that say how an entry is encrypted, and the ZIP64 sizes."""
    zip64 = {}
    off = 0
    aes = None
    ses = None

    while off + 4 <= len(raw):
        ident = u16(raw, off)
        size = u16(raw, off + 2)
        if off + 4 + size > len(raw):
            break
        body = raw[off + 4 : off + 4 + size]

        if ident == EXTRA_WINZIP_AES and len(body) >= EXTRA_WINZIP_AES_SIZE and aes is None:
            aes = (body[4], u16(body, 5))
        elif ident == EXTRA_PKWARE_SES and len(body) >= EXTRA_PKWARE_SES_SIZE and ses is None:
            ses = (u16(body, 2), u16(body, 4), u16(body, 6))
        elif ident == EXTRA_ZIP64 and not zip64:
            zip64["present"] = True
            pos = 0
            if cd_unpacked == ZIP64_SENTINEL_32 and pos + 8 <= len(body):
                zip64["unpacked"] = u64(body, pos)
                pos += 8
            if cd_packed == ZIP64_SENTINEL_32 and pos + 8 <= len(body):
                zip64["packed"] = u64(body, pos)
                pos += 8
            if cd_offset == ZIP64_SENTINEL_32 and pos + 8 <= len(body):
                zip64["offset"] = u64(body, pos)

        off += 4 + size

    set_encryption(entry, aes, ses)

    return zip64


def find_central_directory(data: bytes) -> tuple[int, int, int]:
    """Find the central directory from the end records of the file: its number of entries, the offset of the first, and the size of a program in front."""
    eocd = find_eocd(data)

    count = u16(data, eocd + 10)
    cd_size = u32(data, eocd + 12)
    cd_offset = u32(data, eocd + 16)
    cd_end = eocd

    locator = eocd - ZIP64_LOCATOR_SIZE
    if eocd >= ZIP64_LOCATOR_SIZE and u32(data, locator) == ZIP64_LOCATOR_SIG:
        z64_sig = struct.pack("<I", ZIP64_EOCD_SIG)
        z64 = u64(data, locator + 8)
        if data[z64 : z64 + 4] != z64_sig:
            # a program put in front of the archive moves the record, which lies right before the locator
            z64 = locator - ZIP64_EOCD_SIZE
            if z64 < 0 or data[z64 : z64 + 4] != z64_sig:
                msg = "ZIP64 end of central directory record not found"
                raise ZipError(msg)
        count = u64(data, z64 + 32)
        cd_size = u64(data, z64 + 40)
        cd_offset = u64(data, z64 + 48)
        cd_end = z64

    # a self-extracting archive has a program in front, which shifts every offset by its size
    shift = 0
    at_declared = cd_offset + cd_size <= len(data) and data[cd_offset : cd_offset + 4] == struct.pack("<I", CD_SIG)
    if not at_declared:
        actual = cd_end - cd_size
        if actual < 0 or data[actual : actual + 4] != struct.pack("<I", CD_SIG) or actual < cd_offset:
            msg = "central directory not found"
            raise ZipError(msg)
        shift = actual - cd_offset

    return count, cd_offset + shift, shift


def parse_zip(data: bytes) -> list[Entry]:
    """Read the central directory, from the end of the file."""
    count, pos, shift = find_central_directory(data)

    entries = []

    for index in range(count):
        if pos + 46 > len(data) or u32(data, pos) != CD_SIG:
            msg = f"central directory entry {index} is damaged"
            raise ZipError(msg)

        entry = Entry()
        entry.version_made_by = u16(data, pos + 4)
        entry.version_needed = u16(data, pos + 6)
        entry.flags = u16(data, pos + 8)
        entry.method = u16(data, pos + 10)
        entry.mod_time = u16(data, pos + 12)
        entry.crc32 = u32(data, pos + 16)
        packed = u32(data, pos + 20)
        unpacked = u32(data, pos + 24)
        name_len = u16(data, pos + 28)
        extra_len = u16(data, pos + 30)
        comment_len = u16(data, pos + 32)
        offset = u32(data, pos + 42)

        if pos + 46 + name_len + extra_len + comment_len > len(data):
            msg = f"central directory entry {index} is damaged"
            raise ZipError(msg)

        entry.name = data[pos + 46 : pos + 46 + name_len]
        zip64 = parse_extra(
            data[pos + 46 + name_len : pos + 46 + name_len + extra_len],
            entry,
            packed,
            unpacked,
            offset,
        )

        entry.packed = zip64.get("packed", packed) if packed == ZIP64_SENTINEL_32 else packed
        entry.unpacked = zip64.get("unpacked", unpacked) if unpacked == ZIP64_SENTINEL_32 else unpacked
        entry.offset = (zip64.get("offset", offset) if offset == ZIP64_SENTINEL_32 else offset) + shift

        entries.append(entry)
        pos += 46 + name_len + extra_len + comment_len

    return entries


def data_start(data: bytes, entry: Entry) -> int | None:
    """Where the data of an entry starts, behind its local header. None when that header is damaged."""
    off = entry.offset
    if off + 30 > len(data) or u32(data, off) != LOCAL_SIG:
        return None
    start = off + 30 + u16(data, off + 26) + u16(data, off + 28)
    if start > len(data):
        return None
    return start


def entry_stream(data: bytes, entry: Entry) -> bytes | None:
    """All the stored data of an entry, or None when it does not lie inside the file."""
    start = data_start(data, entry)
    if start is None or start + entry.packed > len(data):
        return None
    return data[start : start + entry.packed]


def unpacks_to_crc(entry: Entry, raw: bytes) -> bool:
    """Whether the bytes are the entry itself: stored or deflated, with the right CRC-32."""
    if entry.method == METHOD_STORED:
        plain = raw
    elif entry.method == METHOD_DEFLATE:
        limit = min(entry.unpacked, MAX_DECOMPRESS_SIZE)
        unpacker = zlib.decompressobj(-15)
        try:
            plain = unpacker.decompress(raw, limit + 1)
        except zlib.error:
            return False
        if not unpacker.eof or len(plain) > limit:
            return False
    else:
        return False
    return zlib.crc32(plain) == entry.crc32


def really_encrypted(data: bytes, entry: Entry) -> bool:
    """Tell an encrypted entry from one that only has the flag set, and from one that has neither."""
    flagged = entry.flags & FLAG_ENCRYPTED != 0

    if entry.encryption in {CRYPT_WINZIP_AES, CRYPT_PKWARE_SES, CRYPT_CD_ENCRYPTED}:
        return True
    if entry.unpacked > MAX_DECOMPRESS_SIZE:
        return flagged

    start = data_start(data, entry)
    if start is None:
        return flagged
    if start + entry.packed <= len(data):
        if unpacks_to_crc(entry, data[start : start + entry.packed]):
            return False
        if flagged and entry.packed > ZIPCRYPTO_HEADER and unpacks_to_crc(entry, data[start + ZIPCRYPTO_HEADER : start + entry.packed]):
            return False

    return flagged


def plan_zipcrypto(entry: Entry) -> tuple[int, int]:
    """How many bytes of the stream a line takes (-1 for all of it) and what they prove."""
    stream = entry.packed - ZIPCRYPTO_HEADER
    if stream <= 0:
        return 0, PROOF_HEADER_ONLY
    if entry.method == METHOD_STORED and stream <= MAX_INLINE_DATA:
        return -1, PROOF_CHECKSUM
    if entry.method == METHOD_DEFLATE:
        return (-1 if stream <= ZIP_DEFLATE_DATA else ZIP_DEFLATE_DATA), PROOF_STREAM
    if entry.method == METHOD_BZIP2 and stream >= BZIP2_MIN_STREAM:
        return ZIP_MAGIC_DATA, PROOF_STREAM
    if entry.method == METHOD_XZ and stream >= XZ_MIN_STREAM:
        return ZIP_MAGIC_DATA, PROOF_STREAM
    return 0, PROOF_HEADER_ONLY


def stored_proof_bits(stored: int, checks: int) -> int:
    """How many bits a wrong password has to match on a line with a stored entry and its checks.

    The CRC-32 of fewer than four bytes names those bytes and nothing more, so it is worth eight
    bits for each of them, and 32 from four bytes on. Every header adds its check byte.
    """
    return 8 * min(stored, CRC32_FULL_BYTES) + 8 * checks


def order_zipcrypto(entry: Entry) -> tuple[int, int, int]:
    """Rank a ZipCrypto entry, best first."""
    _, proof = plan_zipcrypto(entry)
    # a deflate stream of a few bytes proves little, so it ranks with the checksums
    tiny = proof == PROOF_STREAM and entry.method == METHOD_DEFLATE and entry.packed < 12 + 24
    # and a stored entry too short for its CRC-32 to count in full ranks below the checksums
    short = proof == PROOF_CHECKSUM and entry.packed < ZIPCRYPTO_HEADER + CRC32_FULL_BYTES
    if proof == PROOF_STREAM and not tiny:
        rank = 0
    elif short:
        rank = 2
    elif proof in {PROOF_STREAM, PROOF_CHECKSUM}:
        rank = 1
    else:
        rank = 3
    return rank, entry.packed, 1 if entry.flags & FLAG_DATA_DESCRIPTOR else 0


def aes_ciphertext_len(entry: Entry) -> int:
    """Size of the encrypted data of a WinZip AES entry, without salt, verifier and code."""
    return max(entry.packed - (4 * entry.aes_strength + 4 + 2 + 10), 0)


def plan_winzip_aes(method: int, ciphertext: int) -> tuple[int, int]:
    """How many bytes of ciphertext a line takes (-1 for all of it) and what they prove."""
    if ciphertext <= MAX_INLINE_DATA:
        return -1, PROOF_CHECKSUM
    if method == METHOD_DEFLATE:
        return ZIP_DEFLATE_DATA, PROOF_STREAM
    if method in {METHOD_BZIP2, METHOD_XZ}:
        return ZIP_MAGIC_DATA, PROOF_STREAM
    return 0, PROOF_HEADER_ONLY


def order_winzip_aes(entry: Entry) -> tuple[int, int, int, int]:
    """Rank a WinZip AES entry, best first."""
    length = aes_ciphertext_len(entry)
    take, proof = plan_winzip_aes(entry.aes_method, length)
    return (
        0 if entry.aes_strength in AES_STRENGTHS else 1,
        1 if proof == PROOF_HEADER_ONLY else 0,
        length if take < 0 else min(take, length),
        entry.aes_strength,
    )


def order_ses(entry: Entry) -> tuple[int, int, int]:
    """Rank a strong encryption entry, best first."""
    if entry.ses_alg in SES_AES:
        rank = 0
    elif entry.ses_alg == SES_RC4:
        rank = 2
    elif entry.ses_alg == SES_UNKNOWN:
        rank = 3
    else:
        rank = 1
    return rank, entry.packed, 0 if entry.ses_flags == 1 else 1


def check_values(entry: Entry) -> list[str]:
    """List what the last byte of the encryption header of an entry decrypts to: one value, or two.

    The byte in front of it is never tested. "Version made by" below 2.0 does not prove that it
    is a check byte, and neither do the marks of Info-ZIP zip: other programs leave both.
    """
    from_crc = f"{entry.crc32 >> 24:02x}"

    # a writer that did not know the CRC-32 yet used the file time, which the data descriptor tells
    if entry.flags & FLAG_DATA_DESCRIPTOR == 0:
        return [from_crc]

    from_time = f"{entry.mod_time >> 8:02x}"
    return [from_time] if from_time == from_crc else [from_time, from_crc]


def check_token(data: bytes, entry: Entry) -> str | None:
    """Join the encryption header of a ZipCrypto entry and what its end decrypts to."""
    stream = entry_stream(data, entry)
    if stream is None or len(stream) < ZIPCRYPTO_HEADER:
        return None

    return stream[:ZIPCRYPTO_HEADER].hex() + "/" + "/".join(check_values(entry))


def line_zip1(data: bytes, entry: Entry, shared: list[Entry]) -> tuple[str, int] | None:
    """Build the $zip$1$ line of an entry and count the headers it tests.

    The headers of the entries in shared follow its own, in their order, as many as the line holds.
    A header that two records of the central directory name is tested once.
    """
    first = check_token(data, entry)
    stream = entry_stream(data, entry)
    if first is None or stream is None:
        return None
    stream = stream[ZIPCRYPTO_HEADER:]

    take, _ = plan_zipcrypto(entry)
    taken = stream if take < 0 else stream[:take]
    limit = ZIP1_MAX_CHECKS

    tokens = [first]
    tested = {entry.offset}
    for other in shared:
        if len(tokens) == limit:
            break
        if other.offset in tested:
            continue
        token = check_token(data, other)
        if token is not None:
            tokens.append(token)
            tested.add(other.offset)

    line = f"$zip$1$*{len(tokens)}*{'*'.join(tokens)}*{entry.method}*{entry.crc32:08x}*{entry.unpacked:x}*{len(stream):x}*{taken.hex()}$/zip$"
    return line, len(tokens)


def line_zip2(data: bytes, entry: Entry) -> str | None:
    """Build the $zip$2$ line of a WinZip AES entry."""
    stream = entry_stream(data, entry)
    salt_len = 4 * entry.aes_strength + 4
    if stream is None or len(stream) < salt_len + 2 + 10:
        return None

    ciphertext = stream[salt_len + 2 : len(stream) - 10]
    take, _ = plan_winzip_aes(entry.aes_method, len(ciphertext))
    taken = ciphertext if take < 0 else ciphertext[:take]

    return f"$zip$2$*{entry.aes_strength}*{stream[:salt_len].hex()}*{stream[salt_len : salt_len + 2].hex()}*{stream[len(stream) - 10 :].hex()}*{entry.aes_method}*{len(ciphertext):x}*{taken.hex()}$/zip$"


def header_bytes(head: bytes, pos: int, size: int) -> bytes:
    """Take size bytes of a decryption header from pos on. Raises ZipError when it ends before them."""
    if pos + size > len(head):
        msg = "its decryption header is cut short"
        raise ZipError(msg)
    return head[pos : pos + size]


def line_zip3(data: bytes, entry: Entry) -> str:
    """Build the $zip$3$ line of a strong encryption entry. Raises ZipError with the reason when there is none."""
    start = data_start(data, entry)
    if start is None:
        msg = "its local header is damaged"
        raise ZipError(msg)
    head = data[start:]

    pos = 0
    iv_size = u16(head, pos)
    pos += 2
    iv = header_bytes(head, pos, iv_size)
    pos += iv_size + 4

    if u16(head, pos) != SES_HEADER_FORMAT:
        msg = "its decryption header has an unknown format"
        raise ZipError(msg)
    alg_id = u16(head, pos + 2)
    bits = u16(head, pos + 4)
    flags = u16(head, pos + 6)
    erd_size = u16(head, pos + 8)
    pos += 10

    # the random data is wrapped with 3DES when this flag is set, whatever encrypts the file
    erd_alg = 0x6603 if flags & 0x4000 else alg_id
    block = 0 if erd_alg == SES_RC4 else (8 if erd_alg in {0x6601, 0x6602, 0x6603, 0x6609, 0x6702, 0x6720} else 16)
    if block and (erd_size == 0 or erd_size % block != 0):
        msg = "its encrypted random data is not a whole number of cipher blocks"
        raise ZipError(msg)
    erd = header_bytes(head, pos, erd_size)
    pos += erd_size

    if u32(head, pos) != 0:
        msg = "it is encrypted to certificates, which no password opens"
        raise ZipError(msg)
    pos += 4

    vdata_size = u16(head, pos)
    pos += 2
    vdata = header_bytes(head, pos, vdata_size)

    if flags & 1 == 0:
        msg = "it is encrypted to certificates only, which no password opens"
        raise ZipError(msg)
    if len(vdata) < CRC32_SIZE:
        msg = "its validation data is too short to hold its CRC-32"
        raise ZipError(msg)

    if not iv:
        # no stored vector: the CRC-32 and the 64 bit size of the entry stand in for it
        iv = struct.pack("<IQ", entry.crc32, entry.unpacked)

    return f"$zip$3$*{alg_id:04x}*{bits}*{flags:x}*{iv.hex()}*{erd.hex()}*{vdata.hex()}$/zip$"


def name_of(entry: Entry) -> str:
    """Decode the name of an entry for a note."""
    return entry.name.decode("utf-8", "replace")


def zipcrypto_lines(data: bytes, entries: list[Entry], notes: list[str], *, all_hashes: bool, shared_checks: bool) -> list[str]:
    """Build the $zip$1$ lines of the ZipCrypto entries, best first."""
    zipcrypto = sorted(
        (entry for entry in entries if entry.encryption == CRYPT_ZIPCRYPTO),
        key=order_zipcrypto,
    )

    # The entries whose headers a line carries behind its own, which assumes one password for
    # all of them: the strongest checks first, one value before two, in the order of the ranking.
    shared = (
        sorted(
            (entry for entry in zipcrypto if check_token(data, entry) is not None),
            key=lambda entry: len(check_values(entry)),
        )
        if shared_checks
        else []
    )

    lines: list[str] = []
    for entry in zipcrypto if all_hashes else zipcrypto[:1]:
        _, proof = plan_zipcrypto(entry)
        built = line_zip1(data, entry, shared)
        if built is None:
            notes.append(f"{name_of(entry)}: its data does not lie inside the file")
            continue
        line, checks = built
        if proof == PROOF_HEADER_ONLY:
            if entry.packed <= ZIPCRYPTO_HEADER:
                why = "it is empty"
            elif entry.method == METHOD_STORED:
                why = f"its {entry.packed} stored bytes exceed the {MAX_INLINE_DATA} a hash can carry, and a CRC-32 needs all of them"
            else:
                why = f"hashcat has no decoder for compression method {entry.method}"
            notes.append(f"weak hash: {name_of(entry)}: {why}, so the line tests only the check byte of {checks} header(s). About one wrong password in 256 passes each")
        elif proof == PROOF_CHECKSUM and entry.packed - ZIPCRYPTO_HEADER < CRC32_FULL_BYTES and stored_proof_bits(entry.packed - ZIPCRYPTO_HEADER, checks) < WEAK_HASH_BITS:
            stored = entry.packed - ZIPCRYPTO_HEADER
            bits = stored_proof_bits(stored, checks)
            odds = {16: "65,536", 24: "16.8 million"}.get(bits, "4.3 billion")
            notes.append(f"weak hash: {name_of(entry)}: it holds {stored} stored byte(s), and a CRC-32 over fewer than {CRC32_FULL_BYTES} bytes proves no more than the bytes themselves, so the line tests {bits} bits with its {checks} header(s). About one wrong password in {odds} passes")
        elif proof == PROOF_CHECKSUM and checks == 1:
            notes.append(f"note: {name_of(entry)} is stored and the line tests no other entry, so a cracked password is confirmed by 40 bits")
        lines.append(line)

    return lines


def winzip_aes_lines(data: bytes, entries: list[Entry], notes: list[str], *, all_hashes: bool) -> list[str]:
    """Build the $zip$2$ lines of the WinZip AES entries, best first."""
    winzip = sorted(
        (entry for entry in entries if entry.encryption == CRYPT_WINZIP_AES and entry.packed > 0),
        key=order_winzip_aes,
    )

    lines: list[str] = []
    for entry in winzip if all_hashes else winzip[:1]:
        if entry.aes_strength not in AES_STRENGTHS:
            notes.append(f"no hash: {name_of(entry)}: its WinZip AES strength {entry.aes_strength} is unknown")
            continue
        line2 = line_zip2(data, entry)
        if line2 is None:
            notes.append(f"{name_of(entry)}: its data does not lie inside the file")
            continue
        if plan_winzip_aes(entry.aes_method, aes_ciphertext_len(entry))[1] == PROOF_HEADER_ONLY:
            notes.append(f"weak hash: {name_of(entry)}: its {aes_ciphertext_len(entry)} bytes exceed the {MAX_INLINE_DATA} a hash can carry and method {entry.aes_method} cannot be tested from its start, so the line tests only the 16 bit verifier. About one wrong password in 65,536 passes")
        lines.append(line2)

    return lines


def ses_lines(data: bytes, entries: list[Entry], notes: list[str], *, all_hashes: bool) -> list[str]:
    """Build the $zip$3$ lines of the strong encryption entries, best first."""
    ses = sorted(
        (entry for entry in entries if entry.encryption == CRYPT_PKWARE_SES),
        key=order_ses,
    )

    lines: list[str] = []
    for entry in ses if all_hashes else ses[:1]:
        if entry.ses_alg not in SES_AES:
            notes.append(f"no hash: {name_of(entry)}: strong encryption with {SES_NAMES.get(entry.ses_alg, 'this algorithm')} is not supported by any password recovery tool")
            continue
        try:
            lines.append(line_zip3(data, entry))
        except ZipError as error:
            notes.append(f"no hash: {name_of(entry)}: {error}")

    return lines


def hashes_of(data: bytes, notes: list[str], *, all_hashes: bool, shared_checks: bool = True) -> list[str]:
    """Return the hash lines of an archive. What a line cannot prove, and why one is missing, goes to notes."""
    entries = [entry for entry in parse_zip(data) if really_encrypted(data, entry)]

    lines = zipcrypto_lines(data, entries, notes, all_hashes=all_hashes, shared_checks=shared_checks)
    lines += winzip_aes_lines(data, entries, notes, all_hashes=all_hashes)
    lines += ses_lines(data, entries, notes, all_hashes=all_hashes)

    if any(entry.encryption == CRYPT_CD_ENCRYPTED for entry in entries):
        notes.append("no hash: the central directory is encrypted")

    return list(dict.fromkeys(lines))


SHARED_NOTE = "Note: It is assumed that all files in each archive have the same password. If that is not the case, the hash may be uncrackable. To avoid this, use --no-shared-checks: a line then tests the header of its own file and of no other."


def tests_other_headers(line: str) -> bool:
    """Whether a $zip$1$ line tests the header of another entry besides its own."""
    return line.startswith("$zip$1$*") and line.split("*", 2)[1] != "1"


def main() -> int:
    """Write the hash lines of every archive named on the command line."""
    parser = argparse.ArgumentParser(description="Write the hashcat lines of password protected ZIP archives, for modes 46100 (traditional encryption), 46200 (WinZip AES) and 46300, 46310, 46320 (PKWARE strong encryption with AES-128, AES-192, AES-256).")
    parser.add_argument(
        "archives",
        metavar="ARCHIVE",
        nargs="+",
        help="a ZIP archive, or a self-extracting one",
    )
    parser.add_argument(
        "-a",
        "--all-hashes",
        action="store_true",
        help="write a line for every encrypted entry, not only for the best one",
    )
    parser.add_argument(
        "--no-shared-checks",
        action="store_true",
        help="do not take the entries of an archive to share one password: a line of traditional encryption tests the header of its own entry and of no other",
    )
    parser.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        help="do not say on stderr what a line cannot prove or why an entry has none",
    )
    args = parser.parse_args()

    status = 0
    shared_noted = False

    for path in args.archives:
        notes: list[str] = []
        try:
            with open(path, "rb") as handle:
                data = handle.read()
            lines = hashes_of(data, notes, all_hashes=args.all_hashes, shared_checks=not args.no_shared_checks)
        except (OSError, ZipError) as error:
            sys.stderr.write(f"{path}: {error}\n")
            status = 1
            continue

        for line in lines:
            sys.stdout.write(line + "\n")

        if not args.quiet:
            for note in notes:
                sys.stderr.write(f"{path}: {note}\n")

            if not shared_noted and any(tests_other_headers(line) for line in lines):
                sys.stderr.write(SHARED_NOTE + "\n")
                shared_noted = True

    return status


if __name__ == "__main__":
    sys.exit(main())
