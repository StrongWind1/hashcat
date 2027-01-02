#!/usr/bin/env python3
# /// script
# requires-python = ">=3.8"
# dependencies = []
# ///

#
# Author......: See docs/credits.txt
# License.....: MIT
#

"""Read a password protected 7z archive and write the hash line for hashcat mode 11600.

The line, field for field:

    $7z$*power*salt*crc32*crc_len*join*N*stream_1*...*stream_N$/7z$

    stream  =  iv*packed*unpacked*chain*data

    power     NumCyclesPower of the key derivation, decimal: 2^power rounds of SHA-256
    salt      hex, usually empty
    crc32     CRC-32 of the first crc_len bytes the folder unpacks to, 8 hex digits. Empty when
              the line rests on the stream alone, and the word header when what is unpacked is
              the header of an archive that stores no CRC-32 for it
    crc_len   hex
    join      the coders that run after the streams have been joined, empty for a folder with one
              stream
    N         number of packed streams, 1, or 4 for a folder that uses BCJ2
    iv        initialisation vector of the stream, hex, as many bytes as the archive stores
    packed    size of the encrypted stream, hex. A stream of BCJ2 can be empty
    unpacked  size of what it decrypts to, hex: the rest of the last cipher block is padding
    chain     the coders that run on this stream after decryption, in that order
    data      the encrypted stream, or the start of it

A chain is a list of coders separated by commas. A coder is id/properties/size, the id and the
properties in hex as the archive stores them and the size of its output in hex.

Which folder is picked, and how much of it goes into the line:

  * An archive with encrypted headers has one line, made from the header. Its files cannot be
    listed without the password. Where the archive stores no CRC-32 for the header, the line
    tests that what is decrypted is one: 7-Zip tells a wrong password the same way.
  * Otherwise the encrypted folders are ranked: one with a CRC-32 before one without, one stream
    before four, then the one whose first file is the smallest, since that file is what every
    candidate has to be unpacked to.
  * A stream goes in whole when the CRC-32 covers all of the folder. When it covers the first file
    of several, the line holds as much of each stream as that file can take up at worst.
  * Where that is more than the 8,384,512 bytes a line carries, the line holds the first megabyte
    of the stream. It then tests that this start unpacks without an error, which LZMA, LZMA2,
    Deflate and BZip2 allow and PPMd, Zstandard and stored data do not. For LZMA2 and Deflate it
    takes the whole megabyte: a shorter start can be data stored as it is, which unpacks to
    anything.
  * A first file of fewer than 4 bytes is too short for its CRC-32 to rule out a wrong password. The
    line then covers the files behind it too, with a CRC-32 joined from theirs.
  * --all-hashes writes a line for every encrypted folder, for the archives whose folders do not
    share one password.

A self-extracting archive is read from where its 7z signature is. Of a split archive the first volume
is named, x.7z.001, and the others are read from beside it.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import itertools
import lzma
import os
import struct
import sys
import zlib
from dataclasses import dataclass, field, replace
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Iterator

SIGNATURE = b"7z\xbc\xaf\x27\x1c"
SIGNATURE_SEARCH = 1 << 23
START_HEADER_SIZE = 32

K_END = 0x00
K_HEADER = 0x01
K_ARCHIVE_PROPERTIES = 0x02
K_ADDITIONAL_STREAMS_INFO = 0x03
K_MAIN_STREAMS_INFO = 0x04
K_FILES_INFO = 0x05
K_PACK_INFO = 0x06
K_UNPACK_INFO = 0x07
K_SUBSTREAMS_INFO = 0x08
K_SIZE = 0x09
K_CRC = 0x0A
K_FOLDER = 0x0B
K_CODERS_UNPACK_SIZE = 0x0C
K_NUM_UNPACK_STREAM = 0x0D
K_EMPTY_STREAM = 0x0E
K_NAMES = 0x11
K_ENCODED_HEADER = 0x17

ID_COPY = b"\x00"
ID_DELTA = b"\x03"
ID_ARM64 = b"\x0a"
ID_RISCV = b"\x0b"
ID_LZMA2 = b"\x21"
ID_SWAP2 = b"\x02\x03\x02"
ID_SWAP4 = b"\x02\x03\x04"
ID_LZMA = b"\x03\x01\x01"
ID_PPMD = b"\x03\x04\x01"
ID_BCJ = b"\x03\x03\x01\x03"
ID_BCJ2 = b"\x03\x03\x01\x1b"
ID_PPC = b"\x03\x03\x02\x05"
ID_IA64 = b"\x03\x03\x04\x01"
ID_ARM = b"\x03\x03\x05\x01"
ID_ARMT = b"\x03\x03\x07\x01"
ID_SPARC = b"\x03\x03\x08\x05"
ID_DEFLATE = b"\x04\x01\x08"
ID_DEFLATE64 = b"\x04\x01\x09"
ID_BZIP2 = b"\x04\x02\x02"
ID_ZSTD = b"\x04\xf7\x11\x01"
ID_AES = b"\x06\xf1\x07\x01"

COMPRESSORS = (ID_LZMA, ID_LZMA2, ID_PPMD, ID_DEFLATE, ID_DEFLATE64, ID_BZIP2, ID_ZSTD)
FILTERS = (
    ID_DELTA,
    ID_ARM64,
    ID_RISCV,
    ID_SWAP2,
    ID_SWAP4,
    ID_BCJ,
    ID_PPC,
    ID_IA64,
    ID_ARM,
    ID_ARMT,
    ID_SPARC,
)

BRANCHES = (
    ID_ARM64,
    ID_RISCV,
    ID_BCJ,
    ID_PPC,
    ID_IA64,
    ID_ARM,
    ID_ARMT,
    ID_SPARC,
)

# The start of these streams says something about the key: random bytes are not one of them for
# more than a few bytes. A PPMd stream takes anything, stored data is anything, and the library
# hashcat unpacks Zstandard with does not say how far it came.

START_TELLS = (ID_LZMA, ID_LZMA2, ID_DEFLATE, ID_DEFLATE64, ID_BZIP2)

# Of these, the ones whose start is a test only when a full megabyte of it is there.

START_NEEDS_ALL = (ID_LZMA2, ID_DEFLATE, ID_DEFLATE64)

NAMES = {
    ID_COPY: "Copy",
    ID_DELTA: "Delta",
    ID_ARM64: "ARM64",
    ID_RISCV: "RISCV",
    ID_LZMA2: "LZMA2",
    ID_SWAP2: "Swap2",
    ID_SWAP4: "Swap4",
    ID_LZMA: "LZMA",
    ID_PPMD: "PPMd",
    ID_BCJ: "BCJ",
    ID_BCJ2: "BCJ2",
    ID_PPC: "PPC",
    ID_IA64: "IA64",
    ID_ARM: "ARM",
    ID_ARMT: "ARMT",
    ID_SPARC: "SPARC",
    ID_DEFLATE: "Deflate",
    ID_DEFLATE64: "Deflate64",
    ID_BZIP2: "BZip2",
    ID_ZSTD: "Zstandard",
    ID_AES: "7zAES",
}

AES_BLOCK = 16
AES_PROPS_FIXED = 2

POWER_RAW_KEY = 0x3F
MAX_POWER = 31

BCJ2_STREAMS = 4

START_DATA = 1024 * 1024

# hashcat reads at most this much data from one line, over all its streams (SZ_DATA_MAX).

MAX_LINE_DATA = 0x7FF000

# hashcat unpacks a candidate to at most this many bytes to test a CRC-32.

MAX_UNPACK = 64 * 1024 * 1024

# A CRC-32 of fewer bytes than this has fewer possible inputs than it has values, so a wrong password
# passes more often than once in 2^32. The line then covers the files that follow as well. A folder
# where that is not possible ranks below the others.

FULL_CRC_BYTES = 4

# The polynomial of the CRC-32 with its bits reversed, and x^8 in the same notation.

CRC32_POLYNOMIAL = 0xEDB88320
CRC32_X8 = 0x00800000

# Random data can be a whole Deflate stream of the right size when that is small: 1 in 1,400 for a
# stream that unpacks to 1 byte, 1 in 56,000 for 16 bytes and 1 in 1,700,000 for 28.

WEAK_DEFLATE_BYTES = 64

# hashcat gives a PPMd model at most this much memory. 7-Zip itself asks for that much at -mx=9.

MIN_PPMD_MEMORY = 1 << 11
MAX_PPMD_MEMORY = 256 * 1024 * 1024
PPMD_PROPS_SIZE = 5
PPMD_MIN_ORDER = 2
PPMD_MAX_ORDER = 64

MAX_CHAIN = 8
MAX_PROPS = 16

# A branch converter looks this far past the bytes it has been asked for.

FILTER_LOOKAHEAD = 16

# BCJ2 takes no more bytes from any of its streams than it gives, and these: two of them hold the
# addresses it puts back, 4 bytes each, and its range coder reads 5 bytes ahead.

BCJ2_AHEAD = 8

MAX_HEADER_SIZE = 1 << 28

# What this tool keeps of an archive grows with the number of its folders and files, and a header that is packed can name millions of them in a few bytes. 7-Zip takes more of both.

MAX_FOLDERS = 1 << 22
MAX_FILES = 1 << 26

LZMA_PROPS_SIZE = 5
LZMA2_DICT_PROP_MAX = 40

# What a note says of a line that some wrong passwords pass.

WEAK_LINE = "too few to rule out a wrong password. Confirm the password a run finds by opening the archive, and run with --keep-guessing, so that a false match does not end the run"

# What a line can prove, best first.

PROOF_CRC = 0
PROOF_HEADER = 1
PROOF_END = 2
PROOF_START = 3


class SevenZipError(Exception):
    """The file is not a 7z archive this tool can read."""


class NoLineError(Exception):
    """A folder that has no line. The message says why."""


class Archive:
    """The bytes of an archive, read as they are asked for, over all volumes of a split one."""

    def __init__(self, path: str) -> None:
        """Open the archive at path, and with a first volume, x.001, the volumes that follow it."""
        self.volumes: list[tuple[str, int]] = []
        self.size = 0
        for name in self.names(path):
            size = os.path.getsize(name)
            self.volumes.append((name, size))
            self.size += size

    @staticmethod
    def names(path: str) -> list[str]:
        """Return the files that make up the archive."""
        if not path.endswith(".001"):
            return [path]
        out = [path]
        while os.path.isfile(f"{path[:-3]}{len(out) + 1:03d}"):
            out.append(f"{path[:-3]}{len(out) + 1:03d}")
        return out

    def read(self, offset: int, count: int) -> bytes:
        """Return count bytes from offset on, fewer when the archive ends before that."""
        out = []
        for name, size in self.volumes:
            if count <= 0:
                break
            if offset < size:
                with open(name, "rb") as handle:
                    handle.seek(offset)
                    part = handle.read(min(count, size - offset))
                out.append(part)
                count -= len(part)
                offset = 0
            else:
                offset -= size
        return b"".join(out)


class Reader:
    """A cursor over the bytes of a header."""

    def __init__(self, data: bytes) -> None:
        """Start at the first byte of data."""
        self.data = data
        self.pos = 0

    def take(self, count: int) -> bytes:
        """Return the next bytes."""
        if count < 0 or self.pos + count > len(self.data):
            msg = "header is cut short"
            raise SevenZipError(msg)
        out = self.data[self.pos : self.pos + count]
        self.pos += count
        return out

    def byte(self) -> int:
        """Return the next byte."""
        return self.take(1)[0]

    def u32(self) -> int:
        """Return a little endian 32 bit number."""
        return struct.unpack("<I", self.take(4))[0]

    def number(self) -> int:
        """Return a number in the variable length form of the format."""
        first = self.byte()
        mask = 0x80
        value = 0
        for i in range(8):
            if first & mask == 0:
                return value | ((first & (mask - 1)) << (8 * i))
            value |= self.byte() << (8 * i)
            mask >>= 1
        return value

    def count(self, limit: int) -> int:
        """Return a number that counts something, which a damaged header can make absurd."""
        value = self.number()
        # whatever is counted takes a byte of the header or more
        if value > len(self.data):
            msg = "header holds an impossible count"
            raise SevenZipError(msg)
        if value > limit:
            msg = f"header counts {value} of a thing this tool reads at most {limit} of"
            raise SevenZipError(msg)
        return value

    def bits(self, count: int) -> list[bool]:
        """Return a vector of booleans, one bit each, the high bit first."""
        out = []
        value = 0
        mask = 0
        for _ in range(count):
            if mask == 0:
                value = self.byte()
                mask = 0x80
            out.append(value & mask != 0)
            mask >>= 1
        return out

    def defined(self, count: int) -> list[bool]:
        """Return a vector of booleans that may be given as "all of them"."""
        if self.byte() != 0:
            return [True] * count
        return self.bits(count)

    def digests(self, count: int) -> list[int | None]:
        """Return a list of CRC-32 values, None where the archive stores none."""
        have = self.defined(count)
        return [self.u32() if flag else None for flag in have]


@dataclass
class Coder:
    """One coder of a folder."""

    ident: bytes
    inputs: int
    props: bytes


@dataclass
class Folder:
    """A folder: the coders that turn its packed streams into its files."""

    coders: list[Coder] = field(default_factory=list)
    bonds: list[tuple[int, int]] = field(default_factory=list)
    packed: list[int] = field(default_factory=list)
    sizes: list[int] = field(default_factory=list)
    crc: int | None = None
    first_pack: int = 0
    sub_sizes: list[int] = field(default_factory=list)
    sub_crcs: list[int | None] = field(default_factory=list)
    names: list[str] = field(default_factory=list)


@dataclass
class Streams:
    """What a StreamsInfo block describes."""

    pack_pos: int = 0
    pack_sizes: list[int] = field(default_factory=list)
    pack_offsets: list[int] = field(default_factory=list)
    folders: list[Folder] = field(default_factory=list)


@dataclass
class Stream:
    """One packed stream of a folder, ready for the line."""

    power: int
    salt: bytes
    iv: bytes
    offset: int
    packed: int
    unpacked: int
    chain: list[tuple[bytes, bytes, int]]


@dataclass
class Plan:
    """Everything a line carries."""

    streams: list[Stream]
    join: list[tuple[bytes, bytes, int]]
    crc: int | None
    crc_len: int
    total: int
    what: str
    header: bool = False
    why: str = ""


def read_folder(reader: Reader) -> Folder:
    """Read the coders of one folder and how they are connected."""
    folder = Folder()

    coders = reader.count(64)
    if coders == 0:
        msg = "folder without a coder"
        raise SevenZipError(msg)

    inputs = 0
    for _ in range(coders):
        flags = reader.byte()
        if flags & 0xC0:
            msg = "coder with unknown flags"
            raise SevenZipError(msg)
        ident = reader.take(flags & 0x0F)
        count = 1
        if flags & 0x10:
            count = reader.count(64)
            if count == 0:
                msg = "coder without an input"
                raise SevenZipError(msg)
            if reader.number() != 1:
                msg = "coder with more than one output"
                raise SevenZipError(msg)
        props = reader.take(reader.count(MAX_HEADER_SIZE)) if flags & 0x20 else b""
        folder.coders.append(Coder(ident, count, props))
        inputs += count

    for _ in range(coders - 1):
        folder.bonds.append((reader.number(), reader.number()))

    packed = inputs - (coders - 1)
    if packed < 1:
        msg = "folder without a packed stream"
        raise SevenZipError(msg)
    if packed == 1:
        bound = {bond[0] for bond in folder.bonds}
        free = [index for index in range(inputs) if index not in bound]
        if len(free) != 1:
            msg = "folder with damaged connections"
            raise SevenZipError(msg)
        folder.packed = free
    else:
        folder.packed = [reader.number() for _ in range(packed)]

    return folder


def read_pack_info(reader: Reader, streams: Streams) -> None:
    """Read where the packed streams start and their sizes."""
    streams.pack_pos = reader.number()
    count = reader.count(MAX_FOLDERS)
    while True:
        part = reader.byte()
        if part == K_END:
            break
        if part == K_SIZE:
            streams.pack_sizes = [reader.number() for _ in range(count)]
        elif part == K_CRC:
            reader.digests(count)
        else:
            msg = "unknown field in the pack information"
            raise SevenZipError(msg)
    if len(streams.pack_sizes) != count:
        msg = "pack information without sizes"
        raise SevenZipError(msg)
    streams.pack_offsets = [0, *itertools.accumulate(streams.pack_sizes)]


def read_unpack_info(reader: Reader, streams: Streams) -> None:
    """Read the folders, the sizes their coders unpack to and their CRC-32."""
    if reader.byte() != K_FOLDER:
        msg = "unpack information without folders"
        raise SevenZipError(msg)
    count = reader.count(MAX_FOLDERS)
    if reader.byte() != 0:
        msg = "folders stored outside the header are not supported"
        raise SevenZipError(msg)
    streams.folders = [read_folder(reader) for _ in range(count)]

    first = 0
    for folder in streams.folders:
        folder.first_pack = first
        first += len(folder.packed)

    while True:
        part = reader.byte()
        if part == K_END:
            break
        if part == K_CODERS_UNPACK_SIZE:
            for folder in streams.folders:
                folder.sizes = [reader.number() for _ in folder.coders]
        elif part == K_CRC:
            for folder, crc in zip(streams.folders, reader.digests(count)):
                folder.crc = crc
        else:
            msg = "unknown field in the unpack information"
            raise SevenZipError(msg)


def read_sub_sizes(reader: Reader, folder: Folder, count: int, part: int) -> None:
    """Read the sizes of the files in a folder. The last one is what the others leave."""
    total = final_size(folder)
    if count == 0:
        return
    sizes = [reader.number() for _ in range(count - 1)] if part == K_SIZE else []
    if part != K_SIZE and count > 1:
        msg = "folder with several files and no sizes"
        raise SevenZipError(msg)
    if sum(sizes) > total:
        msg = "files larger than their folder"
        raise SevenZipError(msg)
    folder.sub_sizes = [*sizes, total - sum(sizes)]


def read_substreams(reader: Reader, streams: Streams) -> None:
    """Read how many files each folder holds, their sizes and their CRC-32."""
    counts = [1] * len(streams.folders)
    part = reader.byte()

    if part == K_NUM_UNPACK_STREAM:
        counts = [reader.count(MAX_FILES) for _ in streams.folders]
        part = reader.byte()

    for folder, count in zip(streams.folders, counts):
        read_sub_sizes(reader, folder, count, part)

    if part == K_SIZE:
        part = reader.byte()

    # a folder that holds one file and has a CRC-32 of its own does not repeat it here
    missing = [folder for folder, count in zip(streams.folders, counts) if not (count == 1 and folder.crc is not None) for _ in range(count)]

    for folder, count in zip(streams.folders, counts):
        folder.sub_crcs = [folder.crc] if count == 1 and folder.crc is not None else [None] * count

    if part == K_CRC:
        values = reader.digests(len(missing))
        position: dict[int, int] = {}
        for folder, crc in zip(missing, values):
            index = position.get(id(folder), 0)
            folder.sub_crcs[index] = crc
            position[id(folder)] = index + 1
        part = reader.byte()

    if part != K_END:
        msg = "unknown field in the substream information"
        raise SevenZipError(msg)


def read_streams(reader: Reader) -> Streams:
    """Read a StreamsInfo block: packed sizes, folders and the files inside each folder."""
    streams = Streams()
    seen_substreams = False

    while True:
        ident = reader.byte()

        if ident == K_END:
            break

        if ident == K_PACK_INFO:
            read_pack_info(reader, streams)
        elif ident == K_UNPACK_INFO:
            read_unpack_info(reader, streams)
        elif ident == K_SUBSTREAMS_INFO:
            seen_substreams = True
            read_substreams(reader, streams)
        else:
            msg = "unknown field in the stream information"
            raise SevenZipError(msg)

    if not seen_substreams:
        for folder in streams.folders:
            folder.sub_sizes = [final_size(folder)]
            folder.sub_crcs = [folder.crc]

    if sum(len(folder.packed) for folder in streams.folders) > len(streams.pack_sizes):
        msg = "more packed streams used than stored"
        raise SevenZipError(msg)

    return streams


def root_coder(folder: Folder) -> int:
    """Return the coder whose output is the output of the folder."""
    bound = {bond[1] for bond in folder.bonds}
    free = [index for index in range(len(folder.coders)) if index not in bound]
    if len(free) != 1:
        msg = "folder with damaged connections"
        raise SevenZipError(msg)
    return free[0]


def final_size(folder: Folder) -> int:
    """Size of what the folder unpacks to."""
    if len(folder.sizes) != len(folder.coders):
        msg = "folder without sizes"
        raise SevenZipError(msg)
    return folder.sizes[root_coder(folder)]


def aes_properties(props: bytes) -> tuple[int, bytes, bytes]:
    """Split the properties of the 7zAES coder into power, salt and initialisation vector."""
    if not props:
        msg = "its 7zAES coder has no properties"
        raise NoLineError(msg)
    first = props[0]
    power = first & 0x3F
    if first & 0xC0 == 0:
        return power, b"", b""
    if len(props) < AES_PROPS_FIXED:
        msg = "the properties of its 7zAES coder are cut short"
        raise NoLineError(msg)
    salt_len = ((first >> 7) & 1) + (props[1] >> 4)
    iv_len = ((first >> 6) & 1) + (props[1] & 0x0F)
    if len(props) < AES_PROPS_FIXED + salt_len + iv_len:
        msg = "the properties of its 7zAES coder are cut short"
        raise NoLineError(msg)
    return power, props[AES_PROPS_FIXED : AES_PROPS_FIXED + salt_len], props[AES_PROPS_FIXED + salt_len : AES_PROPS_FIXED + salt_len + iv_len]


def is_encrypted(folder: Folder) -> bool:
    """Whether a folder has a 7zAES coder."""
    return any(coder.ident == ID_AES for coder in folder.coders)


def coder_entry(folder: Folder, index: int) -> tuple[bytes, bytes, int]:
    """Describe a coder of a folder the way a chain holds it: its id, its properties and the size of its output."""
    coder = folder.coders[index]
    return coder.ident, coder.props, folder.sizes[index]


def walk_stream(folder: Folder, streams: Streams, feeds: dict[int, int], base: list[int], start: int) -> Stream:
    """Walk one input of the joining coder, or the only path of the folder, down to its packed stream."""
    pack_of = {index: number for number, index in enumerate(folder.packed)}

    chain: list[int] = []
    source = start
    while True:
        if source in pack_of:
            break
        if source not in feeds:
            msg = "folder with damaged connections"
            raise SevenZipError(msg)
        index = feeds[source]
        if folder.coders[index].inputs != 1:
            msg = "it joins streams more than once"
            raise NoLineError(msg)
        chain.append(index)
        source = base[index]
        if len(chain) > len(folder.coders):
            msg = "folder with circular connections"
            raise SevenZipError(msg)

    if not chain or folder.coders[chain[-1]].ident != ID_AES:
        msg = "one of its streams is not encrypted, or is encrypted before it is packed"
        raise NoLineError(msg)
    if any(folder.coders[index].ident == ID_AES for index in chain[:-1]):
        msg = "it is encrypted twice"
        raise NoLineError(msg)

    aes = chain[-1]
    power, salt, iv = aes_properties(folder.coders[aes].props)
    number = folder.first_pack + pack_of[source]
    decode = [coder_entry(folder, index) for index in reversed(chain[:-1]) if folder.coders[index].ident != ID_COPY]
    return Stream(
        power,
        salt,
        iv,
        streams.pack_pos + streams.pack_offsets[number],
        streams.pack_sizes[number],
        folder.sizes[aes],
        decode,
    )


def resolve(folder: Folder, streams: Streams) -> tuple[list[Stream], list[tuple[bytes, bytes, int]]]:
    """Follow the connections of a folder from its output back to its packed streams.

    Returns the packed streams, each with the coders that run on it alone, and the coders that run
    after the streams have been joined. Raises NoLineError for a layout no line can describe.
    """
    base = []
    total = 0
    for coder in folder.coders:
        base.append(total)
        total += coder.inputs

    feeds = dict(folder.bonds)

    # the path from the output down to the coder that takes more than one stream, if there is one
    tail: list[int] = []
    index = root_coder(folder)
    while folder.coders[index].inputs == 1 and base[index] in feeds:
        tail.append(index)
        index = feeds[base[index]]
        if len(tail) > len(folder.coders):
            msg = "folder with circular connections"
            raise SevenZipError(msg)

    if folder.coders[index].inputs == 1:
        # one stream: index is the coder that reads it, so the walk starts at its output
        fake = -1
        feeds[fake] = root_coder(folder)
        return [walk_stream(folder, streams, feeds, base, fake)], []

    if any(folder.coders[i].ident == ID_AES for i in [*tail, index]):
        msg = "it is encrypted after its streams are joined"
        raise NoLineError(msg)

    found = [walk_stream(folder, streams, feeds, base, base[index] + n) for n in range(folder.coders[index].inputs)]
    join = [coder_entry(folder, index)] + [coder_entry(folder, i) for i in reversed(tail) if folder.coders[i].ident != ID_COPY]
    return found, join


def worst_case(ident: bytes, props: bytes, wanted: int) -> int:
    """How many packed bytes the first `wanted` unpacked bytes can take up at the very most."""
    if ident in {ID_LZMA, ID_LZMA2}:
        # the bound the LZMA encoder itself gives for data that does not compress
        return wanted + wanted // 3 + 128 + 64
    if ident in {ID_DEFLATE, ID_DEFLATE64}:
        # a rare literal costs up to 15 bits, and a block starts with its code tables
        return 2 * wanted + 1024
    if ident == ID_PPMD:
        # A byte takes a step in each context from the longest to the empty one at worst, and a step
        # picks from fewer than 2^16 frequencies, so it takes little more than 2 bytes. The first
        # property is the length of the longest context. The range coder starts with 5 bytes.
        return (2 * (props[0] + 1) + 1) * wanted + 8
    if ident == ID_BZIP2:
        # nothing comes out before a whole block of up to 900,000 bytes has gone in
        return wanted + wanted // 50 + 920_000
    if ident == ID_ZSTD:
        # nothing comes out before a whole block of up to 128 KiB has gone in
        return wanted + wanted // 1000 + 131_072 + 64
    # stored data
    return wanted


def packed_need(stream: Stream, wanted: int) -> int:
    """How many bytes of a stream its coders can need at the very most to give `wanted` bytes."""
    last = True
    for ident, props, size in reversed(stream.chain):
        if ident in FILTERS:
            wanted = min(size, wanted + FILTER_LOOKAHEAD)
            continue
        # of Zstandard hashcat gets all it asks for or nothing
        if ident == ID_ZSTD and not last:
            return stream.packed
        wanted = worst_case(ident, props, min(size, wanted))
        last = False
    return min(stream.packed, -(-wanted // AES_BLOCK) * AES_BLOCK)


def feeds_fit(stream: Stream, wanted: int) -> bool:
    """Whether a packer that feeds another one has to give no more than hashcat unpacks, for `wanted` bytes at the end."""
    packers = 0
    for ident, props, size in reversed(stream.chain):
        if ident in FILTERS:
            wanted = min(size, wanted + FILTER_LOOKAHEAD)
            continue
        # what this packer reads is what the one before it has to write
        if packers > 0 and min(size, wanted) > MAX_UNPACK:
            return False
        wanted = worst_case(ident, props, min(size, wanted))
        packers += 1
    return True


def check_coder(ident: bytes, props: bytes) -> None:
    """Check that hashcat can take one coder and its properties."""
    if ident not in COMPRESSORS and ident not in FILTERS and ident != ID_BCJ2:
        msg = f"it uses the coder {ident.hex()}, which hashcat cannot unpack"
        raise NoLineError(msg)
    if len(props) > MAX_PROPS:
        msg = f"its coder {ident.hex()} has {len(props)} bytes of properties, more than the {MAX_PROPS} hashcat allows"
        raise NoLineError(msg)
    if ident == ID_LZMA and (len(props) < LZMA_PROPS_SIZE or props[0] >= 9 * 5 * 5):
        msg = "it has damaged LZMA properties"
        raise NoLineError(msg)
    if ident == ID_LZMA2 and (len(props) != 1 or props[0] > LZMA2_DICT_PROP_MAX):
        msg = "it has damaged LZMA2 properties"
        raise NoLineError(msg)
    if ident == ID_PPMD:
        # py7zr writes two bytes more, which nothing reads
        if len(props) < PPMD_PROPS_SIZE:
            msg = "it has damaged PPMd properties"
            raise NoLineError(msg)
        order = props[0]
        memory = struct.unpack_from("<I", props, 1)[0]
        if order < PPMD_MIN_ORDER or order > PPMD_MAX_ORDER or memory < MIN_PPMD_MEMORY:
            msg = "it has damaged PPMd properties"
            raise NoLineError(msg)
        if memory > MAX_PPMD_MEMORY:
            msg = f"its PPMd model takes {memory} bytes of memory, more than the {MAX_PPMD_MEMORY} hashcat allows"
            raise NoLineError(msg)
    if ident == ID_DELTA and len(props) != 1:
        msg = "it has damaged Delta properties"
        raise NoLineError(msg)
    if ident in BRANCHES and len(props) not in (0, 4):
        msg = f"its coder {ident.hex()} has damaged properties"
        raise NoLineError(msg)


def check_streams(found: list[Stream], join: list[tuple[bytes, bytes, int]]) -> None:
    """Check that hashcat can take the streams of a folder and the coders that run on them."""
    if len(join) > MAX_CHAIN or any(len(stream.chain) > MAX_CHAIN for stream in found):
        msg = f"it chains more than {MAX_CHAIN} coders"
        raise NoLineError(msg)

    for stream in found:
        if stream.packed == 0 and len(found) > 1 and stream.unpacked == 0:
            continue
        if stream.packed == 0 or stream.packed % AES_BLOCK != 0:
            msg = "an encrypted stream is not a whole number of cipher blocks"
            raise NoLineError(msg)
        if stream.unpacked > stream.packed or stream.packed - stream.unpacked >= AES_BLOCK:
            msg = "the sizes of an encrypted stream do not fit each other"
            raise NoLineError(msg)

    for ident, props, size in [*join, *(c for s in found for c in s.chain)]:
        check_coder(ident, props)
        if len(found) == 1 and size == 0:
            msg = "one of its coders unpacks to nothing"
            raise NoLineError(msg)

    if len(found) > 1:
        if len(found) != BCJ2_STREAMS or not join or join[0][0] != ID_BCJ2:
            msg = "it joins streams with a coder other than BCJ2"
            raise NoLineError(msg)
        if any(size == 0 for _, _, size in join):
            msg = "one of its coders unpacks to nothing"
            raise NoLineError(msg)
        if any(ident not in FILTERS for ident, _, _ in join[1:]):
            msg = "it packs a folder after BCJ2"
            raise NoLineError(msg)
        if any(ident == ID_BCJ2 for s in found for ident, _, _ in s.chain):
            msg = "it uses BCJ2 on a single stream"
            raise NoLineError(msg)
    elif any(ident == ID_BCJ2 for ident, _, _ in found[0].chain):
        msg = "it uses BCJ2 on a single stream"
        raise NoLineError(msg)


def crc32_join(first: int, second: int, size: int) -> int:
    """The CRC-32 of two pieces of data in a row, from the CRC-32 of each and the size of the second."""

    def multiply(a: int, b: int) -> int:
        product = 0
        for bit in range(31, -1, -1):
            if (a >> bit) & 1:
                product ^= b
            b = (b >> 1) ^ (CRC32_POLYNOMIAL if b & 1 else 0)
        return product

    # the first moves up by `size` bytes, which is a multiplication by x^(8 * size)
    power = CRC32_X8
    while size:
        if size & 1:
            first = multiply(power, first)
        power = multiply(power, power)
        size >>= 1
    return first ^ second


def rests_on_crc(plan: Plan) -> bool:
    """Whether a line can hold what the CRC-32 of a plan takes to test."""
    try:
        return all(take_of(plan, stream)[1] == PROOF_CRC for stream in plan.streams)
    except NoLineError:
        return False


def widen(plan: Plan, files: list[tuple[int, int | None]]) -> Plan:
    """Let the CRC-32 cover the files behind a first file that is too short to tell a wrong password."""
    if plan.crc is None:
        return plan
    crc = plan.crc
    crc_len = plan.crc_len
    for size, digest in files[1:]:
        if crc_len >= FULL_CRC_BYTES or crc_len >= plan.total or digest is None:
            break
        crc = crc32_join(crc, digest, size)
        crc_len += size
        wider = replace(plan, crc=crc, crc_len=crc_len)
        if not rests_on_crc(wider):
            break
        plan = wider
    return plan


def plan_folder(folder: Folder, streams: Streams, what: str) -> Plan:
    """Decide what the line of a folder carries. Raises NoLineError when there is none."""
    total = final_size(folder)
    if total == 0:
        msg = "it is empty"
        raise NoLineError(msg)

    found, join = resolve(folder, streams)

    first = found[0]
    if any((s.power, s.salt) != (first.power, first.salt) for s in found):
        msg = "its streams do not share one key"
        raise NoLineError(msg)
    if first.power == POWER_RAW_KEY:
        msg = "its key is the password itself, with no key derivation, which 7-Zip reads and never writes and hashcat does not test"
        raise NoLineError(msg)
    if first.power > MAX_POWER:
        msg = f"its key derivation asks for 2^{first.power} rounds, more than hashcat counts"
        raise NoLineError(msg)

    check_streams(found, join)

    crc = None
    crc_len = total

    files = [(size, digest) for size, digest in zip(folder.sub_sizes, folder.sub_crcs) if size > 0]

    if files and files[0][1] is not None:
        crc_len, crc = files[0]
        return widen(Plan(found, join, crc, crc_len, total, what), files)
    if folder.crc is not None:
        crc = folder.crc

    return Plan(found, join, crc, crc_len, total, what)


def why_not_crc(plan: Plan) -> str:
    """Say why the line of a plan cannot rest on the CRC-32, an empty string when it can."""
    if plan.why:
        return plan.why
    if plan.crc is None:
        return "the archive stores no CRC-32 for it"
    if plan.crc_len + FILTER_LOOKAHEAD > MAX_UNPACK:
        return f"its first file unpacks to {plan.crc_len} bytes, more than the {MAX_UNPACK - FILTER_LOOKAHEAD} hashcat unpacks for a candidate"
    return ""


def take_of_bcj2(plan: Plan, stream: Stream, why: str) -> tuple[int, int, str]:
    """How many bytes of a stream of a folder that uses BCJ2 the line takes. It has to rest on the CRC-32: raises NoLineError when that cannot be tested or takes too much data."""
    if why:
        msg = f"it uses BCJ2 and {why}"
        raise NoLineError(msg)
    wanted = plan.crc_len + BCJ2_AHEAD + (FILTER_LOOKAHEAD if len(plan.join) > 1 else 0)

    def need_of(one: Stream) -> int:
        return packed_need(one, wanted) if plan.crc_len < plan.total else one.packed

    needs = [need_of(one) for one in plan.streams]
    if sum(needs) > MAX_LINE_DATA:
        msg = f"it uses BCJ2 and testing its CRC-32 takes {sum(needs)} bytes of its streams, more than the {MAX_LINE_DATA} a line carries"
        raise NoLineError(msg)
    return need_of(stream), PROOF_CRC, ""


def take_of(plan: Plan, stream: Stream) -> tuple[int, int, str]:
    """How many bytes of a stream the line takes, what they prove, and why that is less than a CRC-32."""
    why = why_not_crc(plan)

    if len(plan.streams) > 1:
        return take_of_bcj2(plan, stream, why)

    # what the decrypted data is, which is all that a line without a CRC-32 can look at
    compressor = stream.chain[0][0] if stream.chain and stream.chain[0][0] in COMPRESSORS else ID_COPY

    # without a CRC-32 every coder has to come to its end, so all of them have to fit
    whole_fits = stream.packed <= MAX_LINE_DATA and max([plan.total, *(size for _, _, size in stream.chain)]) <= MAX_UNPACK

    if not why:
        need = packed_need(stream, plan.crc_len) if plan.crc_len < plan.total else stream.packed

        if need <= MAX_LINE_DATA and feeds_fit(stream, plan.crc_len):
            return need, PROOF_CRC, ""

        why = f"testing its CRC-32 takes {need} bytes of it, more than the {MAX_LINE_DATA} a line carries"
        if need <= MAX_LINE_DATA:
            why = f"testing its CRC-32 can take more than the {MAX_UNPACK} bytes hashcat unpacks of what one packer hands to the next"

    name = NAMES.get(compressor, "stored")

    # a header says by its structure whether it is one, however it is packed
    if plan.header and whole_fits:
        return stream.packed, PROOF_HEADER, why

    if compressor == ID_COPY:
        msg = f"{why}, and stored data says nothing about the key by itself"
        raise NoLineError(msg)

    # all of a stream that is short enough: it has to unpack to its size and end there
    if whole_fits:
        return stream.packed, PROOF_END, why

    if compressor not in START_TELLS:
        msg = f"{why}, and the start of {name} data says nothing about the key"
        raise NoLineError(msg)

    # LZMA2 and Deflate can store data as it is, in chunks of up to 64 KiB that nothing checks. A
    # megabyte holds enough chunk headers for a wrong key to fail on one of them. Less does not.
    if compressor in START_NEEDS_ALL and stream.packed < START_DATA:
        msg = f"{why}, and its {stream.packed} bytes of {name} data are too few to say anything about the key by their start"
        raise NoLineError(msg)

    return min(stream.packed, START_DATA), PROOF_START, why


def show_chain(chain: list[tuple[bytes, bytes, int]]) -> str:
    """Write a list of coders the way the line holds it."""
    return ",".join(f"{ident.hex()}/{props.hex()}/{size:x}" for ident, props, size in chain)


def line_of(archive: Archive, base: int, plan: Plan, notes: list[str]) -> str:
    """Build the line of a plan. Raises NoLineError when a stream cannot go into one."""
    first = plan.streams[0]
    taken = []
    weakest = PROOF_CRC
    reason = ""

    for stream in plan.streams:
        take, proof, why = take_of(plan, stream)
        if proof > weakest:
            weakest = proof
            reason = why
        start = base + stream.offset
        if start + stream.packed > archive.size:
            msg = "its data does not lie inside the file"
            raise NoLineError(msg)
        taken += [stream.iv.hex(), f"{stream.packed:x}", f"{stream.unpacked:x}", show_chain(stream.chain), archive.read(start, take).hex()]

    # a line that does not rest on the CRC-32 does not carry it: hashcat tests what the line holds
    crc = f"{plan.crc:08x}" if plan.crc is not None and weakest == PROOF_CRC else ""

    if weakest == PROOF_CRC and plan.crc_len < FULL_CRC_BYTES:
        notes.append(f"note: {plan.what}: its CRC-32 covers {plan.crc_len} byte{'s' if plan.crc_len > 1 else ''}, {WEAK_LINE}")
    elif weakest == PROOF_HEADER:
        crc = "header"
    elif weakest == PROOF_END:
        notes.append(f"note: {plan.what}: {reason}, so the line tests that the stream unpacks to its size and ends there")
        compressor = next((ident for ident, _, _ in plan.streams[0].chain if ident in COMPRESSORS), ID_COPY)
        if compressor in {ID_DEFLATE, ID_DEFLATE64} and plan.total < WEAK_DEFLATE_BYTES:
            notes.append(f"note: {plan.what}: it unpacks to {plan.total} bytes, {WEAK_LINE}")
    elif weakest == PROOF_START:
        notes.append(f"note: {plan.what}: {reason}, so the line tests that the start of the stream unpacks without an error")

    return "$7z$*" + "*".join([str(first.power), first.salt.hex(), crc, f"{plan.crc_len:x}", show_chain(plan.join), str(len(plan.streams)), *taken]) + "$/7z$"


def unpack_header(archive: Archive, base: int, streams: Streams) -> bytes:
    """Unpack a header that is stored packed and not encrypted."""
    if len(streams.folders) != 1:
        msg = "packed header with more than one folder"
        raise SevenZipError(msg)
    folder = streams.folders[0]
    found, join = resolve_plain(folder, streams)
    size = final_size(folder)
    if size > MAX_HEADER_SIZE:
        msg = "header of an impossible size"
        raise SevenZipError(msg)
    if found[1] > MAX_HEADER_SIZE:
        msg = "packed header of an impossible size"
        raise SevenZipError(msg)
    start = base + found[0]
    raw = archive.read(start, found[1])
    if len(raw) != found[1]:
        msg = "packed header does not lie inside the file"
        raise SevenZipError(msg)

    if join is None:
        plain = raw[:size]
    else:
        ident, props = join
        if ident == ID_LZMA:
            if len(props) != LZMA_PROPS_SIZE or props[0] >= 9 * 5 * 5:
                msg = "packed header with damaged LZMA properties"
                raise SevenZipError(msg)
            d = props[0]
            spec = {"id": lzma.FILTER_LZMA1, "lc": d % 9, "lp": (d // 9) % 5, "pb": d // 45, "dict_size": max(struct.unpack("<I", props[1:5])[0], 4096)}
        else:
            if len(props) != 1 or props[0] > LZMA2_DICT_PROP_MAX:
                msg = "packed header with damaged LZMA2 properties"
                raise SevenZipError(msg)
            spec = {"id": lzma.FILTER_LZMA2, "dict_size": 0xFFFFFFFF if props[0] == LZMA2_DICT_PROP_MAX else (2 | (props[0] & 1)) << (props[0] // 2 + 11)}
        try:
            plain = lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=[spec]).decompress(raw, size)
        except lzma.LZMAError as error:
            msg = "packed header does not unpack"
            raise SevenZipError(msg) from error
        except MemoryError as error:
            msg = "packed header asks for more memory than there is"
            raise SevenZipError(msg) from error

    if len(plain) != size or (folder.crc is not None and zlib.crc32(plain) != folder.crc):
        msg = "packed header does not unpack"
        raise SevenZipError(msg)
    return plain


def resolve_plain(folder: Folder, streams: Streams) -> tuple[tuple[int, int], tuple[bytes, bytes] | None]:
    """Where a header that is packed and not encrypted lies, and the coder that packed it."""
    if len(folder.coders) != 1 or len(folder.packed) != 1:
        msg = "packed header with an unsupported layout"
        raise SevenZipError(msg)
    coder = folder.coders[0]
    offset = streams.pack_pos + sum(streams.pack_sizes[: folder.first_pack])
    where = (offset, streams.pack_sizes[folder.first_pack])
    if coder.ident == ID_COPY:
        return where, None
    if coder.ident in {ID_LZMA, ID_LZMA2}:
        return where, (coder.ident, coder.props)
    msg = f"packed header uses the coder {coder.ident.hex()}"
    raise SevenZipError(msg)


def read_names(reader: Reader, streams: Streams) -> None:
    """Read the file names of a header and give each folder the names of its files."""
    files = reader.count(MAX_FILES)
    empty = [False] * files
    names: list[str] = []

    while True:
        ident = reader.byte()
        if ident == K_END:
            break
        size = reader.count(MAX_HEADER_SIZE)
        body = Reader(reader.take(size))
        if ident == K_EMPTY_STREAM:
            empty = body.bits(files)
        elif ident == K_NAMES:
            if body.byte() != 0:
                continue
            text = body.data[body.pos :].decode("utf-16-le", "replace")
            names = text.split("\x00")[:files]

    with_data = [name for name, flag in zip(names, empty) if not flag]
    position = 0
    for folder in streams.folders:
        count = len(folder.sub_sizes)
        folder.names = with_data[position : position + count]
        position += count


def printable(name: str) -> str:
    """A file name without what a terminal would act on."""
    return "".join(c if c.isprintable() else "?" for c in name)


def find_start(archive: Archive) -> int:
    """Find the first signature whose start header is intact, at the start of the file or behind a stub."""
    for reach in (0, SIGNATURE_SEARCH):
        data = archive.read(0, reach + START_HEADER_SIZE)
        start = data.find(SIGNATURE)
        while start >= 0:
            head = data[start : start + START_HEADER_SIZE]
            if len(head) == START_HEADER_SIZE and zlib.crc32(head[12:32]) == struct.unpack_from("<I", head, 8)[0]:
                return start
            start = data.find(SIGNATURE, start + 1)
    msg = "not a 7z archive"
    raise SevenZipError(msg)


def read_header(reader: Reader) -> Streams:
    """Read the main streams of a header that is neither packed nor encrypted, from after its first byte."""
    streams = Streams()
    while True:
        part = reader.byte()
        if part == K_END:
            break
        if part == K_ARCHIVE_PROPERTIES:
            while reader.byte() != K_END:
                reader.take(reader.count(MAX_HEADER_SIZE))
        elif part == K_ADDITIONAL_STREAMS_INFO:
            read_streams(reader)
        elif part == K_MAIN_STREAMS_INFO:
            streams = read_streams(reader)
        elif part == K_FILES_INFO:
            with contextlib.suppress(SevenZipError):
                read_names(reader, streams)
            break
        else:
            msg = "its header holds an unknown field"
            raise SevenZipError(msg)
    return streams


def parse(archive: Archive) -> tuple[int, Streams, bool]:
    """Read an archive. Returns where it starts, its streams and whether its header is encrypted."""
    start = find_start(archive)

    offset, size, crc = struct.unpack("<QQI", archive.read(start + 12, 20))
    base = start + START_HEADER_SIZE

    if size == 0:
        return base, Streams(), False
    if size > MAX_HEADER_SIZE or base + offset + size > archive.size:
        msg = "its header does not lie inside the file: a file that is cut short, or a split archive of which a volume is missing"
        raise SevenZipError(msg)

    header = archive.read(base + offset, size)
    if zlib.crc32(header) != crc:
        msg = "its header is damaged"
        raise SevenZipError(msg)

    for _ in range(4):
        reader = Reader(header)
        ident = reader.byte()

        if ident == K_ENCODED_HEADER:
            streams = read_streams(reader)
            if any(is_encrypted(folder) for folder in streams.folders):
                return base, streams, True
            header = unpack_header(archive, base, streams)
            continue

        if ident != K_HEADER:
            msg = "its header starts with an unknown field"
            raise SevenZipError(msg)

        return base, read_header(reader), False

    msg = "its header is packed too many times"
    raise SevenZipError(msg)


def proof_of(plan: Plan) -> int | None:
    """What the line of a plan proves, None when it has no line."""
    try:
        return max(take_of(plan, stream)[1] for stream in plan.streams)
    except NoLineError:
        return None


def main_stream_alone(plan: Plan) -> Plan:
    """Fall back to the first stream of a folder that uses BCJ2 when its CRC-32 cannot be tested.

    BCJ2 takes four streams, and the first holds the program without its branch addresses. It is packed like any other stream, so its start or the whole of it says as much about the key.
    """
    if len(plan.streams) == 1 or proof_of(plan) is not None:
        return plan
    main = plan.streams[0]
    try:
        take_of(plan, main)
    except NoLineError as reason:
        why = str(reason)
    else:
        return plan
    size = main.chain[-1][2] if main.chain else main.unpacked
    return replace(plan, streams=[main], join=[], crc=None, crc_len=size, total=size, header=False, why=why)


def order(plan: Plan) -> tuple[int, int, int, int]:
    """Rank a folder by what its line proves, best first."""
    proof = proof_of(plan)
    if proof == PROOF_CRC and plan.crc_len >= FULL_CRC_BYTES:
        tier = 0
    elif proof in {PROOF_HEADER, PROOF_END}:
        tier = 1
    elif proof == PROOF_START:
        tier = 2
    elif proof == PROOF_CRC:
        tier = 3
    else:
        tier = 4
    return (
        tier,
        len(plan.streams),
        plan.crc_len,
        sum(stream.packed for stream in plan.streams),
    )


def hashes_of(archive: Archive, *, all_hashes: bool, notes: list[str]) -> Iterator[str]:
    """Give the hash lines of an archive one by one. What a line cannot prove, and why one is missing, goes to notes."""
    base, streams, header_encrypted = parse(archive)

    # a line can be megabytes long, so of the ones that are out only a digest is kept
    seen: set[bytes] = set()
    plans: list[Plan] = []

    for number, folder in enumerate(streams.folders):
        if not is_encrypted(folder):
            continue
        what = "the header" if header_encrypted else f"folder {number}" + (f" ({printable(folder.names[0])})" if folder.names else "")
        try:
            plan = plan_folder(folder, streams, what)
            plan.header = header_encrypted
            plans.append(main_stream_alone(plan))
        except NoLineError as reason:
            notes.append(f"no hash: {what}: {reason}")

    if not plans and not notes:
        notes.append("no hash: nothing in it is encrypted")

    plans.sort(key=order)

    for plan in plans:
        try:
            line = line_of(archive, base, plan, notes)
        except NoLineError as reason:
            notes.append(f"no hash: {plan.what}: {reason}")
            continue
        digest = hashlib.sha256(line.encode()).digest()
        if digest in seen:
            continue
        seen.add(digest)
        yield line
        if not all_hashes:
            break


def main() -> int:
    """Write the hash lines of every archive named on the command line."""
    parser = argparse.ArgumentParser(description="Write the hashcat lines of password protected 7z archives, for mode 11600.")
    parser.add_argument(
        "archives",
        metavar="ARCHIVE",
        nargs="+",
        help="a 7z archive, a self-extracting one, or the first volume of a split one",
    )
    parser.add_argument(
        "-a",
        "--all-hashes",
        action="store_true",
        help="write a line for every encrypted folder, not only for the best one",
    )
    parser.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        help="do not say on stderr what a line cannot prove or why a folder has none",
    )
    args = parser.parse_args()

    status = 0

    for path in args.archives:
        notes: list[str] = []
        try:
            for line in hashes_of(Archive(path), all_hashes=args.all_hashes, notes=notes):
                sys.stdout.write(line + "\n")
        except (OSError, SevenZipError) as error:
            sys.stderr.write(f"{path}: {error}\n")
            status = 1
            continue
        except MemoryError:
            sys.stderr.write(f"{path}: not enough memory to read it\n")
            status = 1
            continue

        if not args.quiet:
            for note in notes:
                sys.stderr.write(f"{path}: {note}\n")

    return status


if __name__ == "__main__":
    sys.exit(main())
