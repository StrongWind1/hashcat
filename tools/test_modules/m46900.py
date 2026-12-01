#!/usr/bin/env python3

##
## Author......: See docs/credits.txt
## License.....: MIT
##

import bz2
import hashlib
import lzma
import os
import struct
import zlib

from Crypto.Cipher import AES
from lib.test_helpers import kernel_charset, random_bytes, random_number

# 7-Zip. The AES-256 key is one SHA-256 over 2^power copies of the UTF-16LE password, each followed
# by an 8 byte little endian counter. The data is packed, then encrypted in CBC mode, and the
# archive stores the CRC-32 of what it unpacks to.
#
#   $7z$*power*salt*crc32*crc_len*join*N*iv*packed*unpacked*chain*data$/7z$
#
# The chain names the coders that run after decryption, in that order, each as id/properties/size.
# Generate packs a random buffer with one of the shapes below, fills the last cipher block with
# random bytes, because nothing says what a writer puts there, and encrypts. Verify decrypts,
# unpacks with the chain the line names and writes the line again with the CRC-32 it found.
#
# Half the lines rest on that CRC-32. The others are the four streams of a BCJ2 folder, a whole
# stream without a CRC-32, the start of an LZMA stream without one, and the encrypted header of an
# archive. Verify unpacks those the way the module requires, a header only as far as its first and
# last byte, and writes the line back unchanged when it passes. The pure kernel also gets a salt of
# the archive and fewer than 2^6 rounds.
#
# The salt the test hands over is the initialisation vector, as many bytes as it has.

ID_LZMA1 = "030101"
ID_LZMA2 = "21"
ID_DEFLATE = "040108"
ID_BZIP2 = "040202"
ID_DELTA = "03"
ID_SWAP2 = "020302"
ID_SWAP4 = "020304"
ID_BCJ2 = "0303011b"

PACKERS = {ID_LZMA1: lzma.FILTER_LZMA1, ID_LZMA2: lzma.FILTER_LZMA2}

CONVERTERS = {
    "03030103": lzma.FILTER_X86,
    "03030205": lzma.FILTER_POWERPC,
    "03030401": lzma.FILTER_IA64,
    "03030501": lzma.FILTER_ARM,
    "03030701": lzma.FILTER_ARMTHUMB,
    "03030805": lzma.FILTER_SPARC,
}

# A few instructions each branch converter rewrites, so the filter changes the data rather than
# passing random bytes through untouched: an x86 call, a PowerPC bl, an IA64 bundle whose third slot
# holds a branch, an ARM bl, a Thumb bl pair and a SPARC call.

BRANCHES = {
    "03030103": b"\xe8\x10\x20\x30\x00",
    "03030205": b"\x48\x00\x10\x01",
    "03030401": b"\x10" + b"\x00" * 14 + b"\x50",
    "03030501": b"\x10\x20\x30\xeb",
    "03030701": b"\x10\xf0\x20\xf8",
    "03030805": b"\x40\x00\x10\x20",
}

# What a folder is packed with: a packer, or nothing, and a filter that ran in front of it.

SHAPES = [
    (None, None),
    (ID_LZMA1, None),
    (ID_LZMA2, None),
    (ID_DEFLATE, None),
    (ID_BZIP2, None),
    (ID_LZMA1, "03030103"),
    (ID_LZMA2, "03030103"),
    (ID_LZMA2, "03030205"),
    (ID_LZMA2, "03030401"),
    (ID_LZMA2, "03030501"),
    (ID_LZMA2, "03030701"),
    (ID_LZMA2, "03030805"),
    (ID_LZMA2, ID_DELTA),
    (ID_DEFLATE, ID_SWAP2),
    (ID_BZIP2, ID_SWAP4),
    (None, ID_DELTA),
]


def module_test_properties():
    return {
        "constraints": {
            "pure": {
                "password_length": [0, 256],
                "salt_length": [0, 16],
            },
            "optimized": {
                "password_length": [0, 20],
                "salt_length": [0, 16],
            },
            "combined_length": None,
            "association_parameters": [{"power": (6, 14)}],
        },
    }


def _pure():
    # test.py exports IS_OPTIMIZED. The optimized kernel takes no salt of the archive and no power
    # below 6.

    return os.environ.get("IS_OPTIMIZED") == "0"


def _derive_key(word, power, salt=b""):
    word_utf16le = word.decode(kernel_charset(), errors="replace").encode("utf-16-le")

    # 2^16 rounds to an update rather than one, which keeps a high power quick

    ctx = hashlib.sha256()

    step = 1 << 16

    for base in range(0, 1 << power, step):
        count = min(step, (1 << power) - base)

        ctx.update(b"".join(salt + word_utf16le + struct.pack("<Q", base + i) for i in range(count)))

    return ctx.digest()


def _swap(data, width):
    out = bytearray(data)

    for i in range(0, len(out) - width + 1, width):
        out[i : i + width] = out[i : i + width][::-1]

    return bytes(out)


def _delta_encode(data, dist):
    out = bytearray(data)

    for i in range(len(out) - 1, dist - 1, -1):
        out[i] = (out[i] - out[i - dist]) & 0xFF

    return bytes(out)


def _delta_decode(data, dist):
    out = bytearray(data)

    for i in range(dist, len(out)):
        out[i] = (out[i] + out[i - dist]) & 0xFF

    return bytes(out)


def _plain_data(conv):
    # The first file is 16 * k + 2 bytes long, so a branch placed 2 bytes before its end sits on the
    # alignment every filter needs and crosses into whatever follows.

    first = bytearray(random_bytes(16 * random_number(4, 16) + 2))

    branch = BRANCHES.get(conv, b"")

    if len(branch) > 0:
        # every 32 bytes, which keeps an IA64 bundle on its 16 byte boundary

        for offset in range(0, len(first) - len(branch), 32):
            first[offset : offset + len(branch)] = branch

    # Half the time the folder holds a second file, and a branch then crosses from the first into it.
    # The CRC covers the first file only, and the filter converts that branch the way the encoder did
    # only when it is given the bytes after the first file.

    if random_number(0, 1) == 0:
        return bytes(first), len(first)

    data = first + bytearray(random_bytes(random_number(16, 64)))

    if len(branch) > 0:
        data[len(first) - 2 : len(first) - 2 + len(branch)] = branch

    return bytes(data), len(first)


def _pack(packer, conv, plain):
    # returns the packed stream and the chain that undoes it, in the order it is undone

    total = len(plain)

    if conv in CONVERTERS:
        # liblzma runs the converter and the packer as one chain

        chain = [
            {"id": CONVERTERS[conv]},
            {"id": PACKERS[packer], "dict_size": 1 << 16},
        ]
        packed = lzma.compress(plain, format=lzma.FORMAT_RAW, filters=chain)
        props = lzma._encode_filter_properties(chain[1])

        return packed, f"{packer}/{props.hex()}/{total:x},{conv}//{total:x}"

    filtered = plain
    tail = ""

    if conv == ID_DELTA:
        dist = random_number(1, 256)
        filtered = _delta_encode(plain, dist)
        tail = f"{ID_DELTA}/{dist - 1:02x}/{total:x}"
    elif conv == ID_SWAP2:
        filtered = _swap(plain, 2)
        tail = f"{ID_SWAP2}//{total:x}"
    elif conv == ID_SWAP4:
        filtered = _swap(plain, 4)
        tail = f"{ID_SWAP4}//{total:x}"

    if packer is None:
        return filtered, tail

    if packer in PACKERS:
        spec = {"id": PACKERS[packer], "dict_size": 1 << 16}
        packed = lzma.compress(filtered, format=lzma.FORMAT_RAW, filters=[spec])
        head = f"{packer}/{lzma._encode_filter_properties(spec).hex()}/{total:x}"
    elif packer == ID_DEFLATE:
        coder = zlib.compressobj(9, zlib.DEFLATED, -15)
        packed = coder.compress(filtered) + coder.flush()
        head = f"{ID_DEFLATE}//{total:x}"
    else:
        packed = bz2.compress(filtered)
        head = f"{ID_BZIP2}//{total:x}"

    return packed, head + ("," + tail if tail else "")


def _unpack(chain, stream):
    # undo a chain. None when the stream is not what the chain says it is

    coders = [entry.split("/") for entry in chain.split(",")] if chain else []

    data = stream

    for pos, (ident, props, size) in enumerate(coders):
        size = int(size, 16)

        try:
            if ident in PACKERS:
                filters = [lzma._decode_filter_properties(PACKERS[ident], bytes.fromhex(props))]

                # a converter behind the packer is one chain with it for liblzma

                if pos + 1 < len(coders) and coders[pos + 1][0] in CONVERTERS:
                    filters.insert(0, {"id": CONVERTERS[coders[pos + 1][0]]})

                data = lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=filters).decompress(data, max_length=size)
            elif ident == ID_DEFLATE:
                data = zlib.decompressobj(-15).decompress(data, size)
            elif ident == ID_BZIP2:
                data = bz2.decompress(data)
            elif ident == ID_DELTA:
                data = _delta_decode(data, int(props, 16) + 1)
            elif ident == ID_SWAP2:
                data = _swap(data, 2)
            elif ident == ID_SWAP4:
                data = _swap(data, 4)
            elif ident in CONVERTERS:
                pass
            else:
                return None
        except (lzma.LZMAError, zlib.error, OSError, ValueError, EOFError):
            return None

        if len(data) < size:
            return None

    return data


def _encrypt(key, iv, stream):
    # 7-Zip fills the last cipher block with zeros. Nothing reads them back, and other writers put
    # something else there, so the line is not allowed to depend on them.

    padded = stream + random_bytes((16 - len(stream) % 16) % 16)

    return AES.new(key, AES.MODE_CBC, iv + b"\x00" * (16 - len(iv))).encrypt(padded)


def _whole(key, iv, stream, chain):
    # all of one stream: iv, packed, unpacked, chain, data

    data = _encrypt(key, iv, stream)

    return (iv, len(data), len(stream), chain, data)


def _decrypt(key, iv, data, unpacked):
    return AES.new(key, AES.MODE_CBC, iv + b"\x00" * (16 - len(iv))).decrypt(data)[:unpacked]


def _line(power, archive_salt, crc, crc_len, join, streams):
    # streams holds (iv, packed, unpacked, chain, data) for each one

    parts = [f"{iv.hex()}*{packed:x}*{unpacked:x}*{chain}*{data.hex()}" for iv, packed, unpacked, chain, data in streams]

    return f"$7z$*{power}*{archive_salt.hex()}*{crc}*{crc_len:x}*{join}*{len(streams)}*" + "*".join(parts) + "$/7z$"


def _ends(chain, stream):
    # undo the one packer of a chain and require the stream to end with its last byte, as the
    # module requires of a whole stream without a CRC-32. None when it does not

    ident, props, size = chain.split("/")

    size = int(size, 16)

    try:
        if ident in PACKERS:
            coder = lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=[lzma._decode_filter_properties(PACKERS[ident], bytes.fromhex(props))])
        elif ident == ID_DEFLATE:
            coder = zlib.decompressobj(-15)
        else:
            coder = bz2.BZ2Decompressor()

        data = coder.decompress(stream)
    except (lzma.LZMAError, zlib.error, OSError, ValueError, EOFError):
        return None

    if not coder.eof or len(coder.unused_data) != 0 or len(data) != size:
        return None

    return data


def _bcj2(main, call, jump, rc, size):
    # BCJ2 puts the main stream back together: a call (E8), a jump (E9) or a conditional jump (0F 8x)
    # whose bit in rc is 1 takes its target from call or jump, big endian and absolute. None when
    # a stream runs out first.

    if len(rc) < 5 or rc[0] != 0:
        return None

    code = int.from_bytes(rc[1:5], "big")
    span = 0xFFFFFFFF
    at = 5

    probs = [1024] * 258

    out = bytearray()

    prev = 0
    pos = 0
    calls = 0
    jumps = 0

    while len(out) < size:
        if pos == len(main):
            return None

        b = main[pos]
        pos += 1

        out.append(b)

        if len(out) == size:
            break

        if (b & 0xFE) != 0xE8 and not (prev == 0x0F and (b & 0xF0) == 0x80):
            prev = b
            continue

        k = prev if b == 0xE8 else (256 if b == 0xE9 else 257)

        bound = (span >> 11) * probs[k]

        if code < bound:
            span = bound
            probs[k] += (2048 - probs[k]) >> 5
            bit = 0
        else:
            span -= bound
            code -= bound
            probs[k] -= probs[k] >> 5
            bit = 1

        if span < (1 << 24):
            if at == len(rc):
                return None

            span = (span << 8) & 0xFFFFFFFF
            code = ((code << 8) | rc[at]) & 0xFFFFFFFF
            at += 1

        if bit == 0:
            prev = b
            continue

        if b == 0xE8:
            target = call[calls : calls + 4]
            calls += 4
        else:
            target = jump[jumps : jumps + 4]
            jumps += 4

        if len(target) != 4:
            return None

        out += ((int.from_bytes(target, "big") - (len(out) + 4)) & 0xFFFFFFFF).to_bytes(4, "little")

        prev = out[-1]

    return bytes(out[:size])


def _fake_header(name):
    # the header of a 7z archive with one folder of one LZMA coder and one file, enough for the
    # module to walk all of its parts

    name = name.encode("utf-16-le") + b"\x00\x00"

    folder = b"\x01\x23\x03\x01\x01\x05\x5d\x00\x00\x10\x00"

    streams = b"\x06\x00\x01\x09\x40\x00" + b"\x07\x0b\x01\x00" + folder + b"\x0c\x40" + b"\x0a\x01" + random_bytes(4) + b"\x00" + b"\x00"

    files = b"\x05\x01" + b"\x11" + bytes([len(name) + 1]) + b"\x00" + name + b"\x00"

    return b"\x01\x04" + streams + files + b"\x00"


def _generate(word, salt, power, archive_salt):
    key = _derive_key(word, power, archive_salt)

    kind = random_number(0, 9)

    if kind < 5:
        packer, conv = SHAPES[random_number(0, len(SHAPES) - 1)]

        plain, crc_len = _plain_data(conv)

        # stored data has no size of its own in the line, so the CRC-32 covers all of it

        if packer is None and conv is None:
            crc_len = len(plain)

        stream, chain = _pack(packer, conv, plain)

        crc = f"{zlib.crc32(plain[:crc_len]) & 0xFFFFFFFF:08x}"

        return _line(power, archive_salt, crc, crc_len, "", [_whole(key, salt, stream, chain)])

    if kind < 7:
        # BCJ2: the main stream with some calls and jumps in it that are left where they are, which
        # is what an rc stream of zeros says, two streams of targets that are empty in one of the
        # ways 7-Zip leaves them, and the rc stream

        plain = bytearray(random_bytes(16 * random_number(4, 32) + 3))

        for offset in range(0, len(plain) - 1, 29):
            plain[offset : offset + 2] = [b"\xe8\x01", b"\xe9\x02", b"\x0f\x84"][offset % 3]

        plain = bytes(plain)

        total = len(plain)

        crc_len = random_number(1, total)

        packer = [None, ID_LZMA1, ID_LZMA2, ID_DEFLATE, ID_BZIP2][random_number(0, 4)]

        main, chain = _pack(packer, None, plain)

        streams = [_whole(key, salt, main, chain)]

        for _ in range(2):
            empty = [None, ID_LZMA1, ID_DEFLATE, ID_BZIP2][random_number(0, 3)]

            if empty is None:
                streams.append((b"", 0, 0, "", b""))

                continue

            iv = random_bytes(16)

            packed, chain = _pack(empty, None, b"")

            streams.append(_whole(key, iv, packed, chain))

        rc = b"\x00" * (5 + total // 8 + 8)

        iv = random_bytes(16)

        streams.append(_whole(key, iv, rc, ""))

        crc = f"{zlib.crc32(plain[:crc_len]) & 0xFFFFFFFF:08x}"

        return _line(power, archive_salt, crc, crc_len, f"{ID_BCJ2}//{total:x}", streams)

    if kind == 7:
        # no CRC-32: all of the stream, which has to unpack to its size and end there

        plain = random_bytes(16 * random_number(1, 64) + random_number(0, 15))

        packer = [ID_LZMA1, ID_LZMA2, ID_DEFLATE, ID_BZIP2][random_number(0, 3)]

        stream, chain = _pack(packer, None, plain)

        return _line(power, archive_salt, "", len(plain), "", [_whole(key, salt, stream, chain)])

    if kind == 8:
        # No CRC-32 and only the start of an LZMA stream, which has to unpack without an error. The
        # start is more than 16 KiB, which is where the module first decodes 4 KiB on its own.

        plain = random_bytes(random_number(64, 96) * 1024)

        stream, chain = _pack(ID_LZMA1, None, plain)

        data = _encrypt(key, salt, stream)

        start = data[: 16 * random_number(2048, 3072)]

        return _line(power, archive_salt, "", len(plain), "", [(salt, len(data), len(stream), chain, start)])

    # the encrypted header of an archive that stores no CRC-32 for it

    header = _fake_header("".join(chr(random_number(0x61, 0x7A)) for _ in range(random_number(1, 12))))

    stream, chain = _pack(ID_LZMA1, None, header)

    return _line(power, archive_salt, "header", len(header), "", [_whole(key, salt, stream, chain)])


def _rebuild(word, fields):
    # the line of these fields, with what a candidate decrypts to put in place of the CRC-32, or a
    # line that differs from them where the candidate fails what the module tests

    power = int(fields[0])
    archive_salt = bytes.fromhex(fields[1])
    crc_field = fields[2]
    crc_len = int(fields[3], 16)
    join = fields[4]
    count = int(fields[5])

    streams = []

    for s in range(count):
        iv, packed, unpacked, chain, data = fields[6 + s * 5 : 11 + s * 5]

        streams.append((bytes.fromhex(iv), int(packed, 16), int(unpacked, 16), chain, bytes.fromhex(data)))

    key = _derive_key(word, power, archive_salt)

    plains = [_decrypt(key, iv, data, unpacked) for iv, packed, unpacked, chain, data in streams]

    wrong = _line(power, archive_salt, "00000000", crc_len, join, streams)

    if crc_field == "":
        iv, packed, unpacked, chain, data = streams[0]

        if packed != len(data):
            # the start of a stream: what is there has to unpack without an error

            try:
                ident, props, _ = chain.split("/")

                coder = lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=[lzma._decode_filter_properties(PACKERS[ident], bytes.fromhex(props))])

                coder.decompress(_decrypt(key, iv, data, len(data)))
            except (lzma.LZMAError, ValueError, EOFError):
                return wrong
        elif _ends(chain, plains[0]) is None:
            return wrong

        return _line(power, archive_salt, "", crc_len, join, streams)

    if crc_field == "header":
        header = _ends(streams[0][3], plains[0])

        if header is None or header[0] != 0x01 or header[-1] != 0x00:
            return wrong

        return _line(power, archive_salt, "header", crc_len, join, streams)

    if count == 1:
        plain = _unpack(streams[0][3], plains[0])
    else:
        parts = [_unpack(chain, plain) for (iv, packed, unpacked, chain, data), plain in zip(streams, plains)]

        plain = None

        if all(part is not None for part in parts):
            plain = _bcj2(parts[0], parts[1], parts[2], parts[3], int(join.split("/")[2], 16))

    # a wrong password decrypts to noise, which a decoder refuses or turns into another CRC-32

    crc = 0

    if plain is not None and len(plain) >= crc_len:
        crc = zlib.crc32(plain[:crc_len]) & 0xFFFFFFFF

    return _line(power, archive_salt, f"{crc:08x}", crc_len, join, streams)


def module_generate_hash(word, salt, power=None, fields=None):
    if isinstance(salt, str):
        salt = salt.encode("latin-1")

    if fields is not None:
        return _rebuild(word, fields)

    # The pure kernel also takes a salt of the archive and fewer than 2^6 rounds, which the optimized
    # kernel refuses. An association group hands its power over.

    if power is None:
        power = random_number(0 if _pure() else 6, 14)

    archive_salt = b""

    if _pure() and random_number(0, 1) == 1:
        archive_salt = random_bytes(random_number(1, 16))

    return _generate(word, salt, power, archive_salt)


def module_verify_hash(line):
    if line[0:5] != b"$7z$*":
        return None

    hash_in = line.split(b"$/7z$:", 1)

    if len(hash_in) != 2:
        return None

    # power, salt, crc32, crc_len, join, N, then iv, packed, unpacked, chain, data for each stream

    fields = hash_in[0].decode(errors="replace")[5:].split("*")

    if len(fields) < 11 or not fields[5].isdigit() or len(fields) != 6 + int(fields[5]) * 5:
        return None

    word = hash_in[1]

    new_hash = module_generate_hash(word, b"", fields=fields)

    return (new_hash, word)
