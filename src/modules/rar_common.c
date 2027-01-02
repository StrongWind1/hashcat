/**
 * Author......: See docs/credits.txt
 * License.....: MIT
 */

// What the RAR modules 46500, 46600, 46700 and 46800 share: the Huffman code, the bit input and the
// window of the decoders and the filters RAR 3.0 and RAR 5.0 both have. What they share with 7-Zip
// is in archive_common.c. Included by the decoder file of each version, as one translation unit,
// nothing exported.
//
// The Huffman code and the filters follow the format as https://github.com/bitplane/rar-research
// describes it (HUFFMAN_CONSTRUCTION.md, FILTER_TRANSFORMS.md).

#include "archive_common.c"

// The end of every RAR hash line.

static const char *SIGNATURE_RAR_STOP = "$/rar$";

// An encrypted entry that is decrypted as the decoder reads on, through rar_cbc_more (). data is
// the entry, size bytes of it, a multiple of 16. plain is where it is decrypted to, and done says
// how much of it is decrypted, the first block at least.

typedef struct rar_cbc_source
{
  archive_aes_t *aes;
  const u8  *data;
  u8        *plain;
  u64        size;
  u64        done;

} rar_cbc_source_t;

// The least rar_cbc_more () decrypts at once, which is about what the stream of a wrong password
// takes before the decoder gives it up.

#define RAR_CBC_FIRST_CHUNK 512

// The more () of a stream that is decrypted on demand, see rar_bits_t: decrypts on to byte want or
// further, at least twice what is there, and answers how far plain is decrypted. Nothing is
// decrypted twice, so a second pass over the same entry costs nothing more.

MAYBE_UNUSED static u64 rar_cbc_more (void *arg, MAYBE_UNUSED const u64 have, const u64 want)
{
  rar_cbc_source_t *source = (rar_cbc_source_t *) arg;

  if (want <= source->done) return source->done;

  u64 upto = MAX (want, source->done * 2);

  upto = MAX (upto, RAR_CBC_FIRST_CHUNK);
  upto = (upto + 15) & ~15ull;
  upto = MIN (upto, source->size);

  // In CBC a block is chained to the encrypted block in front of it.

  u32 chain[4];

  memcpy (chain, &source->data[source->done - 16], 16);

  archive_cbc_decrypt (source->aes, chain, &source->data[source->done], &source->plain[source->done], (u32) (upto - source->done));

  source->done = upto;

  return upto;
}

// ---- Huffman code ----

// A canonical Huffman code, as every RAR version since 2.0 writes its tables: only the code lengths
// are stored, the codes of one length are consecutive and come in the order of their symbols, and
// the first code of n bits follows the last one of n - 1 bits, shifted left by one. A code of up to
// fast_bits bits is found with one lookup of the next bits of the input, a longer one length by
// length from where the lookup says it can start. The largest alphabet is that of the literals and
// match codes of RAR 5.0. Of 8 to 11 lookup bits, 10 unpacked the RAR 2.0 and RAR 5.0 test streams
// fastest.

#define RAR_HUFF_FAST_BITS 10
#define RAR_HUFF_SYMS_MAX 306

typedef struct rar_huff
{
  // the number of symbols of the alphabet

  u32 syms;

  // The codes of n bits are the count[n] numbers from first[n] on, as n-bit numbers, and the code c
  // of n bits stands for sorted[c + offset[n]]. sorted lists the symbols that have a code by code
  // length, then by symbol. end is where the codes stop, left aligned in 16 bits: 0x10000 when
  // they fill the code space.

  u32 count[16];
  u32 first[16];
  u32 offset[16];
  u32 end;

  u16 sorted[RAR_HUFF_SYMS_MAX];

  // For each value of the next fast_bits bits of the input: the length and symbol of the code it
  // starts with, or for a longer code 16 plus the shortest length it can have.

  u32 fast_bits;

  u8  fast_len[1 << RAR_HUFF_FAST_BITS];
  u16 fast_sym[1 << RAR_HUFF_FAST_BITS];

} rar_huff_t;

// lengths holds the code length of every symbol of an alphabet of syms symbols, 0 for a symbol
// without a code. A set of lengths that does not fill the code space, or claims more of it than
// there is, still gives a table: the bits past the last code decode to the symbols the formulas
// below give, which only a damaged stream or a wrong key reaches.

static void rar_huff_make_tables (const u8 *lengths, rar_huff_t *dec, const u32 syms)
{
  u32 count[16] = { 0 };

  for (u32 sym = 0; sym < syms; sym++)
  {
    const u32 n = lengths[sym] & 0xf;

    if (n != 0) count[n]++;
  }

  // place[n] is where the symbols of n bits go in sorted.

  u32 place[16];

  u32 code  = 0;
  u32 index = 0;

  for (u32 n = 1; n < 16; n++)
  {
    dec->count[n]  = count[n];
    dec->first[n]  = code;
    dec->offset[n] = index - code;

    place[n] = index;

    index += count[n];

    code = (code + count[n]) << 1;
  }

  dec->end = code;

  for (u32 sym = 0; sym < syms; sym++)
  {
    const u32 n = lengths[sym] & 0xf;

    if (n != 0) dec->sorted[place[n]++] = (u16) sym;
  }

  // index is the number of symbols with a code. The positions past them read as symbol 0.

  memset (&dec->sorted[index], 0, (syms - index) * sizeof (dec->sorted[0]));

  // The literal and match alphabets, the only ones of more than 256 symbols, get the wide lookup.
  // The others are small enough that a narrow one finds most of their codes, and costs a table
  // an eighth the size to fill for every block.

  const u32 fast_bits = (syms > 256) ? RAR_HUFF_FAST_BITS : (RAR_HUFF_FAST_BITS - 3);

  const u32 slots = 1u << fast_bits;

  dec->syms      = syms;
  dec->fast_bits = fast_bits;

  // The codes of each length take the slots that follow those of the length before. A code of n
  // bits up to fast_bits fills the 2^(fast_bits - n) slots it starts. Past fast_bits the slots,
  // which the codes of n bits start or reach into, get n as their hint, and the rest 15, which is
  // also where the bits past the codes of a table that does not fill the code space go.

  u32 from = 0;

  for (u32 n = 1; (n < 16) && (from < slots); n++)
  {
    const u32 stop = dec->first[n] + dec->count[n];

    u32 to = slots;

    if (n <= fast_bits)
    {
      to = MIN (slots, stop << (fast_bits - n));
    }
    else if (n < 15)
    {
      const u32 step = n - fast_bits;

      to = MIN (slots, (stop + (1u << step) - 1) >> step);
    }

    for (u32 i = from; i < to; i++)
    {
      if (n <= fast_bits)
      {
        dec->fast_len[i] = (u8) n;
        dec->fast_sym[i] = dec->sorted[place[n] - count[n] + ((i - from) >> (fast_bits - n))];
      }
      else
      {
        dec->fast_len[i] = (u8) (16 + n);
        dec->fast_sym[i] = 0;
      }
    }

    from = MAX (from, to);
  }
}

// The symbol the next bits stand for. next16 is the next 16 bits of the input, *bits becomes the
// number of bits the symbol took.

static u32 rar_huff_decode (const rar_huff_t *dec, const u32 next16, u32 *bits)
{
  const u32 slot = next16 >> (16 - dec->fast_bits);

  const u32 hint = dec->fast_len[slot];

  if (hint < 16)
  {
    *bits = hint;

    return dec->fast_sym[slot];
  }

  // From the hint on, the input is never below the first code of the length it is tried at, so
  // the first length whose codes take it is that of the code. No code is longer than 15 bits.

  u32 n    = hint - 16;
  u32 code = next16 >> (16 - n);

  while ((n < 15) && ((code - dec->first[n]) >= dec->count[n]))
  {
    n++;

    code = next16 >> (16 - n);
  }

  *bits = n;

  const u32 at = code + dec->offset[n];

  // Only a damaged stream points past the symbols of the table.

  const u32 sym = (at < dec->syms) ? dec->sorted[at] : dec->sorted[0];

  return sym;
}

// A set of code lengths that claims more of the code space than there is describes no Huffman code,
// and no packer writes one. Most sets a wrong key brings claim more, so it is the cheapest way to
// turn a candidate down before anything is unpacked.

MAYBE_UNUSED static bool rar_huff_fits (const u8 *lengths, const u32 size)
{
  u32 used = 0;

  for (u32 i = 0; i < size; i++)
  {
    const u32 length = lengths[i] & 0xf;

    if (length != 0) used += 0x8000 >> length;
  }

  const bool fits = (used <= 0x8000);

  return fits;
}

// ---- bit input ----

// A packed stream as a decoder reads it. in holds have bytes of a stream of in_bits bits. Where
// more is set, it is asked for the rest when the decoder gets there: it is told how many bytes are
// there and up to which byte the decoder wants to read, brings at least that much, and answers how
// many bytes are there then. So a stream that ends after a few hundred bytes, as the stream of a
// wrong password does, costs the decryption of a few hundred bytes, whatever the size of the
// entry. overrun is the flag of the decoder that reading past the end sets.

typedef struct rar_bits
{
  const u8 *in;
  u64       have;
  u64       in_bits;
  u64       bit;

  u64 (*more) (void *arg, const u64 have, const u64 want);

  void *more_arg;

  bool *overrun;

} rar_bits_t;

// Where a packed stream comes from. buf has room for all size bytes of it and holds the first have
// of them, and more () brings the rest when the decoder gets there. A caller that has the whole
// stream sets have to size, and more () is never called.

typedef struct rar_input
{
  const u8 *buf;
  u64       have;
  u64       size;

  u64 (*more) (void *arg, const u64 have, const u64 want);

  void *arg;

} rar_input_t;

static void rar_bits_init (rar_bits_t *b, const rar_input_t *input, bool *overrun)
{
  b->in       = input->buf;
  b->have     = input->have;
  b->in_bits  = input->size * 8;
  b->bit      = 0;
  b->more     = input->more;
  b->more_arg = input->arg;
  b->overrun  = overrun;
}

// An input for an entry that is decrypted as the decoder reads on. The caller has decrypted the
// first block into plain already.

MAYBE_UNUSED static void rar_cbc_input (rar_input_t *input, rar_cbc_source_t *source, archive_aes_t *aes, const u8 *data, u8 *plain, const u64 size)
{
  source->aes   = aes;
  source->data  = data;
  source->plain = plain;
  source->size  = size;
  source->done  = 16;

  input->buf  = plain;
  input->have = 16;
  input->size = size;
  input->more = rar_cbc_more;
  input->arg  = source;
}

// Has the stream brought up to byte upto, or to its end, when the buffer does not reach that far.

static void rar_bits_more (rar_bits_t *b, const u64 upto)
{
  const u64 size = b->in_bits >> 3;

  if ((b->more == NULL) || (b->have >= size)) return;

  b->have = b->more (b->more_arg, b->have, MIN (upto, size));
}

// RAR packs its bits from the most significant bit of each byte down. The decoders look at the
// next 16 bits of the stream and then say how many of them they used.
//
// rar_bits_peek () where the bytes it needs are not all in the buffer: asks for more of the stream,
// and takes zeros past its end.

static u32 rar_bits_peek_tail (rar_bits_t *b)
{
  const u64 at = b->bit >> 3;

  rar_bits_more (b, at + 3);

  u32 window = 0;

  for (u64 i = at; i < at + 3; i++) window = (window << 8) | ((i < b->have) ? b->in[i] : 0);

  return ((window << (b->bit & 7)) >> 8) & 0xffff;
}

// The next 16 bits, zero filled past the end of the input.

static u32 rar_bits_peek (rar_bits_t *b)
{
  const u64 at = b->bit >> 3;

  if (at + 3 > b->have) return rar_bits_peek_tail (b);

  const u32 window = ((u32) b->in[at] << 16) | ((u32) b->in[at + 1] << 8) | b->in[at + 2];

  return ((window << (b->bit & 7)) >> 8) & 0xffff;
}

// Uses count bits. A stream that uses more bits than the entry holds was not written by RAR.

static void rar_bits_skip (rar_bits_t *b, const u32 count)
{
  b->bit += count;

  if (b->bit > b->in_bits) *b->overrun = true;
}

// The next symbol of code dec, and the bits it took.

static u32 rar_huff_read (rar_bits_t *b, const rar_huff_t *dec)
{
  u32 used = 0;

  const u32 sym = rar_huff_decode (dec, rar_bits_peek (b), &used);

  rar_bits_skip (b, used);

  return sym;
}

// ---- the window ----

// The bytes a decoder has unpacked, in a window of mask + 1 bytes. produced counts the bytes
// unpacked into it, written those of them that were handed on. flush () hands on what it can of the
// rest, through the filters of the version, and the window asks for it before it overwrites a byte
// that was not handed on yet.
//
// The window of RAR 1.5, 2.0 and 3.0 is as long as their largest dictionary, so a match that
// reaches further back is a stream RAR did not write, and reads zeros. The window of RAR 5.0 is
// sized to the file and can be shorter than the dictionary the archive was packed with
// (short_window): such a match, and a filter block longer than the window, is a stream the hook
// cannot unpack, and counts as unsupported.

typedef struct rar_window
{
  u8  *buf;
  u64  mask;

  u64  produced;
  u64  written;
  u64  dest_size;

  // Where produced has to stop before the next byte: at dest_size, or where the window is full of
  // bytes not handed on. Only ever too early, since a flush moves written on and never back, so it
  // starts at 0 and each byte costs one comparison.

  u64  stop;

  void (*flush) (void *arg);

  void *flush_arg;

  bool  short_window;
  bool *failed;
  bool *unsupported;

} rar_window_t;

// Whether the next byte may go into the window, making room by handing bytes on where it is full.
// The file ends at its unpacked size, so bytes past it are not kept. A window held full by
// bytes that cannot be handed on yet fails the stream.

static bool rar_window_room (rar_window_t *w)
{
  if (w->produced >= w->dest_size) return false;

  if (w->produced - w->written > w->mask)
  {
    w->flush (w->flush_arg);

    if (w->produced - w->written > w->mask)
    {
      if (w->short_window == true) *w->unsupported = true;

      *w->failed = true;

      return false;
    }
  }

  w->stop = MIN (w->dest_size, w->written + w->mask + 1);

  return true;
}

static void rar_emit (rar_window_t *w, const u8 byte)
{
  if ((w->produced >= w->stop) && (rar_window_room (w) == false)) return;

  w->buf[w->produced & w->mask] = byte;

  w->produced++;
}

// A match of length bytes, dist bytes back. One that reaches before the first byte of the file
// gives zeros, as the format has it for a file that is not solid, and so does one that reaches
// further back than the window of RAR 1.5, 2.0 or 3.0 is long, which no packer writes. A window of
// RAR 5.0 sized to the file cannot give such a match the bytes it asks for, which makes the stream
// unsupported.

static void rar_copy (rar_window_t *w, const u32 length, const u64 dist)
{
  const bool too_far = (dist > w->mask + 1);

  if ((too_far == true) && (dist <= w->produced) && (w->short_window == true))
  {
    *w->unsupported = true;
    *w->failed      = true;

    return;
  }

  const bool zeros = ((dist == 0) || (dist > w->produced) || (too_far == true));

  u32 left = length;

  while ((left > 0) && (*w->failed == false))
  {
    // In runs up to the stop, where the window has to make room or the file ends.

    if ((w->produced >= w->stop) && (rar_window_room (w) == false)) return;

    const u64 room = w->stop - w->produced;

    const u32 run = (left < room) ? left : (u32) room;

    const u64 end = w->produced + run;

    if (zeros == true)
    {
      for (u64 at = w->produced; at < end; at++) w->buf[at & w->mask] = 0;
    }
    else
    {
      for (u64 at = w->produced; at < end; at++) w->buf[at & w->mask] = w->buf[(at - dist) & w->mask];
    }

    w->produced = end;

    left -= run;
  }
}

// Hands the window bytes from position from to position to on to sum (), in two pieces where the
// window wraps.

static void rar_window_sum (const rar_window_t *w, const u64 from, const u64 to, void (*sum) (void *arg, const u8 *buf, const u64 len), void *arg)
{
  u64 at = from;

  while (at < to)
  {
    const u64 off  = at & w->mask;
    const u64 take = MIN (to - at, (w->mask + 1) - off);

    sum (arg, &w->buf[off], take);

    at += take;
  }
}

// A sum () for rar_window_sum () that runs a CRC32 over the bytes.

MAYBE_UNUSED static void rar_window_crc32 (void *arg, const u8 *buf, const u64 len)
{
  u32 *crc = (u32 *) arg;

  *crc = archive_crc32 (*crc, buf, len);
}

// ---- the audio predictors of RAR 2.0 and RAR 3.0 ----

// The magnitude of a prediction error, which both predictors sum to pick their next coefficients.

MAYBE_UNUSED static u32 rar_abs (const i32 v)
{
  const u32 magnitude = (v >= 0) ? (u32) v : (u32) (0 - v);

  return magnitude;
}

// ---- the filters RAR 3.0 and RAR 5.0 both have ----

// The x86 filters. The packer made the 32-bit address behind each E8 byte (CALL), and each E9
// byte (JMP) for E8E9, absolute by adding the position of the address in the file, under a model
// of the file as 16 MiB long. This takes it back. RAR 3.0 takes the position as it is and RAR 5.0
// modulo 16 MiB, so offset_mask is 0xffffffff or 0xffffff. The packer only writes an address into
// the two ranges tested here, so one it left alone is left alone.

MAYBE_UNUSED static void rar_filter_e8 (u8 *data, const u32 size, const u32 file_offset, const bool e8e9, const u32 offset_mask)
{
  const u32 model = 0x1000000;

  const u8 opcode_mask = (e8e9 == true) ? 0xfe : 0xff;

  u32 at = 0;

  while (at + 5 <= size)
  {
    if ((data[at] & opcode_mask) != 0xe8)
    {
      at++;

      continue;
    }

    u8 *field = &data[at + 1];

    const u32 offset = (file_offset + at + 1) & offset_mask;

    const u32 addr = (u32) field[0] | ((u32) field[1] << 8) | ((u32) field[2] << 16) | ((u32) field[3] << 24);

    // As 32-bit signed numbers: an address of 0 to the model was moved up by offset, and a
    // negative one that offset makes positive again was moved down by the model.

    u32 put = addr;

    if (addr < model)
    {
      put = addr - offset;
    }
    else if ((addr >= 0x80000000) && ((addr + offset) < 0x80000000))
    {
      put = addr + model;
    }

    field[0] = (u8) (put >>  0);
    field[1] = (u8) (put >>  8);
    field[2] = (u8) (put >> 16);
    field[3] = (u8) (put >> 24);

    // The next opcode is looked for behind the address, never inside it.

    at += 5;
  }
}

// The delta filter: the block holds the bytes of each of channels interleaved channels, channel
// after channel, each stored as the negated differences of its bytes. src and dst do not overlap.

MAYBE_UNUSED static void rar_filter_delta (const u8 *src, u8 *dst, const u32 size, const u32 channels)
{
  const u8 *in = src;

  for (u32 c = 0; c < channels; c++)
  {
    u8 acc = 0;

    for (u32 at = c; at < size; at += channels)
    {
      acc = (u8) (acc - *in++);

      dst[at] = acc;
    }
  }
}

// ---- the lines that need the hook ----

// Whether a line of the run carries one of the marks, which name the lines that need the host hook.
// The hook stage is not free for the others: on every launch the hook buffer of the whole batch
// goes to the host and comes back, read or not. hashcat asks which kernels a mode runs before it
// loads the lines, so the lines are looked at here. Without a hash to go by, a benchmark, which
// runs the example hash, or a list of the hash-modes, the answer is no.

#define RAR_MARK_MAX 16

MAYBE_UNUSED static bool rar_lines_have (const user_options_extra_t *user_options_extra, const char **marks, const u32 marks_cnt)
{
  const char *hc_hash = user_options_extra->hc_hash;

  if (hc_hash == NULL) return false;

  HCFILE fp;

  // The hash itself, unless it names a file of them.

  if (hc_fopen (&fp, hc_hash, "rb") == false)
  {
    for (u32 m = 0; m < marks_cnt; m++)
    {
      if (strstr (hc_hash, marks[m]) != NULL) return true;
    }

    return false;
  }

  // A mark may lie across two reads, so the end of one is kept in front of the next.

  char buf[RAR_MARK_MAX + 4096];

  size_t kept = 0;

  bool found = false;

  while (found == false)
  {
    const size_t nread = hc_fread (&buf[kept], 1, sizeof (buf) - RAR_MARK_MAX, &fp);

    if ((nread == 0) || (nread == (size_t) -1)) break;

    const size_t len = kept + nread;

    for (u32 m = 0; (m < marks_cnt) && (found == false); m++)
    {
      const size_t mark_len = strlen (marks[m]);

      for (size_t i = 0; i + mark_len <= len; i++)
      {
        if (buf[i] != marks[m][0]) continue;

        if (memcmp (&buf[i], marks[m], mark_len) != 0) continue;

        found = true;

        break;
      }
    }

    kept = MIN (len, RAR_MARK_MAX - 1);

    memmove (buf, &buf[len - kept], kept);
  }

  hc_fclose (&fp);

  return found;
}
