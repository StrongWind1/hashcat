/**
 * Author......: See docs/credits.txt
 * License.....: MIT
 */

// What the modules that unpack an archive on the host share, 11600 for 7-Zip and 46500, 46600, 46700
// and 46800 for RAR: the CRC32 and AES-CBC the hooks spend their time in when an entry is large, the
// room a hash gets for its entry and the bookkeeping of the hook threads. Included by a module, or by
// a file it includes, as one translation unit, nothing exported.

#include "emu_inc_cipher_aes.h"

// ---- what the processor has ----

// Found out once by archive_cpu_init (), which the module calls from module_init (), so a hook pays
// for no cpuid, which a virtual machine traps. cpuid.h comes with gcc and clang alike, MinGW and
// Apple's included, where __builtin_cpu_supports () needs a runtime library that not every one of
// them links.

static bool archive_cpu_aes   = false;
static bool archive_cpu_clmul = false;

#if defined (__x86_64__) && (defined (__GNUC__) || defined (__clang__))

#include <cpuid.h>

static void archive_cpu_init (void)
{
  u32 eax = 0;
  u32 ebx = 0;
  u32 ecx = 0;
  u32 edx = 0;

  if (__get_cpuid (1, &eax, &ebx, &ecx, &edx) == 0) return;

  // Leaf 1, ECX: bit 1 PCLMULQDQ, bit 19 SSE4.1, bit 25 AES.

  const bool pclmul = ((ecx & (1u <<  1)) != 0);
  const bool sse41  = ((ecx & (1u << 19)) != 0);
  const bool aes    = ((ecx & (1u << 25)) != 0);

  archive_cpu_clmul = ((pclmul == true) && (sse41 == true));
  archive_cpu_aes   = aes;
}

#else

static void archive_cpu_init (void)
{
}

#endif

// ---- CRC32, eight bytes a step ----

static u32 archive_crc32tab[8][256];

// The constants of archive_crc32_clmul, two for a fold over 512 bits and two for one over 128.

static u64 archive_crc32_fold_k[4];

// x^n mod P for the CRC32 polynomial P = 0x104c11db7, bit reversed into the top 32 of 64 bits, the
// order archive_crc32_clmul multiplies in.

static u64 archive_crc32_xpow (const u32 n)
{
  u64 r = 1;

  for (u32 i = 0; i < n; i++)
  {
    r <<= 1;

    if ((r >> 32) != 0) r ^= 0x104c11db7ull;
  }

  u64 out = 0;

  for (u32 i = 0; i < 32; i++) out |= ((r >> i) & 1) << (63 - i);

  return out;
}

// The module calls this from module_init (), before any parser or hook thread can read the tables.
// Table 0 is the CRC32 of each byte value with the reflected polynomial 0xedb88320. Table t is that
// CRC carried on through t zero bytes, so eight lookups take eight bytes at once.

static void archive_crc32_init (void)
{
  for (u32 n = 0; n < 256; n++)
  {
    u32 r = n;

    for (u32 k = 0; k < 8; k++) r = (r >> 1) ^ (0xedb88320 & (0 - (r & 1)));

    archive_crc32tab[0][n] = r;
  }

  for (u32 t = 1; t < 8; t++)
  {
    for (u32 n = 0; n < 256; n++)
    {
      const u32 prev = archive_crc32tab[t - 1][n];

      archive_crc32tab[t][n] = (prev >> 8) ^ archive_crc32tab[0][prev & 0xff];
    }
  }

  archive_crc32_fold_k[0] = archive_crc32_xpow (512 + 64 - 1);
  archive_crc32_fold_k[1] = archive_crc32_xpow (512 - 1);
  archive_crc32_fold_k[2] = archive_crc32_xpow (128 + 64 - 1);
  archive_crc32_fold_k[3] = archive_crc32_xpow (128 - 1);
}

// The running CRC32, without the inversion at either end. archive_crc32_init has to have run.

static u32 archive_crc32_tables (const u32 crc_in, const u8 *buf, const u64 len)
{
  u32 crc = crc_in;

  u64 pos = 0;

  while (pos + 8 <= len)
  {
    const u32 lo = crc ^ ((u32) buf[pos + 0] | ((u32) buf[pos + 1] << 8) | ((u32) buf[pos + 2] << 16) | ((u32) buf[pos + 3] << 24));
    const u32 hi =       ((u32) buf[pos + 4] | ((u32) buf[pos + 5] << 8) | ((u32) buf[pos + 6] << 16) | ((u32) buf[pos + 7] << 24));

    crc = archive_crc32tab[7][(lo >>  0) & 0xff]
        ^ archive_crc32tab[6][(lo >>  8) & 0xff]
        ^ archive_crc32tab[5][(lo >> 16) & 0xff]
        ^ archive_crc32tab[4][(lo >> 24) & 0xff]
        ^ archive_crc32tab[3][(hi >>  0) & 0xff]
        ^ archive_crc32tab[2][(hi >>  8) & 0xff]
        ^ archive_crc32tab[1][(hi >> 16) & 0xff]
        ^ archive_crc32tab[0][(hi >> 24) & 0xff];

    pos += 8;
  }

  while (pos < len)
  {
    crc = (crc >> 8) ^ archive_crc32tab[0][(crc ^ buf[pos]) & 0xff];

    pos++;
  }

  return crc;
}

// ---- CRC32 with carry-less multiplication ----

// The register after a message M, from 0, is M (x) x^32 mod P (x), where the first bit of M is its
// highest power. Messages whose polynomials agree mod P leave the same register, so a block X of 128
// bits followed by 128 bits more can be replaced by X x^128 mod P added onto those. Split into its
// halves, X = L x^64 + H, and X x^128 = L x^192 + H x^128, where each half times x^n mod P, a
// constant of 32 bits, fits in 128 bits again: one carry-less multiplication a half. Four lanes go
// 512 bits on a step, then join, and the tables sum the last 16 bytes.
//
// Bit i of a block as loaded is the coefficient of x^(127 - i). A product of two such halves comes
// out one power of x short, so the constants are x^(n - 1) mod P, from archive_crc32_init.

#if defined (__x86_64__) && (defined (__GNUC__) || defined (__clang__))

#include <emmintrin.h>
#include <smmintrin.h>
#include <wmmintrin.h>

#define ARCHIVE_CLMUL_TARGET __attribute__ ((target ("pclmul,sse4.1")))

#define ARCHIVE_CLMUL_LANES 4

// A block moved on by the distance whose constants k holds, still to be added onto what follows.

ARCHIVE_CLMUL_TARGET static __m128i archive_crc32_fold (const __m128i x, const __m128i k)
{
  const __m128i lo = _mm_clmulepi64_si128 (x, k, 0x00);
  const __m128i hi = _mm_clmulepi64_si128 (x, k, 0x11);

  return _mm_xor_si128 (lo, hi);
}

// len is at least 64 and a multiple of 16.

ARCHIVE_CLMUL_TARGET static u32 archive_crc32_clmul (const u32 crc, const u8 *buf, const u64 len)
{
  const __m128i k512 = _mm_loadu_si128 ((const __m128i *) &archive_crc32_fold_k[0]);
  const __m128i k128 = _mm_loadu_si128 ((const __m128i *) &archive_crc32_fold_k[2]);

  __m128i x[ARCHIVE_CLMUL_LANES];

  #pragma GCC unroll 4
  for (u32 l = 0; l < ARCHIVE_CLMUL_LANES; l++) x[l] = _mm_loadu_si128 ((const __m128i *) &buf[16 * l]);

  // A register to carry on from is the same as those bits added onto the first 32 of the message.

  x[0] = _mm_xor_si128 (x[0], _mm_cvtsi32_si128 ((int) crc));

  u64 pos = 16 * ARCHIVE_CLMUL_LANES;

  while ((pos + (16 * ARCHIVE_CLMUL_LANES)) <= len)
  {
    #pragma GCC unroll 4
    for (u32 l = 0; l < ARCHIVE_CLMUL_LANES; l++)
    {
      x[l] = _mm_xor_si128 (archive_crc32_fold (x[l], k512), _mm_loadu_si128 ((const __m128i *) &buf[pos + (16 * l)]));
    }

    pos += 16 * ARCHIVE_CLMUL_LANES;
  }

  __m128i acc = x[0];

  for (u32 l = 1; l < ARCHIVE_CLMUL_LANES; l++) acc = _mm_xor_si128 (archive_crc32_fold (acc, k128), x[l]);

  for (; (pos + 16) <= len; pos += 16)
  {
    acc = _mm_xor_si128 (archive_crc32_fold (acc, k128), _mm_loadu_si128 ((const __m128i *) &buf[pos]));
  }

  u8 last[16];

  _mm_storeu_si128 ((__m128i *) last, acc);

  const u32 out = archive_crc32_tables (0, last, 16);

  return out;
}

#else

static u32 archive_crc32_clmul (const u32 crc, MAYBE_UNUSED const u8 *buf, MAYBE_UNUSED const u64 len)
{
  return crc;
}

#endif

// The running CRC32 of a large buffer: carry-less multiplication over the whole 16 byte blocks
// where the processor has it, the tables for the rest and everywhere else.

static u32 archive_crc32 (const u32 crc_in, const u8 *buf, const u64 len)
{
  if ((len < 64) || (archive_cpu_clmul == false))
  {
    const u32 crc = archive_crc32_tables (crc_in, buf, len);

    return crc;
  }

  const u64 whole = len & ~15ull;

  const u32 folded = archive_crc32_clmul (crc_in, buf, whole);

  const u32 crc = archive_crc32_tables (folded, &buf[whole], len - whole);

  return crc;
}

// ---- AES-CBC decryption with the AES instructions ----

// The round keys come from hashcat's AES key schedule, as for the table AES below. The instructions
// run the equivalent inverse cipher of FIPS-197 (5.3.5), whose round keys are the encryption ones
// in reverse order, those between the first and the last through InvMixColumns (AESIMC).

#if defined (__x86_64__) && (defined (__GNUC__) || defined (__clang__))

#define ARCHIVE_AES_TARGET __attribute__ ((target ("aes,sse2")))

// A CBC block needs the one before it only for its last XOR, and AESDEC takes several cycles
// before its result can be used, so blocks go through the rounds side by side. The loops over them
// are unrolled: without that, gcc 14 at -O2 decrypts at less than a third of the speed.

#define ARCHIVE_AES_LANES 4

// The round keys for decryption, rounds + 1 blocks of 16 bytes, into dk. key_bytes is 16 or 32.

ARCHIVE_AES_TARGET static void archive_aesni_decrypt_keys (u32 *dk, const u32 *key, const u32 key_bytes)
{
  const u32 rounds = (key_bytes == 16) ? 10 : 14;

  u32 ek[60];

  if (key_bytes == 16)
  {
    aes128_set_encrypt_key (ek, key, (u32 *) te0, (u32 *) te1, (u32 *) te2, (u32 *) te3);
  }
  else
  {
    aes256_set_encrypt_key (ek, key, (u32 *) te0, (u32 *) te1, (u32 *) te2, (u32 *) te3);
  }

  // The schedule keeps the first byte of a word in its top bits, the instructions take the bytes in
  // the order of the key.

  for (u32 i = 0; i < 4 * (rounds + 1); i++) ek[i] = byte_swap_32 (ek[i]);

  for (u32 r = 0; r <= rounds; r++)
  {
    __m128i k = _mm_loadu_si128 ((const __m128i *) &ek[4 * (rounds - r)]);

    if ((r > 0) && (r < rounds)) k = _mm_aesimc_si128 (k);

    _mm_storeu_si128 ((__m128i *) &dk[4 * r], k);
  }
}

ARCHIVE_AES_TARGET static void archive_cbc_decrypt_aesni (const u32 *dk, const u32 key_bytes, u8 *chain, const u8 *in, u8 *out, const u32 len)
{
  const u32 rounds = (key_bytes == 16) ? 10 : 14;

  __m128i k[15];

  for (u32 r = 0; r <= rounds; r++) k[r] = _mm_loadu_si128 ((const __m128i *) &dk[4 * r]);

  __m128i prev = _mm_loadu_si128 ((const __m128i *) chain);

  u32 off = 0;

  while ((off + (16 * ARCHIVE_AES_LANES)) <= len)
  {
    __m128i c[ARCHIVE_AES_LANES];
    __m128i b[ARCHIVE_AES_LANES];

    #pragma GCC unroll 4
    for (u32 l = 0; l < ARCHIVE_AES_LANES; l++)
    {
      c[l] = _mm_loadu_si128 ((const __m128i *) &in[off + (16 * l)]);
      b[l] = _mm_xor_si128 (c[l], k[0]);
    }

    for (u32 r = 1; r < rounds; r++)
    {
      #pragma GCC unroll 4
      for (u32 l = 0; l < ARCHIVE_AES_LANES; l++) b[l] = _mm_aesdec_si128 (b[l], k[r]);
    }

    #pragma GCC unroll 4
    for (u32 l = 0; l < ARCHIVE_AES_LANES; l++)
    {
      b[l] = _mm_aesdeclast_si128 (b[l], k[rounds]);

      _mm_storeu_si128 ((__m128i *) &out[off + (16 * l)], _mm_xor_si128 (b[l], prev));

      prev = c[l];
    }

    off += 16 * ARCHIVE_AES_LANES;
  }

  for (; (off + 16) <= len; off += 16)
  {
    const __m128i c = _mm_loadu_si128 ((const __m128i *) &in[off]);

    __m128i b = _mm_xor_si128 (c, k[0]);

    for (u32 r = 1; r < rounds; r++) b = _mm_aesdec_si128 (b, k[r]);

    b = _mm_aesdeclast_si128 (b, k[rounds]);

    _mm_storeu_si128 ((__m128i *) &out[off], _mm_xor_si128 (b, prev));

    prev = c;
  }

  _mm_storeu_si128 ((__m128i *) chain, prev);
}

#else

static void archive_aesni_decrypt_keys (MAYBE_UNUSED u32 *dk, MAYBE_UNUSED const u32 *key, MAYBE_UNUSED const u32 key_bytes)
{
}

static void archive_cbc_decrypt_aesni (MAYBE_UNUSED const u32 *dk, MAYBE_UNUSED const u32 key_bytes, MAYBE_UNUSED u8 *chain, MAYBE_UNUSED const u8 *in, MAYBE_UNUSED u8 *out, MAYBE_UNUSED const u32 len)
{
}

#endif

// ---- AES-CBC decryption ----

// The key of a candidate, 16 bytes for RAR 3.0 and 32 for RAR 5.0 and 7-Zip. The round keys are made the
// first time they are needed, so an entry decrypted in pieces pays for them once: those of the
// table AES, or with the AES instructions those of the equivalent inverse cipher, which fit in ks
// as well.

typedef struct archive_aes
{
  u8  key[32];
  u32 key_bytes;

  u32  ks[60];
  bool ks_ready;

} archive_aes_t;

MAYBE_UNUSED static void archive_aes_init (archive_aes_t *aes, const u8 *key, const u32 key_bytes)
{
  memcpy (aes->key, key, key_bytes);

  aes->key_bytes = key_bytes;
  aes->ks_ready  = false;
}

// AES-CBC over whole blocks, in and out not overlapping. chain is the 16 byte block before the
// first one, the IV at the start, and is left at the last ciphertext block, so a stream can be
// decrypted in pieces. The AES instructions where the processor has them, the table AES otherwise.

MAYBE_UNUSED static void archive_cbc_decrypt (archive_aes_t *aes, u32 *chain, const u8 *in, u8 *out, const u32 len)
{
  if (aes->ks_ready == false)
  {
    u32 key[8];

    memcpy (key, aes->key, aes->key_bytes);

    if (archive_cpu_aes == true)
    {
      archive_aesni_decrypt_keys (aes->ks, key, aes->key_bytes);
    }
    else if (aes->key_bytes == 16)
    {
      aes128_set_decrypt_key (aes->ks, key, (u32 *) te0, (u32 *) te1, (u32 *) te2, (u32 *) te3, (u32 *) td0, (u32 *) td1, (u32 *) td2, (u32 *) td3);
    }
    else
    {
      aes256_set_decrypt_key (aes->ks, key, (u32 *) te0, (u32 *) te1, (u32 *) te2, (u32 *) te3, (u32 *) td0, (u32 *) td1, (u32 *) td2, (u32 *) td3);
    }

    aes->ks_ready = true;
  }

  if (archive_cpu_aes == true)
  {
    archive_cbc_decrypt_aesni (aes->ks, aes->key_bytes, (u8 *) chain, in, out, len);

    return;
  }

  for (u32 off = 0; off + 16 <= len; off += 16)
  {
    u32 ct[4];
    u32 pt[4];

    memcpy (ct, &in[off], 16);

    if (aes->key_bytes == 16)
    {
      aes128_decrypt (aes->ks, ct, pt, (u32 *) td0, (u32 *) td1, (u32 *) td2, (u32 *) td3, (u32 *) td4);
    }
    else
    {
      aes256_decrypt (aes->ks, ct, pt, (u32 *) td0, (u32 *) td1, (u32 *) td2, (u32 *) td3, (u32 *) td4);
    }

    pt[0] ^= chain[0];
    pt[1] ^= chain[1];
    pt[2] ^= chain[2];
    pt[3] ^= chain[3];

    chain[0] = ct[0];
    chain[1] = ct[1];
    chain[2] = ct[2];
    chain[3] = ct[3];

    memcpy (&out[off], pt, 16);
  }
}

// The CRC32 of the first unpack_size bytes of a stored entry of size bytes, which nothing but a
// decryption of all of them and a sum over them can check. The entry is decrypted piece by piece
// into the front of buf, which has room for a piece: megabytes written out for every candidate
// and read back for the sum go through the memory of the machine, a piece stays in the cache of
// the processor. What stands behind unpack_size is padding and is not decrypted.

#define ARCHIVE_STORED_PIECE 0x10000

MAYBE_UNUSED static u32 archive_cbc_crc32 (archive_aes_t *aes, u32 *chain, const u8 *data, const u64 size, const u64 unpack_size, u8 *buf)
{
  u32 crc = 0xffffffff;

  u64 left = unpack_size;

  for (u64 off = 0; (off < size) && (left > 0); off += ARCHIVE_STORED_PIECE)
  {
    const u32 len = (u32) MIN ((u64) ARCHIVE_STORED_PIECE, size - off);

    archive_cbc_decrypt (aes, chain, &data[off], buf, len);

    const u64 take = MIN (left, (u64) len);

    crc = archive_crc32 (crc, buf, take);

    left -= take;
  }

  return crc ^ 0xffffffff;
}

// ---- the room a hash gets for its entry ----

// The entry lives in the hook salt of the hash and nowhere else. hashcat allocates a hook salt for
// every line it parses and frees it with the hash, in the loader, the potfile, the outfile check
// and the self-test alike, so a parser that keeps the entry there allocates nothing and has nothing
// to free. The price is that every hook salt of a run has one size, and a line may carry megabytes
// where most carry a few bytes or none. So the size is taken from the lines of this run: the
// longest of them bounds what any of them can carry.

// Enough for the example hash of every mode, whatever the lines of the run look like.

#define ARCHIVE_ROOM_MIN 256

// How long the longest line of the run is and how many lines there are. Returns false when there
// is no hash to go by: a benchmark, or a list of the hash-modes.

static bool archive_scan_lines (const user_options_extra_t *user_options_extra, u64 *longest_out, u64 *lines_out)
{
  const char *hc_hash = user_options_extra->hc_hash;

  if (hc_hash == NULL) return false;

  // The hash itself, unless it names a file of them.

  u64 longest = strlen (hc_hash);
  u64 lines   = 1;

  HCFILE fp;

  if (hc_fopen (&fp, hc_hash, "rb") == true)
  {
    longest = 0;
    lines   = 0;

    u64 cur = 0;

    char buf[4096];

    while (true)
    {
      const size_t nread = hc_fread (buf, 1, sizeof (buf), &fp);

      // (size_t) -1 is a compressed file that stops decoding, which the loader reports.

      if ((nread == 0) || (nread == (size_t) -1)) break;

      for (size_t i = 0; i < nread; i++)
      {
        if (buf[i] == '\n')
        {
          longest = MAX (longest, cur);

          lines++;

          cur = 0;
        }
        else
        {
          cur++;
        }
      }
    }

    longest = MAX (longest, cur);

    if (cur > 0) lines++;

    hc_fclose (&fp);
  }

  *longest_out = longest;
  *lines_out   = MAX (lines, 1);

  return true;
}

// hashcat clears a slot for every line it reads and holds every slot twice while it loads them,
// once per line and once per salt. A room that would take more than the share of the free host
// memory for that is cut down to what fits, and a line that carries more than the cut room is then
// refused by its parser, which hashcat reports for that line. A run whose lines fit is never cut.

static u64 archive_room_cap (const u64 room, const u64 lines, const u64 share)
{
  u64 free_mem = 0;

  if (get_free_memory (&free_mem) == false) return room;

  const u64 cap = (free_mem / share) / (lines * 2);

  if (room <= cap) return room;

  u64 capped = cap & ~15ull;

  capped = MAX (capped, ARCHIVE_ROOM_MIN);

  return capped;
}

// data_max is the most a line of the mode may carry at all.

static u64 archive_data_room (const user_options_extra_t *user_options_extra, const u64 data_max)
{
  u64 longest = 0;
  u64 lines   = 0;

  if (archive_scan_lines (user_options_extra, &longest, &lines) == false) return data_max;

  // Two characters of a line make one byte, and the ciphers work on blocks of 16.

  u64 room = ((longest / 2) + 15) & ~15ull;

  room = MAX (room, ARCHIVE_ROOM_MIN);
  room = MIN (room, data_max);

  // Half of the free memory for the hook salts.

  room = archive_room_cap (room, lines, 2);

  return room;
}

// ---- the hook threads ----

// What a hook thread keeps between candidates: the decrypted entry, and how many candidates it
// could not test, for either reason.

typedef struct archive_work
{
  u8  *plain;
  bool plain_tried;

  u64 unsupported_cnt;
  u64 no_memory_cnt;

} archive_work_t;

// The decrypted entry, which every candidate needs, allocated once. If that failed, it is not
// retried and reprinted, and the candidate is counted as not tested.

static u8 *archive_work_plain (archive_work_t *work, const u64 size)
{
  if ((work->plain == NULL) && (work->plain_tried == false))
  {
    work->plain       = (u8 *) hcmalloc (size);
    work->plain_tried = true;
  }

  if (work->plain == NULL) work->no_memory_cnt++;

  return work->plain;
}

static u64 archive_unsupported_total = 0;
static u64 archive_no_memory_total   = 0;
static u32 archive_term_calls        = 0;

// Frees what a hook thread kept, and adds up what it could not test.

static void archive_work_term (archive_work_t *work)
{
  hcfree (work->plain);

  work->plain       = NULL;
  work->plain_tried = false;

  archive_unsupported_total += work->unsupported_cnt;
  archive_no_memory_total   += work->no_memory_cnt;

  work->unsupported_cnt = 0;
  work->no_memory_cnt   = 0;
}

// Called once for every hook thread at the end of a run, after archive_work_term (). The last call says
// how many candidates were not tested: they never produced a checksum to compare, and saying
// nothing would look like Exhausted. name is the format, as the user knows it.

static void archive_work_report (hashcat_ctx_t *hashcat_ctx, const user_options_t *user_options, const char *name)
{
  archive_term_calls++;

  if (archive_term_calls < user_options->hook_threads) return;

  if (archive_unsupported_total > 0)
  {
    event_log_warning (hashcat_ctx, "hashcat could not decode part of a %s stream in this run.", name);
    event_log_warning (hashcat_ctx, "Candidates that reached it and could not be tested: %" PRIu64, archive_unsupported_total);
    event_log_warning (hashcat_ctx, "A correct password among them would not have been reported, so this result is");
    event_log_warning (hashcat_ctx, "incomplete rather than negative.");
    event_log_warning (hashcat_ctx, NULL);
  }

  if (archive_no_memory_total > 0)
  {
    event_log_warning (hashcat_ctx, "hashcat could not allocate the memory to test some %s candidates in this run.", name);
    event_log_warning (hashcat_ctx, "Candidates not tested for lack of memory: %" PRIu64, archive_no_memory_total);
    event_log_warning (hashcat_ctx, "A correct password among them would not have been reported, so this result is");
    event_log_warning (hashcat_ctx, "incomplete rather than negative. Fewer --hook-threads need less memory.");
    event_log_warning (hashcat_ctx, NULL);
  }

  archive_unsupported_total = 0;
  archive_no_memory_total   = 0;
  archive_term_calls        = 0;
}
