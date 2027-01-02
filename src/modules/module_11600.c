/**
 * Author......: See docs/credits.txt
 * License.....: MIT
 */

#include "common.h"
#include "types.h"
#include "modules.h"
#include "bitops.h"
#include "convert.h"
#include "shared.h"
#include "parser.h"
#include "memory.h"
#include "filehandling.h"
#include "event.h"
#include "system.h"
#include "cpu_crc32.h"
#include "ext_zstd.h"

#include <inttypes.h>
#include <stdarg.h>

// 7-Zip: 2^power rounds of SHA-256 over the password give an AES-256 key, and the data is
// encrypted in CBC mode after it has been packed. The archive stores nothing that says whether a
// password is right, so a candidate is tested on what it decrypts.
//
//   $7z$*power*salt*crc32*crc_len*join*N*stream_1*...*stream_N$/7z$
//
//   stream  =  iv*packed*unpacked*chain*data
//
//   power     NumCyclesPower, decimal
//   salt      hex, usually empty
//   crc32     CRC-32 of the first crc_len bytes the folder unpacks to, 8 hex digits, or empty,
//             or the word header
//   crc_len   hex
//   join      the coders that run after the streams have been joined, empty for one stream
//   N         number of packed streams, 1, or 4 for a folder that uses BCJ2
//   iv        initialisation vector of the stream, hex, as many bytes as the archive stores
//   packed    size of the encrypted stream, hex. A stream of BCJ2 can be empty
//   unpacked  size of what it decrypts to, hex: the rest of the last cipher block is padding
//   chain     the coders that run on this stream after decryption, in that order
//   data      the encrypted stream, or the start of it
//
// A chain is a list of coders separated by commas. A coder is id/properties/size, the id and the
// properties in hex as the archive stores them and the size of its output in hex, 0 when the line
// does not know it.
//
// A line with a CRC-32 is tested against it. A line without one is tested on its stream: all of
// it has to unpack to the size the line names and end there, or, when the line holds only the
// start of a stream, that start has to unpack without an error. A line that says header is the
// encrypted header of an archive that stores no CRC-32 for it: what it unpacks to has to be the
// header of a 7z archive, every field of it.
//
// The older line, which 7z2hashcat.pl and 7z2john.pl write, is read as well and is written back as it
// came:
//
//   $7z$type$power$salt_len$salt$iv_len$iv$crc32$data_len$unpack_size$data[$crc_len$attributes[$filter_attributes]]
//
// The low four bits of type name the packer and the high four bits a filter that follows it.

static const u32   ATTACK_EXEC    = ATTACK_EXEC_OUTSIDE_KERNEL;
static const u32   DGST_POS0      = 0;
static const u32   DGST_POS1      = 1;
static const u32   DGST_POS2      = 2;
static const u32   DGST_POS3      = 3;
static const u32   DGST_SIZE      = DGST_SIZE_4_4;
static const u32   HASH_CATEGORY  = HASH_CATEGORY_ARCHIVE;
static const char *HASH_NAME      = "7-Zip";
static const u64   KERN_TYPE      = 11600;
static const bool  LENGTH_SORT    = true;
static const u32   OPTI_TYPE      = OPTI_TYPE_ZERO_BYTE;
static const u64   OPTS_TYPE      = OPTS_TYPE_STOCK_MODULE
                                  | OPTS_TYPE_PT_GENERATE_LE
                                  | OPTS_TYPE_HOOK_SALT_PER_DIGEST
                                  | OPTS_TYPE_DEEP_COMP_KERNEL
                                  | OPTS_TYPE_SUGGEST_KG;
static const u64   KERN_BITS      = KERN_BIT_HOOK23;
static const u32   SALT_TYPE      = SALT_TYPE_EMBEDDED;
static const char *ST_PASS        = "hashcat";
static const char *ST_HASH        = "$7z$*14**af620f6a*103**1*8f3a5c2e917d4b06a1c3e5f708192a3b*60*52*21/08/103*ea09497f0ec22a7fb5f3bbc1075f0c5e14d5ec8ef1760e1ccf1b01494027fb668ba6d8f6c69cc455176254f4770c13312f758bf5f4c88eeec5b26ae29ba8e53a419b3d97333c6abf254651edd46dc58bbba34c7dae502e2d838626811c569695$/7z$";

#define MODULE_OWN_KERN_BITS
#define MODULE_OWN_LENGTH_SORT

#include "hooks_common.c"

#include "archive_common.c"
#include "sevenzip_decode.c"

static u64  module_kern_bits   (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra) { return KERN_BITS;   }
static bool module_length_sort (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra) { return LENGTH_SORT; }

static const char *module_usage_notice (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  return "Use tools/7z2hashcat.py to get the hash. The old $7z$ hash format is still accepted.";
}

#define SZ_STREAMS_MAX 4

// What a line is tested on: its stream alone, a CRC-32, or being the header of an archive.

#define SZ_CHECK_STREAM 0
#define SZ_CHECK_CRC    1
#define SZ_CHECK_HEADER 2

#define SZ_CHAIN_MAX   8
#define SZ_PROPS_MAX   16

// Two characters of a line make one byte, and hashcat reads a line of up to 16 MiB. That buffer ends
// a line before this does.

#define SZ_DATA_MAX 0x800000u

// A candidate is unpacked to at most this many bytes when a CRC-32 is to be tested, and to this
// many when only the start of a stream is.

#define SZ_OUT_MAX   (64u * 1024 * 1024)
#define SZ_START_MAX (16u * 1024 * 1024)

// How much of an LZMA2 or Deflate stream has to be there for its start to be a test.

#define SZ_START_MIN (1024u * 1024)

// A branch converter looks this far past the bytes it has been asked for.

#define SZ_LOOKAHEAD 16

// BCJ2 takes no more bytes from any of its streams than it gives, and these: two of them hold the 4
// byte addresses it puts back, and its range coder reads 5 bytes ahead. A filter of a stream looks
// further than BCJ2 does.

#define SZ_BCJ2_AHEAD (8 + SZ_LOOKAHEAD)

typedef struct seven_zip_tmp
{
  u32 h[8];

  u32 w0[4];
  u32 w1[4];
  u32 w2[4];
  u32 w3[4];

  u64 len;

} seven_zip_tmp_t;

typedef struct seven_zip_hook
{
  u32 ukey[8];

  u32 hook_success;

} seven_zip_hook_t;

typedef struct sz_coder
{
  u32 kind;
  u32 props_len;
  u8  props[SZ_PROPS_MAX];
  u64 size;

} sz_coder_t;

typedef struct sz_stream
{
  u32 iv_len;
  u8  iv[16];

  u64 packed;
  u64 unpacked;

  u32        chain_cnt;
  sz_coder_t chain[SZ_CHAIN_MAX];

  // where the stream lies in the data of the line

  u32 data_pos;
  u32 data_len;

} sz_stream_t;

// What a line of the older form says beyond what the fields below hold, so that it is written back
// as it came.

typedef struct sz_old_line
{
  bool cut;
  u32  type;
  u32  salt_len;
  char salt[32 + 1];
  u32  iv_len;
  u32  data_len;
  u32  unpack_size;

} sz_old_line_t;

// The data of a line is part of its hook salt, so that it lives and dies with the slot hashcat keeps
// for the hash. How many bytes of it a slot has is decided for the run, by module_hook_salt_size ().

typedef struct seven_zip_hook_salt
{
  u32 power;

  u32 salt_len;
  u8  salt[16];

  // has_crc is one of SZ_CHECK_*

  u32 has_crc;
  u32 crc;
  u64 crc_len;

  u32        join_cnt;
  sz_coder_t join[SZ_CHAIN_MAX];

  u32         stream_cnt;
  sz_stream_t streams[SZ_STREAMS_MAX];

  // A line of the older form does not say how large the output of a coder is, how much of the last
  // cipher block is padding, nor which of the two Deflate coders packed it.

  u32           old_format;
  sz_old_line_t old;

  // the encrypted streams, one behind the other

  u8 data[];

} seven_zip_hook_salt_t;

// The buffers one hook thread keeps between candidates for one device, allocated on first use.

typedef struct sz_buf
{
  u8    *ptr;
  size_t cap;

} sz_buf_t;

// The packers of a stream write into its stage and its spare in turn. The streams of a BCJ2
// folder are all kept until BCJ2 has read them, so no two streams share either buffer.

typedef struct sz_work
{
  sz_buf_t plain[SZ_STREAMS_MAX];
  sz_buf_t stage[SZ_STREAMS_MAX];
  sz_buf_t spare[SZ_STREAMS_MAX];
  sz_buf_t joined;

  sz_mem_t mem;

  // the data of the line ended before the bytes the CRC-32 covers were out

  bool cut_short;

} sz_work_t;

// Hook thread i of every device is handed the same one of these, and the devices run at the same
// time, so each device has a set of buffers of its own. work counts what could not be tested.

typedef struct seven_zip_hook_extra
{
  // the hook asks it which digest of the salt the current pass is for

  hashcat_ctx_t *hashcat_ctx;

  u64 hook_salt_size;

  archive_work_t work[DEVICES_MAX];

  sz_work_t *buffers[DEVICES_MAX];

} seven_zip_hook_extra_t;

static const char *SIGNATURE_SEVEN_ZIP      = "$7z$";
static const char *SIGNATURE_SEVEN_ZIP_NEW  = "$7z$*";
static const char *SIGNATURE_SEVEN_ZIP_STOP = "$/7z$";

static char *module_jit_build_options (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra, MAYBE_UNUSED const hashes_t *hashes, MAYBE_UNUSED const hc_device_param_t *device_param)
{
  char *jit_build_options = NULL;

  // The salt of a line goes into every round of the pure loop kernel. 7-Zip writes none, so the
  // kernel gets that code only when a line that is loaded, or the self-test line, has one. The
  // optimized kernel takes no salted line at all.

  bool salted = false;

  for (u32 i = 0; i < hashes->salts_cnt; i++)
  {
    if (hashes->salts_buf[i].salt_buf[12] != 0) salted = true;
  }

  if ((hashes->st_salts_buf != NULL) && (hashes->st_salts_buf[0].salt_buf[12] != 0)) salted = true;

  bool unroll = false;

  // Extra treatment for Apple systems
  if (device_param->opencl_platform_vendor_id != VENDOR_ID_APPLE)
  {
    // HIP
    if (device_param->opencl_device_vendor_id == VENDOR_ID_AMD_USE_HIP) unroll = true;

    // ROCM
    if ((device_param->opencl_device_vendor_id == VENDOR_ID_AMD) && (device_param->has_vperm == true)) unroll = true;
  }

  if ((unroll == true) && (salted == true))
  {
    hc_asprintf (&jit_build_options, "-D _unroll -D SEVEN_ZIP_SALT");
  }
  else if (unroll == true)
  {
    hc_asprintf (&jit_build_options, "-D _unroll");
  }
  else if (salted == true)
  {
    hc_asprintf (&jit_build_options, "-D SEVEN_ZIP_SALT");
  }

  return jit_build_options;
}

// One pass of the comparison kernel answers for one digest of the salt. The backend runs the hook
// on the host before each pass, for that digest.

static u32 module_deep_comp_kernel (MAYBE_UNUSED const hashes_t *hashes, MAYBE_UNUSED const u32 salt_pos, MAYBE_UNUSED const u32 digest_pos)
{
  return KERN_RUN_3;
}

static bool module_hook_extra_param_init (hashcat_ctx_t *hashcat_ctx, MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra, MAYBE_UNUSED const folder_config_t *folder_config, MAYBE_UNUSED const backend_ctx_t *backend_ctx, void *hook_extra_param)
{
  seven_zip_hook_extra_t *extra = (seven_zip_hook_extra_t *) hook_extra_param;

  memset (extra, 0, sizeof (seven_zip_hook_extra_t));

  extra->hashcat_ctx    = hashcat_ctx;
  extra->hook_salt_size = hashconfig->hook_salt_size;

  return true;
}

static bool module_hook_extra_param_term (MAYBE_UNUSED hashcat_ctx_t *hashcat_ctx, MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra, MAYBE_UNUSED const folder_config_t *folder_config, MAYBE_UNUSED const backend_ctx_t *backend_ctx, void *hook_extra_param)
{
  seven_zip_hook_extra_t *extra = (seven_zip_hook_extra_t *) hook_extra_param;

  for (u32 d = 0; d < DEVICES_MAX; d++)
  {
    archive_work_term (&extra->work[d]);

    sz_work_t *buffers = extra->buffers[d];

    if (buffers == NULL) continue;

    for (u32 i = 0; i < SZ_STREAMS_MAX; i++)
    {
      free (buffers->plain[i].ptr);
      free (buffers->stage[i].ptr);
      free (buffers->spare[i].ptr);
    }

    free (buffers->joined.ptr);

    sz_mem_free (&buffers->mem);

    free (buffers);

    extra->buffers[d] = NULL;
  }

  archive_work_report (hashcat_ctx, user_options, "7-Zip");

  return true;
}

static u8 *sz_buf_get (sz_mem_t *mem, sz_buf_t *buf, const size_t size)
{
  if ((buf->ptr != NULL) && (buf->cap >= size)) return buf->ptr;

  free (buf->ptr);

  // a few bytes more, because the decoders of 7-Zip read and write in words

  buf->ptr = (u8 *) malloc (size + 64);
  buf->cap = (buf->ptr == NULL) ? 0 : size;

  if (buf->ptr == NULL) mem->failed = true;

  return buf->ptr;
}

// The first len bytes of a stream.

static void sz_decrypt (archive_aes_t *aes, const sz_stream_t *stream, const u8 *data, u8 *out, const u32 len)
{
  u32 chain[4];

  memcpy (chain, stream->iv, 16);

  archive_cbc_decrypt (aes, chain, data, out, len);
}

static u32 sz_first_packer (const sz_stream_t *stream)
{
  if (stream->chain_cnt == 0) return SZ_KIND_NONE;

  const u32 kind = (SZ_KIND_IS_PACKER (stream->chain[0].kind)) ? stream->chain[0].kind : SZ_KIND_NONE;

  return kind;
}

static bool sz_has_filter (const seven_zip_hook_salt_t *seven_zip)
{
  for (u32 i = 0; i < seven_zip->join_cnt; i++)
  {
    if (SZ_KIND_IS_FILTER (seven_zip->join[i].kind)) return true;
  }

  for (u32 s = 0; s < seven_zip->stream_cnt; s++)
  {
    for (u32 i = 0; i < seven_zip->streams[s].chain_cnt; i++)
    {
      if (SZ_KIND_IS_FILTER (seven_zip->streams[s].chain[i].kind)) return true;
    }
  }

  return false;
}

// Size of what the folder unpacks to, 0 when the line does not say.

static u64 sz_final_size (const seven_zip_hook_salt_t *seven_zip)
{
  if (seven_zip->join_cnt > 0)
  {
    const sz_coder_t *last = &seven_zip->join[seven_zip->join_cnt - 1];

    return last->size;
  }

  const sz_stream_t *stream = &seven_zip->streams[0];

  if (stream->chain_cnt > 0)
  {
    const sz_coder_t *last = &stream->chain[stream->chain_cnt - 1];

    return last->size;
  }

  return stream->unpacked;
}

// Whether all that the coders hand on to each other can be unpacked in full. The last one is not
// looked at, its size is that of the folder.

static bool sz_feeds_fit (const sz_stream_t *stream)
{
  for (u32 i = 0; i + 1 < stream->chain_cnt; i++)
  {
    if (stream->chain[i].size > SZ_OUT_MAX) return false;
  }

  return true;
}

// The test that costs one cipher block: the first block has to look like the start of the stream
// the line says it is. What is left of the last block is not looked at. 7-Zip fills it with zeros,
// but nothing reads it back, and other writers fill it with something else.

static bool sz_cheap_tests (archive_aes_t *aes, const seven_zip_hook_salt_t *seven_zip, const sz_stream_t *stream, const u8 *data, const u32 kind)
{
  // an older line counts the padding in

  const u64 padding = (seven_zip->old_format == 1) ? 15 : 0;

  if ((kind != SZ_KIND_NONE) && (stream->unpacked >= 16 + padding))
  {
    u8 text[16];

    sz_decrypt (aes, stream, data, text, 16);

    const u64 min_out = (seven_zip->old_format == 1) ? seven_zip->crc_len : stream->chain[0].size;

    if (sz_start_fits (kind, text, min_out) == false) return false;
  }

  return true;
}

// How strictly a stream is held to the sizes the line gives. A CRC-32 decides by itself, so nothing is
// asked then. Without one the stream has to end where its size says. For the header of an archive
// Deflate is left out of that.

#define SZ_ENDS_ANY   0
#define SZ_ENDS_CODED 1
#define SZ_ENDS_ALL   2

// Run the coders of one stream over what it decrypted to. A packer writes into a buffer of its
// own, a filter works in place. want is how much of the last coder's output is needed. Returns how
// the last packer stopped, and where the result is. When the last packer stopped at a data error
// and nothing is asked about where the stream ends, what it wrote up to there is handed back as
// well, with the filters behind it applied, see sz_test_candidate ().

static u32 sz_run_chain (sz_work_t *extra, const u32 s, const sz_coder_t *chain, const u32 chain_cnt, u8 *in, const size_t in_len, const u32 ends, const size_t want, u8 **out, size_t *out_len)
{
  u8    *cur     = in;
  size_t cur_len = in_len;

  u32 rc = SZ_DONE;

  bool flip = false;

  // Without a packer the filters see no more than what is asked for, because an older line counts the
  // padding in, and a filter can change the last bytes of a stream by what stands behind it.

  bool packs = false;

  for (u32 i = 0; i < chain_cnt; i++)
  {
    if (SZ_KIND_IS_PACKER (chain[i].kind)) packs = true;
  }

  if (packs == false) cur_len = MIN (in_len, want);

  // a filter that comes first would change what was decrypted, which a second try starts from

  if ((chain_cnt > 0) && (SZ_KIND_IS_FILTER (chain[0].kind)))
  {
    u8 *copy = sz_buf_get (&extra->mem, &extra->stage[s], cur_len);

    if (copy == NULL) return SZ_BAD;

    memcpy (copy, in, cur_len);

    cur  = copy;
    flip = true;
  }

  for (u32 i = 0; i < chain_cnt; i++)
  {
    const sz_coder_t *coder = &chain[i];

    if (SZ_KIND_IS_FILTER (coder->kind))
    {
      if (sz_filter (coder->kind, coder->props, coder->props_len, cur, cur_len) == false) return SZ_BAD;

      continue;
    }

    // a packer that feeds another one gives all it has

    bool feeds = false;

    for (u32 k = i + 1; k < chain_cnt; k++)
    {
      if (SZ_KIND_IS_PACKER (chain[k].kind)) feeds = true;
    }

    size_t need = want;

    if (feeds == true) need = (size_t) MIN (coder->size, SZ_OUT_MAX);

    const bool deflate = (coder->kind == SZ_KIND_DEFLATE) || (coder->kind == SZ_KIND_DEFLATE64);

    bool to_end = (ends != SZ_ENDS_ANY) && (need == coder->size);

    if ((deflate == true) && (ends == SZ_ENDS_CODED)) to_end = false;

    sz_buf_t *buf = (flip == false) ? &extra->stage[s] : &extra->spare[s];

    flip = (flip == false);

    u8 *dst = sz_buf_get (&extra->mem, buf, need);

    if (dst == NULL) return SZ_BAD;

    size_t produced = 0;
    size_t consumed = 0;

    rc = sz_unpack (&extra->mem, coder->kind, coder->props, coder->props_len, cur, cur_len, dst, need, to_end, &produced, &consumed);

    // a stream of 7-Zip's own range coders ends with its last byte, and so does Deflate

    if ((rc == SZ_DONE) && (to_end == true) && (consumed != cur_len))
    {
      if ((coder->kind == SZ_KIND_LZMA) || (coder->kind == SZ_KIND_LZMA2) || (coder->kind == SZ_KIND_PPMD) || (deflate == true)) rc = SZ_BAD;
    }

    cur     = dst;
    cur_len = produced;

    if ((rc == SZ_BAD) && ((feeds == true) || (ends != SZ_ENDS_ANY))) return SZ_BAD;

    // a line can hold the start of a stream only, and then the next packer gets the start of its own

    if ((feeds == true) && (ends != SZ_ENDS_ANY) && (rc != SZ_DONE)) return SZ_BAD;
  }

  *out     = cur;
  *out_len = cur_len;

  return rc;
}

// A wrong key that got past the first block almost never gets far: the packers here give up
// within a few bytes of a stream that is not theirs. So the start is decrypted and unpacked on
// its own before the whole stream is, which for a long stream is most of the work.

#define SZ_PROBE_IN  4096
#define SZ_PROBE_OUT 65536

static bool sz_probe (sz_work_t *extra, archive_aes_t *aes, const seven_zip_hook_salt_t *seven_zip, const sz_stream_t *stream, const u8 *data, const u32 s, const u32 kind)
{
  if (stream->data_len <= SZ_PROBE_IN * 4) return true;

  u8 *plain = sz_buf_get (&extra->mem, &extra->plain[s], stream->data_len);
  u8 *out   = sz_buf_get (&extra->mem, &extra->spare[s], SZ_PROBE_OUT);

  if ((plain == NULL) || (out == NULL)) return false;

  sz_decrypt (aes, stream, data, plain, SZ_PROBE_IN);

  size_t produced = 0;
  size_t consumed = 0;

  const sz_coder_t *coder = &stream->chain[0];

  const u32 rc = sz_unpack (&extra->mem, kind, coder->props, coder->props_len, plain, SZ_PROBE_IN, out, SZ_PROBE_OUT, false, &produced, &consumed);

  if (rc == SZ_BAD) return false;

  const u64 min_out = (seven_zip->old_format == 1) ? seven_zip->crc_len : coder->size;

  if ((rc == SZ_END) && (produced < min_out)) return false;

  return true;
}

static bool sz_crc_matches (const seven_zip_hook_salt_t *seven_zip, const u8 *data, const size_t len)
{
  if (len < seven_zip->crc_len) return false;

  const u32 crc = archive_crc32 (0xffffffff, data, seven_zip->crc_len) ^ 0xffffffff;

  const bool ok = (crc == seven_zip->crc);

  return ok;
}

// Apply the filters that run after BCJ2 and compare.

static bool sz_finish (const seven_zip_hook_salt_t *seven_zip, const sz_coder_t *tail, const u32 tail_cnt, u8 *data, const size_t len)
{
  for (u32 i = 0; i < tail_cnt; i++)
  {
    if (sz_filter (tail[i].kind, tail[i].props, tail[i].props_len, data, len) == false) return false;
  }

  return sz_crc_matches (seven_zip, data, len);
}

static bool sz_test_candidate (archive_work_t *work, sz_work_t *extra, const seven_zip_hook_salt_t *seven_zip, archive_aes_t *aes, const bool deflate64)
{
  // stored data as it is: decrypted and summed as far as the CRC-32 goes, and no further

  if ((seven_zip->stream_cnt == 1) && (seven_zip->streams[0].chain_cnt == 0) && (seven_zip->has_crc == SZ_CHECK_CRC))
  {
    const sz_stream_t *stream = &seven_zip->streams[0];

    u8 *piece = archive_work_plain (work, ARCHIVE_STORED_PIECE);

    if (piece == NULL) return false;

    u32 chain[4];

    memcpy (chain, stream->iv, 16);

    const u32 crc = archive_cbc_crc32 (aes, chain, seven_zip->data, stream->data_len, seven_zip->crc_len, piece);

    const bool ok = (stream->data_len >= seven_zip->crc_len) && (crc == seven_zip->crc);

    return ok;
  }

  // nothing is decrypted in full before every stream has passed what costs one block

  for (u32 s = 0; s < seven_zip->stream_cnt; s++)
  {
    const sz_stream_t *stream = &seven_zip->streams[s];

    if (stream->data_len == 0) continue;

    u32 kind = sz_first_packer (stream);

    if ((deflate64 == true) && (kind == SZ_KIND_DEFLATE)) kind = SZ_KIND_DEFLATE64;

    if (sz_cheap_tests (aes, seven_zip, stream, &seven_zip->data[stream->data_pos], kind) == false) return false;
  }

  for (u32 s = 0; s < seven_zip->stream_cnt; s++)
  {
    const sz_stream_t *stream = &seven_zip->streams[s];

    if (stream->data_len == 0) continue;

    u32 kind = sz_first_packer (stream);

    if ((deflate64 == true) && (kind == SZ_KIND_DEFLATE)) kind = SZ_KIND_DEFLATE64;

    // the library for Zstandard and the PPMd model are not worth starting twice

    if ((kind != SZ_KIND_NONE) && (kind != SZ_KIND_ZSTD) && (kind != SZ_KIND_PPMD))
    {
      if (sz_probe (extra, aes, seven_zip, stream, &seven_zip->data[stream->data_pos], s, kind) == false) return false;
    }
  }

  for (u32 s = 0; s < seven_zip->stream_cnt; s++)
  {
    const sz_stream_t *stream = &seven_zip->streams[s];

    u8 *plain = sz_buf_get (&extra->mem, &extra->plain[s], stream->data_len);

    if (plain == NULL) return false;

    sz_decrypt (aes, stream, &seven_zip->data[stream->data_pos], plain, stream->data_len);
  }

  if (seven_zip->has_crc == SZ_CHECK_HEADER)
  {
    const sz_stream_t *stream = &seven_zip->streams[0];

    u8    *out     = NULL;
    size_t out_len = 0;

    const u64 size = sz_final_size (seven_zip);

    const u32 rc = sz_run_chain (extra, 0, stream->chain, stream->chain_cnt, extra->plain[0].ptr, (size_t) stream->unpacked, SZ_ENDS_CODED, (size_t) size, &out, &out_len);

    if ((rc != SZ_DONE) || (out_len != size)) return false;

    return sz_header_valid (&extra->mem, out, out_len);
  }

  const u64  final  = sz_final_size (seven_zip);
  const bool filter = sz_has_filter (seven_zip);

  if (seven_zip->stream_cnt == 1)
  {
    const sz_stream_t *stream = &seven_zip->streams[0];

    const bool   whole  = (stream->data_len == stream->packed);
    const size_t in_len = (whole == true) ? (size_t) stream->unpacked : stream->data_len;

    sz_coder_t chain[SZ_CHAIN_MAX];

    memcpy (chain, stream->chain, sizeof (chain));

    if ((deflate64 == true) && (chain[0].kind == SZ_KIND_DEFLATE)) chain[0].kind = SZ_KIND_DEFLATE64;

    u8    *out     = NULL;
    size_t out_len = 0;

    if (seven_zip->has_crc == SZ_CHECK_STREAM)
    {
      // no checksum: the stream itself has to be right

      // all of it is here and it is not too large: it has to unpack to its size and end there

      if ((whole == true) && (final <= SZ_OUT_MAX) && (sz_feeds_fit (stream) == true))
      {
        const u32 rc = sz_run_chain (extra, 0, chain, stream->chain_cnt, extra->plain[0].ptr, in_len, SZ_ENDS_ALL, (size_t) final, &out, &out_len);

        const bool ok = (rc == SZ_DONE) && (out_len == final);

        return ok;
      }

      // otherwise its start has to unpack without an error, up to where the line or the buffer ends

      // only the first packer is run: a filter has nothing to say here

      const size_t want = (size_t) MIN (chain[0].size, SZ_START_MAX);

      const u32 rc = sz_run_chain (extra, 0, chain, 1, extra->plain[0].ptr, in_len, SZ_ENDS_ANY, want, &out, &out_len);

      const bool ok = (rc == SZ_SHORT) || (rc == SZ_DONE);

      return ok;
    }

    // with a filter, first try with the bytes it may look ahead at, then without them: which of
    // the two is right depends on whether the first file is all the folder holds

    size_t want = (size_t) seven_zip->crc_len;

    if (filter == true)
    {
      want += SZ_LOOKAHEAD;

      if ((final != 0) && (want > final)) want = (size_t) final;
    }

    const u32 rc = sz_run_chain (extra, 0, chain, stream->chain_cnt, extra->plain[0].ptr, in_len, SZ_ENDS_ANY, want, &out, &out_len);

    // An older line does not say where the folder ends, and what is left of its last cipher block
    // is read as part of the stream. With the bytes a filter looks ahead at, the packer can be asked
    // for more than the folder holds, and it then stops at a data error in that padding or at the
    // end of the line. Up to there it wrote the folder, so the CRC-32 is asked either way.

    const bool past = (rc == SZ_BAD) && (filter == true) && (final == 0);

    if (((rc != SZ_BAD) || (past == true)) && (sz_crc_matches (seven_zip, out, out_len) == true)) return true;

    // The tools that write the older line can cut the data too short: BZip2 gives nothing before a
    // whole block is there, and a Deflate stream can take more room than they leave. A key that got
    // this far is most likely the right one, so say it was not tested.

    if ((rc == SZ_SHORT) && (seven_zip->old.cut == true))
    {
      extra->cut_short = true;

      return false;
    }

    if (filter == false) return false;

    if (want == seven_zip->crc_len) return false;

    // A line that does not say how large the folder is lets the first try run past its end, where
    // a decoder can fail after the first file came out whole. So a data error asks for the second
    // try as well.

    if ((rc != SZ_BAD) && (out_len <= seven_zip->crc_len)) return false;

    const u32 rc2 = sz_run_chain (extra, 0, chain, stream->chain_cnt, extra->plain[0].ptr, in_len, SZ_ENDS_ANY, (size_t) seven_zip->crc_len, &out, &out_len);

    if (rc2 == SZ_BAD) return false;

    return sz_crc_matches (seven_zip, out, out_len);
  }

  // four streams: each is unpacked as far as BCJ2 reads it, then BCJ2 puts them together

  size_t want = (size_t) seven_zip->crc_len;

  if (seven_zip->join_cnt > 1)
  {
    want += SZ_LOOKAHEAD;

    if ((final != 0) && (want > final)) want = (size_t) final;
  }

  const u8 *bufs[SZ_STREAMS_MAX];
  size_t    lens[SZ_STREAMS_MAX];

  for (u32 s = 0; s < seven_zip->stream_cnt; s++)
  {
    const sz_stream_t *stream = &seven_zip->streams[s];

    u8    *out     = extra->plain[s].ptr;
    size_t out_len = (size_t) MIN (stream->unpacked, stream->data_len);

    if (stream->chain_cnt > 0)
    {
      const size_t need = (size_t) MIN (stream->chain[stream->chain_cnt - 1].size, want + SZ_BCJ2_AHEAD);

      const u32 rc = sz_run_chain (extra, s, stream->chain, stream->chain_cnt, extra->plain[s].ptr, out_len, SZ_ENDS_ANY, need, &out, &out_len);

      if (rc == SZ_BAD) return false;
    }

    bufs[s] = out;
    lens[s] = out_len;
  }

  u8 *joined = sz_buf_get (&extra->mem, &extra->joined, want);

  if (joined == NULL) return false;

  size_t produced = 0;

  const u32 rc = sz_bcj2 (bufs, lens, joined, want, &produced);

  if (rc != SZ_DONE) return false;

  const sz_coder_t *tail     = &seven_zip->join[1];
  const u32         tail_cnt = seven_zip->join_cnt - 1;

  return sz_finish (seven_zip, tail, tail_cnt, joined, produced);
}

static void module_hook23 (hc_device_param_t *device_param, const void *hook_extra_param, const void *hook_salts_buf, const u32 salt_pos, const u64 pw_pos)
{
  seven_zip_hook_t *hook_items = (seven_zip_hook_t *) device_param->hooks_buf;
  seven_zip_hook_t *hook_item  = &hook_items[pw_pos];

  // The interface hands this over as const, but it belongs to this module and this hook thread.

  seven_zip_hook_extra_t *shared = (seven_zip_hook_extra_t *) hook_extra_param;

  hook_item->hook_success = 0;

  // The backend calls the hook once for every digest of the salt, and the digest of this pass is
  // loop_pos. Each digest has a hook salt of its own. The self-test has one line, in a buffer of
  // its own, which is the one handed over then.

  const hashcat_ctx_t *hashcat_ctx = shared->hashcat_ctx;

  const hashes_t       *hashes       = hashcat_ctx->hashes;
  const user_options_t *user_options = hashcat_ctx->user_options;

  // The buffer says whether this is the self-test. The status does not: a quit during the
  // self-test changes it, and the hook still runs.

  const bool self_test = (hook_salts_buf == hashes->st_hook_salts_buf);

  u32 digest_cur = 0;

  if (self_test == false)
  {
    const salt_t *salt_buf = &hashes->salts_buf[salt_pos];

    // an association attack has one line for a salt and runs the hook once for it, outside of
    // the loop over the digests

    const u32 loop_pos = (user_options->attack_mode == ATTACK_MODE_ASSOCIATION) ? 0 : device_param->kernel_param.loop_pos;

    digest_cur = salt_buf->digests_offset + loop_pos;

    // a line that is cracked already, or is in the potfile, is not tested again

    if (hashes->digests_shown[digest_cur] != 0) return;
  }

  const seven_zip_hook_salt_t *seven_zip = (const seven_zip_hook_salt_t *) ((const u8 *) hook_salts_buf + ((u64) digest_cur * shared->hook_salt_size));

  archive_work_t *work = &shared->work[device_param->device_id];

  if (shared->buffers[device_param->device_id] == NULL) shared->buffers[device_param->device_id] = (sz_work_t *) calloc (1, sizeof (sz_work_t));

  sz_work_t *extra = shared->buffers[device_param->device_id];

  if (extra == NULL)
  {
    work->no_memory_cnt++;

    return;
  }

  extra->mem.failed  = false;
  extra->mem.refused = false;
  extra->cut_short   = false;

  archive_aes_t aes;

  archive_aes_init (&aes, (const u8 *) hook_item->ukey, 32);

  bool match = sz_test_candidate (work, extra, seven_zip, &aes, false);

  // an older line has one number for both Deflate coders

  if ((match == false) && (seven_zip->old_format == 1) && (sz_first_packer (&seven_zip->streams[0]) == SZ_KIND_DEFLATE))
  {
    match = sz_test_candidate (work, extra, seven_zip, &aes, true);
  }

  if ((match == false) && (extra->mem.failed  == true)) work->no_memory_cnt++;
  if ((match == false) && (extra->mem.refused == true)) work->unsupported_cnt++;
  if ((match == false) && (extra->cut_short   == true)) work->unsupported_cnt++;

  hook_item->hook_success = (match == true) ? 1 : 0;
}

static u64 module_hook_size (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const u64 hook_size = (const u64) sizeof (seven_zip_hook_t);

  return hook_size;
}

static u64 module_hook_salt_size (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const u64 hook_salt_size = (u64) sizeof (seven_zip_hook_salt_t) + archive_data_room (user_options_extra, SZ_DATA_MAX);

  return hook_salt_size;
}

static u64 module_hook_extra_param_size (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const u64 hook_extra_param_size = (const u64) sizeof (seven_zip_hook_extra_t);

  return hook_extra_param_size;
}

static u64 module_tmp_size (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const u64 tmp_size = (const u64) sizeof (seven_zip_tmp_t);

  return tmp_size;
}

static u32 module_pw_max (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const bool optimized_kernel = (hashconfig->opti_type & OPTI_TYPE_OPTIMIZED_KERNEL);

  u32 pw_max = PW_MAX;

  if (optimized_kernel == true)
  {
    pw_max = 20;
  }

  return pw_max;
}

static u32 module_kernel_loops_min (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const bool optimized_kernel = (hashconfig->opti_type & OPTI_TYPE_OPTIMIZED_KERNEL);

  u32 kernel_loops_min = KERNEL_LOOPS_MIN;

  if (optimized_kernel == true)
  {
    kernel_loops_min = 4096;
  }

  return kernel_loops_min;
}

static u32 module_kernel_loops_max (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const bool optimized_kernel = (hashconfig->opti_type & OPTI_TYPE_OPTIMIZED_KERNEL);

  u32 kernel_loops_max = KERNEL_LOOPS_MAX;

  if (optimized_kernel == true)
  {
    kernel_loops_max = 4096;
  }

  return kernel_loops_max;
}

static bool sz_is_dec (const u8 *buf, const u32 len)
{
  if (len == 0) return false;

  for (u32 i = 0; i < len; i++)
  {
    if ((buf[i] < '0') || (buf[i] > '9')) return false;
  }

  return true;
}

// The fields are not terminated, so a number is copied out before it is converted.

static bool sz_number (const u8 *buf, const u32 len, const u32 base, u64 *value)
{
  if ((len < 1) || (len > 16)) return false;

  if ((base == 10) && (sz_is_dec (buf, len) == false)) return false;

  if ((base == 16) && (is_valid_hex_string (buf, len) == false)) return false;

  char tmp[20] = { 0 };

  memcpy (tmp, buf, len);

  *value = hc_strtoull (tmp, NULL, base);

  return true;
}

static bool sz_bytes (const u8 *buf, const u32 len, u8 *out, const u32 out_max, u32 *out_len)
{
  if (((len & 1) != 0) || ((len / 2) > out_max)) return false;

  if ((len > 0) && (is_valid_hex_string (buf, len) == false)) return false;

  for (u32 i = 0; i < len / 2; i++) out[i] = hex_to_u8 (&buf[i * 2]);

  *out_len = len / 2;

  return true;
}

// A list of coders: id/properties/size, separated by commas. There is no colon in a line, because
// hashcat counts the colons of a line to tell lists of other tools apart.

static int sz_parse_chain (const u8 *buf, const u32 len, sz_coder_t *chain, u32 *chain_cnt)
{
  *chain_cnt = 0;

  u32 pos = 0;

  while (pos < len)
  {
    u32 end = pos;

    while ((end < len) && (buf[end] != ',')) end++;

    if (*chain_cnt == SZ_CHAIN_MAX) return (PARSER_SEVEN_ZIP_METHOD_UNSUPPORTED);

    u32 slash1 = pos;

    while ((slash1 < end) && (buf[slash1] != '/')) slash1++;

    u32 slash2 = slash1 + 1;

    while ((slash2 < end) && (buf[slash2] != '/')) slash2++;

    if ((slash1 >= end) || (slash2 >= end)) return (PARSER_SEPARATOR_UNMATCHED);

    sz_coder_t *coder = &chain[*chain_cnt];

    memset (coder, 0, sizeof (sz_coder_t));

    u8  id[4];
    u32 id_len = 0;

    if (sz_bytes (&buf[pos], slash1 - pos, id, 4, &id_len) == false) return (PARSER_SEVEN_ZIP_METHOD_UNSUPPORTED);

    coder->kind = sz_kind_of (id, id_len);

    if (coder->kind == SZ_KIND_NONE) return (PARSER_SEVEN_ZIP_METHOD_UNSUPPORTED);

    if (sz_bytes (&buf[slash1 + 1], slash2 - slash1 - 1, coder->props, SZ_PROPS_MAX, &coder->props_len) == false) return (PARSER_SALT_VALUE);

    if (sz_number (&buf[slash2 + 1], end - slash2 - 1, 16, &coder->size) == false) return (PARSER_SALT_VALUE);

    (*chain_cnt)++;

    pos = end + 1;

    if ((end < len) && (pos == len)) return (PARSER_SEPARATOR_UNMATCHED);
  }

  return (PARSER_OK);
}

// A checksum of what a chain says, on top of the one so far.

static u32 sz_coders_sum (u32 sum, const sz_coder_t *chain, const u32 chain_cnt)
{
  for (u32 i = 0; i < chain_cnt; i++)
  {
    const u64 coder[2] = { chain[i].kind, chain[i].size };

    sum = rotl32 (sum, 5) ^ cpu_crc32_buffer ((const u8 *) coder, sizeof (coder));
    sum = rotl32 (sum, 5) ^ cpu_crc32_buffer (chain[i].props, chain[i].props_len);
  }

  const u32 total = rotl32 (sum, 5);

  return total;
}

// A coder that its decoder would turn away takes every password for a wrong one, the right one
// among them. 7-Zip refuses the same ones.

static int sz_check_coder (const sz_coder_t *coder)
{
  const u8 *props = coder->props;

  if (coder->kind == SZ_KIND_BCJ2) return (PARSER_SEVEN_ZIP_METHOD_UNSUPPORTED);

  if ((coder->kind == SZ_KIND_ZSTD) && (hc_zstd_available () == false)) return (PARSER_ZSTD_UNAVAILABLE);

  if (coder->kind == SZ_KIND_LZMA)
  {
    if (coder->props_len < LZMA_PROPS_SIZE) return (PARSER_SALT_VALUE);

    if (props[0] >= 9 * 5 * 5) return (PARSER_SALT_VALUE);
  }

  if (coder->kind == SZ_KIND_LZMA2)
  {
    if (coder->props_len != 1) return (PARSER_SALT_VALUE);

    if (props[0] > 40) return (PARSER_SALT_VALUE);
  }

  if (coder->kind == SZ_KIND_PPMD)
  {
    if (coder->props_len < 5) return (PARSER_SALT_VALUE);

    const u32 mem = ((u32) props[1]) | ((u32) props[2] << 8) | ((u32) props[3] << 16) | ((u32) props[4] << 24);

    if ((props[0] < PPMD7_MIN_ORDER) || (props[0] > PPMD7_MAX_ORDER)) return (PARSER_SALT_VALUE);

    if (mem < PPMD7_MIN_MEM_SIZE) return (PARSER_SALT_VALUE);

    if (mem > SZ_PPMD_MEM_MAX) return (PARSER_SEVEN_ZIP_METHOD_UNSUPPORTED);
  }

  if (coder->kind == SZ_KIND_DELTA)
  {
    if (coder->props_len != 1) return (PARSER_SALT_VALUE);
  }
  else if (SZ_KIND_IS_BRANCH (coder->kind))
  {
    if ((coder->props_len != 0) && (coder->props_len != 4)) return (PARSER_SALT_VALUE);
  }

  return (PARSER_OK);
}

// What a parser of either form has filled in is checked here, and what the kernel and the hook
// need beyond the fields is worked out.

static int sz_finish_line (const hashconfig_t *hashconfig, u32 *digest, salt_t *salt, seven_zip_hook_salt_t *seven_zip)
{
  // only the pure kernel hashes a salt in front of the password

  if ((seven_zip->salt_len != 0) && (hashconfig->opti_type & OPTI_TYPE_OPTIMIZED_KERNEL)) return (PARSER_SALT_VALUE);

  // hashcat counts the rounds in 32 bits. 7-Zip itself takes no more than 2^24 of them, and 63 for a
  // key that is the salt and the password as they are, which it never writes.

  if (seven_zip->power > 31) return (PARSER_SALT_ITERATION);

  // the optimized kernel hashes 64 rounds at a time

  if ((seven_zip->power < 6) && (hashconfig->opti_type & OPTI_TYPE_OPTIMIZED_KERNEL)) return (PARSER_SALT_ITERATION);

  if ((seven_zip->stream_cnt != 1) && (seven_zip->stream_cnt != SZ_STREAMS_MAX)) return (PARSER_SALT_VALUE);

  if (seven_zip->stream_cnt == 1)
  {
    if (seven_zip->join_cnt != 0) return (PARSER_SALT_VALUE);
  }
  else
  {
    if ((seven_zip->join_cnt == 0) || (seven_zip->join[0].kind != SZ_KIND_BCJ2)) return (PARSER_SEVEN_ZIP_METHOD_UNSUPPORTED);

    if (seven_zip->has_crc != SZ_CHECK_CRC) return (PARSER_HASH_VALUE);
  }

  for (u32 i = 0; i < seven_zip->join_cnt; i++)
  {
    if (seven_zip->join[i].size == 0) return (PARSER_SALT_VALUE);

    if (i == 0) continue;

    if (SZ_KIND_IS_FILTER (seven_zip->join[i].kind) == false) return (PARSER_SEVEN_ZIP_METHOD_UNSUPPORTED);

    const int rc_coder = sz_check_coder (&seven_zip->join[i]);

    if (rc_coder != PARSER_OK) return rc_coder;
  }

  for (u32 s = 0; s < seven_zip->stream_cnt; s++)
  {
    const sz_stream_t *stream = &seven_zip->streams[s];

    // BCJ2 leaves a stream empty when the code has no calls or no jumps to take out

    if ((seven_zip->stream_cnt > 1) && (stream->packed == 0) && (stream->unpacked == 0) && (stream->data_len == 0) && (stream->chain_cnt == 0)) continue;

    if ((stream->packed == 0) || ((stream->packed & 15) != 0)) return (PARSER_SALT_VALUE);

    if ((stream->unpacked > stream->packed) || (stream->packed - stream->unpacked >= 16)) return (PARSER_SALT_VALUE);

    if ((stream->data_len == 0) || ((stream->data_len & 15) != 0) || (stream->data_len > stream->packed)) return (PARSER_SALT_VALUE);

    for (u32 i = 0; i < stream->chain_cnt; i++)
    {
      const sz_coder_t *coder = &stream->chain[i];

      const int rc_coder = sz_check_coder (coder);

      if (rc_coder != PARSER_OK) return rc_coder;

      // The older line gives no sizes. Of the four streams of BCJ2 one can unpack to nothing.

      if ((seven_zip->stream_cnt == 1) && (seven_zip->old_format == 0) && (coder->size == 0)) return (PARSER_SALT_VALUE);
    }
  }

  const sz_stream_t *first = &seven_zip->streams[0];

  const u64 final = sz_final_size (seven_zip);

  if (seven_zip->has_crc == SZ_CHECK_CRC)
  {
    if ((seven_zip->crc_len == 0) || (seven_zip->crc_len > SZ_OUT_MAX - SZ_LOOKAHEAD)) return (PARSER_SALT_VALUE);

    if ((final != 0) && (seven_zip->crc_len > final)) return (PARSER_SALT_VALUE);

    // data that no packer wrote is summed as it is, so all of what the CRC-32 covers has to be here

    bool packs = false;

    for (u32 i = 0; i < first->chain_cnt; i++)
    {
      if (SZ_KIND_IS_PACKER (first->chain[i].kind)) packs = true;
    }

    if ((seven_zip->stream_cnt == 1) && (packs == false) && (seven_zip->crc_len > first->data_len)) return (PARSER_SALT_VALUE);
  }
  else if (seven_zip->has_crc == SZ_CHECK_HEADER)
  {
    // a header is unpacked in full

    if ((first->data_len != first->packed) || (final > SZ_OUT_MAX)) return (PARSER_SALT_VALUE);

    if (sz_feeds_fit (first) == false) return (PARSER_SALT_VALUE);
  }
  else
  {
    // without a checksum the stream has to speak for itself, which stored data cannot

    if (sz_first_packer (first) == SZ_KIND_NONE) return (PARSER_HASH_VALUE);

    // only the start is tested: these two take anything, or do not say how far they came

    const bool to_end = (first->data_len == first->packed) && (final <= SZ_OUT_MAX) && (sz_feeds_fit (first) == true);

    if (to_end == false)
    {
      const u32 kind = first->chain[0].kind;

      if ((kind == SZ_KIND_PPMD) || (kind == SZ_KIND_ZSTD)) return (PARSER_HASH_VALUE);

      // LZMA2 and Deflate can store data as it is, in chunks of up to 64 KiB that nothing checks.
      // A megabyte holds enough chunk headers for a wrong key to fail on one of them. Of three
      // million random starts of 4 KiB, LZMA2 took 10,808 and Deflate 14.

      if ((kind == SZ_KIND_LZMA2) || (kind == SZ_KIND_DEFLATE) || (kind == SZ_KIND_DEFLATE64))
      {
        if (first->data_len < SZ_START_MIN) return (PARSER_HASH_VALUE);
      }
    }
  }

  // The salt holds what the key derivation takes and nothing else: the salt of the archive, which
  // 7-Zip leaves empty, and the round count. Lines that agree on both share one salt, so the key is
  // derived once per candidate for all of them. The first 8 words stay zero, the kernel reads the
  // salt of the archive from word 8 on.

  memset (salt->salt_buf, 0, 8 * sizeof (u32));

  memcpy (&salt->salt_buf[8], seven_zip->salt, 16);

  salt->salt_buf[12] = seven_zip->salt_len;

  salt->salt_len = 52;

  salt->salt_iter = 1u << seven_zip->power;

  // What tells one line of a salt from the next is its digest. Nothing on the device compares it:
  // the hook tests one digest per pass and the comparison kernel marks that one. It is made from
  // what a line carries and not from its text, so that a potfile entry is found again. Two lines can
  // carry the same data and differ in the coders only: p7zip up to 4.33 writes no initialisation
  // vector, so the same file and password give the same data. Both have to stay, one may be wrong.

  u32 content = 0;
  u32 coders  = sz_coders_sum (seven_zip->has_crc, seven_zip->join, seven_zip->join_cnt);

  for (u32 i = 0; i < seven_zip->stream_cnt; i++)
  {
    const sz_stream_t *stream = &seven_zip->streams[i];

    content = rotl32 (content, 5) ^ cpu_crc32_buffer (stream->iv, 16) ^ cpu_crc32_buffer (&seven_zip->data[stream->data_pos], stream->data_len);

    const u64 sizes[2] = { stream->packed, stream->unpacked };

    coders = sz_coders_sum (coders ^ cpu_crc32_buffer ((const u8 *) sizes, sizeof (sizes)), stream->chain, stream->chain_cnt);
  }

  if (seven_zip->old_format == 1)
  {
    const u32 old[2] = { seven_zip->old.type, seven_zip->old.unpack_size };

    coders = ~coders ^ cpu_crc32_buffer ((const u8 *) old, sizeof (old));
  }

  digest[0] = content;
  digest[1] = coders;
  digest[2] = seven_zip->crc;
  digest[3] = (u32) seven_zip->crc_len;

  return (PARSER_OK);
}

static int sz_decode_new (const hashconfig_t *hashconfig, u32 *digest, salt_t *salt, seven_zip_hook_salt_t *seven_zip, const char *line_buf, const int line_len)
{
  const u64 room = hashconfig->hook_salt_size - sizeof (seven_zip_hook_salt_t);

  if (line_len < 5 + 5) return (PARSER_SIGNATURE_UNMATCHED);

  if (memcmp (&line_buf[line_len - 5], SIGNATURE_SEVEN_ZIP_STOP, 5) != 0) return (PARSER_SIGNATURE_UNMATCHED);

  #define SZ_FIELDS_MAX (6 + (SZ_STREAMS_MAX * 5))

  const u8 *field[SZ_FIELDS_MAX];

  u32 flen[SZ_FIELDS_MAX];

  u32 cnt = 0;

  const u8 *buf = (const u8 *) line_buf;

  const u32 end = (u32) line_len - 5;

  u32 pos = 4;

  while (pos < end)
  {
    pos++;

    const u32 start = pos;

    while ((pos < end) && (buf[pos] != '*')) pos++;

    if (cnt == SZ_FIELDS_MAX) return (PARSER_TOKEN_LENGTH);

    field[cnt] = &buf[start];
    flen[cnt]  = pos - start;

    cnt++;
  }

  if (cnt < 6) return (PARSER_TOKEN_LENGTH);

  u64 value = 0;

  if (sz_number (field[0], flen[0], 10, &value) == false) return (PARSER_SALT_ITERATION);

  if (value > 63) return (PARSER_SALT_ITERATION);

  seven_zip->power = (u32) value;

  if (sz_bytes (field[1], flen[1], seven_zip->salt, 16, &seven_zip->salt_len) == false) return (PARSER_SALT_LENGTH);

  if (flen[2] == 0)
  {
    seven_zip->has_crc = SZ_CHECK_STREAM;
  }
  else if ((flen[2] == 6) && (memcmp (field[2], "header", 6) == 0))
  {
    seven_zip->has_crc = SZ_CHECK_HEADER;
  }
  else
  {
    if ((flen[2] != 8) || (sz_number (field[2], 8, 16, &value) == false)) return (PARSER_HASH_ENCODING);

    seven_zip->has_crc = SZ_CHECK_CRC;
    seven_zip->crc     = (u32) value;
  }

  if (sz_number (field[3], flen[3], 16, &seven_zip->crc_len) == false) return (PARSER_SALT_VALUE);

  const int rc_join = sz_parse_chain (field[4], flen[4], seven_zip->join, &seven_zip->join_cnt);

  if (rc_join != PARSER_OK) return rc_join;

  if (sz_number (field[5], flen[5], 10, &value) == false) return (PARSER_SALT_VALUE);

  if ((value != 1) && (value != SZ_STREAMS_MAX)) return (PARSER_SALT_VALUE);

  seven_zip->stream_cnt = (u32) value;

  if (cnt != 6 + (seven_zip->stream_cnt * 5)) return (PARSER_TOKEN_LENGTH);

  u32 data_used = 0;

  for (u32 s = 0; s < seven_zip->stream_cnt; s++)
  {
    const u32 at = 6 + (s * 5);

    sz_stream_t *stream = &seven_zip->streams[s];

    if (sz_bytes (field[at + 0], flen[at + 0], stream->iv, 16, &stream->iv_len) == false) return (PARSER_SALT_LENGTH);

    if (sz_number (field[at + 1], flen[at + 1], 16, &stream->packed)   == false) return (PARSER_SALT_VALUE);
    if (sz_number (field[at + 2], flen[at + 2], 16, &stream->unpacked) == false) return (PARSER_SALT_VALUE);

    const int rc_chain = sz_parse_chain (field[at + 3], flen[at + 3], stream->chain, &stream->chain_cnt);

    if (rc_chain != PARSER_OK) return rc_chain;

    const u32 hex_len = flen[at + 4];

    // the streams share the room the hook salt has

    if (((hex_len & 1) != 0) || ((hex_len / 2) > (room - data_used))) return (PARSER_SALT_LENGTH);

    if (hex_len == 0) continue;

    if (is_valid_hex_string (field[at + 4], hex_len) == false) return (PARSER_SALT_ENCODING);

    stream->data_pos = data_used;
    stream->data_len = hex_len / 2;

    u8 *data = &seven_zip->data[stream->data_pos];

    for (u32 i = 0; i < stream->data_len; i++) data[i] = hex_to_u8 (&field[at + 4][i * 2]);

    data_used += stream->data_len;
  }

  return sz_finish_line (hashconfig, digest, salt, seven_zip);
}

// ---- the older line ----

static u32 sz_old_packer (const u32 coder)
{
  switch (coder)
  {
    case 1: return SZ_KIND_LZMA;
    case 2: return SZ_KIND_LZMA2;
    case 3: return SZ_KIND_PPMD;
    case 6: return SZ_KIND_BZIP2;
    case 7: return SZ_KIND_DEFLATE;
    case 8: return SZ_KIND_ZSTD;
  }

  return SZ_KIND_NONE;
}

static u32 sz_old_filter (const u32 filter)
{
  switch (filter)
  {
    case 1: return SZ_KIND_X86;
    case 3: return SZ_KIND_PPC;
    case 4: return SZ_KIND_IA64;
    case 5: return SZ_KIND_ARM;
    case 6: return SZ_KIND_ARMT;
    case 7: return SZ_KIND_SPARC;
    case 9: return SZ_KIND_DELTA;
  }

  return SZ_KIND_NONE;
}

static int sz_decode_old (const hashconfig_t *hashconfig, u32 *digest, salt_t *salt, seven_zip_hook_salt_t *seven_zip, const char *line_buf, const int line_len)
{
  hc_token_t token;

  memset (&token, 0, sizeof (hc_token_t));

  token.token_cnt  = 11;

  token.signatures_cnt    = 1;
  token.signatures_buf[0] = SIGNATURE_SEVEN_ZIP;

  token.len[0]      = 4;
  token.attr[0]     = TOKEN_ATTR_FIXED_LENGTH
                    | TOKEN_ATTR_VERIFY_SIGNATURE;

  token.sep[1]      = '$';
  token.len_min[1]  = 1;
  token.len_max[1]  = 3;
  token.attr[1]     = TOKEN_ATTR_VERIFY_LENGTH
                    | TOKEN_ATTR_VERIFY_DIGIT;

  token.sep[2]      = '$';
  token.len_min[2]  = 1;
  token.len_max[2]  = 2;
  token.attr[2]     = TOKEN_ATTR_VERIFY_LENGTH
                    | TOKEN_ATTR_VERIFY_DIGIT;

  token.sep[3]      = '$';
  token.len_min[3]  = 1;
  token.len_max[3]  = 2;
  token.attr[3]     = TOKEN_ATTR_VERIFY_LENGTH
                    | TOKEN_ATTR_VERIFY_DIGIT;

  token.sep[4]      = '$';
  token.len_min[4]  = 0;
  token.len_max[4]  = 32;
  token.attr[4]     = TOKEN_ATTR_VERIFY_LENGTH;

  token.sep[5]      = '$';
  token.len_min[5]  = 1;
  token.len_max[5]  = 2;
  token.attr[5]     = TOKEN_ATTR_VERIFY_LENGTH
                    | TOKEN_ATTR_VERIFY_DIGIT;

  token.sep[6]      = '$';
  token.len[6]      = 32;
  token.attr[6]     = TOKEN_ATTR_FIXED_LENGTH
                    | TOKEN_ATTR_VERIFY_HEX;

  token.sep[7]      = '$';
  token.len_min[7]  = 1;
  token.len_max[7]  = 10;
  token.attr[7]     = TOKEN_ATTR_VERIFY_LENGTH
                    | TOKEN_ATTR_VERIFY_DIGIT;

  token.sep[8]      = '$';
  token.len_min[8]  = 1;
  token.len_max[8]  = 8;
  token.attr[8]     = TOKEN_ATTR_VERIFY_LENGTH
                    | TOKEN_ATTR_VERIFY_DIGIT;

  token.sep[9]      = '$';
  token.len_min[9]  = 1;
  token.len_max[9]  = 8;
  token.attr[9]     = TOKEN_ATTR_VERIFY_LENGTH
                    | TOKEN_ATTR_VERIFY_DIGIT;

  token.sep[10]     = '$';
  token.len_min[10] = 2;
  token.len_max[10] = SZ_DATA_MAX * 2 + 128;
  token.attr[10]    = TOKEN_ATTR_VERIFY_LENGTH;

  const int rc_tokenizer = input_tokenizer ((const u8 *) line_buf, line_len, &token);

  if (rc_tokenizer != PARSER_OK) return (rc_tokenizer);

  const u8 *line_end = (const u8 *) &line_buf[line_len];

  // what follows the data: the length the CRC-32 covers, the attributes of the packer and
  // those of the filter, each behind a separator of its own

  const u8 *tail[3]     = { NULL, NULL, NULL };
  u32       tail_len[3] = { 0, 0, 0 };
  u32       tails       = 0;

  const u8 *data_pos = token.buf[10];
  u32       data_hex = token.len[10];

  const u8 *sep = (const u8 *) hc_strchr_next (data_pos, data_hex, '$');

  if (sep != NULL)
  {
    data_hex = (u32) (sep - data_pos);

    const u8 *at = &sep[1];

    bool more = false;

    while (tails < 3)
    {
      const u8 *next = (const u8 *) hc_strchr_next (at, (size_t) (line_end - at), '$');

      tail[tails]     = at;
      tail_len[tails] = (next == NULL) ? (u32) (line_end - at) : (u32) (next - at);

      tails++;

      more = (next != NULL);

      if (next == NULL) break;

      at = &next[1];
    }

    // a fourth field is not written back, and neither is an empty third one, so a line that has
    // one is not taken

    if (more == true) return (PARSER_SEPARATOR_UNMATCHED);

    if ((tails == 3) && (tail_len[2] == 0)) return (PARSER_SEPARATOR_UNMATCHED);
  }

  const u32 data_type   = hc_strtoul ((const char *) token.buf[1], NULL, 10);
  const u32 power       = hc_strtoul ((const char *) token.buf[2], NULL, 10);
  const u32 salt_len    = hc_strtoul ((const char *) token.buf[3], NULL, 10);
  const u32 iv_len      = hc_strtoul ((const char *) token.buf[5], NULL, 10);
  const u32 crc         = hc_strtoul ((const char *) token.buf[7], NULL, 10);
  const u32 data_len    = hc_strtoul ((const char *) token.buf[8], NULL, 10);
  const u32 unpack_size = hc_strtoul ((const char *) token.buf[9], NULL, 10);

  // 0x80 marks data that 7z2hashcat cut down to its last blocks, which leaves nothing to test
  // but the padding

  if (data_type == 0x80) return (PARSER_SEVEN_ZIP_TRUNCATED);

  if (data_type > 0xff) return (PARSER_SEVEN_ZIP_METHOD_UNSUPPORTED);

  const u32 coder  = data_type & 0x0f;
  const u32 filter = data_type >> 4;

  if ((coder != 0) && (sz_old_packer (coder) == SZ_KIND_NONE)) return (PARSER_SEVEN_ZIP_METHOD_UNSUPPORTED);

  if ((filter != 0) && (sz_old_filter (filter) == SZ_KIND_NONE)) return (PARSER_SEVEN_ZIP_METHOD_UNSUPPORTED);

  // stored data has no field behind it, and none would be written back

  if ((data_type == 0) && (tails != 0)) return (PARSER_SEPARATOR_UNMATCHED);

  // without a salt whatever stands in its place is kept to be written back, and counts for nothing

  if (salt_len != 0)
  {
    if (sz_bytes (token.buf[4], token.len[4], seven_zip->salt, 16, &seven_zip->salt_len) == false) return (PARSER_SALT_LENGTH);

    if (seven_zip->salt_len != salt_len) return (PARSER_SALT_LENGTH);
  }

  if ((data_len * 2) != data_hex) return (PARSER_SALT_VALUE);

  if (data_len < 16) return (PARSER_SALT_VALUE);

  // Only stored data is summed up to unpack_size. For packed data 7z2john.pl puts the size of the
  // first file there, which can be more than the line holds.

  if ((data_type == 0) && (unpack_size > data_len)) return (PARSER_SALT_VALUE);

  if (data_len > (hashconfig->hook_salt_size - sizeof (seven_zip_hook_salt_t))) return (PARSER_SALT_LENGTH);

  if (is_valid_hex_string (data_pos, data_hex) == false) return (PARSER_SALT_ENCODING);

  seven_zip->old_format = 1;

  sz_old_line_t *old = &seven_zip->old;

  old->type        = data_type;
  old->salt_len    = salt_len;
  old->iv_len      = iv_len;
  old->data_len    = data_len;
  old->unpack_size = unpack_size;

  memcpy (old->salt, token.buf[4], token.len[4]);

  seven_zip->power      = power;
  seven_zip->has_crc    = SZ_CHECK_CRC;
  seven_zip->crc        = crc;
  seven_zip->crc_len    = unpack_size;
  seven_zip->stream_cnt = 1;

  sz_stream_t *stream = &seven_zip->streams[0];

  stream->iv_len = 16;

  for (u32 i = 0; i < 16; i++) stream->iv[i] = hex_to_u8 (&token.buf[6][i * 2]);

  // How much of the stream is not padding is not known. unpack_size should say it, but for an archive
  // of several streams 7z2john.pl puts the size of the first file there.

  const u32 blocks_len = data_len & ~15u;

  stream->packed   = blocks_len;
  stream->unpacked = blocks_len;

  if (data_type != 0)
  {
    // a packer or a filter: the length the CRC-32 covers is not the length of the stream

    if (tails < 2) return (PARSER_SEPARATOR_UNMATCHED);

    if (sz_number (tail[0], tail_len[0], 10, &seven_zip->crc_len) == false) return (PARSER_SALT_VALUE);

    if ((coder == 0) && (tail_len[1] != 0)) return (PARSER_SALT_VALUE);

    if (coder != 0)
    {
      sz_coder_t *packer = &stream->chain[stream->chain_cnt++];

      packer->kind = sz_old_packer (coder);

      if (sz_bytes (tail[1], tail_len[1], packer->props, SZ_PROPS_MAX, &packer->props_len) == false) return (PARSER_SALT_VALUE);

      // Both tools round this up to whole blocks and put it in the place of the size as well. Only
      // these two packers end a stream that is short of data in a way that says so.

      const double crc_len = (double) seven_zip->crc_len;

      const u64 cut_len = ((u64) (32.5 + crc_len + (0.05 * crc_len)) + 15) & ~15ull;

      const bool tells = (packer->kind == SZ_KIND_BZIP2) || (packer->kind == SZ_KIND_DEFLATE);

      old->cut = (tells == true) && (data_len == unpack_size) && (data_len == cut_len);
    }

    if (filter != 0)
    {
      sz_coder_t *conv = &stream->chain[stream->chain_cnt++];

      conv->kind = sz_old_filter (filter);

      if (tails == 3)
      {
        if (sz_bytes (tail[2], tail_len[2], conv->props, SZ_PROPS_MAX, &conv->props_len) == false) return (PARSER_SALT_VALUE);
      }
    }
    else if (tails == 3)
    {
      return (PARSER_SALT_VALUE);
    }
  }

  stream->data_len = blocks_len;

  for (u32 i = 0; i < data_len; i++) seven_zip->data[i] = hex_to_u8 (&data_pos[i * 2]);

  return sz_finish_line (hashconfig, digest, salt, seven_zip);
}

static int module_hash_decode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED void *digest_buf, MAYBE_UNUSED salt_t *salt, MAYBE_UNUSED void *esalt_buf, MAYBE_UNUSED void *hook_salt_buf, MAYBE_UNUSED hashinfo_t *hash_info, const char *line_buf, MAYBE_UNUSED const int line_len)
{
  u32 *digest = (u32 *) digest_buf;

  seven_zip_hook_salt_t *seven_zip = (seven_zip_hook_salt_t *) hook_salt_buf;

  // the fields only: the data behind them is read no further than a stream says it reaches

  memset (seven_zip, 0, sizeof (seven_zip_hook_salt_t));

  if ((line_len >= 5) && (memcmp (line_buf, SIGNATURE_SEVEN_ZIP_NEW, 5) == 0))
  {
    return sz_decode_new (hashconfig, digest, salt, seven_zip, line_buf, line_len);
  }

  return sz_decode_old (hashconfig, digest, salt, seven_zip, line_buf, line_len);
}

static int sz_put (char *line_buf, const int line_size, int pos, const char *fmt, ...)
{
  const int cut = line_size - 1;

  if (pos >= cut) return cut;

  va_list ap;

  va_start (ap, fmt);

  const int n = vsnprintf (&line_buf[pos], (size_t) (line_size - pos), fmt, ap);

  va_end (ap);

  pos += n;

  // vsnprintf returns the length it would have written, so a line that does not fit is cut here

  const int fit = (pos >= line_size) ? cut : pos;

  return fit;
}

static int sz_put_hex (char *line_buf, const int line_size, int pos, const u8 *data, const u32 len)
{
  const int cut = line_size - 1;

  for (u32 i = 0; i < len; i++)
  {
    if (pos + 2 >= line_size) return cut;

    u8_to_hex (data[i], (u8 *) &line_buf[pos]);

    pos += 2;
  }

  line_buf[pos] = 0;

  return pos;
}

static int sz_put_chain (char *line_buf, const int line_size, int pos, const sz_coder_t *chain, const u32 chain_cnt)
{
  for (u32 i = 0; i < chain_cnt; i++)
  {
    const sz_coder_id_t *id = sz_id_of (chain[i].kind);

    if (i > 0) pos = sz_put (line_buf, line_size, pos, ",");

    pos = sz_put_hex (line_buf, line_size, pos, id->id, id->id_len);
    pos = sz_put     (line_buf, line_size, pos, "/");
    pos = sz_put_hex (line_buf, line_size, pos, chain[i].props, chain[i].props_len);
    pos = sz_put     (line_buf, line_size, pos, "/%" PRIx64, chain[i].size);
  }

  return pos;
}

// As the older line came, and as it stands in the potfiles there are.

static int sz_encode_old (const seven_zip_hook_salt_t *seven_zip, char *line_buf, const int line_size)
{
  const sz_old_line_t *old    = &seven_zip->old;
  const sz_stream_t   *stream = &seven_zip->streams[0];

  int pos = 0;

  pos = sz_put     (line_buf, line_size, pos, "%s%u$%u$%u$%s$%u$", SIGNATURE_SEVEN_ZIP, old->type, seven_zip->power, old->salt_len, old->salt, old->iv_len);
  pos = sz_put_hex (line_buf, line_size, pos, stream->iv, 16);
  pos = sz_put     (line_buf, line_size, pos, "$%u$%u$%u$", seven_zip->crc, old->data_len, old->unpack_size);
  pos = sz_put_hex (line_buf, line_size, pos, seven_zip->data, old->data_len);

  if (old->type == 0) return pos;

  pos = sz_put (line_buf, line_size, pos, "$%" PRIu64 "$", seven_zip->crc_len);

  // the packer has a field even when there is none, a filter only when it has properties

  for (u32 i = 0; i < stream->chain_cnt; i++)
  {
    const sz_coder_t *coder = &stream->chain[i];

    if ((SZ_KIND_IS_FILTER (coder->kind)) && (coder->props_len > 0)) pos = sz_put (line_buf, line_size, pos, "$");

    pos = sz_put_hex (line_buf, line_size, pos, coder->props, coder->props_len);
  }

  return pos;
}

static int module_hash_encode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const void *digest_buf, MAYBE_UNUSED const salt_t *salt, MAYBE_UNUSED const void *esalt_buf, MAYBE_UNUSED const void *hook_salt_buf, MAYBE_UNUSED const hashinfo_t *hash_info, char *line_buf, MAYBE_UNUSED const int line_size)
{
  const seven_zip_hook_salt_t *seven_zip = (const seven_zip_hook_salt_t *) hook_salt_buf;

  if (seven_zip->old_format == 1) return sz_encode_old (seven_zip, line_buf, line_size);

  int pos = 0;

  pos = sz_put     (line_buf, line_size, pos, "%s%u*", SIGNATURE_SEVEN_ZIP_NEW, seven_zip->power);
  pos = sz_put_hex (line_buf, line_size, pos, seven_zip->salt, seven_zip->salt_len);
  pos = sz_put     (line_buf, line_size, pos, "*");

  if (seven_zip->has_crc == SZ_CHECK_CRC)    pos = sz_put (line_buf, line_size, pos, "%08x", seven_zip->crc);
  if (seven_zip->has_crc == SZ_CHECK_HEADER) pos = sz_put (line_buf, line_size, pos, "header");

  pos = sz_put       (line_buf, line_size, pos, "*%" PRIx64 "*", seven_zip->crc_len);
  pos = sz_put_chain (line_buf, line_size, pos, seven_zip->join, seven_zip->join_cnt);
  pos = sz_put       (line_buf, line_size, pos, "*%u", seven_zip->stream_cnt);

  for (u32 s = 0; s < seven_zip->stream_cnt; s++)
  {
    const sz_stream_t *stream = &seven_zip->streams[s];

    pos = sz_put       (line_buf, line_size, pos, "*");
    pos = sz_put_hex   (line_buf, line_size, pos, stream->iv, stream->iv_len);
    pos = sz_put       (line_buf, line_size, pos, "*%" PRIx64 "*%" PRIx64 "*", stream->packed, stream->unpacked);
    pos = sz_put_chain (line_buf, line_size, pos, stream->chain, stream->chain_cnt);
    pos = sz_put       (line_buf, line_size, pos, "*");
    pos = sz_put_hex   (line_buf, line_size, pos, &seven_zip->data[stream->data_pos], stream->data_len);
  }

  pos = sz_put (line_buf, line_size, pos, "%s", SIGNATURE_SEVEN_ZIP_STOP);

  return pos;
}

void module_init (module_ctx_t *module_ctx)
{
  module_init_common (module_ctx);

  // The tables and what the processor has are shared by the hook threads, so they are set up here,
  // once, before any of those runs.

  archive_crc32_init ();
  archive_cpu_init ();

  module_ctx->module_deep_comp_kernel         = module_deep_comp_kernel;
  module_ctx->module_hash_decode              = module_hash_decode;
  module_ctx->module_hash_encode              = module_hash_encode;
  module_ctx->module_hook_extra_param_size    = module_hook_extra_param_size;
  module_ctx->module_hook_extra_param_init    = module_hook_extra_param_init;
  module_ctx->module_hook_extra_param_term    = module_hook_extra_param_term;
  module_ctx->module_hook23                   = module_hook23;
  module_ctx->module_hook_salt_size           = module_hook_salt_size;
  module_ctx->module_hook_size                = module_hook_size;
  module_ctx->module_jit_build_options        = module_jit_build_options;
  module_ctx->module_kernel_loops_max         = module_kernel_loops_max;
  module_ctx->module_kernel_loops_min         = module_kernel_loops_min;
  module_ctx->module_kern_bits                = module_kern_bits;
  module_ctx->module_length_sort              = module_length_sort;
  module_ctx->module_pw_max                   = module_pw_max;
  module_ctx->module_tmp_size                 = module_tmp_size;
  module_ctx->module_usage_notice             = module_usage_notice;
}
