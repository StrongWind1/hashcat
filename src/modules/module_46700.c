/**
 * Author......: See docs/credits.txt
 * License.....: MIT
 */

#include <inttypes.h>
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

// The RAR 3.0 decompressor a compressed entry is verified with, and what the RAR modules share.

#include "rar_30_unpack.c"

static const u32   ATTACK_EXEC    = ATTACK_EXEC_OUTSIDE_KERNEL;
static const u32   DGST_POS0      = 0;
static const u32   DGST_POS1      = 1;
static const u32   DGST_POS2      = 2;
static const u32   DGST_POS3      = 3;
static const u32   DGST_SIZE      = DGST_SIZE_4_4;
static const u32   HASH_CATEGORY  = HASH_CATEGORY_ARCHIVE;
static const char *HASH_NAME      = "RAR 3.0";
static const u64   KERN_TYPE      = 46700;
static const u64   KERN_BITS      = KERN_BIT_HOOK23;
static const bool  LENGTH_SORT    = true;
static const u32   OPTI_TYPE      = OPTI_TYPE_ZERO_BYTE;
static const u64   OPTS_TYPE      = OPTS_TYPE_STOCK_MODULE
                                  | OPTS_TYPE_PT_GENERATE_LE
                                  | OPTS_TYPE_POST_AMP_UTF16LE;
static const u32   SALT_TYPE      = SALT_TYPE_EMBEDDED;
static const char *ST_PASS        = "hashcat";
static const char *ST_HASH        = "$rar$30$*0*45109af8ab5f297a*c43d7b00*10*10*0*adbf6c5385d7a40373e8f77d7b89d317$/rar$";

#define MODULE_OWN_OPTS_TYPE

#include "hooks_common.c"

// Only a type 1 line is verified on the host. A run without one has the launches the former mode
// 12500 had, see rar_lines_have ().

static const char *RAR30_HOST_MARKS[2] = { "$rar$30$*1*", "$RAR3$*1*" };

static u64 module_kern_bits (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const u64 kern_bits = (rar_lines_have (user_options_extra, RAR30_HOST_MARKS, 2) == true) ? KERN_BITS : 0;

  return kern_bits;
}

// A type 1 line is confirmed by the CRC32 of the file. A stored entry has nothing else, and on
// incompressible data the decoder lets as many as one wrong key in a hundred through to the CRC32,
// so a wrong password can pass and --keep-guessing is suggested.

static u64 module_opts_type (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const u64 suggest_kg = (rar_lines_have (user_options_extra, RAR30_HOST_MARKS, 2) == true) ? OPTS_TYPE_SUGGEST_KG : 0;

  return OPTS_TYPE | suggest_kg;
}

static bool        module_length_sort    (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra) { return LENGTH_SORT;     }

static const char *module_usage_notice (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  return "You can use https://github.com/hashcat/hashcat/blob/master/tools/rar2hashcat.py or ArchiveWolf to extract $rar$30$ hashes. The $RAR3$ lines of the former modes 12500, 23700 and 23800 are read as well. A type 1 line carries the whole encrypted entry, up to 4 MiB. Every line of a run gets the room of its longest line. Where that room for every line would take more than half of the free host memory, it is cut to fit and the lines that need more are refused when they are loaded: split such a hash file.";
}

typedef struct rar30_tmp
{
  u32 dgst[5];

  u32 w[66]; // 256 byte pass + 8 byte salt

  u32 iv[4];

} rar30_tmp_t;

typedef struct rar30_tmp_optimized
{
  u32 dgst[17][5];

} rar30_tmp_optimized_t;

// Hook buffer: the kernel writes the derived AES key+IV here for type=1
typedef struct rar30_hook
{
  u32 ukey[4];
  u32 iv[4];
  u32 hook_success;

} rar30_hook_t;

// The most encrypted data one hash line may carry. ArchiveWolf emits an entry whole up to this size
// and emits nothing above it, because a cut stream cannot be checked against the file CRC32.

#define RAR30_DATA_MAX (4 * 1024 * 1024)

// Hook salt: what a type=1 hash is verified against. The entry data is part of it, so that it
// lives and dies with the slot hashcat keeps for the hash and nothing is left to free: a hash is
// parsed and dropped in more places than a module is told about. How many bytes of it a slot has
// is decided for the run, by rar_data_room ().

typedef struct rar30_hook_salt
{
  // type is 0 for header encryption and 1 for file encryption. old_format is 1 when the line
  // was a $RAR3$ one, so that it is written back as one. The rest describes a type 1 entry: the
  // CRC32 of the unpacked file, the encrypted size (a multiple of 16), the unpacked size, the
  // method (0x30 stored, 0x31 to 0x35 compressed) and the encrypted entry itself, of which
  // data_len bytes are used.

  u32 type;
  u32 old_format;
  u32 crc32;
  u32 pack_size;
  u32 unpack_size;
  u32 method;
  u32 data_len;
  u32 reserved;

  u8  data[];

} rar30_hook_salt_t;

// The buffers one hook thread keeps between candidates, allocated on the first candidate that
// needs them, so a run over header-encrypted hashes never pays for them.

typedef struct rar30_work
{
  rar_work_t work;

  // The decoder state, tried once like the entry buffer. A candidate that never reaches it still
  // runs.

  rar30_buffers_t buffers;
  bool            buffers_tried;

} rar30_work_t;

// Hook thread i of every device is handed the same one of these, and the devices run at the same
// time, so each device has a set of buffers of its own.

typedef struct rar30_hook_extra
{
  rar30_work_t work[DEVICES_MAX];

  // the size of one hook salt in this run, for the hook, which is not handed the hashconfig

  u64 hook_salt_size;

} rar30_hook_extra_t;

static const u32   RAR30_ROUNDS    = 262144;
static const char *SIGNATURE_RAR3  = "$RAR3$";
static const char *SIGNATURE_RAR30 = "$rar$30$";

static bool module_unstable_warning (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra, MAYBE_UNUSED const hc_device_param_t *device_param)
{
  if ((device_param->opencl_platform_vendor_id == VENDOR_ID_APPLE) && (device_param->opencl_device_type & CL_DEVICE_TYPE_GPU))
  {
    if (device_param->opencl_device_vendor_id == VENDOR_ID_INTEL_SDK)
    {
      return true;
    }
  }

  return false;
}

static u64 module_hook_salt_size (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  // The lines of a run without the hook stage were looked at, and none of them carries an entry.
  // So a hash of such a run has no room for one, and that is what makes the parser refuse a type 1
  // line that turns up there all the same, from a potfile for one: nothing in the run could verify
  // it. Without a hash to go by nothing was looked at, and the room is the whole of it.

  if ((user_options_extra->hc_hash != NULL) && ((hashconfig->kern_bits & KERN_BIT_HOOK23) == 0)) return (u64) sizeof (rar30_hook_salt_t);

  return (u64) sizeof (rar30_hook_salt_t) + rar_data_room (user_options_extra, RAR30_DATA_MAX);
}

static u64 module_hook_size (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  // A run without the hook stage hands nothing to the host. One word per candidate is what hashcat
  // sets aside for a mode without hooks.

  if ((hashconfig->kern_bits & KERN_BIT_HOOK23) == 0) return (u64) sizeof (u32);

  return (u64) sizeof (rar30_hook_t);
}

static u64 module_tmp_size (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const bool optimized_kernel = (hashconfig->opti_type & OPTI_TYPE_OPTIMIZED_KERNEL);

  u64 tmp_size = (u64) sizeof (rar30_tmp_t);

  if (optimized_kernel == true)
  {
    tmp_size = (u64) sizeof (rar30_tmp_optimized_t);
  }

  return tmp_size;
}

// A run with a compressed entry takes the thread count of the former hash-mode 23800, which is set
// from the device rather than tuned: one launch is 16384 SHA-1 rounds however many threads run it,
// so autotune settles below the knee. On an RTX 4090 a compressed entry is 2 percent faster with it
// and level with that mode. A run of header lines and stored entries keeps the tuned count, which is
// what the former hash-modes 12500 and 23700 had.

#define RAR30_THREADS_GPU 512
#define RAR30_THREADS_CPU 1

static char *module_jit_build_options (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra, MAYBE_UNUSED const hashes_t *hashes, MAYBE_UNUSED const hc_device_param_t *device_param)
{
  // FORCED_THREAD_COUNT sets the minimum and maximum together, so leaving it out is what lets -T through.

  if (user_options->kernel_threads_chgd == true) return NULL;

  bool packed = false;

  for (u32 i = 0; i < hashes->salts_cnt; i++)
  {
    const rar30_hook_salt_t *rar30 = (const rar30_hook_salt_t *) ((const u8 *) hashes->hook_salts_buf + ((u64) i * hashconfig->hook_salt_size));

    if ((rar30->type == 1) && (rar30->method != 0x30)) packed = true;
  }

  if (packed == false) return NULL;

  const u32 threads = (device_param->opencl_device_type & CL_DEVICE_TYPE_CPU) ? RAR30_THREADS_CPU : RAR30_THREADS_GPU;

  char *jit_build_options = NULL;

  hc_asprintf (&jit_build_options, "-D FORCED_THREAD_COUNT=%u", threads);

  return jit_build_options;
}

static u32 module_kernel_loops_min (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const u32 kernel_loops_min = RAR30_ROUNDS / 16;

  return kernel_loops_min;
}

static u32 module_kernel_loops_max (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const u32 kernel_loops_max = RAR30_ROUNDS / 16;

  return kernel_loops_max;
}

static u32 module_pw_max (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const bool optimized_kernel = (hashconfig->opti_type & OPTI_TYPE_OPTIMIZED_KERNEL);

  u32 pw_max = 128;

  if (optimized_kernel == true)
  {
    pw_max = 20;
  }

  return pw_max;
}

static const char *module_benchmark_mask (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const char *mask = "?l?l?l?l?l";

  return mask;
}

static u64 module_hook_extra_param_size (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  return (u64) sizeof (rar30_hook_extra_t);
}

static bool module_hook_extra_param_init (MAYBE_UNUSED hashcat_ctx_t *hashcat_ctx, MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra, MAYBE_UNUSED const folder_config_t *folder_config, MAYBE_UNUSED const backend_ctx_t *backend_ctx, void *hook_extra_param)
{
  memset (hook_extra_param, 0, sizeof (rar30_hook_extra_t));

  rar30_hook_extra_t *extra = (rar30_hook_extra_t *) hook_extra_param;

  extra->hook_salt_size = hashconfig->hook_salt_size;

  return true;
}

static bool module_hook_extra_param_term (MAYBE_UNUSED hashcat_ctx_t *hashcat_ctx, MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra, MAYBE_UNUSED const folder_config_t *folder_config, MAYBE_UNUSED const backend_ctx_t *backend_ctx, void *hook_extra_param)
{
  rar30_hook_extra_t *extra = (rar30_hook_extra_t *) hook_extra_param;

  for (u32 d = 0; d < DEVICES_MAX; d++)
  {
    rar30_work_t *work = &extra->work[d];

    rar_work_term (&work->work);

    rar30_buffers_free (&work->buffers);

    work->buffers_tried = false;
  }

  rar_work_report (hashcat_ctx, user_options, "RAR 3.0");

  return true;
}

// Hook23: CPU-side verification of a type=1 hash. The kernel exported the AES key and IV. A stored
// entry is decrypted and its CRC32 compared. A compressed entry is decrypted as far as the RAR 3.0
// decoder reads it, unpacked, and the CRC32 of the unpacked data compared. Nothing else counts as
// a match.

static void module_hook23 (hc_device_param_t *device_param, const void *hook_extra_param, const void *hook_salts_buf, const u32 salt_pos, const u64 pw_pos)
{
  rar30_hook_t *hook_items = (rar30_hook_t *) device_param->hooks_buf;
  rar30_hook_t *hook_item = &hook_items[pw_pos];

  // The interface hands this over as const, but it belongs to this module and this hook thread.

  rar30_hook_extra_t *shared = (rar30_hook_extra_t *) hook_extra_param;

  const rar30_hook_salt_t *rar30 = (const rar30_hook_salt_t *) ((const u8 *) hook_salts_buf + ((u64) salt_pos * shared->hook_salt_size));

  hook_item->hook_success = 0;

  if (rar30->type != 1) return;

  const u32 data_len = rar30->data_len;

  if ((data_len < 16) || (data_len > RAR30_DATA_MAX)) return;

  rar30_work_t *extra = &shared->work[device_param->device_id];

  u8 *stream = rar_work_plain (&extra->work, RAR30_DATA_MAX + 16);

  if (stream == NULL) return;

  // The kernel exports the key byte-swapped for its own AES. The host AES wants the SHA-1 words as
  // they are.

  u32 key[4];

  key[0] = byte_swap_32 (hook_item->ukey[0]);
  key[1] = byte_swap_32 (hook_item->ukey[1]);
  key[2] = byte_swap_32 (hook_item->ukey[2]);
  key[3] = byte_swap_32 (hook_item->ukey[3]);

  rar_aes_t aes;

  rar_aes_init (&aes, (const u8 *) key, 16);

  u32 chain[4];

  chain[0] = hook_item->iv[0];
  chain[1] = hook_item->iv[1];
  chain[2] = hook_item->iv[2];
  chain[3] = hook_item->iv[3];

  if (rar30->method == 0x30)
  {
    if (rar30->unpack_size > data_len) return;

    const u32 stored_crc32 = rar_cbc_crc32 (&aes, chain, rar30->data, data_len, rar30->unpack_size, stream);

    if (stored_crc32 == rar30->crc32) hook_item->hook_success = 1;

    return;
  }

  // Compressed. The first block decides nearly every candidate before anything else is decrypted.

  rar_cbc_decrypt (&aes, chain, rar30->data, stream, 16);

  if (rar30_first_block_ok (stream) == false) return;

  // The decoder state buffers, all a fixed size. Try them once. A candidate that comes this far
  // without them cannot be tested.

  if ((extra->buffers.ready == false) && (extra->buffers_tried == false))
  {
    extra->buffers_tried = true;

    rar30_buffers_ready (&extra->buffers);
  }

  if (extra->buffers.ready == false)
  {
    extra->work.no_memory_cnt++;

    return;
  }

  // The decoder gets the first block and has the rest decrypted as it reads on, which for nearly
  // every candidate that comes this far ends within a few hundred bytes.

  rar_cbc_source_t source;
  rar_input_t      input;

  rar_cbc_input (&input, &source, &aes, rar30->data, stream, data_len);

  u32  crc32       = 0;
  bool unsupported = false;

  const bool ok = rar30_unpack (&extra->buffers, &input, rar30->unpack_size, &crc32, &unsupported);

  if ((ok == true) && (crc32 == rar30->crc32)) hook_item->hook_success = 1;

  if (unsupported == true) extra->work.unsupported_cnt++;

  // The PPM model memory, which only a stream whose first block is PPM reaches. Its allocator does
  // not retry a size that already failed, so an LZ candidate, which never asks for it, is unaffected.

  if (extra->buffers.ppm_heap.no_memory == true) extra->work.no_memory_cnt++;
}

// $rar$30$*type*salt*crc*ps*us*method*data$/rar$, numbers in hex, or a $RAR3$ line of the former
// modes: $RAR3$*0*salt*data from 12500, $RAR3$*1*salt*crc*ps*us*1*data*method from 23700 and 23800,
// with the sizes and the method (30 to 35) in decimal and the CRC32 as the four bytes of the file
// header in their order. Both forms carry the same values and are checked and stored alike.

static int module_hash_decode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED void *digest_buf, MAYBE_UNUSED salt_t *salt, MAYBE_UNUSED void *esalt_buf, MAYBE_UNUSED void *hook_salt_buf, MAYBE_UNUSED hashinfo_t *hash_info, const char *line_buf, MAYBE_UNUSED const int line_len)
{
  u32 *digest = (u32 *) digest_buf;

  rar30_hook_salt_t *hook_salt = (rar30_hook_salt_t *) hook_salt_buf;

  // Only what is in front of the data: data_len says how much of the data counts.

  memset (hook_salt, 0, sizeof (rar30_hook_salt_t));

  const u64 room = hashconfig->hook_salt_size - sizeof (rar30_hook_salt_t);

  hc_token_t token;

  memset (&token, 0, sizeof (hc_token_t));

  u32 type        = 0;
  u32 crc32       = 0;
  u64 pack_size   = 0;
  u64 unpack_size = 0;
  u32 method      = 0;

  bool old_format = false;

  const u8 *salt_pos = NULL;
  const u8 *data_pos = NULL;

  u32 data_hex_len = 0;

  if ((line_len > 8) && (strncmp (line_buf, SIGNATURE_RAR30, 8) == 0))
  {
    if ((line_len < 14) || (memcmp (&line_buf[line_len - 6], SIGNATURE_RAR_STOP, 6) != 0)) return (PARSER_SIGNATURE_UNMATCHED);

    token.token_cnt = 8;

    token.signatures_cnt    = 1;
    token.signatures_buf[0] = SIGNATURE_RAR30;

    token.sep[0]     = '*';
    token.len[0]     = 8;
    token.attr[0]    = TOKEN_ATTR_FIXED_LENGTH
                     | TOKEN_ATTR_VERIFY_SIGNATURE;

    // type
    token.sep[1]     = '*';
    token.len[1]     = 1;
    token.attr[1]    = TOKEN_ATTR_FIXED_LENGTH
                     | TOKEN_ATTR_VERIFY_DIGIT;

    // salt
    token.sep[2]     = '*';
    token.len[2]     = 16;
    token.attr[2]    = TOKEN_ATTR_FIXED_LENGTH
                     | TOKEN_ATTR_VERIFY_HEX;

    // crc
    token.sep[3]     = '*';
    token.len[3]     = 8;
    token.attr[3]    = TOKEN_ATTR_FIXED_LENGTH
                     | TOKEN_ATTR_VERIFY_BASE16;

    // ps
    token.sep[4]     = '*';
    token.len_min[4] = 1;
    token.len_max[4] = 8;
    token.attr[4]    = TOKEN_ATTR_VERIFY_LENGTH
                     | TOKEN_ATTR_VERIFY_BASE16;

    // us
    token.sep[5]     = '*';
    token.len_min[5] = 1;
    token.len_max[5] = 8;
    token.attr[5]    = TOKEN_ATTR_VERIFY_LENGTH
                     | TOKEN_ATTR_VERIFY_BASE16;

    // method, 0 on a type 0 line and 30 to 35 on a type 1 line
    token.sep[6]     = '*';
    token.len_min[6] = 1;
    token.len_max[6] = 2;
    token.attr[6]    = TOKEN_ATTR_VERIFY_LENGTH
                     | TOKEN_ATTR_VERIFY_BASE16;

    // data
    token.len_min[7] = 32;
    token.len_max[7] = RAR30_DATA_MAX * 2;
    token.attr[7]    = TOKEN_ATTR_VERIFY_LENGTH
                     | TOKEN_ATTR_VERIFY_HEX;

    const int rc_tokenizer = input_tokenizer ((const u8 *) line_buf, line_len - 6, &token);

    if (rc_tokenizer != PARSER_OK) return (rc_tokenizer);

    type        = (u32) (token.buf[1][0] - '0');
    crc32       = (u32) hc_strtoull ((const char *) token.buf[3], NULL, 16);
    pack_size   = hc_strtoull ((const char *) token.buf[4], NULL, 16);
    unpack_size = hc_strtoull ((const char *) token.buf[5], NULL, 16);
    method      = (u32) hc_strtoull ((const char *) token.buf[6], NULL, 16);

    salt_pos     = token.buf[2];
    data_pos     = token.buf[7];
    data_hex_len = (u32) token.len[7];
  }
  else
  {
    // rar2john and the tools made from it end a $RAR3$ line with fields of their own behind a
    // colon, :type::::archive_name or :type::file_name, which the hash stops in front of. Nothing in
    // the hash itself is a colon.

    int old_len = line_len;

    for (int i = 0; i < line_len; i++)
    {
      if (line_buf[i] != ':') continue;

      old_len = i;

      break;
    }

    if ((old_len < 9) || (strncmp (line_buf, SIGNATURE_RAR3, 6) != 0)) return (PARSER_SIGNATURE_UNMATCHED);

    old_format = true;

    token.signatures_cnt    = 1;
    token.signatures_buf[0] = SIGNATURE_RAR3;

    token.sep[0]     = '*';
    token.len[0]     = 6;
    token.attr[0]    = TOKEN_ATTR_FIXED_LENGTH
                     | TOKEN_ATTR_VERIFY_SIGNATURE;

    // type
    token.sep[1]     = '*';
    token.len[1]     = 1;
    token.attr[1]    = TOKEN_ATTR_FIXED_LENGTH
                     | TOKEN_ATTR_VERIFY_DIGIT;

    // salt
    token.sep[2]     = '*';
    token.len[2]     = 16;
    token.attr[2]    = TOKEN_ATTR_FIXED_LENGTH
                     | TOKEN_ATTR_VERIFY_HEX;

    if (line_buf[7] == '0')
    {
      token.token_cnt = 4;

      // data, one or two encrypted blocks of the archive header
      token.len_min[3] = 32;
      token.len_max[3] = 64;
      token.attr[3]    = TOKEN_ATTR_VERIFY_LENGTH
                       | TOKEN_ATTR_VERIFY_HEX;

      const int rc_tokenizer = input_tokenizer ((const u8 *) line_buf, old_len, &token);

      if (rc_tokenizer != PARSER_OK) return (rc_tokenizer);

      type         = 0;
      salt_pos     = token.buf[2];
      data_pos     = token.buf[3];
      data_hex_len = (u32) token.len[3];
    }
    else if (line_buf[7] == '1')
    {
      token.token_cnt = 9;

      // crc, the file header bytes in their order
      token.sep[3]     = '*';
      token.len[3]     = 8;
      token.attr[3]    = TOKEN_ATTR_FIXED_LENGTH
                       | TOKEN_ATTR_VERIFY_HEX;

      // ps
      token.sep[4]     = '*';
      token.len_min[4] = 1;
      token.len_max[4] = 7;
      token.attr[4]    = TOKEN_ATTR_VERIFY_LENGTH
                       | TOKEN_ATTR_VERIFY_DIGIT;

      // us
      token.sep[5]     = '*';
      token.len_min[5] = 1;
      token.len_max[5] = 10;
      token.attr[5]    = TOKEN_ATTR_VERIFY_LENGTH
                       | TOKEN_ATTR_VERIFY_DIGIT;

      // 1: the data is in the line
      token.sep[6]     = '*';
      token.len[6]     = 1;
      token.attr[6]    = TOKEN_ATTR_FIXED_LENGTH
                       | TOKEN_ATTR_VERIFY_DIGIT;

      // data
      token.sep[7]     = '*';
      token.len_min[7] = 32;
      token.len_max[7] = RAR30_DATA_MAX * 2;
      token.attr[7]    = TOKEN_ATTR_VERIFY_LENGTH
                       | TOKEN_ATTR_VERIFY_HEX;

      // method
      token.len[8]     = 2;
      token.attr[8]    = TOKEN_ATTR_FIXED_LENGTH
                       | TOKEN_ATTR_VERIFY_DIGIT;

      const int rc_tokenizer = input_tokenizer ((const u8 *) line_buf, old_len, &token);

      if (rc_tokenizer != PARSER_OK) return (rc_tokenizer);

      if (token.buf[6][0] != '1') return (PARSER_SALT_VALUE);

      const u32 method_dec = (u32) hc_strtoul ((const char *) token.buf[8], NULL, 10);

      if ((method_dec < 30) || (method_dec > 35)) return (PARSER_SALT_VALUE);

      type        = 1;
      crc32       = hex_to_u32 (token.buf[3]);
      pack_size   = hc_strtoul ((const char *) token.buf[4], NULL, 10);
      unpack_size = hc_strtoul ((const char *) token.buf[5], NULL, 10);
      method      = 0x30 + (method_dec - 30);

      salt_pos     = token.buf[2];
      data_pos     = token.buf[7];
      data_hex_len = (u32) token.len[7];
    }
    else
    {
      return (PARSER_SIGNATURE_UNMATCHED);
    }
  }

  if (type > 1) return (PARSER_SALT_VALUE);

  salt->salt_buf[0] = hex_to_u32 (salt_pos + 0);
  salt->salt_buf[1] = hex_to_u32 (salt_pos + 8);

  salt->salt_iter = RAR30_ROUNDS;

  hook_salt->type       = type;
  hook_salt->old_format = (old_format == true) ? 1 : 0;

  if (type == 0)
  {
    // Header encryption: one or two encrypted blocks to check, in the kernel.

    if ((data_hex_len != 32) && (data_hex_len != 64)) return (PARSER_CT_LENGTH);

    for (u32 i = 0, j = 0; j < data_hex_len; i += 1, j += 8)
    {
      salt->salt_buf[2 + i] = byte_swap_32 (hex_to_u32 (&data_pos[j]));
    }

    salt->salt_len = 8 + (data_hex_len / 2);

    digest[0] = 0xc43d7b00;
    digest[1] = 0x40070000;
    digest[2] = 0;
    digest[3] = 0;

    if (data_hex_len == 64)
    {
      digest[0] = 0;
      digest[1] = 0;
    }

    return (PARSER_OK);
  }

  // File encryption: the entry is verified on the host.

  const u32 data_bytes = data_hex_len / 2;

  if ((method < 0x30) || (method > 0x35)) return (PARSER_SALT_VALUE);

  // AES-128-CBC works on whole blocks, and the hash has to carry the whole entry: the CRC32 covers
  // every byte of it, so a shorter line could never confirm a password.

  if ((data_bytes < 16) || ((data_bytes % 16) != 0)) return (PARSER_SALT_LENGTH);
  if (data_bytes > RAR30_DATA_MAX) return (PARSER_SALT_LENGTH);

  // More than a hook salt of this run holds, so not one of the hashes this run is about.

  if (data_bytes > room) return (PARSER_SALT_LENGTH);
  if (pack_size != data_bytes) return (PARSER_SALT_LENGTH);

  // An empty file has nothing to check a password against.

  if (unpack_size == 0) return (PARSER_SALT_VALUE);
  if (unpack_size > 0xffffffff) return (PARSER_SALT_VALUE);

  if ((method == 0x30) && (unpack_size > data_bytes)) return (PARSER_SALT_VALUE);

  hook_salt->crc32       = crc32;
  hook_salt->pack_size   = (u32) pack_size;
  hook_salt->unpack_size = (u32) unpack_size;
  hook_salt->method      = method;
  hook_salt->data_len    = data_bytes;

  for (u32 i = 0; i < data_bytes; i++) hook_salt->data[i] = hex_to_u8 (&data_pos[i * 2]);

  // The 8 salt bytes go to the key derivation. Files of one archive can share them, and each hash
  // is verified against its own entry, so two words past the salt keep such hashes apart instead of
  // merging them into one.

  salt->salt_len = 8;

  salt->salt_buf[14] = crc32;
  salt->salt_buf[15] = cpu_crc32_buffer (hook_salt->data, data_bytes);

  // The kernel writes a fixed digest that always matches; the hook decides.

  digest[0] = 1;
  digest[1] = 0;
  digest[2] = 0;
  digest[3] = 0;

  return (PARSER_OK);
}

static int module_hash_encode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const void *digest_buf, MAYBE_UNUSED const salt_t *salt, MAYBE_UNUSED const void *esalt_buf, MAYBE_UNUSED const void *hook_salt_buf, MAYBE_UNUSED const hashinfo_t *hash_info, char *line_buf, MAYBE_UNUSED const int line_size)
{
  const rar30_hook_salt_t *hook_salt = (const rar30_hook_salt_t *) hook_salt_buf;

  // A line that came in the form of the former modes 23700 and 23800 goes out in it.

  if ((hook_salt != NULL) && (hook_salt->type == 1) && (hook_salt->old_format == 1))
  {
    int line_len = snprintf (line_buf, line_size, "%s*1*%08x%08x*%08x*%u*%u*1*",
        SIGNATURE_RAR3,
        byte_swap_32 (salt->salt_buf[0]),
        byte_swap_32 (salt->salt_buf[1]),
        byte_swap_32 (hook_salt->crc32),
        hook_salt->pack_size,
        hook_salt->unpack_size);

    if ((u64) line_len + ((u64) hook_salt->data_len * 2) + 8 >= (u64) line_size) return 0;

    line_len += hex_encode (hook_salt->data, (int) hook_salt->data_len, (u8 *) &line_buf[line_len]);

    line_len += snprintf (&line_buf[line_len], line_size - line_len, "*%u", 30 + (hook_salt->method - 0x30));

    return line_len;
  }

  if ((hook_salt != NULL) && (hook_salt->type == 1))
  {
    int line_len = snprintf (line_buf, line_size, "%s*1*%08x%08x*%08x*%x*%x*%x*",
        SIGNATURE_RAR30,
        byte_swap_32 (salt->salt_buf[0]),
        byte_swap_32 (salt->salt_buf[1]),
        hook_salt->crc32,
        hook_salt->pack_size,
        hook_salt->unpack_size,
        hook_salt->method);

    if ((u64) line_len + ((u64) hook_salt->data_len * 2) + 8 >= (u64) line_size) return 0;

    line_len += hex_encode (hook_salt->data, (int) hook_salt->data_len, (u8 *) &line_buf[line_len]);

    line_len += snprintf (&line_buf[line_len], line_size - line_len, "%s", SIGNATURE_RAR_STOP);

    return line_len;
  }

  const u32 crypted_words = (salt->salt_len - 8) / 4;

  const bool old_format = ((hook_salt != NULL) && (hook_salt->old_format == 1));

  int line_len = 0;

  if (old_format == true)
  {
    line_len = snprintf (line_buf, line_size, "%s*0*%08x%08x*",
        SIGNATURE_RAR3,
        byte_swap_32 (salt->salt_buf[0]),
        byte_swap_32 (salt->salt_buf[1]));
  }
  else
  {
    line_len = snprintf (line_buf, line_size, "%s*0*%08x%08x*c43d7b00*%x*%x*0*",
        SIGNATURE_RAR30,
        byte_swap_32 (salt->salt_buf[0]),
        byte_swap_32 (salt->salt_buf[1]),
        crypted_words * 4,
        crypted_words * 4);
  }

  for (u32 i = 0; i < crypted_words; i++)
  {
    line_len += snprintf (&line_buf[line_len], line_size - line_len, "%08x", salt->salt_buf[2 + i]);
  }

  if (old_format == false)
  {
    line_len += snprintf (&line_buf[line_len], line_size - line_len, "%s", SIGNATURE_RAR_STOP);
  }

  return line_len;
}

void module_init (module_ctx_t *module_ctx)
{
  module_init_common (module_ctx);

  // The tables and what the processor has are shared by the hook threads, so they are set up here,
  // once, before any of those runs.

  rar_crc32_init ();
  rar_cpu_init ();

  module_ctx->module_benchmark_mask           = module_benchmark_mask;
  module_ctx->module_hash_decode              = module_hash_decode;
  module_ctx->module_hash_encode              = module_hash_encode;
  module_ctx->module_hook23                   = module_hook23;
  module_ctx->module_hook_extra_param_size    = module_hook_extra_param_size;
  module_ctx->module_hook_extra_param_init    = module_hook_extra_param_init;
  module_ctx->module_hook_extra_param_term    = module_hook_extra_param_term;
  module_ctx->module_hook_salt_size           = module_hook_salt_size;
  module_ctx->module_hook_size                = module_hook_size;
  module_ctx->module_jit_build_options        = module_jit_build_options;
  module_ctx->module_kern_bits                = module_kern_bits;
  module_ctx->module_kernel_loops_max         = module_kernel_loops_max;
  module_ctx->module_kernel_loops_min         = module_kernel_loops_min;
  module_ctx->module_length_sort              = module_length_sort;
  module_ctx->module_pw_max                   = module_pw_max;
  module_ctx->module_tmp_size                 = module_tmp_size;
  module_ctx->module_unstable_warning         = module_unstable_warning;
  module_ctx->module_usage_notice             = module_usage_notice;
}
