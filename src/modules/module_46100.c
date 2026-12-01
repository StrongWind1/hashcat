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

#include <inttypes.h>

static const u32   ATTACK_EXEC    = ATTACK_EXEC_INSIDE_KERNEL;
static const u32   DGST_POS0      = 0;
static const u32   DGST_POS1      = 1;
static const u32   DGST_POS2      = 2;
static const u32   DGST_POS3      = 3;
static const u32   DGST_SIZE      = DGST_SIZE_4_4;
static const u32   HASH_CATEGORY  = HASH_CATEGORY_ARCHIVE;
static const char *HASH_NAME      = "ZipCrypto";
static const u64   KERN_TYPE      = 46100;
static const u32   OPTI_TYPE      = 0;
static const u64   OPTS_TYPE      = OPTS_TYPE_STOCK_MODULE
                                  | OPTS_TYPE_NATIVE_THREADS;
static const u32   SALT_TYPE      = SALT_TYPE_EMBEDDED;
static const char *ST_PASS        = "hashcat";
static const char *ST_HASH        = "$zip$1$*1*a8eedebcb5ef1b88b056e6ac/74*0*742eada9*36*36*4a5ff13279fbcab3e05f8bb2e5f2a1541a0726c2068d8425d89256ac7bfefa7dd3066c882bc9e0b05913e9e72ae1aa88beb741ea820c$/zip$";

#include "zip_traditional.c"

#include "hooks_common.c"

static bool module_unstable_warning (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra, MAYBE_UNUSED const hc_device_param_t *device_param)
{
  if ((device_param->opencl_platform_vendor_id == VENDOR_ID_APPLE) && (device_param->opencl_device_vendor_id == VENDOR_ID_AMD) && (device_param->opencl_device_type & CL_DEVICE_TYPE_GPU))
  {
    // Apple, OpenCL, AMD GPU: abort on the first kernel launch, signal 6, no output

    return true;
  }

  if ((device_param->opencl_platform_vendor_id == VENDOR_ID_APPLE) && (device_param->opencl_device_vendor_id == VENDOR_ID_INTEL_SDK) && (device_param->opencl_device_type & CL_DEVICE_TYPE_GPU))
  {
    // Apple, OpenCL, Intel GPU: the shader compiler does not come back from register allocation

    return true;
  }

  return false;
}

static u64 module_esalt_size (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  const u64 esalt_size = (const u64) sizeof (zip1_t);

  return esalt_size;
}

// The decoder costs every candidate several times what the rest of the kernel does, so it is
// compiled in only when a line that is loaded holds a deflate stream. The same goes one step
// further for lines that carry no data at all, the ones that rest on the check bytes of their
// headers: the whole data stage is left out of their build, which is worth a third of the speed.
//
// A stored member behind one header that names both check bytes, or behind two headers or more,
// is the third case. Such headers test 14 bits at the least (two check bytes that may come to two
// values each), so no more than one candidate in 16384 gets past them and their loop is nearly
// the whole cost here as well. When every line that is loaded is of that kind, the build
// (ZIP1_STORED) holds the CRC-32 of a stored member as its only data test, runs it in line without
// the queue, and tests the first header the short way (zip1_headers_early () in
// inc_zip_traditional.cl). The line of the self-test is a stored member, which every one of the
// builds can test.
//
// Neither that build nor the one without a data stage wants the native thread count the module
// asks for. On an RTX 4090 the first is 6 percent faster with 64 threads to a work group than
// with the native 32, which is what puts it level with the kernel of old mode 17210, and the
// second is 4 percent faster, 64 being what old mode 17230 ran with. A build cannot take
// OPTS_TYPE_NATIVE_THREADS off, but a thread count at the start of its options is applied after it.

#define ZIP1_STORED_BITS  14
#define ZIP1_FAST_THREADS 64

static char *module_jit_build_options (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra, MAYBE_UNUSED const hashes_t *hashes, MAYBE_UNUSED const hc_device_param_t *device_param)
{
  const zip1_t *zips = (const zip1_t *) hashes->esalts_buf;

  bool inflate = false;
  bool data    = false;
  bool stored  = true;

  for (u32 i = 0; i < hashes->digests_cnt; i++)
  {
    if ((zips[i].verify == ZIP1_VERIFY_INFLATE) || (zips[i].verify == ZIP1_VERIFY_PREFIX) || (zips[i].verify == ZIP1_VERIFY_OPEN)) inflate = true;

    if (zips[i].verify != ZIP1_VERIFY_NONE) data = true;

    if ((zips[i].verify != ZIP1_VERIFY_STORED) || (zip1_header_bits (&zips[i]) < ZIP1_STORED_BITS)) stored = false;
  }

  char *jit_build_options = NULL;

  // FORCED_THREAD_COUNT sets the minimum and maximum together, so leaving it out is what lets -T through.

  const bool gpu = (device_param->opencl_device_type & CL_DEVICE_TYPE_GPU) ? true : false;

  const bool threads = ((gpu == true) && (user_options->kernel_threads_chgd == false)) ? true : false;

  if (inflate == true)
  {
    hc_asprintf (&jit_build_options, "-D ZIP1_INFLATE");
  }
  else if (data == false)
  {
    if (threads == true)
    {
      hc_asprintf (&jit_build_options, "-D FORCED_THREAD_COUNT=%u -D ZIP1_NO_DATA", ZIP1_FAST_THREADS);
    }
    else
    {
      hc_asprintf (&jit_build_options, "-D ZIP1_NO_DATA");
    }
  }
  else if (stored == true)
  {
    if (threads == true)
    {
      hc_asprintf (&jit_build_options, "-D FORCED_THREAD_COUNT=%u -D ZIP1_STORED", ZIP1_FAST_THREADS);
    }
    else
    {
      hc_asprintf (&jit_build_options, "-D ZIP1_STORED");
    }
  }

  return jit_build_options;
}

static const char *module_usage_notice (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  return ZIP1_USAGE_NOTICE;
}

// The benchmark runs on a line of encryption headers and nothing else: eight of them with one
// check byte each, for the password of the self-test, as the example line of the former hash-mode
// 17230 is. Such a line has no data test, so the benchmark measures the build without a data
// stage, the speed a line of headers is cracked at. The self-test keeps ST_HASH, a stored member,
// because every build can test that one.

static const char *BENCHMARK_HASH = "$zip$1$*8*93ea4bd5e4e1fadc5cbf2226/9f*bc90d78010719d5f7171202c/81*d9f22827e5438a2d9307e74f/a3*e240b232eddc716d3887ab12/bd*0f7e636fa1283b969af14061/e6*28201d1bae45173487c9aebe/f8*7576ad5b057176ce5a781d3e/da*9ec32b26ee83e6d696eb7c47/c4*8*9f22d3c1*4b*28*$/zip$";

static salt_t *module_benchmark_salt (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  salt_t *salt = (salt_t *) hcmalloc (sizeof (salt_t));
  zip1_t *zip  = (zip1_t *) hcmalloc (sizeof (zip1_t));

  u32 digest[4];

  zip1_hash_decode (digest, salt, zip, BENCHMARK_HASH, (const int) strlen (BENCHMARK_HASH));

  hcfree (zip);

  return salt;
}

static void *module_benchmark_esalt (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra)
{
  salt_t *salt = (salt_t *) hcmalloc (sizeof (salt_t));
  zip1_t *zip  = (zip1_t *) hcmalloc (sizeof (zip1_t));

  u32 digest[4];

  zip1_hash_decode (digest, salt, zip, BENCHMARK_HASH, (const int) strlen (BENCHMARK_HASH));

  hcfree (salt);

  return zip;
}

static int module_hash_decode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED void *digest_buf, MAYBE_UNUSED salt_t *salt, MAYBE_UNUSED void *esalt_buf, MAYBE_UNUSED void *hook_salt_buf, MAYBE_UNUSED hashinfo_t *hash_info, const char *line_buf, MAYBE_UNUSED const int line_len)
{
  return zip1_hash_decode ((u32 *) digest_buf, salt, (zip1_t *) esalt_buf, line_buf, line_len);
}

static int module_hash_encode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const void *digest_buf, MAYBE_UNUSED const salt_t *salt, MAYBE_UNUSED const void *esalt_buf, MAYBE_UNUSED const void *hook_salt_buf, MAYBE_UNUSED const hashinfo_t *hash_info, char *line_buf, MAYBE_UNUSED const int line_size)
{
  return zip1_hash_encode ((const zip1_t *) esalt_buf, line_buf, line_size);
}

void module_init (module_ctx_t *module_ctx)
{
  module_init_common (module_ctx);

  module_ctx->module_benchmark_esalt          = module_benchmark_esalt;
  module_ctx->module_benchmark_salt           = module_benchmark_salt;
  module_ctx->module_esalt_size               = module_esalt_size;
  module_ctx->module_hash_decode              = module_hash_decode;
  module_ctx->module_hash_encode              = module_hash_encode;
  module_ctx->module_jit_build_options        = module_jit_build_options;
  module_ctx->module_unstable_warning         = module_unstable_warning;
  module_ctx->module_usage_notice             = module_usage_notice;
}
