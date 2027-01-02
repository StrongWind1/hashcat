/**
 * Author......: See docs/credits.txt
 * License.....: MIT
 */

#ifndef HC_EXT_ZSTD_H
#define HC_EXT_ZSTD_H

#include "dynloader.h"

// What hashcat asks libzstd for, beside what it asks zlib for in ext_zlib.h and liblzma for in
// ext_lzma.h. zstd is one library, one format and one compressor, which makes it the plainest of
// the three: no container to pick apart and no second name for the same thing.
//
// It is opened at runtime with dlopen rather than linked, so a box needs the runtime library and
// not the development package. That gap is wider here than for the other two: a great many
// distributions install libzstd.so.1 as a dependency of something else while shipping no zstd
// development package at all, which is exactly the case a linked build cannot serve.

// A decompression stream is a pointer libzstd hands back and hashcat only hands to libzstd again.

typedef void *hc_zstd_dstream_t;

// These two libzstd reads and writes, so they carry its layout. Both are three words and have been
// since the streaming interface was declared stable in 1.0.

typedef struct hc_zstd_inbuf
{
  const void *src;
  size_t      size;
  size_t      pos;

} hc_zstd_inbuf;

typedef struct hc_zstd_outbuf
{
  void   *dst;
  size_t  size;
  size_t  pos;

} hc_zstd_outbuf;

// The first four bytes of a .zst file, little endian on disk as 28 b5 2f fd.

#define HC_ZSTD_MAGIC 0xfd2fb528

// The largest window a frame may ask for, as a power of 2. The library stops at 27 unless it is told
// otherwise, and 31 is the most it takes, 30 where a pointer has 32 bits.

#define HC_ZSTD_D_WINDOW_LOG_MAX 100
#define HC_ZSTD_WINDOW_LOG_MAX   ((sizeof (size_t) == 8) ? 31 : 30)

// The error codes that are not the fault of the data, from zstd_errors.h.

#define HC_ZSTD_ERROR_WINDOW_TOO_LARGE  16
#define HC_ZSTD_ERROR_MEMORY_ALLOCATION 64

// What hc_zstd_decompress () has to say about a stream.

#define HC_ZSTD_DONE      0
#define HC_ZSTD_BAD       1
#define HC_ZSTD_NO_MEMORY 2
#define HC_ZSTD_NO_WINDOW 3

typedef struct hc_zstd_lib
{
  hc_zstd_dstream_t (*ZSTD_createDStream)    (void);
  size_t            (*ZSTD_freeDStream)      (hc_zstd_dstream_t zds);
  size_t            (*ZSTD_initDStream)      (hc_zstd_dstream_t zds);
  size_t            (*ZSTD_decompressStream) (hc_zstd_dstream_t zds, hc_zstd_outbuf *output, hc_zstd_inbuf *input);
  unsigned int      (*ZSTD_isError)          (size_t code);
  const char       *(*ZSTD_getErrorName)     (size_t code);

  // the first is in the library since 1.4.0, both are NULL where they are missing

  size_t            (*ZSTD_DCtx_setParameter) (hc_zstd_dstream_t zds, int param, int value);
  int               (*ZSTD_getErrorCode)      (size_t code);

  hc_dynlib_t lib;

} hc_zstd_lib_t;

void hc_zstd_boot     (void);
void hc_zstd_shutdown (void);

const hc_zstd_lib_t *hc_zstd       (void);
const char          *hc_zstd_error (void);
const char          *hc_zstd_hint  (void);

// A plugin calls these instead of libzstd, so libzstd's own interface stays in the core. A 7-Zip
// archive holds zstd frames when its coder is 0x04f71101.
//
// hc_zstd_decompress () returns HC_ZSTD_DONE once out_len bytes are out, frame after frame, skippable
// frames included, and it stops there, so bytes after them are left unread and are not an error. A
// stream that ends before out_len bytes is HC_ZSTD_BAD. So is a missing library, the same as a decode
// failure, so a plugin that needs zstd should refuse the hash at parse time when
// hc_zstd_available () is false rather than discovering it later on every candidate. With
// HC_ZSTD_NO_MEMORY and HC_ZSTD_NO_WINDOW nothing is known about the stream.

HC_PLUGIN_API bool hc_zstd_available  (void);
HC_PLUGIN_API int  hc_zstd_decompress (const unsigned char *in, const size_t in_len, unsigned char *out, const size_t out_len);

#endif // HC_EXT_ZSTD_H
