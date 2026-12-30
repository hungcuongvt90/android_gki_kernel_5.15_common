// SPDX-License-Identifier: GPL-2.0-only
/* Round-trip the compiled compressor, including both table-size paths. */
#include <linux/init.h>
#include <linux/lz4.h>
#include <linux/module.h>
#include <linux/slab.h>
#include <linux/vmalloc.h>

static int __init lz4check_init(void)
{
	static const unsigned int sizes[] = { 0, 1, 12, 64, 4096, 65535, 65536, 131072 };
	char *source, *compressed, *decoded;
	void *workspace;
	unsigned int i, pattern, size, n, state;
	int length, result = -ENOMEM;

	source = vzalloc(131072);
	compressed = vzalloc(LZ4_compressBound(131072));
	decoded = vzalloc(131072);
	workspace = vzalloc(LZ4_MEM_COMPRESS);
	if (!source || !compressed || !decoded || !workspace)
		goto out;
	result = -EINVAL;
	for (pattern = 0; pattern < 3; ++pattern) {
		state = 1;
		for (n = 0; n < 131072; ++n) {
			state = state * 1664525U + 1013904223U;
			source[n] = pattern == 0 ? 0 :
				(pattern == 1 ? n % 251 : state >> 24);
		}
		for (i = 0; i < ARRAY_SIZE(sizes); ++i) {
			size = sizes[i];
			memset(workspace, 0, LZ4_MEM_COMPRESS);
			memset(decoded, 0xa5, 131072);
			length = LZ4_compress_default(source, compressed, size,
					      LZ4_compressBound(size), workspace);
			if (length <= 0 ||
			    LZ4_decompress_safe(compressed, decoded, length, size) != size ||
			    memcmp(source, decoded, size)) {
				pr_err("FAIL ISHTAR LZ4 pattern=%u size=%u\n", pattern, size);
				goto out;
			}
		}
	}
	pr_info("PASS ISHTAR LZ4 24 kernel round trips\n");
	result = 0;
out:
	vfree(workspace);
	vfree(decoded);
	vfree(compressed);
	vfree(source);
	return result;
}

static void __exit lz4check_exit(void)
{
}

module_init(lz4check_init);
module_exit(lz4check_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Ishtar CI LZ4 round-trip verification");
