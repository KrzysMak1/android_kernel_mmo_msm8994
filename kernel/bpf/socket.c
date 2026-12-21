/*
 * Linux Socket Filter - Kernel level socket filtering
 *
 * Based on the design of the Berkeley Packet Filter. The new
 * internal format has been designed by PLUMgrid:
 *
 *	Copyright (c) 2011 - 2014 PLUMgrid, http://plumgrid.com
 *
 * Authors:
 *
 *	Jay Schulist <jschlst@samba.org>
 *	Alexei Starovoitov <ast@plumgrid.com>
 *	Daniel Borkmann <dborkman@redhat.com>
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU General Public License
 * as published by the Free Software Foundation; either version
 * 2 of the License, or (at your option) any later version.
 *
 * Andi Kleen - Fix a few bad bugs and races.
 * Kris Katterjohn - Added many additional checks in bpf_check_classic()
 */
/* Restricted socket verifier operations adapted for Talkman. */
#include <linux/bpf.h>
#include "ebpf.h"

static const struct bpf_func_proto *
sk_filter_func_proto(enum bpf_func_id func_id)
{
	switch (func_id) {
	case BPF_FUNC_map_lookup_elem:
		return &bpf_map_lookup_elem_proto;
	case BPF_FUNC_map_update_elem:
		return &bpf_map_update_elem_proto;
	case BPF_FUNC_map_delete_elem:
		return &bpf_map_delete_elem_proto;
	case BPF_FUNC_ktime_get_boot_ns:
		return &bpf_ktime_get_boot_ns_proto;
	default:
		return NULL;
	}
}

static bool sk_filter_is_valid_access(int off, int size, enum bpf_access_type type)
{
	return type == BPF_READ && size == sizeof(__u32) &&
	       off == offsetof(struct __sk_buff, len);
}

static u32 sk_filter_convert_ctx_access(int dst, int src, int off,
					struct bpf_insn *insn)
{
	BUILD_BUG_ON(FIELD_SIZEOF(struct sk_buff, len) != 4);
	if (off != offsetof(struct __sk_buff, len))
		return 0;
	*insn = BPF_LDX_MEM(BPF_W, dst, src, offsetof(struct sk_buff, len));
	return 1;
}

static const struct bpf_verifier_ops sk_filter_ops = {
	.get_func_proto = sk_filter_func_proto,
	.is_valid_access = sk_filter_is_valid_access,
	.convert_ctx_access = sk_filter_convert_ctx_access,
};

static struct bpf_prog_type_list sk_filter_type __read_mostly = {
	.ops = &sk_filter_ops,
	.type = BPF_PROG_TYPE_SOCKET_FILTER,
};

static int __init register_sk_filter_ops(void)
{
	bpf_register_prog_type(&sk_filter_type);
	return 0;
}
late_initcall(register_sk_filter_ops);

unsigned int sk_run_ebpf(const struct sk_buff *skb, const struct bpf_prog *prog)
{
	unsigned int ret;

	/* Helpers may return a local per-CPU pointer live until program exit. */
	preempt_disable();
	ret = BPF_PROG_RUN(prog, skb);
	preempt_enable();
	return ret;
}
EXPORT_SYMBOL_GPL(sk_run_ebpf);
