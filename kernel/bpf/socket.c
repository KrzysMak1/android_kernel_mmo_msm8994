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
#include <linux/skbuff.h>
#include <net/af_unix.h>
#include <net/sock.h>
#include "ebpf.h"

/* The existing verifier only permits a whole, initialized BPF stack slice
 * here, with a known positive length. No packet data or headers are changed.
 */
static u64 bpf_skb_load_bytes(u64 r1, u64 offset, u64 r3, u64 length, u64 r5)
{
	const struct sk_buff *skb = (const struct sk_buff *)(unsigned long)r1;
	void *to = (void *)(unsigned long)r3;

	if (unlikely(!length || length > MAX_BPF_STACK))
		return -EFAULT;

	/* skb_copy_bits() takes signed int offsets and sizes in this tree. */
	if (unlikely(skb->len > INT_MAX || length > skb->len ||
		     offset > skb->len - length) ||
	    skb_copy_bits(skb, (int)offset, to, (int)length))
		goto fault;
	return 0;

fault:
	memset(to, 0, (size_t)length);
	return -EFAULT;
}

static const struct bpf_func_proto bpf_skb_load_bytes_proto = {
	.func = bpf_skb_load_bytes,
	.gpl_only = false,
	.ret_type = RET_INTEGER,
	.arg1_type = ARG_PTR_TO_CTX,
	.arg2_type = ARG_ANYTHING,
	.arg3_type = ARG_PTR_TO_STACK,
	.arg4_type = ARG_CONST_STACK_SIZE,
};

/* The vendor skb accounts for send ownership via sock_wfree; edemux
 * holds its own reference. AF_UNIX can wrap the same send accounting.
 */
static u64 bpf_get_socket_uid(u64 r1, u64 r2, u64 r3, u64 r4, u64 r5)
{
	const struct sk_buff *skb = (const struct sk_buff *)(unsigned long)r1;
	struct sock *sk = skb->sk;
	uid_t uid = overflowuid;

	if (!sk || (skb->destructor != sock_wfree &&
		    skb->destructor != sock_edemux &&
		    !unix_skb_has_sender(skb)) || !sk_fullsock(sk))
		return uid;

	/* Match inode lifetime protection in sock_i_uid(), but never
	 * substitute GLOBAL_ROOT_UID for an orphaned socket.
	 */
	read_lock_bh(&sk->sk_callback_lock);
	if (sk->sk_socket)
		uid = from_kuid_munged(sock_net(sk)->user_ns,
				       SOCK_INODE(sk->sk_socket)->i_uid);
	read_unlock_bh(&sk->sk_callback_lock);
	return uid;
}

static const struct bpf_func_proto bpf_get_socket_uid_proto = {
	.func = bpf_get_socket_uid,
	.gpl_only = false,
	.ret_type = RET_INTEGER,
	.arg1_type = ARG_PTR_TO_CTX,
};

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
	case BPF_FUNC_skb_load_bytes:
		return &bpf_skb_load_bytes_proto;
	case BPF_FUNC_get_socket_uid:
		return &bpf_get_socket_uid_proto;
	default:
		return NULL;
	}
}

static bool sk_filter_is_valid_access(int off, int size, enum bpf_access_type type)
{
	return type == BPF_READ && size == sizeof(__u32) &&
	       (off == offsetof(struct __sk_buff, len) ||
		off == offsetof(struct __sk_buff, protocol) ||
		off == offsetof(struct __sk_buff, mark));
}

static u32 sk_filter_convert_ctx_access(int dst, int src, int off,
					struct bpf_insn *insn)
{
	BUILD_BUG_ON(FIELD_SIZEOF(struct sk_buff, len) != sizeof(__u32));
	BUILD_BUG_ON(FIELD_SIZEOF(struct sk_buff, protocol) != sizeof(__be16));
	BUILD_BUG_ON(FIELD_SIZEOF(struct sk_buff, mark) != sizeof(__u32));

	switch (off) {
	case offsetof(struct __sk_buff, len):
		*insn = BPF_LDX_MEM(BPF_W, dst, src, offsetof(struct sk_buff, len));
		return 1;
	case offsetof(struct __sk_buff, protocol):
		/* Preserve network byte order; LDX_H zero-extends the __be16. */
		*insn = BPF_LDX_MEM(BPF_H, dst, src,
				    offsetof(struct sk_buff, protocol));
		return 1;
	case offsetof(struct __sk_buff, mark):
		*insn = BPF_LDX_MEM(BPF_W, dst, src, offsetof(struct sk_buff, mark));
		return 1;
	default:
		return 0;
	}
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
