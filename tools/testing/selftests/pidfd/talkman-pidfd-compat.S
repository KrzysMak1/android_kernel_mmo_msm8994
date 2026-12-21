/* SPDX-License-Identifier: GPL-2.0 */
/* AArch32 EABI syscall smoke, run ONLY by the disposable guest init. */
	.syntax unified
	.arm
	.text
	.global _start
_start:
	/* Fail closed outside the guest harness: argc=2 and argument "V". */
	ldr	r0, [sp]
	cmp	r0, #2
	bne	fail
	ldr	r0, [sp, #8]
	ldrb	r1, [r0]
	cmp	r1, #'V'
	bne	fail
	ldrb	r1, [r0, #1]
	cmp	r1, #0
	bne	fail

	ldr	r0, =uname_buffer
	mov	r7, #122		/* uname */
	svc	#0
	cmp	r0, #0
	bne	fail
	ldr	r0, =uname_buffer + 130	/* release, after two 65-byte strings */
	ldr	r1, =release_prefix
	mov	r2, #(release_end - release_prefix)
verify_release:
	ldrb	r3, [r0], #1
	ldrb	r4, [r1], #1
	cmp	r3, r4
	bne	fail
	subs	r2, r2, #1
	bne	verify_release

	movw	r7, #423		/* intentionally unused in this kernel */
	mov	r0, #0
	svc	#0
	cmn	r0, #38			/* ENOSYS */
	bne	fail
	movw	r7, #425
	svc	#0
	cmn	r0, #38
	bne	fail

	mov	r7, #2			/* fork */
	svc	#0
	cmp	r0, #0
	blt	fail
	beq	child
	mov	r4, r0			/* only this newly created child */

	mov	r1, #0
	movw	r7, #434		/* pidfd_open */
	svc	#0
	cmp	r0, #0
	blt	fail
	mov	r5, r0
	mov	r1, #1			/* F_GETFD */
	mov	r7, #55			/* fcntl */
	svc	#0
	cmp	r0, #1			/* FD_CLOEXEC */
	bne	fail

	mov	r0, r5
	mov	r1, #0			/* signal permission check, no delivery */
	mov	r2, #0
	mov	r3, #0
	movw	r7, #424		/* pidfd_send_signal */
	svc	#0
	cmp	r0, #0
	bne	fail

	ldr	r6, =poll_entry
	str	r5, [r6]
	mov	r0, r6
	mov	r1, #1
	mov	r2, #0
	mov	r7, #168		/* poll, before the child exits */
	svc	#0
	cmp	r0, #0
	bne	fail

	mov	r0, r5
	mov	r1, #15			/* SIGTERM to owned child through pidfd */
	mov	r2, #0
	mov	r3, #0
	movw	r7, #424
	svc	#0
	cmp	r0, #0
	bne	fail

	mov	r0, r6
	mov	r1, #1
	movw	r2, #2000
	mov	r7, #168
	svc	#0
	cmp	r0, #1
	bne	fail
	ldrh	r0, [r6, #6]
	tst	r0, #1			/* POLLIN */
	beq	fail

	mov	r0, r4
	ldr	r1, =exit_status
	mov	r2, #0
	mov	r3, #0
	mov	r7, #114		/* wait4 */
	svc	#0
	cmp	r0, r4
	bne	fail
	ldr	r0, =exit_status
	ldr	r0, [r0]
	and	r0, r0, #127
	cmp	r0, #15
	bne	fail

	mov	r0, r5
	mov	r1, #0
	mov	r2, #0
	mov	r3, #0
	movw	r7, #424
	svc	#0
	cmn	r0, #3			/* ESRCH */
	bne	fail

	mov	r0, r5
	mov	r7, #6			/* close */
	svc	#0
	cmp	r0, #0
	bne	fail
	mov	r0, #1
	ldr	r1, =pass_text
	mov	r2, #(end_text - pass_text)
	mov	r7, #4			/* write */
	svc	#0
	mov	r0, #0
	b	exit
child:
	mov	r7, #29			/* pause until parent sends SIGTERM */
	svc	#0
	b	child
fail:
	mov	r0, #1
exit:
	mov	r7, #1
	svc	#0
	b	exit

	.section .rodata
pass_text:
	.ascii "VMPIDFD AArch32 real fork, fd, signal, poll, and syscall holes PASS\n"
end_text:
release_prefix:
	.ascii "3.10.108-qemu-pidfd"
release_end:
	.data
	.align 2
poll_entry:
	.word 0
	.hword 1
	.hword 0
exit_status:
	.word 0
	.bss
	.align 2
uname_buffer:
	.space 390
	.section .note.GNU-stack,"",%progbits
