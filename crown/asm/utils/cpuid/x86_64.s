

.hidden	OPENSSL_cpuid_setup
.section	.init
	call	OPENSSL_cpuid_setup

.hidden	OPENSSL_ia32cap_P
.comm	OPENSSL_ia32cap_P,40,4
.text	

.globl	OPENSSL_atomic_add
.type	OPENSSL_atomic_add,@function
.align	16
OPENSSL_atomic_add:
.cfi_startproc	
.byte	243,15,30,250
	movl	(%rdi),%eax
.Lutils_cpuid_x86_64_ts_spin:	leaq	(%rsi,%rax,1),%r8
.byte	0xf0
	cmpxchgl	%r8d,(%rdi)
	jne	.Lutils_cpuid_x86_64_ts_spin
	movl	%r8d,%eax
.byte	0x48,0x98
	.byte	0xf3,0xc3
.cfi_endproc	
.size	OPENSSL_atomic_add,.-OPENSSL_atomic_add

.globl	OPENSSL_rdtsc
.type	OPENSSL_rdtsc,@function
.align	16
OPENSSL_rdtsc:
.cfi_startproc	
.byte	243,15,30,250
	rdtsc
	shlq	$32,%rdx
	orq	%rdx,%rax
	.byte	0xf3,0xc3
.cfi_endproc	
.size	OPENSSL_rdtsc,.-OPENSSL_rdtsc

.globl	OPENSSL_ia32_cpuid
.type	OPENSSL_ia32_cpuid,@function
.align	16
OPENSSL_ia32_cpuid:
.cfi_startproc	
.byte	243,15,30,250
	movq	%rbx,%r8
.cfi_register	%rbx,%r8

	xorl	%eax,%eax
	movq	%rax,8(%rdi)
	cpuid
	movl	%eax,%r11d

	xorl	%eax,%eax
	cmpl	$0x756e6547,%ebx
	setne	%al
	movl	%eax,%r9d
	cmpl	$0x49656e69,%edx
	setne	%al
	orl	%eax,%r9d
	cmpl	$0x6c65746e,%ecx
	setne	%al
	orl	%eax,%r9d
	jz	.Lutils_cpuid_x86_64_ts_intel

	cmpl	$0x68747541,%ebx
	setne	%al
	movl	%eax,%r10d
	cmpl	$0x69746E65,%edx
	setne	%al
	orl	%eax,%r10d
	cmpl	$0x444D4163,%ecx
	setne	%al
	orl	%eax,%r10d
	jnz	.Lutils_cpuid_x86_64_ts_intel


	movl	$0x80000000,%eax
	cpuid
	cmpl	$0x80000001,%eax
	jb	.Lutils_cpuid_x86_64_ts_intel
	movl	%eax,%r10d
	movl	$0x80000001,%eax
	cpuid
	orl	%ecx,%r9d
	andl	$0x00000801,%r9d

	cmpl	$0x80000008,%r10d
	jb	.Lutils_cpuid_x86_64_ts_intel

	movl	$0x80000008,%eax
	cpuid
	movzbq	%cl,%r10
	incq	%r10

	movl	$1,%eax
	cpuid
	btl	$28,%edx
	jnc	.Lutils_cpuid_x86_64_ts_generic
	shrl	$16,%ebx
	cmpb	%r10b,%bl
	ja	.Lutils_cpuid_x86_64_ts_generic
	andl	$0xefffffff,%edx
	jmp	.Lutils_cpuid_x86_64_ts_generic

.Lutils_cpuid_x86_64_ts_intel:
	cmpl	$4,%r11d
	movl	$-1,%r10d
	jb	.Lutils_cpuid_x86_64_ts_nocacheinfo

	movl	$4,%eax
	movl	$0,%ecx
	cpuid
	movl	%eax,%r10d
	shrl	$14,%r10d
	andl	$0xfff,%r10d

.Lutils_cpuid_x86_64_ts_nocacheinfo:
	movl	$1,%eax
	cpuid
	movd	%eax,%xmm0
	andl	$0xbfefffff,%edx
	cmpl	$0,%r9d
	jne	.Lutils_cpuid_x86_64_ts_notintel
	orl	$0x40000000,%edx
	andb	$15,%ah
	cmpb	$15,%ah
	jne	.Lutils_cpuid_x86_64_ts_notP4
	orl	$0x00100000,%edx
.Lutils_cpuid_x86_64_ts_notP4:
	cmpb	$6,%ah
	jne	.Lutils_cpuid_x86_64_ts_notintel
	andl	$0x0fff0ff0,%eax
	cmpl	$0x00050670,%eax
	je	.Lutils_cpuid_x86_64_ts_knights
	cmpl	$0x00080650,%eax
	jne	.Lutils_cpuid_x86_64_ts_notintel
.Lutils_cpuid_x86_64_ts_knights:
	andl	$0xfbffffff,%ecx

.Lutils_cpuid_x86_64_ts_notintel:
	btl	$28,%edx
	jnc	.Lutils_cpuid_x86_64_ts_generic
	andl	$0xefffffff,%edx
	cmpl	$0,%r10d
	je	.Lutils_cpuid_x86_64_ts_generic

	orl	$0x10000000,%edx
	shrl	$16,%ebx
	cmpb	$1,%bl
	ja	.Lutils_cpuid_x86_64_ts_generic
	andl	$0xefffffff,%edx
.Lutils_cpuid_x86_64_ts_generic:
	andl	$0x00000800,%r9d
	andl	$0xfffff7ff,%ecx
	orl	%ecx,%r9d

	movl	%edx,%r10d

	cmpl	$7,%r11d
	jb	.Lutils_cpuid_x86_64_ts_no_extended_info
	movl	$7,%eax
	xorl	%ecx,%ecx
	cpuid
	movd	%eax,%xmm1
	btl	$26,%r9d
	jc	.Lutils_cpuid_x86_64_ts_notknights
	andl	$0xfff7ffff,%ebx
.Lutils_cpuid_x86_64_ts_notknights:
	movd	%xmm0,%eax
	andl	$0x0fff0ff0,%eax
	cmpl	$0x00050650,%eax
	jne	.Lutils_cpuid_x86_64_ts_notskylakex
	andl	$0xfffeffff,%ebx


.Lutils_cpuid_x86_64_ts_notskylakex:
	movl	%ebx,8(%rdi)
	movl	%ecx,12(%rdi)
	movl	%edx,16(%rdi)

	movd	%xmm1,%eax
	cmpl	$0x1,%eax
	jb	.Lutils_cpuid_x86_64_ts_no_extended_info
	movl	$0x7,%eax
	movl	$0x1,%ecx
	cpuid
	movl	%eax,20(%rdi)
	movl	%edx,24(%rdi)
	movl	%ebx,28(%rdi)
	movl	%ecx,32(%rdi)

	andl	$0x80000,%edx
	cmpl	$0x0,%edx
	je	.Lutils_cpuid_x86_64_ts_no_extended_info
	movl	$0x24,%eax
	movl	$0x0,%ecx
	cpuid
	movl	%ebx,36(%rdi)

.Lutils_cpuid_x86_64_ts_no_extended_info:

	btl	$27,%r9d
	jnc	.Lutils_cpuid_x86_64_ts_clear_avx
	xorl	%ecx,%ecx
.byte	0x0f,0x01,0xd0
	andl	$0xe6,%eax
	cmpl	$0xe6,%eax
	je	.Lutils_cpuid_x86_64_ts_done
	andl	$0x3fdeffff,8(%rdi)




	andl	$6,%eax
	cmpl	$6,%eax
	je	.Lutils_cpuid_x86_64_ts_done
.Lutils_cpuid_x86_64_ts_clear_avx:
	andl	$0xff7fffff,20(%rdi)


	movl	$0xefffe7ff,%eax
	andl	%eax,%r9d
	movl	$0x3fdeffdf,%eax
	andl	%eax,8(%rdi)
.Lutils_cpuid_x86_64_ts_done:
	shlq	$32,%r9
	movl	%r10d,%eax
	movq	%r8,%rbx
.cfi_restore	%rbx
	orq	%r9,%rax
	.byte	0xf3,0xc3
.cfi_endproc	
.size	OPENSSL_ia32_cpuid,.-OPENSSL_ia32_cpuid

.globl	OPENSSL_cleanse
.type	OPENSSL_cleanse,@function
.align	16
OPENSSL_cleanse:
.cfi_startproc	
.byte	243,15,30,250
	xorq	%rax,%rax
	cmpq	$15,%rsi
	jae	.Lutils_cpuid_x86_64_ts_ot
	cmpq	$0,%rsi
	je	.Lutils_cpuid_x86_64_ts_ret
.Lutils_cpuid_x86_64_ts_ittle:
	movb	%al,(%rdi)
	subq	$1,%rsi
	leaq	1(%rdi),%rdi
	jnz	.Lutils_cpuid_x86_64_ts_ittle
.Lutils_cpuid_x86_64_ts_ret:
	.byte	0xf3,0xc3
.align	16
.Lutils_cpuid_x86_64_ts_ot:
	testq	$7,%rdi
	jz	.Lutils_cpuid_x86_64_ts_aligned
	movb	%al,(%rdi)
	leaq	-1(%rsi),%rsi
	leaq	1(%rdi),%rdi
	jmp	.Lutils_cpuid_x86_64_ts_ot
.Lutils_cpuid_x86_64_ts_aligned:
	movq	%rax,(%rdi)
	leaq	-8(%rsi),%rsi
	testq	$-8,%rsi
	leaq	8(%rdi),%rdi
	jnz	.Lutils_cpuid_x86_64_ts_aligned
	cmpq	$0,%rsi
	jne	.Lutils_cpuid_x86_64_ts_ittle
	.byte	0xf3,0xc3
.cfi_endproc	
.size	OPENSSL_cleanse,.-OPENSSL_cleanse

.globl	CRYPTO_memcmp
.type	CRYPTO_memcmp,@function
.align	16
CRYPTO_memcmp:
.cfi_startproc	
.byte	243,15,30,250
	xorq	%rax,%rax
	xorq	%r10,%r10
	cmpq	$0,%rdx
	je	.Lutils_cpuid_x86_64_ts_no_data
	cmpq	$16,%rdx
	jne	.Lutils_cpuid_x86_64_ts_oop_cmp
	movq	(%rdi),%r10
	movq	8(%rdi),%r11
	movq	$1,%rdx
	xorq	(%rsi),%r10
	xorq	8(%rsi),%r11
	orq	%r11,%r10
	cmovnzq	%rdx,%rax
	.byte	0xf3,0xc3

.align	16
.Lutils_cpuid_x86_64_ts_oop_cmp:
	movb	(%rdi),%r10b
	leaq	1(%rdi),%rdi
	xorb	(%rsi),%r10b
	leaq	1(%rsi),%rsi
	orb	%r10b,%al
	decq	%rdx
	jnz	.Lutils_cpuid_x86_64_ts_oop_cmp
	negq	%rax
	shrq	$63,%rax
.Lutils_cpuid_x86_64_ts_no_data:
	.byte	0xf3,0xc3
.cfi_endproc	
.size	CRYPTO_memcmp,.-CRYPTO_memcmp
.globl	OPENSSL_instrument_bus
.type	OPENSSL_instrument_bus,@function
.align	16
OPENSSL_instrument_bus:
.cfi_startproc	
.byte	243,15,30,250
	movq	%rdi,%r10
	movq	%rsi,%rcx
	movq	%rsi,%r11

	rdtsc
	movl	%eax,%r8d
	movl	$0,%r9d
	clflush	(%r10)
.byte	0xf0
	addl	%r9d,(%r10)
	jmp	.Lutils_cpuid_x86_64_ts_oop
.align	16
.Lutils_cpuid_x86_64_ts_oop:	rdtsc
	movl	%eax,%edx
	subl	%r8d,%eax
	movl	%edx,%r8d
	movl	%eax,%r9d
	clflush	(%r10)
.byte	0xf0
	addl	%eax,(%r10)
	leaq	4(%r10),%r10
	subq	$1,%rcx
	jnz	.Lutils_cpuid_x86_64_ts_oop

	movq	%r11,%rax
	.byte	0xf3,0xc3
.cfi_endproc	
.size	OPENSSL_instrument_bus,.-OPENSSL_instrument_bus

.globl	OPENSSL_instrument_bus2
.type	OPENSSL_instrument_bus2,@function
.align	16
OPENSSL_instrument_bus2:
.cfi_startproc	
.byte	243,15,30,250
	movq	%rdi,%r10
	movq	%rsi,%rcx
	movq	%rdx,%r11
	movq	%rcx,8(%rsp)

	rdtsc
	movl	%eax,%r8d
	movl	$0,%r9d

	clflush	(%r10)
.byte	0xf0
	addl	%r9d,(%r10)

	rdtsc
	movl	%eax,%edx
	subl	%r8d,%eax
	movl	%edx,%r8d
	movl	%eax,%r9d
.Lutils_cpuid_x86_64_ts_oop2:
	clflush	(%r10)
.byte	0xf0
	addl	%eax,(%r10)

	subq	$1,%r11
	jz	.Lutils_cpuid_x86_64_ts_done2

	rdtsc
	movl	%eax,%edx
	subl	%r8d,%eax
	movl	%edx,%r8d
	cmpl	%r9d,%eax
	movl	%eax,%r9d
	movl	$0,%edx
	setne	%dl
	subq	%rdx,%rcx
	leaq	(%r10,%rdx,4),%r10
	jnz	.Lutils_cpuid_x86_64_ts_oop2

.Lutils_cpuid_x86_64_ts_done2:
	movq	8(%rsp),%rax
	subq	%rcx,%rax
	.byte	0xf3,0xc3
.cfi_endproc	
.size	OPENSSL_instrument_bus2,.-OPENSSL_instrument_bus2
.globl	OPENSSL_ia32_rdrand_bytes
.type	OPENSSL_ia32_rdrand_bytes,@function
.align	16
OPENSSL_ia32_rdrand_bytes:
.cfi_startproc	
.byte	243,15,30,250
	xorq	%rax,%rax
	cmpq	$0,%rsi
	je	.Lutils_cpuid_x86_64_ts_done_rdrand_bytes

	movq	$8,%r11
.Lutils_cpuid_x86_64_ts_oop_rdrand_bytes:
.byte	73,15,199,242
	jc	.Lutils_cpuid_x86_64_ts_break_rdrand_bytes
	decq	%r11
	jnz	.Lutils_cpuid_x86_64_ts_oop_rdrand_bytes
	jmp	.Lutils_cpuid_x86_64_ts_done_rdrand_bytes

.align	16
.Lutils_cpuid_x86_64_ts_break_rdrand_bytes:
	cmpq	$8,%rsi
	jb	.Lutils_cpuid_x86_64_ts_tail_rdrand_bytes
	movq	%r10,(%rdi)
	leaq	8(%rdi),%rdi
	addq	$8,%rax
	subq	$8,%rsi
	jz	.Lutils_cpuid_x86_64_ts_done_rdrand_bytes
	movq	$8,%r11
	jmp	.Lutils_cpuid_x86_64_ts_oop_rdrand_bytes

.align	16
.Lutils_cpuid_x86_64_ts_tail_rdrand_bytes:
	movb	%r10b,(%rdi)
	leaq	1(%rdi),%rdi
	incq	%rax
	shrq	$8,%r10
	decq	%rsi
	jnz	.Lutils_cpuid_x86_64_ts_tail_rdrand_bytes

.Lutils_cpuid_x86_64_ts_done_rdrand_bytes:
	xorq	%r10,%r10
	.byte	0xf3,0xc3
.cfi_endproc	
.size	OPENSSL_ia32_rdrand_bytes,.-OPENSSL_ia32_rdrand_bytes
.globl	OPENSSL_ia32_rdseed_bytes
.type	OPENSSL_ia32_rdseed_bytes,@function
.align	16
OPENSSL_ia32_rdseed_bytes:
.cfi_startproc	
.byte	243,15,30,250
	xorq	%rax,%rax
	cmpq	$0,%rsi
	je	.Lutils_cpuid_x86_64_ts_done_rdseed_bytes

	movq	$8,%r11
.Lutils_cpuid_x86_64_ts_oop_rdseed_bytes:
.byte	73,15,199,250
	jc	.Lutils_cpuid_x86_64_ts_break_rdseed_bytes
	decq	%r11
	jnz	.Lutils_cpuid_x86_64_ts_oop_rdseed_bytes
	jmp	.Lutils_cpuid_x86_64_ts_done_rdseed_bytes

.align	16
.Lutils_cpuid_x86_64_ts_break_rdseed_bytes:
	cmpq	$8,%rsi
	jb	.Lutils_cpuid_x86_64_ts_tail_rdseed_bytes
	movq	%r10,(%rdi)
	leaq	8(%rdi),%rdi
	addq	$8,%rax
	subq	$8,%rsi
	jz	.Lutils_cpuid_x86_64_ts_done_rdseed_bytes
	movq	$8,%r11
	jmp	.Lutils_cpuid_x86_64_ts_oop_rdseed_bytes

.align	16
.Lutils_cpuid_x86_64_ts_tail_rdseed_bytes:
	movb	%r10b,(%rdi)
	leaq	1(%rdi),%rdi
	incq	%rax
	shrq	$8,%r10
	decq	%rsi
	jnz	.Lutils_cpuid_x86_64_ts_tail_rdseed_bytes

.Lutils_cpuid_x86_64_ts_done_rdseed_bytes:
	xorq	%r10,%r10
	.byte	0xf3,0xc3
.cfi_endproc	
.size	OPENSSL_ia32_rdseed_bytes,.-OPENSSL_ia32_rdseed_bytes
	.section ".note.gnu.property", "a"
	.p2align 3
	.long 1f - 0f
	.long 4f - 1f
	.long 5
0:
	# "GNU" encoded with .byte, since .asciz isn't supported
	# on Solaris.
	.byte 0x47
	.byte 0x4e
	.byte 0x55
	.byte 0
1:
	.p2align 3
	.long 0xc0000002
	.long 3f - 2f
2:
	.long 3
3:
	.p2align 3
4:
