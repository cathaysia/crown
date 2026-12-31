import { generatedHeader, renderSource } from '../gen.ts';
import { hardenAssembly } from './harden_asm.ts';

function assert(condition: boolean, message: string): asserts condition {
  if (!condition) {
    throw new Error(`assertion failed: ${message}`);
  }
}

function assertEquals<T>(actual: T, expected: T, message?: string): void {
  if (actual !== expected) {
    throw new Error(
      `${message ? `${message}: ` : ''}expected ${JSON.stringify(expected)}, got ${JSON.stringify(actual)}`,
    );
  }
}

Deno.test('x86_64_prefixes_hides_inserts_endbr64_cfi_and_gnu_stack', () => {
  const input = [
    '.text',
    '.globl\tfoo_probe',
    '.type\tfoo_probe,@function',
    'foo_probe:',
    '\tmovq\tOPENSSL_ia32cap_P+8(%rip),%rcx',
    '\tret',
    '.size\tfoo_probe,.-foo_probe',
    '',
  ].join('\n');

  const out = hardenAssembly('bn/rsaz_x86_64.ts', input);
  assertEquals(
    out,
    [
      '.text',
      '.globl\tcrown_asm_foo_probe',
      '.hidden\tcrown_asm_foo_probe',
      '.type\tcrown_asm_foo_probe,@function',
      'crown_asm_foo_probe:',
      '.cfi_startproc',
      '\t.byte\t243,15,30,250',
      '\tmovq\tcrown_asm_OPENSSL_ia32cap_P+8(%rip),%rcx',
      '\tret',
      '.cfi_endproc',
      '.size\tcrown_asm_foo_probe,.-crown_asm_foo_probe',
      '.section\t".note.gnu.property","a"',
      '.p2align\t3',
      '.long\t4',
      '.long\t16',
      '.long\t5',
      '.byte\t0x47',
      '.byte\t0x4e',
      '.byte\t0x55',
      '.byte\t0',
      '.p2align\t3',
      '.long\t0xc0000002',
      '.long\t4',
      '.long\t3',
      '.p2align\t3',
      '.section\t.note.GNU-stack,"",@progbits',
      '',
    ].join('\n'),
  );
});

Deno.test('x86_64_preserves_existing_endbr64_and_cfi', () => {
  const input = [
    '.globl\tbar',
    '.hidden\tbar',
    '.type\tbar,@function',
    'bar:',
    '.cfi_startproc',
    '\t.byte\t243,15,30,250',
    '\tret',
    '.cfi_endproc',
    '.size\tbar,.-bar',
    '',
  ].join('\n');

  const out = hardenAssembly('block/aes/aesni/x86_64.ts', input);
  const endbrMatches = out.match(/243,15,30,250/g) ?? [];
  assertEquals(endbrMatches.length, 1, 'should not duplicate endbr64');
  const hiddenMatches = out.match(/\.hidden\tcrown_asm_bar/g) ?? [];
  assertEquals(hiddenMatches.length, 1, 'should not duplicate .hidden');
});

Deno.test('aarch64_inserts_bti_after_alias_label_and_keeps_immediates', () => {
  const input = [
    '.hidden OPENSSL_armcap_P',
    '.globl poly1305_init',
    '.type poly1305_init,%function',
    'poly1305_init:',
    ' adrp x16,OPENSSL_armcap_P',
    ' ldr w16,[x16,#:lo12:OPENSSL_armcap_P]',
    ' add x0,x0,#16 // comment mentioning OPENSSL_armcap_P',
    ' ret',
    '.size poly1305_init,.-poly1305_init',
    '.type poly1305_blocks,%function',
    'poly1305_blocks:',
    '.Lpoly1305_blocks:',
    ' ret',
    '.size poly1305_blocks,.-poly1305_blocks',
    '',
  ].join('\n');

  const out = hardenAssembly('mac/poly1305/aarch64.ts', input);
  assert(
    out.includes('ldr w16,[x16,#:lo12:crown_asm_OPENSSL_armcap_P]'),
    'must rewrite #:lo12: symbol operand on aarch64',
  );
  assert(
    out.includes('// comment mentioning OPENSSL_armcap_P'),
    'must not rewrite inside // comments',
  );
  assert(
    out.includes('.Lpoly1305_blocks:\n.cfi_startproc\n\thint\t#34\n'),
    'must place bti c after alias label',
  );
  assert(
    out.includes('.section\t.note.GNU-stack,"",@progbits'),
    'must append non-executable stack note',
  );
  assert(
    out.includes('.section\t".note.gnu.property","a"'),
    'must append AArch64 .note.gnu.property',
  );
  assert(
    out.includes('.long\t0xc0000000\n.long\t4\n.long\t1\n'),
    'must record GNU_PROPERTY_AARCH64_FEATURE_1_BTI',
  );
  assertEquals(
    (out.match(/\.note\.gnu\.property/g) ?? []).length,
    1,
    'must not duplicate .note.gnu.property',
  );
  const twice = hardenAssembly('mac/poly1305/aarch64.ts', out);
  assertEquals(twice, out, 'aarch64 hardenAssembly must be idempotent');
});

Deno.test('x86_64_preserves_existing_cet_note', () => {
  const input = [
    '.globl\tbar',
    '.type\tbar,@function',
    'bar:',
    '\tret',
    '.size\tbar,.-bar',
    '.section ".note.gnu.property", "a"',
    '.long 0xc0000002',
    '.long 3',
    '',
  ].join('\n');
  const out = hardenAssembly('block/aes/aesni/x86_64.ts', input);
  assertEquals(
    (out.match(/\.note\.gnu\.property/g) ?? []).length,
    1,
    'must not emit a second CET note',
  );
  assert(
    out.includes('.section\t.note.GNU-stack,"",@progbits'),
    'must still append GNU-stack',
  );
});

Deno.test('harden_assembly_is_idempotent', () => {
  const input = [
    '.comm\tOPENSSL_ia32cap_P,40,4',
    '.globl\tfoo',
    '.type\tfoo,@function',
    'foo:',
    '\tret',
    '.size\tfoo,.-foo',
    '',
  ].join('\n');

  const once = hardenAssembly('utils/cpuid/x86_64.ts', input);
  const twice = hardenAssembly('utils/cpuid/x86_64.ts', once);
  assertEquals(twice, once, 'hardenAssembly must be idempotent');
});

Deno.test('render_source_prepends_generated_header', async () => {
  assertEquals(
    generatedHeader('hash\\sha256\\block\\x86_64.ts'),
    '// @generated by jsasm from jsasm/src/hash/sha256/block/x86_64.ts — DO NOT EDIT MANUALLY.\n' +
      '// Regenerate with: cd jsasm && deno task gen\n\n',
  );
  const rendered = await renderSource('utils/cpuid/x86_64.ts');
  assert(
    rendered.startsWith(
      '// @generated by jsasm from jsasm/src/utils/cpuid/x86_64.ts — DO NOT EDIT MANUALLY.\n' +
        '// Regenerate with: cd jsasm && deno task gen\n\n',
    ),
    'renderSource must start with @generated header',
  );
});
