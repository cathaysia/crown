import {
  ASM_ROOT,
  checkAll,
  describeMismatch,
  discoverSources,
  renderSource,
  SRC_ROOT,
  sourceToOutputRel,
} from '../gen.ts';
import { collectBareLabels, pathToTag, tagLocalLabels } from './tag_labels.ts';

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

function assertThrows(fn: () => unknown, expectedMessageSubstr: string): void {
  try {
    fn();
  } catch (err) {
    assert(err instanceof Error, `expected Error, got ${typeof err}`);
    assert(
      err.message.includes(expectedMessageSubstr),
      `expected error message containing ${JSON.stringify(expectedMessageSubstr)}, got ${JSON.stringify(err.message)}`,
    );
    return;
  }
  throw new Error(
    `expected throw containing ${JSON.stringify(expectedMessageSubstr)}`,
  );
}

async function assertRejects(
  fn: () => Promise<unknown>,
  expectedMessageSubstr: string,
): Promise<void> {
  try {
    await fn();
  } catch (err) {
    assert(err instanceof Error, `expected Error, got ${typeof err}`);
    assert(
      err.message.includes(expectedMessageSubstr),
      `expected error message containing ${JSON.stringify(expectedMessageSubstr)}, got ${JSON.stringify(err.message)}`,
    );
    return;
  }
  throw new Error(
    `expected rejection containing ${JSON.stringify(expectedMessageSubstr)}`,
  );
}

Deno.test('tags_local_labels', () => {
  const asm =
    '\t.Lloop:\n\tjmp\t.Lloop\n\tjmp\t_shaext_shortcut\n' +
    '_shaext_shortcut:\n\t.long\t1\n\t.Long\t2\n\tjmp\t_avx2_shortcut\n' +
    '_vpaes_encrypt_core:\n';
  const expected =
    '\t.Lcrown_src_hash_sha1_block_x86_64_ts_loop:\n' +
    '\tjmp\t.Lcrown_src_hash_sha1_block_x86_64_ts_loop\n' +
    '\tjmp\t_crown_src_hash_sha1_block_x86_64_ts_shaext_shortcut\n' +
    '_crown_src_hash_sha1_block_x86_64_ts_shaext_shortcut:\n' +
    '\t.long\t1\n' +
    '\t.Long\t2\n' +
    '\tjmp\t_crown_src_hash_sha1_block_x86_64_ts_avx2_shortcut\n' +
    '_vpaes_encrypt_core:\n';
  assertEquals(
    tagLocalLabels('crown/src/hash/sha1/block/x86_64.ts', asm),
    expected,
  );
});

Deno.test('tags_local_labels_with_non_ascii_comments', () => {
  // The aarch64 GHASH output keeps a few `·` multiplication signs in
  // comments; they must survive byte-exact.
  const asm =
    '\tpmull\tv0.1q,v20.1d,v3.1d\t\t//H.lo·Xi.lo\n\tb\t.Lloop\n.Lloop:\n';
  const expected =
    '\tpmull\tv0.1q,v20.1d,v3.1d\t\t//H.lo·Xi.lo\n' +
    '\tb\t.Lcrown_src_block_aes_gcm_aarch64_ts_loop\n' +
    '.Lcrown_src_block_aes_gcm_aarch64_ts_loop:\n';
  assertEquals(
    tagLocalLabels('crown/src/block/aes/gcm/aarch64.ts', asm),
    expected,
  );
});

Deno.test('tags_bare_riscv_labels', () => {
  // riscv.pm modules define `L...` labels at the start of a line and
  // jump to them; both the definition and every reference move.
  const asm =
    'Lstep:\n\taddi\tt0,t0,-1\n\tbnez\tt0,Lstep\n' +
    'Lpolymod:\n\tj\tLstep\nK256:\n\t.word\t1\n' +
    '\t# License terms, Lstep appears in prose\n';
  const expected =
    'Lcrown_src_block_aes_gcm_riscv64_zbc_ts_step:\n' +
    '\taddi\tt0,t0,-1\n' +
    '\tbnez\tt0,Lcrown_src_block_aes_gcm_riscv64_zbc_ts_step\n' +
    'Lcrown_src_block_aes_gcm_riscv64_zbc_ts_polymod:\n' +
    '\tj\tLcrown_src_block_aes_gcm_riscv64_zbc_ts_step\n' +
    'K256:\n' +
    '\t.word\t1\n' +
    '\t# License terms, Lcrown_src_block_aes_gcm_riscv64_zbc_ts_step appears in prose\n';
  assertEquals(
    tagLocalLabels('crown/src/block/aes/gcm/riscv64_zbc.ts', asm),
    expected,
  );
});

Deno.test('keeps_longer_bare_labels_intact', () => {
  // `Lstep` must not be rewritten inside a longer undefined identifier
  // (`Lstep_external`) while independently defined `Lstep_zkbk` is tagged.
  const asm =
    'Lstep:\nLstep_zkbk:\n\tj\tLstep_zkbk\n\tj\tLstep_external\n\tj\tLstep\n';
  const expected =
    'Lm_ts_step:\nLm_ts_step_zkbk:\n\tj\tLm_ts_step_zkbk\n\tj\tLstep_external\n\tj\tLm_ts_step\n';
  assertEquals(tagLocalLabels('m.ts', asm), expected);
});

Deno.test('respects_label_prefix_suffix_and_eof_boundaries', () => {
  assertEquals(tagLocalLabels('m.ts', ''), '');

  const asm =
    'Lstep:\n' +
    '\t.L:\n' +
    '\t.Long\t1\n' +
    '\tjmp\tfoo.Lloop\n' +
    '\tjmp\t$.Lloop\n' +
    '\tjmp\t..Lloop\n' +
    '\tjmp\tfoo_shaext_shortcut\n' +
    '\tjmp\t$_shaext_shortcut\n' +
    '\tjmp\t._shaext_shortcut\n' +
    '\tjmp\t_shaext_shortcut_extra\n' +
    '\tj\tfooLstep\n' +
    '\tj\t$Lstep\n' +
    '\tj\t..Lstep\n' +
    '\tj\tLstep';
  const expected =
    'Lm_ts_step:\n' +
    '\t.L:\n' +
    '\t.Long\t1\n' +
    '\tjmp\tfoo.Lloop\n' +
    '\tjmp\t$.Lloop\n' +
    '\tjmp\t..Lloop\n' +
    '\tjmp\tfoo_shaext_shortcut\n' +
    '\tjmp\t$_shaext_shortcut\n' +
    '\tjmp\t._shaext_shortcut\n' +
    '\tjmp\t_shaext_shortcut_extra\n' +
    '\tj\tfooLstep\n' +
    '\tj\t$Lstep\n' +
    '\tj\t..Lstep\n' +
    '\tj\tLm_ts_step';
  assertEquals(tagLocalLabels('m.ts', asm), expected);
});

Deno.test('collects_bare_labels_with_whitespace_and_line_boundaries', () => {
  const asm =
    'Lcol0:\n' +
    '  Lspaces:\n' +
    '\tLtab:\n' +
    'L:\n' +
    'Lno_colon\n' +
    'foo: Lnot_line_start:\n' +
    '\t# Lin_comment:\n' +
    'K256:\n';
  assertEquals(
    [...collectBareLabels(asm)].sort().join(','),
    'Lcol0,Lspaces,Ltab',
  );
  assertEquals(
    [...collectBareLabels(new TextEncoder().encode(asm))].sort().join(','),
    'Lcol0,Lspaces,Ltab',
  );
  assertEquals(collectBareLabels('').size, 0);
});

Deno.test('normalizes_path_separators_for_tags', () => {
  const expected = 'block_aes_aesni_x86_64_ts';
  assertEquals(
    pathToTag('block\\aes\\aesni\\x86_64.ts'),
    expected,
    'Windows path must normalize to canonical tag',
  );
  assertEquals(
    pathToTag('block/aes/aesni/x86_64.ts'),
    expected,
    'POSIX path must normalize to canonical tag',
  );
  assertEquals(pathToTag('foo/bar___'), 'foo_bar');
  assertEquals(pathToTag(''), '');
  assertEquals(pathToTag('///___...'), '');
  assertEquals(pathToTag('/leading/a·b-c.ts'), '_leading_a_b_c_ts');
});

Deno.test('source_to_output_rel_maps_ts_and_rejects_non_ts', () => {
  assertEquals(
    sourceToOutputRel('block/aes/aesni/x86_64.ts'),
    'block/aes/aesni/x86_64.s',
  );
  assertThrows(
    () => sourceToOutputRel('block/aes/aesni/x86_64.js'),
    'expected .ts source path',
  );
  assertThrows(() => sourceToOutputRel(''), 'expected .ts source path');
});

Deno.test('describe_mismatch_reports_first_differing_line', () => {
  assertEquals(
    describeMismatch('line1\nexpected\nline3', 'line1\nactual\nline3'),
    'line 2: expected "expected", found "actual"',
  );
  assertEquals(
    describeMismatch('a\nb', 'a'),
    'line 2: expected "b", found "<EOF>"',
  );
});

Deno.test('gen_read_only_error_and_drift_paths', async () => {
  const nonexistent = new URL('./__nonexistent_dir__/', import.meta.url);

  assertEquals((await discoverSources(nonexistent)).length, 0);

  await assertRejects(
    () => renderSource('tag_labels.ts', new URL('./', import.meta.url)),
    'expected default export to be a string, got undefined',
  );

  const sources = await discoverSources();
  const missingResult = await checkAll(SRC_ROOT, nonexistent);
  assertEquals(missingResult.total, sources.length);
  assertEquals(missingResult.missing.length, sources.length);
  assertEquals(missingResult.mismatched.length, 0);
  assertEquals(missingResult.stale.length, 0);

  const staleResult = await checkAll(nonexistent, ASM_ROOT);
  assertEquals(staleResult.total, 0);
  assertEquals(staleResult.missing.length, 0);
  assertEquals(staleResult.mismatched.length, 0);
  assertEquals(staleResult.stale.length, sources.length);
});

Deno.test('generated_output_is_deterministic_and_fresh', async () => {
  const sources = await discoverSources();
  assert(sources.length > 0, 'expected jsasm/src sources');

  // Verify discovery order is strictly sorted.
  for (let i = 1; i < sources.length; i++) {
    assert(
      sources[i - 1] < sources[i],
      `sources not sorted: ${sources[i - 1]} >= ${sources[i]}`,
    );
  }

  // Use distinct query strings on the file:// URL so Deno's ES module cache
  // evaluates each representative generator twice from scratch.
  const samples = [
    'hash/sha256/block/x86_64.ts',
    'block/aes/gcm/aarch64.ts',
    'block/aes/gcm/riscv64_zbc.ts',
  ];
  for (const rel of samples) {
    const firstUrl = new URL(rel, SRC_ROOT);
    firstUrl.searchParams.set('run', '1');
    const secondUrl = new URL(rel, SRC_ROOT);
    secondUrl.searchParams.set('run', '2');

    const firstMod = await import(firstUrl.href);
    const secondMod = await import(secondUrl.href);
    assertEquals(typeof firstMod.default, 'string', `${rel} default export`);
    assertEquals(typeof secondMod.default, 'string', `${rel} default export`);

    const first = tagLocalLabels(rel, firstMod.default);
    const second = tagLocalLabels(rel, secondMod.default);
    assertEquals(first, second, `non-deterministic output for ${rel}`);
    assert(first.length > 0, `empty output for ${rel}`);
  }

  // Verify committed crown/asm/ outputs match freshly generated outputs.
  const result = await checkAll();
  assertEquals(result.total, sources.length, 'checked count matches sources');
  assertEquals(
    result.missing.length,
    0,
    `missing .s files: ${JSON.stringify(result.missing)}`,
  );
  assertEquals(
    result.mismatched.length,
    0,
    `out-of-date .s files: ${JSON.stringify(result.mismatched)}`,
  );
  assertEquals(
    result.stale.length,
    0,
    `stale .s files: ${JSON.stringify(result.stale)}`,
  );
});
