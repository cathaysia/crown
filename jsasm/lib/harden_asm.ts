/**
 * Post-processing pass that hardens pregenerated ELF assembly for `crown`:
 *
 * 1. **Symbol namespace isolation & hidden visibility**: prefixes every global,
 *    common, extern, hidden, and cross-module assembly symbol with `crown_asm_`
 *    and marks every `.globl` / `.comm` symbol `.hidden` (`STV_HIDDEN`),
 *    preventing static-link collisions and dynamic interposition with OpenSSL,
 *    BoringSSL, `ring`, or `aws-lc-rs`.
 * 2. **x86_64 CET-IBT & CFI**: ensures every global x86_64 function entry has
 *    `.cfi_startproc`/`.cfi_endproc` and an `endbr64` (`.byte 243,15,30,250`)
 *    landing pad to match `.note.gnu.property` (`GNU_PROPERTY_X86_FEATURE_1_AND = 3`).
 * 3. **AArch64 BTI & CFI**: ensures every AArch64 `%function` entry (including
 *    indirect-called local handlers and contiguous `.L*:` alias labels) has
 *    `.cfi_startproc`, `hint #34` (`bti c`), and `.cfi_endproc`.
 * 4. **Non-executable stack**: appends `.section .note.GNU-stack,"",@progbits`
 *    when absent.
 * 5. **ELF feature notes**: appends an 8-byte-aligned `.note.gnu.property`
 *    when absent — AArch64 BTI (`GNU_PROPERTY_AARCH64_FEATURE_1_BTI`) and
 *    x86_64 CET (`GNU_PROPERTY_X86_FEATURE_1_IBT | SHSTK`). Linkers drop BTI/CET
 *    from the final binary unless every relocatable object carries the note.
 */

export const SYMBOL_PREFIX = 'crown_asm_';

/**
 * Cross-module and Rust-defined symbols that may be referenced in an assembly
 * module without a local `.globl`/`.comm`/`.extern`/`.hidden` declaration.
 */
const CROSS_MODULE_SYMBOLS: readonly string[] = [
  'OPENSSL_ia32cap_P',
  'OPENSSL_cpuid_setup',
  'OPENSSL_armcap_P',
  'OPENSSL_armv8_rsa_neonized',
  'bn_sqr8x_internal',
  'bn_sqrx8x_internal',
  'ChaCha20_ctr32_sve',
];

const IDENT_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;

function isIdentChar(code: number): boolean {
  return (
    (code >= 0x30 && code <= 0x39) ||
    (code >= 0x41 && code <= 0x5a) ||
    (code >= 0x61 && code <= 0x7a) ||
    code === 0x5f
  );
}

function splitLineComment(line: string, isAarch64: boolean): [string, string] {
  // On AArch64, `#` starts immediate operands (e.g. `#16`, `#:lo12:sym`), so
  // only `//` starts a line comment. On x86_64 and riscv64, `#` and `//` start
  // comments (outside double-quoted string literals).
  let inQuotes = false;
  let escaped = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (escaped) {
      escaped = false;
      continue;
    }
    if (inQuotes) {
      if (ch === '\\') {
        escaped = true;
      } else if (ch === '"') {
        inQuotes = false;
      }
      continue;
    }
    if (ch === '"') {
      inQuotes = true;
      continue;
    }
    if (ch === '/' && i + 1 < line.length && line[i + 1] === '/') {
      return [line.slice(0, i), line.slice(i)];
    }
    if (!isAarch64 && ch === '#') {
      return [line.slice(0, i), line.slice(i)];
    }
  }
  return [line, ''];
}

function replaceIdentifiers(code: string, symbols: Set<string>): string {
  if (symbols.size === 0 || code.length === 0) {
    return code;
  }

  let out = '';
  let i = 0;
  let inQuotes = false;
  let escaped = false;

  while (i < code.length) {
    const ch = code[i];
    if (escaped) {
      out += ch;
      escaped = false;
      i += 1;
      continue;
    }
    if (inQuotes) {
      if (ch === '\\') {
        escaped = true;
      } else if (ch === '"') {
        inQuotes = false;
      }
      out += ch;
      i += 1;
      continue;
    }
    if (ch === '"') {
      inQuotes = true;
      out += ch;
      i += 1;
      continue;
    }

    const c = code.charCodeAt(i);
    const isStart =
      (c >= 0x41 && c <= 0x5a) || (c >= 0x61 && c <= 0x7a) || c === 0x5f;
    if (isStart) {
      const prev = i > 0 ? code.charCodeAt(i - 1) : 0;
      const prevIsDotOrIdent = prev === 0x2e || isIdentChar(prev);
      let j = i + 1;
      while (j < code.length && isIdentChar(code.charCodeAt(j))) {
        j += 1;
      }
      const ident = code.slice(i, j);
      if (!prevIsDotOrIdent && symbols.has(ident)) {
        out += `${SYMBOL_PREFIX}${ident}`;
      } else {
        out += ident;
      }
      i = j;
      continue;
    }

    out += ch;
    i += 1;
  }
  return out;
}

function collectDeclaredSymbols(
  lines: string[],
  isAarch64: boolean,
): {
  toPrefix: Set<string>;
  globals: Set<string>;
  comms: Set<string>;
  hiddens: Set<string>;
} {
  const toPrefix = new Set<string>(CROSS_MODULE_SYMBOLS);
  const globals = new Set<string>();
  const comms = new Set<string>();
  const hiddens = new Set<string>();

  for (const line of lines) {
    const [code] = splitLineComment(line, isAarch64);
    const trimmed = code.trim();
    if (!trimmed.startsWith('.')) {
      continue;
    }
    const m = trimmed.match(
      /^\.(globl|global|comm|extern|hidden)\s+([A-Za-z_][A-Za-z0-9_]*)/,
    );
    if (!m) {
      continue;
    }
    const [, dir, sym] = m;
    if (!IDENT_RE.test(sym)) {
      continue;
    }
    const prefixed = sym.startsWith(SYMBOL_PREFIX)
      ? sym
      : `${SYMBOL_PREFIX}${sym}`;
    if (!sym.startsWith(SYMBOL_PREFIX)) {
      toPrefix.add(sym);
    }
    if (dir === 'globl' || dir === 'global') {
      globals.add(prefixed);
    } else if (dir === 'comm') {
      comms.add(prefixed);
    } else if (dir === 'hidden') {
      hiddens.add(prefixed);
    }
  }

  return { toPrefix, globals, comms, hiddens };
}

function prefixAndHideSymbols(
  lines: string[],
  isAarch64: boolean,
): { lines: string[]; globals: Set<string> } {
  const { toPrefix, globals, comms, hiddens } = collectDeclaredSymbols(
    lines,
    isAarch64,
  );

  // Pass 1: prefix every whole-word symbol occurrence outside comments/strings.
  const prefixedLines = lines.map(line => {
    const [code, comment] = splitLineComment(line, isAarch64);
    return replaceIdentifiers(code, toPrefix) + comment;
  });

  // Pass 2: emit `.hidden <sym>` for every `.globl` / `.comm` not already hidden.
  const emittedHidden = new Set<string>(hiddens);
  const out: string[] = [];
  for (const line of prefixedLines) {
    const [code] = splitLineComment(line, isAarch64);
    const trimmed = code.trim();

    const gm = trimmed.match(/^\.(?:globl|global)\s+([A-Za-z_][A-Za-z0-9_]*)$/);
    if (gm) {
      const sym = gm[1];
      out.push(line);
      if (!emittedHidden.has(sym)) {
        out.push(`.hidden\t${sym}`);
        emittedHidden.add(sym);
      }
      continue;
    }

    const cm = trimmed.match(/^\.comm\s+([A-Za-z_][A-Za-z0-9_]*)\s*,/);
    if (cm) {
      const sym = cm[1];
      if (!emittedHidden.has(sym) && comms.has(sym)) {
        out.push(`.hidden\t${sym}`);
        emittedHidden.add(sym);
      }
      out.push(line);
      continue;
    }

    out.push(line);
  }

  return { lines: out, globals };
}

function isEndbr64Line(trimmedCode: string): boolean {
  return (
    trimmedCode === 'endbr64' ||
    trimmedCode === 'endbranch' ||
    /^\.byte\s+243\s*,\s*15\s*,\s*30\s*,\s*250\b/.test(trimmedCode) ||
    /^\.byte\s+0xf3\s*,\s*0x0f\s*,\s*0x1e\s*,\s*0xfa\b/i.test(trimmedCode)
  );
}

function hardenX86_64Functions(
  lines: string[],
  globals: Set<string>,
): string[] {
  const funcSyms = new Set<string>();
  for (const line of lines) {
    const [code] = splitLineComment(line, false);
    const m = code
      .trim()
      .match(
        /^\.type\s+([A-Za-z_][A-Za-z0-9_]*)\s*,\s*@(?:function|abi-omnipotent)\b/,
      );
    if (m && globals.has(m[1])) {
      funcSyms.add(m[1]);
    }
  }
  if (funcSyms.size === 0) {
    return lines;
  }

  // Locate each global function's label line and matching `.size` line.
  const labelToSym = new Map<number, string>();
  const symToLabel = new Map<string, number>();
  const symToSize = new Map<string, number>();

  for (let i = 0; i < lines.length; i++) {
    const [code] = splitLineComment(lines[i], false);
    const trimmed = code.trim();

    const lm = trimmed.match(/^([A-Za-z_][A-Za-z0-9_]*):$/);
    if (lm && funcSyms.has(lm[1]) && !symToLabel.has(lm[1])) {
      labelToSym.set(i, lm[1]);
      symToLabel.set(lm[1], i);
      continue;
    }

    const sm = trimmed.match(/^\.size\s+([A-Za-z_][A-Za-z0-9_]*)\s*,/);
    if (sm && funcSyms.has(sm[1]) && symToLabel.has(sm[1])) {
      symToSize.set(sm[1], i);
    }
  }

  const insertAfter = new Map<number, string[]>();
  const insertBefore = new Map<number, string[]>();

  for (const [sym, labelIdx] of symToLabel) {
    const sizeIdx = symToSize.get(sym) ?? lines.length;
    let cfiStartIdx = -1;
    let hasCfiEnd = false;
    let hasEndbr = false;

    for (let j = labelIdx + 1; j < sizeIdx; j++) {
      const [code] = splitLineComment(lines[j], false);
      const t = code.trim();
      if (!t) {
        continue;
      }
      if (t === '.cfi_startproc') {
        if (cfiStartIdx === -1) {
          cfiStartIdx = j;
        }
        continue;
      }
      if (t === '.cfi_endproc') {
        hasCfiEnd = true;
        break;
      }
      if (t.startsWith('.cfi_') || /^[.A-Za-z_][A-Za-z0-9_]*:$/.test(t)) {
        continue;
      }
      if (isEndbr64Line(t)) {
        hasEndbr = true;
      }
      break;
    }

    if (cfiStartIdx === -1) {
      // Check if `.cfi_endproc` appears anywhere before `.size`
      for (let j = labelIdx + 1; j < sizeIdx; j++) {
        const [code] = splitLineComment(lines[j], false);
        if (code.trim() === '.cfi_endproc') {
          hasCfiEnd = true;
          break;
        }
      }
      const add: string[] = ['.cfi_startproc'];
      if (!hasEndbr) {
        add.push('\t.byte\t243,15,30,250');
      }
      insertAfter.set(labelIdx, [...(insertAfter.get(labelIdx) ?? []), ...add]);
      if (!hasCfiEnd && sizeIdx < lines.length) {
        insertBefore.set(sizeIdx, [
          ...(insertBefore.get(sizeIdx) ?? []),
          '.cfi_endproc',
        ]);
      }
    } else if (!hasEndbr) {
      insertAfter.set(cfiStartIdx, [
        ...(insertAfter.get(cfiStartIdx) ?? []),
        '\t.byte\t243,15,30,250',
      ]);
    }
  }

  const out: string[] = [];
  for (let i = 0; i < lines.length; i++) {
    const before = insertBefore.get(i);
    if (before) {
      out.push(...before);
    }
    out.push(lines[i]);
    const after = insertAfter.get(i);
    if (after) {
      out.push(...after);
    }
  }
  return out;
}

function isBtiLine(trimmedCode: string): boolean {
  return (
    /^hint\s+#?34\b/i.test(trimmedCode) || /^bti\s+[cj]+\b/i.test(trimmedCode)
  );
}

function hardenAarch64Functions(lines: string[]): string[] {
  const funcSyms = new Set<string>();
  for (const line of lines) {
    const [code] = splitLineComment(line, true);
    const m = code
      .trim()
      .match(/^\.type\s+([A-Za-z_][A-Za-z0-9_]*)\s*,\s*[%@]function\b/);
    if (m) {
      funcSyms.add(m[1]);
    }
  }
  if (funcSyms.size === 0) {
    return lines;
  }

  const symToLabel = new Map<string, number>();
  const symToSize = new Map<string, number>();
  for (let i = 0; i < lines.length; i++) {
    const [code] = splitLineComment(lines[i], true);
    const trimmed = code.trim();
    const lm = trimmed.match(/^([A-Za-z_][A-Za-z0-9_]*):$/);
    if (lm && funcSyms.has(lm[1]) && !symToLabel.has(lm[1])) {
      symToLabel.set(lm[1], i);
      continue;
    }
    const sm = trimmed.match(/^\.size\s+([A-Za-z_][A-Za-z0-9_]*)\s*,/);
    if (sm && funcSyms.has(sm[1]) && symToLabel.has(sm[1])) {
      symToSize.set(sm[1], i);
    }
  }

  const insertAfter = new Map<number, string[]>();
  const insertBefore = new Map<number, string[]>();

  for (const [sym, labelIdx] of symToLabel) {
    const sizeIdx = symToSize.get(sym) ?? lines.length;
    // Skip any contiguous alias labels immediately after the function label
    // (e.g. `poly1305_blocks:\n.Lpoly1305_blocks:`) so indirect jumps targeting
    // either the primary symbol or its alias land on `hint #34` (`bti c`).
    let entryAnchor = labelIdx;
    let cfiStartIdx = -1;
    let hasCfiEnd = false;
    let hasBti = false;

    for (let j = labelIdx + 1; j < sizeIdx; j++) {
      const [code] = splitLineComment(lines[j], true);
      const t = code.trim();
      if (!t) {
        continue;
      }
      if (/^\.L[A-Za-z0-9_]+:$/.test(t)) {
        entryAnchor = j;
        continue;
      }
      if (t === '.cfi_startproc') {
        if (cfiStartIdx === -1) {
          cfiStartIdx = j;
        }
        continue;
      }
      if (t === '.cfi_endproc') {
        hasCfiEnd = true;
        break;
      }
      if (t.startsWith('.cfi_')) {
        continue;
      }
      if (isBtiLine(t)) {
        hasBti = true;
      }
      break;
    }

    if (cfiStartIdx === -1) {
      for (let j = labelIdx + 1; j < sizeIdx; j++) {
        const [code] = splitLineComment(lines[j], true);
        if (code.trim() === '.cfi_endproc') {
          hasCfiEnd = true;
          break;
        }
      }
      const add: string[] = ['.cfi_startproc'];
      if (!hasBti) {
        add.push('\thint\t#34');
      }
      insertAfter.set(entryAnchor, [
        ...(insertAfter.get(entryAnchor) ?? []),
        ...add,
      ]);
      if (!hasCfiEnd && sizeIdx < lines.length) {
        insertBefore.set(sizeIdx, [
          ...(insertBefore.get(sizeIdx) ?? []),
          '.cfi_endproc',
        ]);
      }
    } else if (!hasBti) {
      insertAfter.set(cfiStartIdx, [
        ...(insertAfter.get(cfiStartIdx) ?? []),
        '\thint\t#34',
      ]);
    }
  }

  const out: string[] = [];
  for (let i = 0; i < lines.length; i++) {
    const before = insertBefore.get(i);
    if (before) {
      out.push(...before);
    }
    out.push(lines[i]);
    const after = insertAfter.get(i);
    if (after) {
      out.push(...after);
    }
  }
  return out;
}

const AARCH64_BTI_PROPERTY_NOTE = [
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
  '.long\t0xc0000000',
  '.long\t4',
  '.long\t1',
  '.p2align\t3',
];

const X86_64_CET_PROPERTY_NOTE = [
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
];

function hasGnuProperty(lines: string[]): boolean {
  return lines.some(line => line.includes('.note.gnu.property'));
}

/**
 * Apply symbol namespace isolation (`crown_asm_*` + `.hidden`), architecture
 * control-flow integrity (`endbr64` on x86_64, `hint #34` / `bti c` + CFI on
 * AArch64), `.note.gnu.property` (AArch64 BTI / x86_64 CET), and
 * `.note.GNU-stack` hardening to a rendered assembly module.
 */
export function hardenAssembly(srcRel: string, asm: string): string {
  const normalized = srcRel.replaceAll('\\', '/');
  const isX86_64 = normalized.includes('x86_64');
  const isAarch64 = normalized.includes('aarch64');

  const hadTrailingNewline = asm.endsWith('\n');
  const rawLines = hadTrailingNewline
    ? asm.slice(0, -1).split('\n')
    : asm.split('\n');

  const { lines: prefixed, globals } = prefixAndHideSymbols(
    rawLines,
    isAarch64,
  );

  let hardened = prefixed;
  if (isX86_64) {
    hardened = hardenX86_64Functions(hardened, globals);
  } else if (isAarch64) {
    hardened = hardenAarch64Functions(hardened);
  }

  if (!hasGnuProperty(hardened)) {
    if (isAarch64) {
      hardened.push(...AARCH64_BTI_PROPERTY_NOTE);
    } else if (isX86_64) {
      hardened.push(...X86_64_CET_PROPERTY_NOTE);
    }
  }

  const hasGnuStack = hardened.some(l => l.includes('.note.GNU-stack'));
  if (!hasGnuStack) {
    hardened.push('.section\t.note.GNU-stack,"",@progbits');
  }

  return `${hardened.join('\n')}\n`;
}
