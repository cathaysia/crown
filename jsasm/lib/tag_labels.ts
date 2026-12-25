const ENCODER = new TextEncoder();
const DECODER = new TextDecoder('utf-8', { fatal: true });

function isAsciiAlnum(code: number): boolean {
  return (
    (code >= 0x30 && code <= 0x39) ||
    (code >= 0x41 && code <= 0x5a) ||
    (code >= 0x61 && code <= 0x7a)
  );
}

function isIdent(b: number): boolean {
  return isAsciiAlnum(b) || b === 0x5f;
}

function asciiSlice(bytes: Uint8Array, start: number, end: number): string {
  let out = '';
  for (let i = start; i < end; i++) {
    out += String.fromCharCode(bytes[i]);
  }
  return out;
}

class ByteBuilder {
  private buf: Uint8Array;
  private len = 0;

  constructor(initialCapacity: number) {
    this.buf = new Uint8Array(Math.max(initialCapacity, 64));
  }

  private ensureCapacity(extra: number): void {
    const needed = this.len + extra;
    if (needed <= this.buf.length) {
      return;
    }
    let next = this.buf.length * 2;
    while (next < needed) {
      next *= 2;
    }
    const grown = new Uint8Array(next);
    grown.set(this.buf.subarray(0, this.len));
    this.buf = grown;
  }

  pushByte(b: number): void {
    this.ensureCapacity(1);
    this.buf[this.len++] = b;
  }

  pushBytes(src: Uint8Array): void {
    if (src.length === 0) {
      return;
    }
    this.ensureCapacity(src.length);
    this.buf.set(src, this.len);
    this.len += src.length;
  }

  finish(): Uint8Array {
    return this.buf.subarray(0, this.len);
  }
}

/**
 * Derive a deterministic ASCII identifier tag from a module path.
 * Normalizes path separators so tags are identical across operating systems.
 */
export function pathToTag(path: string): string {
  const normalized = path.replaceAll('\\', '/');
  let tag = '';
  for (const ch of normalized) {
    const code = ch.codePointAt(0) ?? 0;
    tag += isAsciiAlnum(code) ? ch : '_';
  }
  return tag.replace(/_+$/, '');
}

/**
 * Collect the bare `L...` names `asm` defines as labels at the start of a line
 * (leading spaces or tabs allowed), which is how riscv perlasm writes them.
 */
export function collectBareLabels(asm: string | Uint8Array): Set<string> {
  const bytes = typeof asm === 'string' ? ENCODER.encode(asm) : asm;
  const labels = new Set<string>();
  let atLineStart = true;
  let i = 0;
  while (i < bytes.length) {
    const b = bytes[i];
    if (b === 0x0a) {
      atLineStart = true;
      i += 1;
      continue;
    }
    if (atLineStart && (b === 0x20 || b === 0x09)) {
      i += 1;
      continue;
    }
    if (atLineStart && b === 0x4c) {
      let j = i + 1;
      while (j < bytes.length && isIdent(bytes[j])) {
        j += 1;
      }
      if (j > i + 1 && j < bytes.length && bytes[j] === 0x3a) {
        labels.add(asciiSlice(bytes, i, j));
      }
    }
    atLineStart = false;
    i += 1;
  }
  return labels;
}

/**
 * Prefix every local label (`.Lfoo`), `_*_shortcut` jump target, and bare
 * line-start `L...` label with a tag derived from `path` so rustc can safely
 * merge multiple `global_asm!` modules into a single assembly unit.
 * Directives starting with `.L`, like `.long`, are left untouched.
 *
 * Operates byte-wise on UTF-8 so non-ASCII characters in assembly comments
 * (such as `·` in aarch64 GHASH) survive byte-exact.
 */
export function tagLocalLabels(path: string, asm: string): string {
  const tagBytes = ENCODER.encode(pathToTag(path));
  const bytes = ENCODER.encode(asm);

  const prevOk = (i: number): boolean =>
    i === 0 ||
    (!isIdent(bytes[i - 1]) && bytes[i - 1] !== 0x24 && bytes[i - 1] !== 0x2e);

  const bareLabels = collectBareLabels(bytes);
  const out = new ByteBuilder(bytes.length + 2 * tagBytes.length + 16);

  let i = 0;
  while (i < bytes.length) {
    if (bytes[i] === 0x2e && i + 1 < bytes.length && bytes[i + 1] === 0x4c) {
      let j = i + 2;
      while (j < bytes.length && isIdent(bytes[j])) {
        j += 1;
      }
      const ident = asciiSlice(bytes, i + 2, j);
      if (prevOk(i) && ident.length > 0 && ident !== 'ong') {
        out.pushByte(0x2e);
        out.pushByte(0x4c);
        out.pushBytes(tagBytes);
        out.pushByte(0x5f);
        out.pushBytes(bytes.subarray(i + 2, j));
        i = j;
        continue;
      }
    } else if (bytes[i] === 0x5f && prevOk(i)) {
      let j = i + 1;
      while (j < bytes.length && isIdent(bytes[j])) {
        j += 1;
      }
      const ident = asciiSlice(bytes, i, j);
      if (ident.endsWith('_shortcut')) {
        out.pushByte(0x5f);
        out.pushBytes(tagBytes);
        out.pushBytes(bytes.subarray(i, j));
        i = j;
        continue;
      }
    } else if (bytes[i] === 0x4c && prevOk(i)) {
      let j = i + 1;
      while (j < bytes.length && isIdent(bytes[j])) {
        j += 1;
      }
      const ident = asciiSlice(bytes, i, j);
      // The trailing boundary keeps a longer name intact when it starts
      // with a shorter one (`Lstep` vs `Lstep_zkbk`).
      const afterOk = j >= bytes.length || !isIdent(bytes[j]);
      if (afterOk && bareLabels.has(ident)) {
        out.pushByte(0x4c);
        out.pushBytes(tagBytes);
        out.pushByte(0x5f);
        out.pushBytes(bytes.subarray(i + 1, j));
        i = j;
        continue;
      }
    }
    out.pushByte(bytes[i]);
    i += 1;
  }

  return DECODER.decode(out.finish());
}
