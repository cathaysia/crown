import { tagLocalLabels } from './lib/tag_labels.ts';

const ENCODER = new TextEncoder();

export const SRC_ROOT = new URL('./src/', import.meta.url);
export const ASM_ROOT = new URL('../crown/asm/', import.meta.url);

function compareCodePoints(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) {
    return false;
  }
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) {
      return false;
    }
  }
  return true;
}

async function walkFiles(
  root: URL,
  suffix: string,
  prefix = '',
): Promise<string[]> {
  const results: string[] = [];
  let entries: Deno.DirEntry[];
  try {
    entries = [];
    for await (const entry of Deno.readDir(root)) {
      entries.push(entry);
    }
  } catch (err) {
    if (err instanceof Deno.errors.NotFound) {
      return [];
    }
    throw err;
  }

  entries.sort((a, b) => compareCodePoints(a.name, b.name));
  for (const entry of entries) {
    const rel = prefix ? `${prefix}/${entry.name}` : entry.name;
    if (entry.isDirectory) {
      const subUrl = new URL(`${entry.name}/`, root);
      results.push(...(await walkFiles(subUrl, suffix, rel)));
    } else if (entry.isFile && entry.name.endsWith(suffix)) {
      results.push(rel);
    }
  }
  return results;
}

/**
 * Discover all `.ts` generator sources under `srcRoot`, sorted lexicographically
 * using POSIX `/` separators.
 */
export async function discoverSources(
  srcRoot: URL = SRC_ROOT,
): Promise<string[]> {
  return await walkFiles(srcRoot, '.ts');
}

/**
 * Map a relative source path under `jsasm/src/` (e.g. `block/aes/aesni/x86_64.ts`)
 * to its relative output path under `crown/asm/` (e.g. `block/aes/aesni/x86_64.s`).
 */
export function sourceToOutputRel(srcRel: string): string {
  if (!srcRel.endsWith('.ts')) {
    throw new Error(`expected .ts source path, got: ${srcRel}`);
  }
  return `${srcRel.slice(0, -3)}.s`;
}

/**
 * Dynamically import a single generator module and apply local-label tagging.
 */
export async function renderSource(
  srcRel: string,
  srcRoot: URL = SRC_ROOT,
): Promise<string> {
  const modUrl = new URL(srcRel, srcRoot);
  const mod = await import(modUrl.href);
  if (typeof mod.default !== 'string') {
    throw new Error(
      `jsasm/src/${srcRel}: expected default export to be a string, got ${typeof mod.default}`,
    );
  }
  return tagLocalLabels(srcRel, mod.default);
}

function parentDirUrl(fileUrl: URL): URL {
  return new URL('./', fileUrl);
}

async function pruneEmptyDirs(dir: URL, isRoot = true): Promise<boolean> {
  let empty = true;
  try {
    for await (const entry of Deno.readDir(dir)) {
      if (entry.isDirectory) {
        const subEmpty = await pruneEmptyDirs(
          new URL(`${entry.name}/`, dir),
          false,
        );
        if (!subEmpty) {
          empty = false;
        }
      } else {
        empty = false;
      }
    }
  } catch (err) {
    if (err instanceof Deno.errors.NotFound) {
      return true;
    }
    throw err;
  }
  if (empty && !isRoot) {
    await Deno.remove(dir);
  }
  return empty;
}

export function describeMismatch(expected: string, actual: string): string {
  const expLines = expected.split('\n');
  const actLines = actual.split('\n');
  const maxLines = Math.max(expLines.length, actLines.length);
  for (let i = 0; i < maxLines; i++) {
    if (expLines[i] !== actLines[i]) {
      return `line ${i + 1}: expected ${JSON.stringify(expLines[i] ?? '<EOF>')}, found ${JSON.stringify(actLines[i] ?? '<EOF>')}`;
    }
  }
  return `length mismatch: expected ${expected.length}, found ${actual.length}`;
}

export interface GenerateSummary {
  total: number;
  written: number;
  unchanged: number;
  removed: string[];
}

export async function generateAll(
  srcRoot: URL = SRC_ROOT,
  asmRoot: URL = ASM_ROOT,
): Promise<GenerateSummary> {
  const sources = await discoverSources(srcRoot);
  const expectedOutputs = new Set<string>();
  let written = 0;
  let unchanged = 0;

  for (const srcRel of sources) {
    const outRel = sourceToOutputRel(srcRel);
    expectedOutputs.add(outRel);

    const rendered = await renderSource(srcRel, srcRoot);
    const expectedBytes = ENCODER.encode(rendered);
    const outUrl = new URL(outRel, asmRoot);

    let existingBytes: Uint8Array | null = null;
    try {
      existingBytes = await Deno.readFile(outUrl);
    } catch (err) {
      if (!(err instanceof Deno.errors.NotFound)) {
        throw err;
      }
    }

    if (existingBytes !== null && bytesEqual(existingBytes, expectedBytes)) {
      unchanged += 1;
      continue;
    }

    await Deno.mkdir(parentDirUrl(outUrl), { recursive: true });
    await Deno.writeFile(outUrl, expectedBytes);
    written += 1;
  }

  const existingOutputs = await walkFiles(asmRoot, '.s');
  const removed: string[] = [];
  for (const outRel of existingOutputs) {
    if (!expectedOutputs.has(outRel)) {
      await Deno.remove(new URL(outRel, asmRoot));
      removed.push(outRel);
    }
  }

  if (removed.length > 0) {
    await pruneEmptyDirs(asmRoot);
  }

  return { total: sources.length, written, unchanged, removed };
}

export interface CheckResult {
  total: number;
  missing: string[];
  mismatched: Array<{ path: string; detail: string }>;
  stale: string[];
}

export async function checkAll(
  srcRoot: URL = SRC_ROOT,
  asmRoot: URL = ASM_ROOT,
): Promise<CheckResult> {
  const sources = await discoverSources(srcRoot);
  const expectedOutputs = new Set<string>();
  const missing: string[] = [];
  const mismatched: Array<{ path: string; detail: string }> = [];
  const decoder = new TextDecoder('utf-8', { fatal: false });

  for (const srcRel of sources) {
    const outRel = sourceToOutputRel(srcRel);
    expectedOutputs.add(outRel);

    const rendered = await renderSource(srcRel, srcRoot);
    const expectedBytes = ENCODER.encode(rendered);
    const outUrl = new URL(outRel, asmRoot);

    let existingBytes: Uint8Array;
    try {
      existingBytes = await Deno.readFile(outUrl);
    } catch (err) {
      if (err instanceof Deno.errors.NotFound) {
        missing.push(outRel);
        continue;
      }
      throw err;
    }

    if (!bytesEqual(existingBytes, expectedBytes)) {
      mismatched.push({
        path: outRel,
        detail: describeMismatch(rendered, decoder.decode(existingBytes)),
      });
    }
  }

  const existingOutputs = await walkFiles(asmRoot, '.s');
  const stale = existingOutputs.filter(outRel => !expectedOutputs.has(outRel));

  return { total: sources.length, missing, mismatched, stale };
}

if (import.meta.main) {
  const args = Deno.args;
  if (args.length > 1 || (args.length === 1 && args[0] !== '--check')) {
    console.error('usage: deno run gen.ts [--check]');
    Deno.exit(1);
  }

  const checkMode = args[0] === '--check';
  if (checkMode) {
    const result = await checkAll();
    const ok =
      result.missing.length === 0 &&
      result.mismatched.length === 0 &&
      result.stale.length === 0;
    if (!ok) {
      for (const path of result.missing) {
        console.error(`missing: crown/asm/${path}`);
      }
      for (const { path, detail } of result.mismatched) {
        console.error(`out of date: crown/asm/${path} (${detail})`);
      }
      for (const path of result.stale) {
        console.error(`stale: crown/asm/${path}`);
      }
      console.error(
        `jsasm check failed (${result.missing.length} missing, ${result.mismatched.length} out of date, ${result.stale.length} stale). Run 'cd jsasm && deno task gen'.`,
      );
      Deno.exit(1);
    }
    console.log(`ok: verified ${result.total} pregenerated assembly files`);
  } else {
    const summary = await generateAll();
    console.log(
      `generated ${summary.total} assembly files (${summary.written} written, ${summary.unchanged} unchanged, ${summary.removed.length} removed)`,
    );
  }
}
