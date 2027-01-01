'use strict';
// Before/after redaction comparison: runs the baseline engine and the working
// one over the same inputs and fails if the working engine leaves visible any
// input character the baseline hid. Evidence over the corpus, not a proof.
//
//   node test/diff.js [config-file ...]
//
// Extra files (e.g. real configs, never to be committed) join the corpus; only
// line:column positions are printed for them, never their text.

const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');

const { loadEngine } = require('./extract-engine');
const { buildCorpus } = require('./corpus');
const { DEFAULT_SALT } = require('./cross-cutting');

const BASELINE_COMMIT = '282cf03';

// Intended un-redactions, as exact { input, word } pairs. Each one is reviewed
// in the pull request that adds it.
const ALLOWED = [];

function loadBaseline() {
  const html = execFileSync('git', ['show', `${BASELINE_COMMIT}:index.html`], { cwd: __dirname, maxBuffer: 16 * 1024 * 1024 });
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fwcs-baseline-'));
  try {
    const file = path.join(dir, 'index.html');
    fs.writeFileSync(file, html);
    return withCachedKey(loadEngine(file).engine);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

// PBKDF2 costs tens of milliseconds per call and the salt never changes here.
function withCachedKey(engine) {
  const derive = engine.deriveHmacKey;
  const cache = new Map();
  engine.deriveHmacKey = (salt) => {
    if (!cache.has(salt)) cache.set(salt, derive(salt));
    return cache.get(salt);
  };
  return engine;
}

/**
 * Marks which input characters the output hides. Replacements are undone
 * newest first (so nested ones unwrap), tagging every restored character, and
 * the result is lined up with the input. Throws if it cannot be.
 */
function hiddenMask(input, output, replacements) {
  let chars = Array.from(output.split(''), (char) => ({ char, hidden: false }));
  let text = output;
  for (const { placeholder, original } of [...replacements].reverse()) {
    // Certificate bodies are not kept in the mapping; they are skipped below.
    if (placeholder.startsWith('REDACTED_CERT_') || placeholder === original) continue;
    const restored = original.split('').map((char) => ({ char, hidden: true }));
    for (let at = text.indexOf(placeholder); at !== -1; at = text.indexOf(placeholder, at + original.length)) {
      chars = chars.slice(0, at).concat(restored, chars.slice(at + placeholder.length));
      text = text.slice(0, at) + original + text.slice(at + placeholder.length);
    }
  }

  const certificate = /REDACTED_CERT_\d+/y;
  const hidden = new Array(input.length).fill(false);
  let inputAt = 0;
  let textAt = 0;
  while (textAt < text.length) {
    certificate.lastIndex = textAt;
    if (certificate.test(text)) {
      // Resume at the text that follows the certificate.
      const after = certificate.lastIndex;
      const next = text.indexOf('REDACTED_CERT_', after);
      const anchor = text.slice(after, next === -1 ? text.length : next);
      let end = -1;
      if (next === -1) end = input.endsWith(anchor) ? input.length - anchor.length : -1;
      else if (anchor) end = input.indexOf(anchor, inputAt);
      if (end >= inputAt) {
        hidden.fill(true, inputAt, end);
        inputAt = end;
        textAt = after;
        continue;
      }
    }
    if (input[inputAt] === text[textAt]) {
      hidden[inputAt] = chars[textAt].hidden;
      inputAt++;
      textAt++;
    } else if (/\s/.test(input[inputAt] || '')) {
      inputAt++; // whitespace the engine trimmed
    } else if (/\s/.test(text[textAt])) {
      textAt++; // indentation the engine added
    } else {
      throw new Error(`cannot line up output with input at input offset ${inputAt}`);
    }
  }
  if (input.slice(inputAt).trim()) throw new Error(`output ends before input offset ${inputAt}`);
  return hidden;
}

/** Returns [start, end) runs hidden by `before` but visible in `after`. */
function exposedRuns(before, after) {
  const runs = [];
  for (let i = 0; i < before.length; i++) {
    if (!before[i] || after[i]) continue;
    const last = runs[runs.length - 1];
    if (last && last[1] === i) last[1] = i + 1;
    else runs.push([i, i + 1]);
  }
  return runs;
}

// The comparison is the safety net, so prove it can fail: a repeated word must
// not mask the loss of the first occurrence.
function selfCheck() {
  const input = 'key abc abc';
  const mapping = [{ placeholder: 'REDACTED_KEY_0', original: 'abc' }];
  const before = hiddenMask(input, 'key REDACTED_KEY_0 abc', mapping);
  const after = hiddenMask(input, 'key abc REDACTED_KEY_0', mapping);
  assert.deepStrictEqual(exposedRuns(before, after), [[4, 7]]);
  assert.deepStrictEqual(exposedRuns(before, before), []);
}

async function main() {
  selfCheck();
  const baseline = loadBaseline();
  const working = withCachedKey(loadEngine().engine);

  const corpus = buildCorpus();
  for (const file of process.argv.slice(2)) {
    corpus.push({ label: file, input: fs.readFileSync(file, 'utf8'), private: true });
  }

  const failures = [];
  for (const item of corpus) {
    const { input, label } = item;
    const run = async (engine) => {
      const result = await engine.sanitizeConfig(input, {}, DEFAULT_SALT, []);
      return {
        mask: hiddenMask(input, result.sanitizedText, result.replacements),
        restores: engine.restoreConfig(result.sanitizedText, result.replacements) === input,
      };
    };
    try {
      const before = await run(baseline);
      const after = await run(working);
      if (before.restores && !after.restores) failures.push(`${label}: Restore no longer reproduces the input`);
      for (const [start, end] of exposedRuns(before.mask, after.mask)) {
        const word = input.slice(start, end);
        if (ALLOWED.some((entry) => entry.input === input && entry.word === word)) continue;
        const linesBefore = input.slice(0, start).split('\n');
        const where = `${linesBefore.length}:${linesBefore[linesBefore.length - 1].length + 1}`;
        const detail = item.private ? `${end - start} characters` : JSON.stringify(word);
        failures.push(`${label} at ${where}: now visible: ${detail}`);
      }
    } catch (error) {
      failures.push(`${label}: ${error.message}`);
    }
  }

  console.log(`redaction diff against ${BASELINE_COMMIT}: ${corpus.length} inputs, ${failures.length} failure(s)`);
  for (const failure of failures.slice(0, 50)) console.log(`  ${failure}`);
  process.exitCode = failures.length > 0 ? 1 : 0;
}

main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
