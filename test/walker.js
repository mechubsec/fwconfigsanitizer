'use strict';
// Unit tests for the engine's tokenizer and table walker. The shipped table is
// still empty, so the walker is exercised with sample entries defined here.

const assert = require('node:assert');
const { loadEngine } = require('./extract-engine');

const { engine } = loadEngine();

// Engine arrays come from another vm realm, which deepStrictEqual rejects.
const plain = (value) => JSON.parse(JSON.stringify(value));
const words = (line) => plain(engine.tokenizeLine(line)).map((token) => token.text);

function walk(text, table) {
  const seen = [];
  const output = engine.redactByTable(text, table, (kind, value) => {
    seen.push([kind, value]);
    return `<${seen.length - 1}>`;
  });
  return { output, seen };
}

const KEY = [{ after: 'authentication-key', skip: ['#', 'type', 'md5', 'value'], kind: 'key' }];
const SNMP = [{
  line: 'snmp-server user',
  slots: [{ after: 'auth', skip: ['md5', 'sha'] }, { after: 'priv', skip: ['aes', '128'] }],
  kind: 'snmp',
}];

// Tokenizer
assert.deepStrictEqual(words('  key  "two words";'), ['key', '"two words"']);
assert.deepStrictEqual(words('key "ab\\"cd ef" x'), ['key', '"ab\\"cd ef"', 'x']);
assert.deepStrictEqual(words('key "never closed; x\r'), ['key', '"never closed; x']);
assert.deepStrictEqual(words('key "ab"cd;'), ['key', '"ab"cd']);
assert.deepStrictEqual(words('key abc; ## SECRET-DATA'), ['key', 'abc']);
assert.deepStrictEqual(words('a ; b\r'), ['a', 'b']);
assert.deepStrictEqual(plain(engine.tokenizeLine(' k  v;')), [
  { text: 'k', start: 1, end: 2 }, { text: 'v', start: 4, end: 5 },
]);

// Walker
const redacts = (input, table, expected) => assert.strictEqual(walk(input, table).output, expected);
redacts('authentication-key 12 type md5 value "X y";', KEY, 'authentication-key 12 type md5 value "<0>";');
redacts('set system ntp Authentication-Key 5 type MD5 value X', KEY, 'set system ntp Authentication-Key 5 type MD5 value <0>');
// The last token is never a syntax word, even before a Junos comment.
redacts('authentication-key md5', KEY, 'authentication-key <0>');
redacts('authentication-key 7; ## SECRET-DATA\r\n', KEY, 'authentication-key <0>; ## SECRET-DATA\r\n');
// Nothing matches across a line, and empty or already redacted values stay.
redacts('authentication-key\n next', KEY, 'authentication-key\n next');
redacts('authentication-key ""', KEY, 'authentication-key ""');
redacts('authentication-key REDACTED_KEY_0', KEY, 'authentication-key REDACTED_KEY_0');
redacts('authentication-key "open', KEY, 'authentication-key "<0>');
// Every occurrence, numbered left to right.
redacts('authentication-key a authentication-key b', KEY, 'authentication-key <0> authentication-key <1>');
// A token two entries both pick is redacted once.
redacts('authentication-key a', [...KEY, ...KEY], 'authentication-key <0>');
// Slots apply only on the entry's line.
redacts('snmp-server user u g v3 auth sha A priv aes 128 B', SNMP, 'snmp-server user u g v3 auth sha <0> priv aes 128 <1>');
redacts('auth sha A', SNMP, 'auth sha A');
assert.deepStrictEqual(walk('authentication-key X', KEY).seen, [['key', 'X']]);
// A "no secret" entry must match the whole line.
const REF = [{ noSecret: /ntp server \S+ key \d+/ }, { after: 'key', skip: [], kind: 'key' }];
redacts('ntp server h key 4\r\n', REF, 'ntp server h key 4\r\n');
redacts('ntp server h key 4 key X', REF, 'ntp server h key <0> key <1>');

console.log('tokenizer and walker: all assertions passed');
