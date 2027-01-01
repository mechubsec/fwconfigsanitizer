'use strict';
// Inputs for test/diff.js: every fixture input plus generated secret-bearing
// lines (trigger x qualifiers x value shapes). All values are synthetic.

const { cases } = require('./cases');

// [trigger, ...qualifiers]. The bare trigger is always generated too.
const TRIGGERS = [
  ['enable password', '7', 'level 5', 'level 5 7'],
  ['enable secret', '5', '9', 'level 5'],
  ['username u1 password', '0', '7'],
  ['username u1 privilege 15 secret', '5', '9'],
  [' password', '0', '7', 'encrypted'],
  [' secret', '0', '5'],
  [' key', '0', '6', '7', 'hex', 'hex 7', 'ascii-text', 'hexadecimal'],
  [' key-string', '7'],
  ['key config-key password-encrypt'],
  ['tacacs-server host 192.0.2.5 key', '7'],
  ['radius-server key', '7'],
  ['set system radius-server 192.0.2.5 secret'],
  ['crypto isakmp key', '6'],
  [' ldap-login-password'],
  [' wpa-psk', 'ascii', 'ascii 7', 'hex 0'],
  [' wpa psk set-key', 'ascii 0'],
  [' standby 1 authentication', 'text', 'md5', 'md5 7'],
  [' vrrp 1 peer authentication', 'text'],
  [' authentication', 'text', 'md5', 'md5 7'],
  [' ip nhrp authentication'],
  [' ipsec spi 500 md5', '0', '7'],
  [' ipsec spi 500 esp aes 128', '7'],
  [' domain-password', 'clear', 'hmac-md5'],
  [' area-password', 'md5'],
  [' set session-key inbound esp 300 cipher'],
  [' set session-key inbound ah 300'],
  [' message-digest-key 1 md5', '7', 'encrypted'],
  [' ip ospf authentication-key', '7'],
  ['neighbor 192.0.2.7 password', '0', '7'],
  ['ntp authentication-key 5 md5', '7'],
  ['ntp server 192.0.2.1 key'],
  ['set system ntp authentication-key 5 type md5 value'],
  ['authentication-key 12 type sha256 value'],
  ['authentication md5 3 key'],
  [' authentication-key'],
  [' privacy-key'],
  [' auth-key'],
  [' api-key'],
  [' server-key'],
  [' passphrase'],
  ['authentication-order [ radius password'],
  ['pre-shared-key', 'ascii-text', 'hexadecimal', 'key', 'local', 'remote 6', 'address 192.0.2.9 key'],
  ['ikev2 local-authentication pre-shared-key', 'hex'],
  ['ikev1 pre-shared-key'],
  ['mka pre-shared-key key-chain'],
  ['ascii-text'],
  ['plain-text-password-value'],
  ['license key'],
  ['set password', 'ENC'],
  ['set passwd', 'ENC'],
  ['set psksecret', 'ENC'],
  ['set key', 'ENC'],
  ['set md5-keys 1', 'ENC'],
  ['set authkey', 'ENC'],
  ['set enc-key', 'ENC'],
  ['set md5-key 1'],
  ['set user u1 password-hash'],
  ['set expert-password-hash'],
  ['set snmp usm user u1 auth-pass-phrase'],
  ['set snmp usm auth-pass-phrase'],
  [':passwd ("'],
  [':sic_name ("'],
  ['set community'],
  ['set snmp community'],
  ['snmp-community-string'],
  ['snmp-server community', '0', '7', '8', 'clear', 'encrypted'],
  ['snmp-server host 192.0.2.8', 'version 2c', 'traps version 3 priv', 'inside community', 'informs'],
  ['snmp-server user u1 g1 v3 auth sha', 'encrypted', '0', '8'],
  ['snmp-server user u1 g1 v3 auth sha FAKEauth priv aes 128', 'encrypted'],
];

const VALUES = [
  'FAKEsecret1',
  '12',
  'md5',
  '7',
  '$9$FAKEnine9abc',
  '$1$FAKE$hash',
  '"FAKE two words"',
  '"FAKE\\"quoted tail"',
  '"$9$FAKEquoted"',
  '"FAKE unterminated',
  'FAKEsecret2 privilege 15',
  'FAKEsecret3 encrypted',
  'FAKEsecret4;',
  '"FAKE semi";',
  '',
];

/** Returns [{ label, input }] for the whole comparison corpus. */
function buildCorpus() {
  const corpus = cases.map((testCase) => ({ label: `fixture #${testCase.id}`, input: testCase.input }));
  for (const [trigger, ...qualifiers] of TRIGGERS) {
    for (const qualifier of ['', ...qualifiers]) {
      for (const value of VALUES) {
        const line = [trigger, qualifier, value].filter(Boolean).join(' ');
        // The following line catches rules that reach across a newline.
        corpus.push({ label: JSON.stringify(line), input: `${line}\n transport input ssh\n` });
      }
    }
  }
  return corpus;
}

module.exports = { buildCorpus };
