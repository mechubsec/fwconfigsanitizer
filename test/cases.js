'use strict';
// Fixture suite for the fwconfigsanitizer engine, per the MEC-6 privacy review
// ("Proposed fwconfigsanitizer fixture suite"). Every input is synthetic
// (RFC 5737 / documentation IPs, example.net-style domains, FAKE* secrets).
//
// Each standard case (1-94) asserts that one or more sensitive tokens are
// ABSENT from sanitizeConfig's output. `expected` records the review's
// documented status at commit 99c5186 so the harness can flag drift.
//
// Cases are grouped by vendor and given minimal, realistic vendor-detection
// context (interface/zone/policy lines) so `detectVendor` classifies them the
// same way a real config would, which is what several of the underlying gaps
// depend on (vendor-gated rules only fire for the detected vendor, except
// when detection fails entirely and every rule runs).

const JUNOS_SET_CTX = 'set interfaces ge-0/0/0 unit 0 family inet address 192.0.2.1/30;\n';
const JUNOS_CURLY_CTX =
  'security {\n' +
  '    zones {\n' +
  '        security-zone trust;\n' +
  '    }\n' +
  '    policies {\n' +
  '        from-zone trust to-zone untrust {\n' +
  '        }\n' +
  '    }\n' +
  '}\n';
const PANOS_XML_OPEN = '<config version="10.2.0" urldb="paloaltonetworks">\n<devices>\n<entry name="localhost.localdomain">\n';
const PANOS_XML_CLOSE = '\n</entry>\n</devices>\n</config>\n';
const FORTIOS_CTX = 'config system global\nend\n';
const ASA_CTX = 'access-list OUTSIDE-IN extended permit ip any any\n';
const CHECKPOINT_CTX =
  'set interface eth0 ipv4-address 192.0.2.1 mask-length 24\n' +
  'set static-route default nexthop gateway address 192.0.2.254\n';

function junos(body) {
  return JUNOS_SET_CTX + body;
}
function junosCurly(body) {
  return JUNOS_CURLY_CTX + body;
}
function panos(body) {
  return PANOS_XML_OPEN + body + PANOS_XML_CLOSE;
}
function fortios(body) {
  return FORTIOS_CTX + body;
}
function asa(body) {
  return ASA_CTX + body;
}
function checkpoint(body) {
  return CHECKPOINT_CTX + body;
}

const cases = [
  // ---------------------------------------------------------------------
  // Junos set
  // ---------------------------------------------------------------------
  {
    id: 1, group: 'junos-set', expected: 'PASS',
    description: 'set system host-name FAKEHOST-fw01',
    input: junos('set system host-name FAKEHOST-fw01\n'),
    leakTokens: ['FAKEHOST-fw01'],
  },
  {
    id: 2, group: 'junos-set', expected: 'PASS',
    description: 'set system domain-name fakeorg.internal',
    input: junos('set system domain-name fakeorg.internal\n'),
    leakTokens: ['fakeorg.internal'],
  },
  {
    id: 3, group: 'junos-set', expected: 'PASS',
    description: 'set system login user fakejdoe full-name "Fakefirst Fakelast"',
    input: junos('set system login user fakejdoe full-name "Fakefirst Fakelast"\n'),
    leakTokens: ['Fakefirst Fakelast'],
  },
  {
    id: 4, group: 'junos-set', expected: 'PASS',
    description: 'encrypted-password "$6$FAKESALT$FAKEHASH"',
    input: junos('set system login user fakejdoe4 authentication encrypted-password "$6$FAKESALT4$FAKEHASH4"\n'),
    leakTokens: ['$6$FAKESALT4$FAKEHASH4'],
  },
  {
    id: 5, group: 'junos-set', expected: 'PASS',
    description: 'pre-shared-key ascii-text "$9$FAKEPSK"',
    input: junos('set security ike policy FAKEIKEPOL5 pre-shared-key ascii-text "$9$FAKEPSK5abcDE"\n'),
    leakTokens: ['$9$FAKEPSK5abcDE'],
    mustSurvive: ['pre-shared-key ascii-text "REDACTED_KEY_0"'],
  },
  {
    id: 6, group: 'junos-set', expected: 'PASS',
    description: 'hexadecimal "$9$FAKEHEX"',
    input: junos('set security ike policy FAKEIKEPOL6 pre-shared-key hexadecimal "$9$FAKEHEXfeed6"\n'),
    leakTokens: ['$9$FAKEHEXfeed6'],
    mustSurvive: ['pre-shared-key hexadecimal "REDACTED_KEY_0"'],
  },
  {
    id: 7, group: 'junos-set', expected: 'PASS',
    description: 'set snmp community FAKECOMM',
    input: junos('set snmp community FAKECOMM7\n'),
    leakTokens: ['FAKECOMM7'],
  },
  {
    id: 8, group: 'junos-set', expected: 'PASS',
    description: 'snmp location "…" / contact "…555-0100"',
    input: junos('set snmp location "Fake City 8, FAKE-DC1"\nset snmp contact "Fake Contact 8 555-0100"\n'),
    leakTokens: ['Fake City 8, FAKE-DC1', 'Fake Contact 8 555-0100'],
  },
  {
    id: 9, group: 'junos-set', expected: 'PASS',
    description: 'SNMPv3 usm authentication-key / privacy-key plus the user',
    input: junos(
      'set snmp v3 usm local-engine user fakesnmpuser9 authentication-md5 authentication-key "$9$FAKEAUTHKEY9"\n' +
      'set snmp v3 usm local-engine user fakesnmpuser9 privacy-des privacy-key "$9$FAKEPRIVKEY9"\n'
    ),
    leakTokens: ['fakesnmpuser9', '$9$FAKEAUTHKEY9', '$9$FAKEPRIVKEY9'],
  },
  {
    id: 10, group: 'junos-set', expected: 'PASS',
    description: 'autonomous-system 64511',
    input: junos('set routing-options autonomous-system 64511;\n'),
    leakTokens: ['64511'],
  },
  {
    id: 11, group: 'junos-set', expected: 'PASS',
    description: 'peer-as 64512',
    input: junos('set protocols bgp group ext-peers peer-as 64512;\n'),
    leakTokens: ['64512'],
  },
  {
    id: 12, group: 'junos-set', expected: 'PASS',
    description: 'local-as 64513',
    input: junos('set protocols bgp group ext-peers local-as 64513;\n'),
    leakTokens: ['64513'],
  },
  {
    id: 13, group: 'junos-set', expected: 'PASS',
    description: 'members target:64514:100',
    input: junos('set policy-options community FAKECOMM13 members target:64514:100;\n'),
    leakTokens: ['target:64514:100'],
  },
  {
    id: 14, group: 'junos-set', expected: 'PASS',
    description: 'BGP authentication-key "$9$…"',
    input: junos('set protocols bgp group ext-peers authentication-key "$9$FAKEBGPKEY14";\n'),
    leakTokens: ['$9$FAKEBGPKEY14'],
  },
  {
    id: 15, group: 'junos-set', expected: 'PASS',
    description: 'OSPF md5 1 key "$9$…"',
    input: junos('set protocols ospf area 0.0.0.0 interface ge-0/0/1.0 authentication md5 1 key "$9$FAKEOSPFKEY15";\n'),
    leakTokens: ['$9$FAKEOSPFKEY15'],
  },
  {
    id: 16, group: 'junos-set', expected: 'PASS',
    description: 'radius-server 192.0.2.20 secret "$9$…"',
    input: junos('set system radius-server 192.0.2.20 secret "$9$FAKERADSECRET16"\n'),
    leakTokens: ['$9$FAKERADSECRET16'],
  },
  {
    id: 17, group: 'junos-set', expected: 'PASS',
    description: 'NTP authentication-key 1 type md5 value "$9$…"',
    input: junos('set system ntp authentication-key 1 type md5 value "$9$FAKENTPKEY17";\n'),
    leakTokens: ['$9$FAKENTPKEY17'],
  },
  {
    id: 18, group: 'junos-set', expected: 'PASS',
    description: 'syslog host syslog.fakeorg.lan any any (the host keyword must survive)',
    input: junos('set system syslog host syslog.fakeorg.lan any any;\n'),
    leakTokens: ['syslog.fakeorg.lan'],
    mustSurvive: ['syslog host '],
  },
  {
    id: 19, group: 'junos-set', expected: 'PASS',
    description: 'Unquoted description FAKECUST-CIRCUIT-12345',
    input: junos('set interfaces ge-0/0/1 unit 0 description FAKECUST-CIRCUIT-12345;\n'),
    leakTokens: ['FAKECUST-CIRCUIT-12345'],
  },
  {
    id: 20, group: 'junos-set', expected: 'PASS',
    description: 'login message "…FakeCorp…"',
    input: junos('set system login message "Welcome to FakeCorp-Internal-20 — authorized use only";\n'),
    leakTokens: ['FakeCorp-Internal-20'],
  },
  {
    id: 21, group: 'junos-set', expected: 'PASS',
    description: 'IKE gateway address vpn.fakeorg.corp',
    input: junos('set security ike gateway FAKEGW21 address vpn.fakeorg21.corp;\n'),
    leakTokens: ['vpn.fakeorg21.corp'],
  },
  {
    id: 22, group: 'junos-set', expected: 'PASS',
    description: 'base-distinguished-name dc=fakeorg,dc=example',
    input: junos('set system radius-server 192.0.2.22 base-distinguished-name "dc=fakeorg22,dc=example";\n'),
    leakTokens: ['dc=fakeorg22,dc=example'],
  },
  {
    id: 23, group: 'junos-set', expected: 'PASS',
    description: 'archive-sites "ftp://fakeuser:FAKEPASS@192.0.2.50/cfg"',
    input: junos('set system archival configuration archive-sites "ftp://fakeuser23:FAKEPASS23@192.0.2.50/cfg";\n'),
    leakTokens: ['fakeuser23:FAKEPASS23'],
  },
  {
    id: 24, group: 'junos-set', expected: 'PASS', // fixed: MAC addresses now redacted (M21)
    description: 'mac 00:00:5e:00:53:01',
    input: junos('set interfaces irb unit 24 mac 00:00:5e:00:53:24;\n'),
    leakTokens: ['00:00:5e:00:53:24'],
  },
  {
    id: 25, group: 'junos-set', expected: 'PASS',
    description: 'license keys key "FAKELICENSE…"',
    input: junos('set system license keys key "FAKELICENSE1234567890abcdef25"\n'),
    leakTokens: ['FAKELICENSE1234567890abcdef25'],
  },
  {
    id: 26, group: 'junos-set', expected: 'PASS',
    description: 'Hostname reused in syslog file FAKEHOST-fw01-messages',
    input: junos(
      'set system host-name FAKEHOST-fw01\n' +
      'set system syslog file FAKEHOST-fw01-messages any any;\n'
    ),
    leakTokens: ['FAKEHOST-fw01-messages'],
  },
  {
    id: 27, group: 'junos-set', expected: 'PASS',
    description: 'plain-text-password-value FAKEPLAIN',
    input: junos('set security ike policy FAKEIKEPOL27 pre-shared-key plain-text-password-value FAKEPLAIN27;\n'),
    leakTokens: ['FAKEPLAIN27'],
    mustSurvive: ['pre-shared-key plain-text-password-value REDACTED_KEY_0'],
  },
  {
    id: 28, group: 'junos-set', expected: 'PASS', // fixed: IPv4 "_" boundary (M21)
    description: 'address H_192.0.2.10 …',
    input: junos('set security address-book global address H_192.0.2.10 192.0.2.10/32;\n'),
    leakTokens: ['H_192.0.2.10'],
  },
  {
    id: 29, group: 'junos-set', expected: 'PASS',
    description: 'url "https://…?token=FAKETOKEN"',
    input: junos('set system services rest listen https://portal.fakeorg29.corp/api?token=FAKETOKEN29;\n'),
    leakTokens: ['FAKETOKEN29'],
  },

  // ---------------------------------------------------------------------
  // Junos curly and XML
  // ---------------------------------------------------------------------
  {
    id: 30, group: 'junos-curly-xml', expected: 'PASS',
    description: 'host-name FAKEHOST;',
    input: junosCurly('system {\n    host-name FAKEHOST30;\n}\n'),
    leakTokens: ['FAKEHOST30'],
  },
  {
    id: 31, group: 'junos-curly-xml', expected: 'PASS',
    description: 'user fakecurly {',
    input: junosCurly('system {\n    login {\n        user fakecurly31 {\n            uid 2001;\n            class super-user;\n        }\n    }\n}\n'),
    leakTokens: ['fakecurly31'],
  },
  {
    id: 32, group: 'junos-curly-xml', expected: 'PASS',
    description: 'community FAKECOMM { … }',
    input: junosCurly('snmp {\n    community FAKECOMM32 {\n        authorization read-only;\n    }\n}\n'),
    leakTokens: ['FAKECOMM32'],
  },
  {
    id: 33, group: 'junos-curly-xml', expected: 'PASS',
    description: '/* Owner: Fakefirst … */',
    input: junosCurly('/* Owner: Fakefirst33 Fakelast33, ext 5533 */\nsystem {\n    host-name FAKEHOST33;\n}\n'),
    leakTokens: ['Fakefirst33 Fakelast33'],
  },
  {
    id: 34, group: 'junos-curly-xml', expected: 'PASS',
    description: 'peer-as 64520; local-as 64521; authentication-key "$9$…";',
    input: junosCurly('protocols {\n    bgp {\n        group ext-peers {\n            peer-as 64520;\n            local-as 64521;\n            authentication-key "$9$FAKEBGPKEY34";\n        }\n    }\n}\n'),
    leakTokens: ['64520', '64521', '$9$FAKEBGPKEY34'],
  },
  {
    id: 35, group: 'junos-curly-xml', expected: 'PASS',
    description: 'description FAKE; / server ntp1.fakeorg.corp; / domain-search fakeorg.internal;',
    input: junosCurly(
      'interfaces {\n    ge-0/0/2 {\n        unit 0 {\n            description FAKE-CURLY-DESC-35;\n        }\n    }\n}\n' +
      'system {\n    ntp {\n        server ntp1.fakeorg35.corp;\n    }\n    domain-search fakeorg35.internal;\n}\n'
    ),
    leakTokens: ['FAKE-CURLY-DESC-35', 'ntp1.fakeorg35.corp', 'fakeorg35.internal'],
  },
  {
    id: 36, group: 'junos-curly-xml', expected: 'PASS',
    description: 'Multi-line message',
    input: junosCurly(
      'system {\n    login {\n        message "Fake Corp 36 Confidential\\nAuthorized access only, line two 36";\n    }\n}\n'
    ),
    leakTokens: ['Fake Corp 36 Confidential'],
  },
  {
    id: 37, group: 'junos-curly-xml', expected: 'PASS',
    description: 'display xml output must be detected as Junos, not PAN-OS',
    input:
      '<configuration>\n' +
      '  <system>\n' +
      '    <host-name>FAKEHOST-fw01-37</host-name>\n' +
      '    <login>\n' +
      '      <user>\n' +
      '        <name>fakejdoe37</name>\n' +
      '        <authentication>\n' +
      '          <encrypted-password>$9$FAKEXMLHASH37</encrypted-password>\n' +
      '        </authentication>\n' +
      '      </user>\n' +
      '    </login>\n' +
      '  </system>\n' +
      '  <snmp>\n' +
      '    <community>\n' +
      '      <name>FAKECOMM37</name>\n' +
      '    </community>\n' +
      '  </snmp>\n' +
      '</configuration>\n',
    leakTokens: ['FAKEHOST-fw01-37', 'fakejdoe37', '$9$FAKEXMLHASH37', 'FAKECOMM37'],
  },

  // ---------------------------------------------------------------------
  // PAN-OS
  // ---------------------------------------------------------------------
  {
    id: 38, group: 'panos', expected: 'PASS',
    description: '<domain>fakeorg.internal</domain>',
    input: panos('<domain>fakeorg38.internal</domain>'),
    leakTokens: ['fakeorg38.internal'],
  },
  {
    id: 39, group: 'panos', expected: 'PASS',
    description: '<phash>',
    input: panos('<phash>$1$FAKEPANHASH39</phash>'),
    leakTokens: ['$1$FAKEPANHASH39'],
  },
  {
    id: 40, group: 'panos', expected: 'PASS',
    description: '<pre-shared-key><key>-AQ==…',
    input: panos('<pre-shared-key><key>-AQ==FAKEPSKVALUE40==</key></pre-shared-key>'),
    leakTokens: ['-AQ==FAKEPSKVALUE40=='],
  },
  {
    id: 41, group: 'panos', expected: 'PASS',
    description: '<snmp-community-string>, <location>, <contact>',
    input: panos('<snmp-community-string>FAKECOMM41</snmp-community-string><location>Fake City 41</location><contact>fakecontact41@example.corp</contact>'),
    leakTokens: ['FAKECOMM41', 'Fake City 41', 'fakecontact41@example.corp'],
  },
  {
    id: 42, group: 'panos', expected: 'PASS',
    description: '<authpwd> / <privpwd> plus the v3 user',
    input: panos('<v3-user>fakesnmpv3admin42</v3-user><authpwd>$9$FAKEAUTHPWD42</authpwd><privpwd>$9$FAKEPRIVPWD42</privpwd>'),
    leakTokens: ['fakesnmpv3admin42', '$9$FAKEAUTHPWD42', '$9$FAKEPRIVPWD42'],
  },
  {
    id: 43, group: 'panos', expected: 'PASS',
    description: 'RADIUS/TACACS <secret>-AQ==…',
    input: panos('<secret>-AQ==FAKERADSECRET43==</secret>'),
    leakTokens: ['-AQ==FAKERADSECRET43=='],
  },
  {
    id: 44, group: 'panos', expected: 'PASS',
    description: 'LDAP <base>, <bind-dn>, <bind-password>',
    input: panos('<base>dc=fakeorg44,dc=example</base><bind-dn>cn=fakebind44,dc=fakeorg44,dc=example</bind-dn><bind-password>-AQ==FAKEBINDPW44==</bind-password>'),
    leakTokens: ['dc=fakeorg44,dc=example', 'cn=fakebind44', '-AQ==FAKEBINDPW44=='],
  },
  {
    id: 45, group: 'panos', expected: 'PASS', // fixed: generic PEM regex + <public-key>/<common-name> handling (M21)
    description: '<common-name> and <public-key> certificate body',
    input: panos('<common-name>fakeorg45-ca.internal</common-name><public-key>-----BEGIN PUBLIC KEY-----\nFAKEKEYDATA45\n-----END PUBLIC KEY-----</public-key>'),
    leakTokens: ['fakeorg45-ca.internal', 'FAKEKEYDATA45'],
  },
  {
    id: 46, group: 'panos', expected: 'PASS', // fixed: IPv6 "<" boundary (M21)
    description: '<ip>fd12:3456:789a:4::5</ip>',
    input: panos('<ip>fd12:3456:789a:4::5</ip>'),
    leakTokens: ['fd12:3456:789a:4::5'],
  },
  {
    id: 47, group: 'panos', expected: 'PASS',
    description: '<local-as> / <peer-as>',
    input: panos('<local-as>64530</local-as><peer-as>64531</peer-as>'),
    leakTokens: ['64530', '64531'],
  },
  {
    id: 48, group: 'panos', expected: 'PASS',
    description: 'NTP <authentication-key>',
    input: panos('<authentication-key>$9$FAKENTPKEY48</authentication-key>'),
    leakTokens: ['$9$FAKENTPKEY48'],
  },
  {
    id: 49, group: 'panos', expected: 'PASS',
    description: '<login-banner>, <serial>FAKESN0001</serial>',
    input: panos('<login-banner>Welcome to FakeCorp49 — Authorized Use Only</login-banner><serial>FAKESN000149</serial>'),
    leakTokens: ['FakeCorp49', 'FAKESN000149'],
  },
  {
    id: 50, group: 'panos', expected: 'PASS',
    description: '<auth-code>',
    input: panos('<auth-code>FAKEAUTHCODE50</auth-code>'),
    leakTokens: ['FAKEAUTHCODE50'],
  },
  {
    id: 51, group: 'panos', expected: 'PASS',
    description: 'Set format pre-shared-key key -AQ==… / snmp-community-string / hostname',
    // Deliberately no XML/vendor markers: PAN-OS set-CLI syntax is not
    // recognised by detectVendor at all, so this stays vendor 'unknown'.
    input:
      'set network ike gateway GW1 authentication pre-shared-key key -AQ==FAKESETPSK51==\n' +
      'set deviceconfig system snmp-setting snmp-community-string FAKESETCOMM51\n' +
      'set deviceconfig system hostname FAKEHOST-fw01-51\n',
    leakTokens: ['-AQ==FAKESETPSK51==', 'FAKESETCOMM51', 'FAKEHOST-fw01-51'],
    mustSurvive: ['pre-shared-key key REDACTED_KEY_0'],
  },

  // ---------------------------------------------------------------------
  // FortiOS
  // ---------------------------------------------------------------------
  {
    id: 52, group: 'fortios', expected: 'PASS',
    description: '#config-version=…:user=fakeuser',
    input: fortios('#config-version=FGT60F-7.2.5-FW-build1517:opmode=0:vdom=0:user=fakeuser52\n'),
    leakTokens: ['fakeuser52'],
  },
  {
    id: 53, group: 'fortios', expected: 'PASS',
    description: 'Second edit "fakeadm2" in system admin',
    input: fortios(
      'config system admin\n' +
      '    edit "fakeadmin53a"\n' +
      '        set password ENC FAKEENC53A\n' +
      '    next\n' +
      '    edit "fakeadm53b"\n' +
      '        set password ENC FAKEENC53B\n' +
      '    next\n' +
      'end\n'
    ),
    leakTokens: ['fakeadm53b'],
  },
  {
    id: 54, group: 'fortios', expected: 'PASS',
    description: 'set psksecret ENC FAKE',
    input: fortios('config vpn ipsec phase1-interface\n    edit "FAKETUN54"\n        set psksecret ENC FAKE54PSKVALUE\n    next\nend\n'),
    leakTokens: ['FAKE54PSKVALUE'],
  },
  {
    id: 55, group: 'fortios', expected: 'PASS',
    description: 'config user local / edit "fakevpnuser"',
    input: fortios('config user local\n    edit "fakevpnuser55"\n        set type password\n    next\nend\n'),
    leakTokens: ['fakevpnuser55'],
  },
  {
    id: 56, group: 'fortios', expected: 'PASS',
    description: 'set server "radius.fakeorg.corp"',
    input: fortios('config user radius\n    edit "fakeradius56"\n        set server "radius.fakeorg56.corp"\n    next\nend\n'),
    leakTokens: ['radius.fakeorg56.corp'],
  },
  {
    id: 57, group: 'fortios', expected: 'PASS',
    description: 'SNMP community set name "FAKECOMM"',
    input: fortios('config system snmp community\n    edit 1\n        set name "FAKECOMM57"\n    next\nend\n'),
    leakTokens: ['FAKECOMM57'],
  },
  {
    id: 58, group: 'fortios', expected: 'PASS',
    description: 'set location / set contact-info',
    input: fortios('config system snmp sysinfo\n    set location "Fake Branch Office 58"\n    set contact-info "fakeadmin58@example.corp"\nend\n'),
    leakTokens: ['Fake Branch Office 58', 'fakeadmin58@example.corp'],
  },
  {
    id: 59, group: 'fortios', expected: 'PASS',
    description: 'set auth-pwd ENC / set priv-pwd ENC',
    input: fortios('config system snmp user\n    edit "fakesnmpuser59"\n        set auth-pwd ENC FAKE59AUTH\n        set priv-pwd ENC FAKE59PRIV\n    next\nend\n'),
    leakTokens: ['FAKE59AUTH', 'FAKE59PRIV'],
  },
  {
    id: 60, group: 'fortios', expected: 'PASS',
    description: 'set as 64540',
    input: fortios('config router bgp\n    set as 64540\nend\n'),
    leakTokens: ['64540'],
  },
  {
    id: 61, group: 'fortios', expected: 'PASS',
    description: 'NTP set key ENC',
    input: fortios('config system ntp\n    config ntpserver\n        edit 1\n            set key ENC FAKE61NTPKEY\n        next\n    end\nend\n'),
    leakTokens: ['FAKE61NTPKEY'],
  },
  {
    id: 62, group: 'fortios', expected: 'PASS',
    description: 'set domain "fakeorg.lan"',
    input: fortios('config system dns\n    set domain "fakeorg62.lan"\nend\n'),
    leakTokens: ['fakeorg62.lan'],
  },
  {
    id: 63, group: 'fortios', expected: 'PASS',
    description: 'LDAP set dn / set username "cn=…"',
    input: fortios('config user ldap\n    edit "fakeldap63"\n        set dn "dc=fakeorg63,dc=example"\n        set username "cn=fakebind63,dc=fakeorg63,dc=example"\n    next\nend\n'),
    leakTokens: ['dc=fakeorg63,dc=example', 'cn=fakebind63'],
  },
  {
    id: 64, group: 'fortios', expected: 'PASS', // fixed: generic PEM regex covers CERTIFICATE, not just PRIVATE KEY (M21)
    description: 'set certificate "-----BEGIN CERTIFICATE-----…"',
    input: fortios('config vpn certificate local\n    edit "FAKECERT64"\n        set certificate "-----BEGIN CERTIFICATE-----\nFAKECERTDATA64\n-----END CERTIFICATE-----"\n    next\nend\n'),
    leakTokens: ['FAKECERTDATA64'],
  },
  {
    id: 65, group: 'fortios', expected: 'PASS',
    description: 'Second edit "FAKE-ADDR-2" in firewall address',
    input: fortios(
      'config firewall address\n' +
      '    edit "FAKE-ADDR-65A"\n' +
      '        set subnet 192.0.2.0 255.255.255.0\n' +
      '    next\n' +
      '    edit "FAKE-ADDR-65B"\n' +
      '        set subnet 198.51.100.0 255.255.255.0\n' +
      '    next\n' +
      'end\n'
    ),
    leakTokens: ['FAKE-ADDR-65B'],
  },
  {
    id: 66, group: 'fortios', expected: 'PASS',
    description: 'set api-key ENC',
    input: fortios('config system api-user\n    edit "fakeapiuser66"\n        set api-key ENC FAKE66APIKEY\n    next\nend\n'),
    leakTokens: ['FAKE66APIKEY'],
  },
  {
    id: 67, group: 'fortios', expected: 'PASS',
    description: 'set alias / set description',
    input: fortios('config firewall address\n    edit "FAKE-ADDR-67"\n        set alias "Fake Alias 67"\n        set description "Fake Desc Text 67"\n    next\nend\n'),
    leakTokens: ['Fake Alias 67', 'Fake Desc Text 67'],
  },
  {
    id: 68, group: 'fortios', expected: 'PASS',
    description: 'Multi-line set buffer',
    input: fortios('config system replacemsg mail "fake-msg-68"\n    set buffer "Line one of the banner\\nFakeCorp confidential line two 68"\nend\n'),
    leakTokens: ['FakeCorp confidential line two 68'],
  },
  {
    id: 69, group: 'fortios', expected: 'PASS',
    description: 'set md5-keys 1 ENC, ppk-secret ENC, psksecret-remote ENC',
    input: fortios(
      'config router ospf\n    set md5-keys 1 ENC FAKE69MD5\nend\n' +
      'config vpn ipsec phase1-interface\n    edit "FAKETUN69"\n        set ppk-secret ENC FAKE69PPK\n        set psksecret-remote ENC FAKE69REMOTE\n    next\nend\n'
    ),
    leakTokens: ['FAKE69MD5', 'FAKE69PPK', 'FAKE69REMOTE'],
  },
  {
    id: 70, group: 'fortios', expected: 'PASS',
    description: 'set ipv6-gateway fd12:…',
    input: fortios('config system interface\n    edit "wan1"\n        set ipv6-gateway fd12:3456:789a:5::1\n    next\nend\n'),
    leakTokens: ['fd12:3456:789a:5::1'],
  },

  // ---------------------------------------------------------------------
  // Cisco ASA / IOS
  // ---------------------------------------------------------------------
  {
    id: 71, group: 'asa-ios', expected: 'PASS',
    description: 'hostname / domain-name',
    input: asa('hostname FAKEHOST71\ndomain-name fakeorg71.corp\n'),
    leakTokens: ['FAKEHOST71', 'fakeorg71.corp'],
  },
  {
    id: 72, group: 'asa-ios', expected: 'PASS',
    description: 'enable password $sha512$… pbkdf2',
    input: asa('enable password $sha512$FAKEHASH72 pbkdf2\n'),
    leakTokens: ['$sha512$FAKEHASH72'],
  },
  {
    id: 73, group: 'asa-ios', expected: 'PASS',
    description: 'IKEv1/v2 pre-shared-key',
    input: asa('tunnel-group 192.0.2.73 ipsec-attributes\n ikev1 pre-shared-key FAKEIKE73KEY\n'),
    leakTokens: ['FAKEIKE73KEY'],
  },
  {
    id: 74, group: 'asa-ios', expected: 'PASS',
    description: 'snmp-server host … community FAKE version 2c',
    input: asa('snmp-server host 192.0.2.74 community FAKECOMM74 version 2c\n'),
    leakTokens: ['FAKECOMM74'],
  },
  {
    id: 75, group: 'asa-ios', expected: 'PASS',
    description: 'snmp-server user … auth sha FAKE priv aes 128 FAKE',
    input: asa('snmp-server user fakesnmpuser75 FAKEGROUP75 v3 auth sha FAKE75AUTH priv aes 128 FAKE75PRIV\n'),
    leakTokens: ['FAKE75AUTH', 'FAKE75PRIV'],
  },
  {
    id: 76, group: 'asa-ios', expected: 'PASS',
    description: 'aaa-server key, ldap-login-password, ldap-base-dn, ldap-login-dn',
    input: asa(
      'aaa-server FAKEAAA76 protocol radius\n' +
      'aaa-server FAKEAAA76 (inside) host 192.0.2.76\n' +
      ' key FAKE76AAAKEY\n' +
      'ldap attribute-map FAKEMAP76\n' +
      ' ldap-login-password FAKE76LDAPPW\n' +
      ' ldap-login-dn cn=fakebind76,dc=fakeorg76,dc=example\n' +
      ' ldap-base-dn dc=fakeorg76,dc=example\n'
    ),
    leakTokens: ['FAKE76AAAKEY', 'FAKE76LDAPPW', 'fakebind76', 'dc=fakeorg76'],
  },
  {
    id: 77, group: 'asa-ios', expected: 'PASS',
    description: 'ntp authentication-key 1 md5 FAKE',
    input: asa('ntp authentication-key 1 md5 FAKE77NTPKEY\n'),
    leakTokens: ['FAKE77NTPKEY'],
  },
  {
    id: 78, group: 'asa-ios', expected: 'PASS',
    description: 'ospf message-digest-key, neighbor … password 0',
    input: asa('interface GigabitEthernet0/1\n ip ospf message-digest-key 1 md5 FAKE78OSPFKEY\nrouter bgp 64550\n neighbor 192.0.2.78 password 0 FAKE78NEIGHPW\n'),
    leakTokens: ['FAKE78OSPFKEY', 'FAKE78NEIGHPW'],
  },
  {
    id: 79, group: 'asa-ios', expected: 'PASS',
    description: 'banner motd',
    input: asa('banner motd ^FakeCorp79 Unauthorized Access Prohibited^\n'),
    leakTokens: ['FakeCorp79 Unauthorized Access Prohibited'],
  },
  {
    id: 80, group: 'asa-ios', expected: 'PASS',
    description: 'name 192.0.2.50 FAKE-DB description …',
    input: asa('name 192.0.2.80 FAKE-DB80 description Fake internal database server 80\n'),
    leakTokens: ['FAKE-DB80', 'Fake internal database server 80'],
  },
  {
    id: 81, group: 'asa-ios', expected: 'PASS', // fixed: trustpoint fqdn/subject-name CN + Cisco cert chain hex block (M21)
    description: 'Trustpoint subject-name / fqdn / cert-chain hex',
    input: asa(
      'crypto ca trustpoint FAKETP81\n' +
      ' subject-name CN=fakeorg81.example,O=FakeOrg81\n' +
      ' fqdn fakeorg81.example.corp\n' +
      'crypto ca certificate chain FAKETP81\n' +
      ' certificate ca 01\n' +
      '  308201 FAKECERTHEX81 A0030201\n' +
      '  quit\n'
    ),
    leakTokens: ['fakeorg81.example', 'fakeorg81.example.corp', 'FAKECERTHEX81'],
  },
  {
    id: 82, group: 'asa-ios', expected: 'PASS',
    description: 'access-list X remark …; an object used in an ACL',
    input: asa('access-list FAKEACL82 extended remark Fake circuit note 82\naccess-list FAKEACL82 extended permit ip object FAKE-OBJ82 any\n'),
    leakTokens: ['Fake circuit note 82', 'FAKE-OBJ82'],
  },
  {
    id: 83, group: 'asa-ios', expected: 'PASS',
    description: 'https://fakeuser:FAKEPW@wiki.fakeorg.corp/',
    input: asa('banner login ^See https://fakeuser83:FAKEPW83@wiki.fakeorg83.corp/ for details^\n'),
    // The URL rule only matches a scheme immediately followed by a domain, so
    // userinfo before the "@" breaks that match entirely; the username then
    // falls through untouched (the password+host also survive as a whole,
    // but get incidentally reformatted by the unrelated email rule, which
    // treats "FAKEPW83@wiki.fakeorg83.corp" as if it were an email address).
    leakTokens: ['fakeuser83'],
  },
  {
    id: 84, group: 'asa-ios', expected: 'PASS', // fixed: MAC addresses now redacted (M21)
    description: 'mac-address 0000.5e00.5302',
    input: asa('interface GigabitEthernet0/2\n mac-address 0000.5e00.5384\n'),
    leakTokens: ['0000.5e00.5384'],
  },
  {
    id: 85, group: 'asa-ios', expected: 'PASS',
    description: 'IOS enable secret 5, username u secret 9',
    input: asa('enable secret 5 $1$FAKE85ENABLE$abcdefghij\nusername fakeadmin85 secret 9 $9$FAKE85HASH$klmnopqrst\n'),
    leakTokens: ['$1$FAKE85ENABLE', 'fakeadmin85', '$9$FAKE85HASH'],
  },
  {
    id: 86, group: 'asa-ios', expected: 'PASS',
    description: 'IOS password 7, key-string 7, tacacs-server key, radius-server key, crypto isakmp key, ip ospf authentication-key',
    input: asa(
      'line vty 0 4\n password 7 FAKE86PW7\nkey chain FAKECHAIN86\n key 1\n  key-string 7 FAKE86KEYSTR\n' +
      'tacacs-server host 192.0.2.86 key FAKE86TACKEY\nradius-server key FAKE86RADKEY\n' +
      'crypto isakmp key FAKE86ISAKMPKEY address 192.0.2.87\ninterface Tunnel0\n ip ospf authentication-key FAKE86OSPFKEY\n'
    ),
    leakTokens: ['FAKE86PW7', 'FAKE86KEYSTR', 'FAKE86TACKEY', 'FAKE86RADKEY', 'FAKE86ISAKMPKEY', 'FAKE86OSPFKEY'],
  },
  {
    id: 87, group: 'asa-ios', expected: 'PASS',
    description: 'IOS local-as, set community AS:N, set extcommunity rt',
    input: asa(
      'router bgp 64560\n neighbor 192.0.2.88 local-as 64561\nroute-map FAKERM87 permit 10\n set community 64562:100\n set extcommunity rt 64563:100\n'
    ),
    leakTokens: ['64561', '64562:100', '64563:100'],
  },
  {
    id: 88, group: 'asa-ios', expected: 'PASS', // fixed: generic PEM regex covers OPENSSH PRIVATE KEY (M21)
    description: 'Embedded OPENSSH private-key PEM block',
    input: asa('crypto key generate rsa\n! embedded key material below\n-----BEGIN OPENSSH PRIVATE KEY-----\nFAKEKEYDATA88\n-----END OPENSSH PRIVATE KEY-----\n'),
    leakTokens: ['FAKEKEYDATA88'],
  },

  // ---------------------------------------------------------------------
  // Check Point Gaia
  // ---------------------------------------------------------------------
  {
    id: 89, group: 'checkpoint', expected: 'PASS',
    description: 'set user … password-hash $6$…',
    input: checkpoint('set user fakeuser89 password-hash $6$FAKE89HASH\n'),
    leakTokens: ['$6$FAKE89HASH'],
  },
  {
    id: 90, group: 'checkpoint', expected: 'PASS',
    description: 'set expert-password-hash',
    input: checkpoint('set expert-password-hash $6$FAKE90EXPERTHASH\n'),
    leakTokens: ['$6$FAKE90EXPERTHASH'],
  },
  {
    id: 91, group: 'checkpoint', expected: 'PASS',
    description: 'set ntp server primary <fqdn> / set domainname',
    input: checkpoint('set ntp server primary fakentp91.example.corp\nset domainname fakeorg91.internal\n'),
    leakTokens: ['fakentp91.example.corp', 'fakeorg91.internal'],
  },
  {
    id: 92, group: 'checkpoint', expected: 'PASS',
    description: 'SNMP auth-pass-phrase / privacy-pass-phrase',
    input: checkpoint('set snmp usm auth-pass-phrase FAKE92AUTHPHRASE\nset snmp usm privacy-pass-phrase FAKE92PRIVPHRASE\n'),
    leakTokens: ['FAKE92AUTHPHRASE', 'FAKE92PRIVPHRASE'],
  },
  {
    id: 93, group: 'checkpoint', expected: 'PASS',
    description: 'set as / remote-as',
    input: checkpoint('set as 64570\nset bgp external-remote-as 64571\n'),
    leakTokens: ['64570', '64571'],
  },
  {
    id: 94, group: 'checkpoint', expected: 'PASS',
    description: 'msgvalue, SNMP contact/location',
    input: checkpoint('set message msgvalue "FAKE94MSG"\nset snmp contact "fakecontact94@example.corp"\nset snmp location "Fake Location 94"\n'),
    leakTokens: ['FAKE94MSG', 'fakecontact94@example.corp', 'Fake Location 94'],
  },

  // ---------------------------------------------------------------------
  // Regression cases from the H3b PR #10 review (request-changes findings
  // 1-7). Each reproduces a leak the review found in commit a48d62f.
  // ---------------------------------------------------------------------
  {
    id: 101, group: 'regression-h3b-review', expected: 'PASS',
    description: 'Finding 1: "enable password 7 X" -- the type-7 marker must not be eaten as the value',
    input: asa('enable password 7 FAKE101ENABLEPW\n'),
    leakTokens: ['FAKE101ENABLEPW'],
    mustSurvive: ['enable password 7 '],
  },
  {
    id: 102, group: 'regression-h3b-review', expected: 'PASS',
    description: 'Finding 1: "radius-server key 7 X" -- same type-7 marker bug',
    input: asa('radius-server key 7 FAKE102RADKEY\n'),
    leakTokens: ['FAKE102RADKEY'],
    mustSurvive: ['radius-server key 7 '],
  },
  {
    id: 103, group: 'regression-h3b-review', expected: 'PASS',
    description: 'Finding 1: "ip ospf message-digest-key 1 md5 7 X" -- same type-7 marker bug',
    input: asa('ip ospf message-digest-key 1 md5 7 FAKE103OSPFKEY\n'),
    leakTokens: ['FAKE103OSPFKEY'],
    mustSurvive: ['ip ospf message-digest-key 1 md5 7 '],
  },
  {
    id: 104, group: 'regression-h3b-review', expected: 'PASS',
    description: 'Finding 2: bare "password X" on a line-mode config line (line vty), no vendor-specific keyword around it',
    input: asa('line vty 0 4\n password FAKE104VTYPW\n'),
    leakTokens: ['FAKE104VTYPW'],
    mustSurvive: ['line vty 0 4', 'password '],
  },
  {
    id: 105, group: 'regression-h3b-review', expected: 'PASS',
    description: 'Finding 2: "username U password X privilege 15" without a trailing "encrypted" marker',
    input: asa('username fakeuser105 password FAKE105USERPW privilege 15\n'),
    leakTokens: ['FAKE105USERPW'],
    mustSurvive: ['privilege 15'],
  },
  {
    id: 106, group: 'regression-h3b-review', expected: 'PASS',
    description: 'Finding 2: "username U privilege 15 secret 9 $9$..." -- "privilege 15" sits between the username and "secret"',
    input: asa('username fakeuser106 privilege 15 secret 9 $9$FAKE106SECRET\n'),
    leakTokens: ['$9$FAKE106SECRET'],
    mustSurvive: ['privilege 15'],
  },
  {
    id: 107, group: 'regression-h3b-review', expected: 'PASS',
    description: 'Finding 2: PAN-OS set-CLI "... server s1 secret X" -- "secret" not directly preceded by "set "',
    input: 'set shared server-profile email fakeprof107 server s1 secret FAKE107SECRET\n',
    leakTokens: ['FAKE107SECRET'],
    mustSurvive: ['server s1'],
  },
  {
    id: 108, group: 'regression-h3b-review', expected: 'PASS',
    description: 'Finding 3: XML element with an attribute on the opening tag, e.g. <bind-password encrypted="yes">X</bind-password>',
    input: panos('<bind-password encrypted="yes">FAKE108BINDPW</bind-password>'),
    leakTokens: ['FAKE108BINDPW'],
  },
  {
    id: 109, group: 'regression-h3b-review', expected: 'PASS',
    description: 'Finding 3: CDATA-wrapped XML secret, e.g. <password><![CDATA[X]]></password>, and Junos display-xml nested <pre-shared-key><ascii-text>X</ascii-text></pre-shared-key>',
    input: panos('<password><![CDATA[FAKE109CDATAPW]]></password><pre-shared-key><ascii-text>$9$FAKE109PSK</ascii-text></pre-shared-key>'),
    leakTokens: ['FAKE109CDATAPW', '$9$FAKE109PSK'],
  },
  {
    id: 110, group: 'regression-h3b-review', expected: 'PASS',
    description: 'Finding 4: ASA "snmp-server host inside 10.1.1.1 community X" -- two tokens between "host" and "community"',
    input: asa('snmp-server host inside 10.1.1.1 community FAKE110COMM\n'),
    leakTokens: ['FAKE110COMM'],
    mustSurvive: ['snmp-server host inside'],
  },

  // ---------------------------------------------------------------------
  // Regression cases from the H3b PR #10 round-2 review (request-changes
  // findings 1-5). Each reproduces a leak, or an over-redaction, the
  // review found in commit 66a306d.
  // ---------------------------------------------------------------------
  {
    id: 111, group: 'regression-h3b-review', expected: 'PASS',
    description: 'Round 2 finding 1: "key config-key password-encrypt X" -- the master key value itself must be redacted',
    input: asa('key config-key password-encrypt FAKE111MASTERKEY\n'),
    leakTokens: ['FAKE111MASTERKEY'],
    mustSurvive: ['key config-key password-encrypt'],
  },
  {
    id: 112, group: 'regression-h3b-review', expected: 'PASS',
    description: 'Round 2 finding 1: the generic catch-all must not over-redact structural "key"/"password" sub-command verbs',
    input: asa('crypto key generate rsa\nkey chain FAKE112CHAINNAME\npassword encryption aes\n'),
    leakTokens: [],
    mustSurvive: ['crypto key generate rsa', 'key chain FAKE112CHAINNAME', 'password encryption aes'],
  },
  {
    id: 113, group: 'regression-h3b-review', expected: 'PASS',
    description: 'Round 2 finding 2: "*-pass-phrase" keyword (e.g. Fortinet private-key-pass-phrase) not covered by the catch-all',
    input: 'set ssl-ssh-profile x private-key-pass-phrase FAKE113PASSPHRASE\n',
    leakTokens: ['FAKE113PASSPHRASE'],
    mustSurvive: ['private-key-pass-phrase'],
  },
  {
    id: 114, group: 'regression-h3b-review', expected: 'PASS',
    description: 'Round 2 finding 3: a secret in a URL query string, not just the userinfo, must be redacted',
    input: 'https://fakeuser114:FAKE114URLPW@wiki.fakeorg114.corp/x?token=FAKE114TOKEN\n',
    leakTokens: ['FAKE114URLPW', 'FAKE114TOKEN'],
  },
  {
    id: 115, group: 'regression-h3b-review', expected: 'PASS',
    description:
      'Round 2 finding 4 / round 3 finding 3: a truncated PEM block (no matching END line) must not fail open, must redact a legacy encrypted key\'s ciphertext body past its Proc-Type/DEK-Info headers (not just the headers themselves), and must not swallow the blank line that separates the block from the next stanza',
    input:
      '-----BEGIN RSA PRIVATE KEY-----\nMIIB114FAKE115KEYBODYFAKE115\nMIIC115MORE115FAKE115BODY115\n' +
      '\n' +
      '-----BEGIN DSA PRIVATE KEY-----\n' + // FAKE115 -- synthetic fixture, see .gitleaks.toml
      'Proc-Type: 4,ENCRYPTED\n' +
      'DEK-Info: AES-128-CBC,FAKE115DEKINFOSALT1234\n' +
      '\n' +
      'MIIC115ENCFAKE115BODYONE\n' +
      'MIIC115ENCFAKE115BODYTWO\n' +
      '\n' +
      'hostname fw-FAKE115NEXTLINE\n',
    leakTokens: ['FAKE115KEYBODYFAKE115', 'MORE115FAKE115BODY115', 'ENCFAKE115BODYONE', 'ENCFAKE115BODYTWO'],
    mustSurvive: ['\nhostname'],
  },
  {
    id: 116, group: 'regression-h3b-review', expected: 'PASS',
    description: 'Round 2 finding 5: an LDAP DN component containing a space must be fully redacted',
    input: 'ldap-base-dn OU=Firewall Admins,DC=fakeacme116,DC=local\n',
    leakTokens: ['Firewall Admins', 'fakeacme116'],
    mustSurvive: ['ldap-base-dn'],
  },

  // ---------------------------------------------------------------------
  // Regression cases from the H3b PR #10 round-3 review (request-changes
  // findings 1-3). Each reproduces a leak the review found in commit
  // 66a306d that survived the round-2 fixes.
  // ---------------------------------------------------------------------
  {
    id: 117, group: 'regression-h3b-review', expected: 'PASS',
    description:
      'Round 3 finding 1: URL query-string secrets must be redacted even when the host is a bare IP, a dot-less hostname, or the URL has no path before the query',
    input:
      'https://192.0.2.10/api?key=FAKE117IPHOSTKEY\n' +
      'https://fw01/api?password=FAKE117BAREHOSTPW\n' +
      'https://portal.fakeacme117.net?token=FAKE117NOPATHTOKEN\n',
    leakTokens: ['FAKE117IPHOSTKEY', 'FAKE117BAREHOSTPW', 'FAKE117NOPATHTOKEN'],
  },
  {
    id: 118, group: 'regression-h3b-review', expected: 'PASS',
    description:
      'Round 3 finding 2: bare "passphrase" keyword (no hyphen) not covered by the "*-pass-phrase" alternation -- FortiOS and IOS both use the unhyphenated form',
    input:
      'set passphrase FAKE118FORTIPASSPHRASE\n' +
      'crypto key export rsa k pem passphrase FAKE118IOSPASSPHRASE\n',
    leakTokens: ['FAKE118FORTIPASSPHRASE', 'FAKE118IOSPASSPHRASE'],
  },

  // ---------------------------------------------------------------------
  // Regression case from the round-3 re-review (MEC-731, NEW-1): the
  // truncated-PEM fix landed in commit 2863395 required a bare "\n"
  // straight after "-----BEGIN X-----", so a CRLF line ending, trailing
  // whitespace before the line break, or a body glued onto the same line
  // as the BEGIN marker all skipped the match and shipped the key
  // verbatim.
  // ---------------------------------------------------------------------
  {
    id: 119, group: 'regression-h3b-review', expected: 'PASS',
    description:
      'Re-review NEW-1: a truncated PEM block must redact on CRLF line endings, a trailing space after "-----BEGIN X-----", and a body glued onto the same line as the BEGIN marker',
    input:
      '-----BEGIN RSA PRIVATE KEY-----\r\nFAKE119CRLFBODYONE\r\nFAKE119CRLFBODYTWO\r\n' +
      '-----BEGIN EC PRIVATE KEY----- \nFAKE119TRAILSPACEBODY\n' +
      'x -----BEGIN OPENSSH PRIVATE KEY-----FAKE119ONELINEBODY\n',
    leakTokens: ['FAKE119CRLFBODYONE', 'FAKE119CRLFBODYTWO', 'FAKE119TRAILSPACEBODY', 'FAKE119ONELINEBODY'],
  },
  {
    id: 120, group: 'regression-h3b-review', expected: 'PASS',
    description: 'Issue #17: ASA IKEv2 "pre-shared-key hex X" -- redact X, not the "hex" type word',
    input: asa(' ikev2 remote-authentication pre-shared-key hex 0a1b2c3d4e5f\n'),
    leakTokens: ['0a1b2c3d4e5f'],
    mustSurvive: ['pre-shared-key hex REDACTED_KEY_0'],
  },
  {
    id: 121, group: 'regression-h3b-review', expected: 'PASS',
    description: 'Issue #17: a type word standing alone is the key itself and is still redacted',
    input: asa(' ikev1 pre-shared-key hexadecimal\n'),
    leakTokens: ['pre-shared-key hexadecimal'],
  },
  {
    id: 122, group: 'regression-h3b-review', expected: 'PASS',
    description: 'IOS pre-shared-key local/remote: redact the key, keep the qualifier',
    input: asa(' pre-shared-key local FAKE122LOCAL\n' +
      ' pre-shared-key remote FAKE122REMOTE\n'),
    leakTokens: ['FAKE122LOCAL', 'FAKE122REMOTE'],
    mustSurvive: ['pre-shared-key local REDACTED_KEY_', 'pre-shared-key remote REDACTED_KEY_'],
  },
  {
    id: 123, group: 'regression-h3b-review', expected: 'PASS',
    description: 'IOS pre-shared-key type digit / hex, with or without local/remote',
    input: asa(' pre-shared-key 6 FAKE123KEY0X\n' +
      ' pre-shared-key 0 FAKE123KEY1X\n' +
      ' pre-shared-key 7 FAKE123KEY2X\n' +
      ' pre-shared-key local 6 FAKE123KEY3X\n' +
      ' pre-shared-key remote 0 FAKE123KEY4X\n' +
      ' pre-shared-key local hex FAKE123KEY5X\n' +
      ' pre-shared-key remote hex FAKE123KEY6X\n'),
    leakTokens: ['FAKE123KEY0X', 'FAKE123KEY1X', 'FAKE123KEY2X', 'FAKE123KEY3X', 'FAKE123KEY4X', 'FAKE123KEY5X', 'FAKE123KEY6X'],
    mustSurvive: ['pre-shared-key 6 REDACTED_KEY_', 'pre-shared-key 0 REDACTED_KEY_', 'pre-shared-key 7 REDACTED_KEY_', 'pre-shared-key local 6 REDACTED_KEY_', 'pre-shared-key remote 0 REDACTED_KEY_', 'pre-shared-key local hex REDACTED_KEY_', 'pre-shared-key remote hex REDACTED_KEY_'],
  },
  {
    id: 124, group: 'regression-h3b-review', expected: 'PASS',
    description: 'IOS keyring pre-shared-key address/hostname ... key [6] X',
    input: asa(' pre-shared-key address 192.0.2.9 key 6 FAKE124ADDR\n' +
      ' pre-shared-key address 192.0.2.9 255.255.255.255 key FAKE124MASK\n' +
      ' pre-shared-key hostname peer124 key 0 FAKE124HOST\n'),
    leakTokens: ['FAKE124ADDR', 'FAKE124MASK', 'FAKE124HOST'],
    mustSurvive: ['key 6 REDACTED_KEY_', 'key REDACTED_KEY_', 'key 0 REDACTED_KEY_'],
  },
  {
    id: 125, group: 'regression-h3b-review', expected: 'PASS',
    description: 'A quoted key with spaces after a qualifier is redacted whole',
    input: asa(' pre-shared-key local "FAKE125A FAKE125B"\n'),
    leakTokens: ['FAKE125A', 'FAKE125B'],
    mustSurvive: ['pre-shared-key local "REDACTED_KEY_0"'],
  },
  {
    id: 126, group: 'regression-h3b-review', expected: 'PASS',
    description: 'A qualifier standing alone (local) is the key itself',
    input: asa(' pre-shared-key local\n'),
    leakTokens: ['pre-shared-key local'],
    mustSurvive: ['pre-shared-key REDACTED_KEY_0'],
  },
  {
    id: 127, group: 'regression-h3b-review', expected: 'PASS',
    description: 'A qualifier standing alone (remote) is the key itself',
    input: asa(' pre-shared-key remote\n'),
    leakTokens: ['pre-shared-key remote'],
    mustSurvive: ['pre-shared-key REDACTED_KEY_0'],
  },
  {
    id: 128, group: 'regression-h3b-review', expected: 'PASS',
    description: 'A qualifier standing alone (6) is the key itself',
    input: asa(' pre-shared-key 6\n'),
    leakTokens: ['pre-shared-key 6'],
    mustSurvive: ['pre-shared-key REDACTED_KEY_0'],
  },
  {
    id: 129, group: 'regression-h3b-review', expected: 'PASS',
    description: 'A qualifier standing alone (0) is the key itself',
    input: asa(' pre-shared-key 0\n'),
    leakTokens: ['pre-shared-key 0'],
    mustSurvive: ['pre-shared-key REDACTED_KEY_0'],
  },
  {
    id: 130, group: 'regression-typed-key', expected: 'PASS',
    description: 'IOS crypto isakmp key 0/6: redact the key, keep the type digit',
    input: asa(' crypto isakmp key 6 FAKE130K0X address 192.0.2.9\n' +
      ' crypto isakmp key 0 FAKE130K1X hostname peer.example.com\n'),
    leakTokens: ['FAKE130K0X', 'FAKE130K1X'],
    mustSurvive: ['crypto isakmp key 6 REDACTED_KEY_', 'crypto isakmp key 0 REDACTED_KEY_'],
  },
  {
    id: 131, group: 'regression-typed-key', expected: 'PASS',
    description: 'TACACS/RADIUS server keys with a type digit',
    input: asa(' tacacs-server host 192.0.2.9 key 6 FAKE131K0X\n' +
      ' tacacs-server host 192.0.2.9 key 7 FAKE131K1X\n' +
      ' radius-server key 6 FAKE131K2X\n' +
      ' server-key FAKE131K3X\n' +
      ' server-key 7 FAKE131K4X\n' +
      ' client 192.0.2.9 server-key 6 FAKE131K5X\n'),
    leakTokens: ['FAKE131K0X', 'FAKE131K1X', 'FAKE131K2X', 'FAKE131K3X', 'FAKE131K4X', 'FAKE131K5X'],
    mustSurvive: ['key 6 REDACTED_KEY_', 'key 7 REDACTED_KEY_', 'server-key REDACTED_KEY_', 'server-key 7 REDACTED_KEY_', 'server-key 6 REDACTED_KEY_'],
  },
  {
    id: 132, group: 'regression-typed-key', expected: 'PASS',
    description: 'key-string, OSPF and NTP keys with a type digit',
    input: asa(' key-string 6 FAKE132K0X\n' +
      ' key-string 0 FAKE132K1X\n' +
      ' ip ospf authentication-key 7 FAKE132K2X\n' +
      ' ip ospf message-digest-key 1 md5 6 FAKE132K3X\n' +
      ' ntp authentication-key 1 md5 7 FAKE132K4X\n' +
      ' ntp authentication-key 2 hmac-sha2-256 7 FAKE132K5X\n'),
    leakTokens: ['FAKE132K0X', 'FAKE132K1X', 'FAKE132K2X', 'FAKE132K3X', 'FAKE132K4X', 'FAKE132K5X'],
    mustSurvive: ['key-string 6 REDACTED_KEY_', 'key-string 0 REDACTED_KEY_', 'ip ospf authentication-key 7 REDACTED_KEY_', 'md5 6 REDACTED_KEY_', 'md5 7 REDACTED_KEY_', 'hmac-sha2-256 7 REDACTED_KEY_'],
  },
  {
    id: 133, group: 'regression-typed-key', expected: 'PASS',
    description: 'Other typed secrets: enable/password 8, ASA aaa-server and failover key, LDAP, master key',
    input: asa(' enable password 8 FAKE133K0X\n' +
      ' password 8 FAKE133K1X\n' +
      ' failover key 8 FAKE133K2X\n' +
      ' ldap-login-password 6 FAKE133K3X\n' +
      ' key config-key password-encrypt 6 FAKE133K4X\n' +
      ' ikev1 pre-shared-key 8 FAKE133K5X\n' +
      ' aaa-server a (inside) host 192.0.2.9\n key 6 FAKE133K6X\n'),
    leakTokens: ['FAKE133K0X', 'FAKE133K1X', 'FAKE133K2X', 'FAKE133K3X', 'FAKE133K4X', 'FAKE133K5X', 'FAKE133K6X'],
    mustSurvive: ['enable password 8 REDACTED_HASH_', ' password 8 REDACTED_KEY_', 'failover key 8 REDACTED_KEY_', 'ldap-login-password 6 REDACTED_KEY_', 'password-encrypt 6 REDACTED_KEY_', 'pre-shared-key 8 REDACTED_KEY_', '\n key 6 REDACTED_KEY_'],
  },
  {
    id: 134, group: 'regression-typed-key', expected: 'PASS',
    description: 'A digit standing alone, or before address, is the key itself',
    input: asa(' crypto isakmp key 6 address 192.0.2.9\n' +
      ' radius-server key 7\n' +
      ' key-string 0\n'),
    leakTokens: ['isakmp key 6 address', 'radius-server key 7', 'key-string 0'],
    mustSurvive: ['isakmp key REDACTED_KEY_', 'address ', 'radius-server key REDACTED_KEY_', 'key-string REDACTED_KEY_'],
  },
  {
    id: 135, group: 'regression-typed-key', expected: 'PASS',
    description: 'A typed key that starts with a syntax word is still the key',
    input: asa(' radius-server key 6 addressFAKE135K0X\n' +
      ' radius-server key 7 hostname-FAKE135K1X\n' +
      ' password 8 encryptedFAKE135K2X\n'),
    leakTokens: ['FAKE135K0X', 'FAKE135K1X', 'FAKE135K2X'],
    mustSurvive: ['key 6 REDACTED_KEY_', 'key 7 REDACTED_KEY_', 'password 8 REDACTED_KEY_'],
  },
  {
    id: 136, group: 'regression-typed-key', expected: 'PASS',
    description: 'A quoted typed key with spaces is redacted whole',
    input: asa(' radius-server key 7 "FAKE136K0X FAKE136K0X"\n'),
    leakTokens: ['FAKE136K0X'],
    mustSurvive: ['radius-server key 7 "REDACTED_KEY_0"'],
  },
  {
    id: 137, group: 'regression-typed-key', expected: 'PASS',
    description: 'Junos key-chain "key N secret X": N is a key ID, X must not be skipped',
    input: 'set security authentication-key-chains key-chain c key 4 secret FAKE137A\n' +
      'set security authentication-key-chains key-chain c key 8 secret FAKE137B\n',
    leakTokens: ['FAKE137A', 'FAKE137B'],
    mustSurvive: ['secret REDACTED_KEY_'],
  },
  {
    id: 138, group: 'regression-typed-key', expected: 'PASS',
    description: 'NTP server/peer key ID references and their options stay intact',
    input: asa('ntp server 10.1.1.1 key 4 prefer\n' +
      'ntp server 10.1.1.1 key 5\n' +
      'ntp peer 10.1.1.2 key 7 source GigabitEthernet0/0 iburst\n' +
      'ntp server vrf MGMT 10.1.1.1 prefer key 4\n' +
      'ntp server 10.1.1.1 key 8 prefer use-vrf management\n' +
      'set system ntp server 10.1.1.1 key 4 version 4 prefer\n' +
      ' server 10.1.1.1 key 6 prefer;\n'),
    leakTokens: ['REDACTED_KEY_'],
    mustSurvive: ['key 4 prefer', 'key 5', 'key 7 source GigabitEthernet0/0 iburst', 'key 4', 'key 8 prefer use-vrf management', 'key 4 version 4 prefer', 'key 6 prefer;'],
  },
  {
    id: 139, group: 'regression-typed-key', expected: 'PASS',
    description: 'Real keys on and around NTP lines are still redacted',
    input: asa('ntp server 10.1.1.1 key FAKE139A prefer\n' +
      'ntp server 10.1.1.1 key 7 FAKE139B\n' +
      'ntp server 10.1.1.1 key 6 FAKE139C prefer\n' +
      'ntp server 10.1.1.1 key FAKE139D key 4\n' +
      'ntp authentication-key 4 md5 FAKE139E\n' +
      'ntp authentication-key 5 md5 7 FAKE139F\n' +
      ' key 7 FAKE139G\n' +
      ' server 10.1.1.1 key 6 FAKE139H\n'),
    leakTokens: ['FAKE139A', 'FAKE139B', 'FAKE139C', 'FAKE139D', 'FAKE139E', 'FAKE139F', 'FAKE139G', 'FAKE139H'],
    mustSurvive: ['ntp authentication-key 4 md5 REDACTED_KEY_', 'ntp authentication-key 5 md5 7 REDACTED_KEY_'],
  },
  {
    id: 140, group: 'regression-leftover-leaks', expected: 'PASS', roundTrip: true,
    description: 'IOS wpa-psk keys in every type form',
    input: asa(' wpa-psk ascii FAKE140K0X\n' +
      ' wpa-psk ascii 0 FAKE140K1X\n' +
      ' wpa-psk ascii 7 FAKE140K2X\n' +
      ' wpa-psk hex 0 FAKE140K3X\n' +
      ' security wpa psk set-key ascii 8 FAKE140K4X\n'),
    leakTokens: ['FAKE140K0X', 'FAKE140K1X', 'FAKE140K2X', 'FAKE140K3X', 'FAKE140K4X'],
    mustSurvive: ['wpa-psk ascii REDACTED_KEY_', 'wpa-psk ascii 0 REDACTED_KEY_', 'wpa-psk ascii 7 REDACTED_KEY_', 'wpa-psk hex 0 REDACTED_KEY_', 'set-key ascii 8 REDACTED_KEY_'],
  },
  {
    id: 141, group: 'regression-leftover-leaks', expected: 'PASS', roundTrip: true,
    description: 'HSRP, VRRP, GLBP and NHRP authentication strings',
    input: asa(' standby authentication FAKE141K0X\n' +
      ' standby 1 authentication text FAKE141K1X\n' +
      ' standby 2 authentication md5 key-string 7 FAKE141K2X timeout 30\n' +
      ' standby 3 authentication md5 key-chain HSRPCHAIN\n' +
      ' vrrp 1 authentication FAKE141K3X\n' +
      ' vrrp 1 peer authentication ietf-md5 key-string 7 FAKE141K4X\n' +
      ' glbp 1 authentication text FAKE141K5X\n' +
      '  authentication text FAKE141K6X\n' +
      ' ip nhrp authentication FAKE141K7X\n' +
      ' ipv6 nhrp authentication FAKE141K8X\n'),
    leakTokens: ['FAKE141K0X', 'FAKE141K1X', 'FAKE141K2X', 'FAKE141K3X', 'FAKE141K4X', 'FAKE141K5X', 'FAKE141K6X', 'FAKE141K7X', 'FAKE141K8X'],
    mustSurvive: ['standby authentication REDACTED_KEY_', 'authentication text REDACTED_KEY_', 'md5 key-string 7 REDACTED_KEY_', 'timeout 30', 'md5 key-chain HSRPCHAIN', 'vrrp 1 authentication REDACTED_KEY_', 'ietf-md5 key-string 7 REDACTED_KEY_', 'nhrp authentication REDACTED_KEY_'],
  },
  {
    id: 142, group: 'regression-leftover-leaks', expected: 'PASS', roundTrip: true,
    description: 'Crypto map set session-key cipher, authenticator and AH keys',
    input: asa(' set session-key inbound esp 300 cipher FAKE142K0X authenticator FAKE142K1X\n' +
      ' set session-key outbound ah 301 FAKE142K2X\n'),
    leakTokens: ['FAKE142K0X', 'FAKE142K1X', 'FAKE142K2X'],
    mustSurvive: ['inbound esp 300 cipher REDACTED_KEY_', 'authenticator REDACTED_KEY_', 'outbound ah 301 REDACTED_KEY_'],
  },
  {
    id: 143, group: 'regression-leftover-leaks', expected: 'PASS', roundTrip: true,
    description: 'snmp-server host community with and without the community keyword',
    input: asa('snmp-server host 192.0.2.1 trap FAKE143K0X\n' +
      'snmp-server host inside 192.0.2.1 trap FAKE143K1X\n' +
      'snmp-server host 192.0.2.1 traps version 2c FAKE143K2X\n' +
      'snmp-server host 192.0.2.1 FAKE143K3X\n' +
      'snmp-server host 192.0.2.1 informs vrf M version 2c FAKE143K4X udp-port 162\n' +
      'snmp-server host inside nms1 trap community FAKE143K5X version 2c\n' +
      'snmp-server host inside 192.0.2.1 community 8 FAKE143K6X\n' +
      'snmp-server host nms1 FAKE143K7X udp-port 162\n' +
      'snmp-server host 192.0.2.1 version 3 priv FAKE143U0X\n' +
      'snmp-server community 0 FAKE143K8X RO\n' +
      'snmp-server host inside 192.0.2.1 poll\n' +
      'snmp-server host 192.0.2.1 newoption community FAKE143K9X\n' +
      'snmp-server host 192.0.2.1 version 2c user-FAKE143KAX\n' +
      'snmp-server host 192.0.2.1 traps version 2c encrypted FAKE143KBX\n' +
      'snmp-server host 192.0.2.1 FAKE143:KCX\n' +
      'snmp-server host 2001:db8::1 FAKE143:KDX\n' +
      'snmp-server host nms1 FAKE143:KEX\n' +
      'snmp-server host 192.0.2.1 ab:cd:ef\n' +
      'snmp-server host inside 2001:db8::2 FAKE143KFX\n'),
    leakTokens: ['FAKE143K0X', 'FAKE143K1X', 'FAKE143K2X', 'FAKE143K3X', 'FAKE143K4X', 'FAKE143K5X', 'FAKE143K6X', 'FAKE143K7X', 'FAKE143K8X', 'FAKE143K9X', 'FAKE143KAX', 'FAKE143KBX', 'FAKE143:KCX', 'FAKE143:KDX', 'FAKE143:KEX', 'ab:cd:ef', 'FAKE143KFX', 'FAKE143U0X'],
    mustSurvive: ['trap REDACTED_COMMUNITY_', 'version 2c REDACTED_COMMUNITY_', 'udp-port 162', 'community 8 REDACTED_COMMUNITY_', 'version 3 priv user-', 'community 0 REDACTED_COMMUNITY_', ' RO', ' poll'],
  },
  {
    id: 144, group: 'regression-leftover-leaks', expected: 'PASS', roundTrip: true,
    description: 'enable secret/password level N: the key is redacted, the level stays',
    input: asa('enable secret level 5 5 FAKE144K0X\n' +
      'enable password level 5 7 FAKE144K1X\n' +
      'enable password level 15 FAKE144K2X\n' +
      'enable secret level 15 FAKE144K3X\n' +
      'enable secret 14400144\n'),
    leakTokens: ['FAKE144K0X', 'FAKE144K1X', 'FAKE144K2X', 'FAKE144K3X', '14400144'],
    mustSurvive: ['secret level 5 5 REDACTED_HASH_', 'password level 5 7 REDACTED_HASH_', 'password level 15 REDACTED_HASH_', 'secret level 15 REDACTED_HASH_'],
  },
  {
    id: 145, group: 'regression-leftover-leaks', expected: 'PASS', roundTrip: true,
    description: 'A quoted set password is redacted once and restores',
    input: 'set password "FAKE145K0X"\n    set password "FAKE145 K1X"\nset password "a\\"FAKE145K2X"\nset password FAKE145K3X\n',
    leakTokens: ['FAKE145K0X', 'FAKE145 K1X', 'FAKE145K2X', 'FAKE145K3X'],
    mustSurvive: ['set password "REDACTED_KEY_0"', 'set password REDACTED_KEY_'],
  },
  {
    id: 146, group: 'regression-leftover-leaks', expected: 'PASS', roundTrip: true,
    description: 'A single-digit community before an ACL is not mistaken for a type digit',
    input: asa('snmp-server community 7 99\n' +
      'snmp-server community 8 ipv6 ACL6\n' +
      'snmp-server community 7 MY_ACL\n' +
      'snmp-server community 0 FAKE146K0X\n' +
      'snmp-server community 8 FAKE146K1X ipv6 ACL6\n' +
      'snmp-server community 7 use-acl TEST_ACL\n' +
      'snmp-server community 7 ipv4 ACL4\n' +
      'snmp-server community 0 FAKE146K2X use-ipv4acl ACL4\n'),
    leakTokens: ['community 7 99', 'community 7 REDACTED', 'community 7 MY_ACL', 'community 8 ipv6', 'FAKE146K0X', 'FAKE146K1X', 'FAKE146K2X', 'community 7 use-acl', 'community 7 ipv4'],
    mustSurvive: ['community REDACTED_COMMUNITY_', 'ipv6 ACL6', 'use-acl TEST_ACL', 'ipv4 ACL4', 'use-ipv4acl ACL4'],
  },
  {
    id: 147, group: 'regression-older-leaks', expected: 'PASS', roundTrip: true,
    description: 'SNMPv3 user auth and priv keys of every algorithm',
    input: asa('snmp-server user u6 g v3 auth sha-2 256 FAKE147KAX priv des56 FAKE147KBX\n' +
      'snmp-server user u7 g v3 auth md5 encrypted FAKE147KCX priv aes 128 clear FAKE147KDX\n' +
      'snmp-server user u1 g v3 auth md5 FAKE147K0X priv des FAKE147K1X\n' +
      'snmp-server user u2 g v3 encrypted auth sha-256 FAKE147K2X priv 3des FAKE147K3X access 10\n' +
      'snmp-server user u3 g v3 auth sha 0xFAKE147K4X priv 0xFAKE147K5X localizedkey\n' +
      'snmp-server user u4 g v3 auth sha-512 FAKE147K6X priv aes-128 FAKE147K7X\n' +
      'snmp-server user u5 g v3 auth md5 8 FAKE147K8X priv aes 256 8 FAKE147K9X\n'),
    leakTokens: ['FAKE147KAX', 'FAKE147KBX', 'FAKE147KCX', 'FAKE147KDX', 'FAKE147K0X', 'FAKE147K1X', 'FAKE147K2X', 'FAKE147K3X', 'FAKE147K4X', 'FAKE147K5X', 'FAKE147K6X', 'FAKE147K7X', 'FAKE147K8X', 'FAKE147K9X'],
    mustSurvive: ['auth md5 REDACTED_SNMP_', 'priv des REDACTED_SNMP_', 'access 10', 'localizedkey', 'priv aes-128 REDACTED_SNMP_', 'priv aes 256 8 REDACTED_SNMP_', 'auth sha-2 256 REDACTED_SNMP_', 'priv des56 REDACTED_SNMP_', 'priv aes 128 clear REDACTED_SNMP_'],
  },
  {
    id: 148, group: 'regression-older-leaks', expected: 'PASS', roundTrip: true,
    description: 'snmp-server community with an encrypted or clear marker',
    input: asa('snmp-server community encrypted FAKE148K0X\n' +
      'snmp-server community clear FAKE148K1X RO\n' +
      'snmp-server community clear encrypted FAKE148K2X\n' +
      'snmp-server community encrypted 7 FAKE148K3X\n'),
    leakTokens: ['FAKE148K0X', 'FAKE148K1X', 'FAKE148K2X', 'FAKE148K3X'],
    mustSurvive: ['community encrypted REDACTED_COMMUNITY_', 'community clear REDACTED_COMMUNITY_', ' RO', 'clear encrypted REDACTED_COMMUNITY_', 'encrypted 7 REDACTED_COMMUNITY_'],
  },
  {
    id: 149, group: 'regression-older-leaks', expected: 'PASS', roundTrip: true,
    description: 'OSPFv3 IPsec SPI authentication and encryption keys',
    input: asa(' ospfv3 authentication ipsec spi 256 md5 FAKE149K0X\n' +
      ' ospfv3 encryption ipsec spi 500 esp aes-cbc 128 FAKE149K1X sha1 FAKE149K2X\n' +
      ' ipv6 ospf authentication ipsec spi 257 sha1 7 FAKE149K3X\n' +
      ' ipv6 ospf encryption ipsec spi 258 esp 3des FAKE149K4X md5 FAKE149K5X\n' +
      ' area 0 authentication ipsec spi 300 md5 0 FAKE149K6X\n' +
      ' ipv6 ospf encryption ipsec spi 259 esp null sha1 FAKE149K7X\n' +
      ' ospfv3 authentication ipsec spi 0x1F4 md5 3 FAKE149K8X\n'),
    leakTokens: ['FAKE149K0X', 'FAKE149K1X', 'FAKE149K2X', 'FAKE149K3X', 'FAKE149K4X', 'FAKE149K5X', 'FAKE149K6X', 'FAKE149K7X', 'FAKE149K8X'],
    mustSurvive: ['spi 256 md5 REDACTED_KEY_', 'esp aes-cbc 128 REDACTED_KEY_', 'sha1 7 REDACTED_KEY_', 'esp 3des REDACTED_KEY_', 'md5 0 REDACTED_KEY_', 'esp null sha1 REDACTED_KEY_', 'spi 0x1F4 md5 3 REDACTED_KEY_'],
  },
  {
    id: 150, group: 'regression-older-leaks', expected: 'PASS', roundTrip: true,
    description: 'Bare NX-OS authentication string; mode words stay',
    input: asa(' authentication FAKE150K0X\n' +
      ' authentication md5 FAKE150K1X\n' +
      '    authentication md5 3 FAKE150K2X\n' +
      ' authentication ms-chap-v2\n' +
      ' authentication md5 key-chain CH150\n' +
      ' authentication mode md5\n' +
      ' authentication message-digest\n' +
      ' authentication pre-share\n' +
      ' authentication key-chain CH150\n'),
    leakTokens: ['FAKE150K0X', 'FAKE150K1X', 'FAKE150K2X'],
    mustSurvive: [' authentication REDACTED_KEY_', 'authentication md5 REDACTED_KEY_', 'md5 3 REDACTED_KEY_', 'authentication ms-chap-v2', 'md5 key-chain CH150', 'authentication mode md5', 'authentication message-digest', 'authentication pre-share', 'authentication key-chain CH150'],
  },
  {
    id: 151, group: 'regression-older-leaks', expected: 'PASS', roundTrip: true,
    description: 'OSPF SHA message-digest keys and IS-IS domain/area passwords',
    input: asa(' ip ospf message-digest-key 1 sha256 FAKE151K0X\n' +
      ' ip ospf message-digest-key 2 sha-512 7 FAKE151K1X\n' +
      ' domain-password FAKE151K2X\n' +
      ' area-password FAKE151K3X authenticate snp validate\n' +
      ' domain-password hmac-md5 7 FAKE151K4X\n' +
      ' area-password clear FAKE151K5X\n'),
    leakTokens: ['FAKE151K0X', 'FAKE151K1X', 'FAKE151K2X', 'FAKE151K3X', 'FAKE151K4X', 'FAKE151K5X'],
    mustSurvive: ['digest-key 1 sha256 REDACTED_KEY_', 'sha-512 7 REDACTED_KEY_', 'domain-password REDACTED_KEY_', 'authenticate snp validate', 'hmac-md5 7 REDACTED_KEY_', 'area-password clear REDACTED_KEY_'],
  },
  {
    id: 152, group: 'regression-older-leaks', expected: 'PASS', roundTrip: true,
    description: 'Hex keys and NTP SHA-256 keys',
    input: asa(' key hex FAKE152K0X\n' +
      'radius-server key hex 7 FAKE152K1X\n' +
      'ntp authentication-key 5 sha256 FAKE152K2X\n' +
      'ntp authentication-key 6 sha256 7 FAKE152K3X\n' +
      'ntp authentication-key 7 sha512 FAKE152K4X\n' +
      'ntp authentication-key 8 sha2-256 FAKE152K5X\n'),
    leakTokens: ['FAKE152K0X', 'FAKE152K1X', 'FAKE152K2X', 'FAKE152K3X', 'FAKE152K4X', 'FAKE152K5X'],
    mustSurvive: [' key hex REDACTED_KEY_', 'radius-server key hex 7 REDACTED_KEY_', 'key 5 sha256 REDACTED_KEY_', 'key 6 sha256 7 REDACTED_KEY_', 'key 7 sha512 REDACTED_KEY_', 'key 8 sha2-256 REDACTED_KEY_'],
  },
  {
    id: 153, group: 'regression-older-leaks', expected: 'PASS', roundTrip: true,
    description: 'MKA key-chain names are references, not keys',
    input: asa(' mka pre-shared-key key-chain MKA153 fallback-key-chain FB153\n'),
    leakTokens: [],
    mustSurvive: ['mka pre-shared-key key-chain MKA153 fallback-key-chain FB153'],
  },
  {
    id: 154, group: 'regression-older-leaks', expected: 'PASS', roundTrip: true,
    description: 'Type-3 keys: the digit is a marker, not the key',
    input: asa(' key 3 FAKE154K0X\n' +
      ' key-string 3 FAKE154K1X\n' +
      'username u154 password 3 FAKE154K2X\n' +
      ' ip ospf authentication-key 3 FAKE154K3X\n' +
      ' pre-shared-key 3 FAKE154K4X\n' +
      'radius-server key hex 3 FAKE154K5X\n'),
    leakTokens: ['FAKE154K0X', 'FAKE154K1X', 'FAKE154K2X', 'FAKE154K3X', 'FAKE154K4X', 'FAKE154K5X'],
    mustSurvive: [' key 3 REDACTED_KEY_', 'key-string 3 REDACTED_KEY_', 'password 3 REDACTED_KEY_', 'authentication-key 3 REDACTED_KEY_', 'pre-shared-key 3 REDACTED_KEY_', 'key hex 3 REDACTED_KEY_'],
  },
  {
    id: 155, group: 'regression-older-leaks', expected: 'PASS', roundTrip: true,
    description: 'message-digest-key without the "ip ospf" prefix',
    input: asa(' message-digest-key 1 md5 FAKE155K0X\n' +
      ' area 0 virtual-link 10.1.1.1 message-digest-key 2 md5 3 FAKE155K1X\n' +
      ' message-digest-key 3 md5 7 FAKE155K2X\n'),
    leakTokens: ['FAKE155K0X', 'FAKE155K1X', 'FAKE155K2X'],
    mustSurvive: ['digest-key 1 md5 REDACTED_KEY_', 'digest-key 2 md5 3 REDACTED_KEY_', 'digest-key 3 md5 7 REDACTED_KEY_'],
  },
  {
    id: 156, group: 'regression-older-leaks', expected: 'PASS', roundTrip: true,
    description: 'Junos authentication-order lists are not secrets',
    input: 'system {\n    authentication-order [ radius password ];\n    authentication-order [ password radius ];\n    authentication-order [ password tacplus ];\n    authentication-order [ radius password ];\n    authentication-order [ password ];\n}\n',
    leakTokens: [],
    mustSurvive: ['[ radius password ];', '[ password radius ];', '[ password tacplus ];', '[ password ];'],
  },
  {
    id: 157, group: 'regression-older-leaks', expected: 'PASS', roundTrip: true,
    description: 'Junos curly NTP authentication-key value (no "ntp" on the line), quoted and unquoted',
    input: 'system {\n    ntp {\n        authentication-key 12 type md5 value "$9$FAKE157K0X"; ## SECRET-DATA\n        authentication-key 13 type sha256 value FAKE157K1X;\n        authentication-key 14 type md5 value "FAKE157\\"K2X TAIL157";\n    }\n}\n',
    leakTokens: ['FAKE157K0X', 'FAKE157K1X', 'K2X', 'TAIL157'],
    mustSurvive: ['type md5 value "REDACTED_KEY_', 'type sha256 value REDACTED_KEY_', '## SECRET-DATA'],
  },
  {
    id: 158, group: 'regression-older-leaks', expected: 'PASS', roundTrip: true,
    description: 'Quoted keys with an escaped quote are redacted whole',
    input: asa(' key "ab\\"TAIL158A ef"\n' +
      ' key-string "ab\\"TAIL158B ef";\n' +
      ' pre-shared-key "ab\\"TAIL158C ef"\n' +
      ' pre-shared-key ascii-text "ab\\"TAIL158D ef";\n' +
      ' authentication-key "ab\\"TAIL158E ef";\n' +
      ' authentication md5 1 key "ab\\"TAIL158F ef";\n' +
      ' radius-server 192.0.2.1 secret "ab\\"TAIL158G ef";\n' +
      ' secret "$9$ab\\"TAIL158H";\n' +
      ' license keys key "ab\\"TAIL158I ef";\n'),
    leakTokens: ['TAIL158'],
    mustSurvive: [],
  },
  {
    id: 159, group: 'regression-older-leaks', expected: 'PASS', roundTrip: true,
    description: 'A literal trailing backslash does not hide the next quoted secret',
    input: asa(' key "FAKE159K0X\\" secret "FAKE159K1X"\n' +
      ' key "FAKE159K2X\\"\n' +
      ' key "FAKE159 K3X\\"\n'),
    leakTokens: ['FAKE159K0X', 'FAKE159K1X', 'FAKE159K2X', 'K3X'],
    mustSurvive: [],
  },
  {
    id: 160, group: 'regression-older-leaks', expected: 'PASS', roundTrip: true,
    description: 'Junos manual IPsec keys, set form',
    input: junos('set security ipsec vpn V manual authentication key ascii-text "$9$FAKE160K0X"\n' +
      'set security ipsec vpn V manual authentication key ascii-text FAKE160K1X\n' +
      'set security ipsec vpn V manual encryption key hexadecimal FAKE160K2X\n'),
    leakTokens: ['FAKE160K0X', 'FAKE160K1X', 'FAKE160K2X'],
    mustSurvive: ['authentication key ascii-text "REDACTED_KEY_', 'authentication key ascii-text REDACTED_KEY_', 'encryption key hexadecimal REDACTED_KEY_'],
  },
  {
    id: 161, group: 'regression-older-leaks', expected: 'PASS', roundTrip: true,
    description: 'Junos manual IPsec keys, curly form',
    input: junosCurly('manual {\n    authentication {\n        key ascii-text "FAKE161 K0X TAIL161"; ## SECRET-DATA\n    }\n    encryption {\n        key hexadecimal FAKE161K1X;\n    }\n}\n'),
    leakTokens: ['FAKE161', 'K0X', 'TAIL161'],
    mustSurvive: ['key ascii-text "REDACTED_KEY_', '## SECRET-DATA', 'key hexadecimal REDACTED_KEY_'],
  },
  {
    id: 162, group: 'regression-older-leaks', expected: 'PASS', roundTrip: true,
    description: 'Quoted pre-shared keys with spaces or an escaped quote: ASA, PAN-OS, Junos',
    input: asa('ikev1 pre-shared-key "FAKE162A TAIL162A"\n' +
      'set network ike gateway g authentication pre-shared-key key "FAKE162B TAIL162B"\n' +
      'set security ike policy p pre-shared-key ascii-text "FAKE162C\\"TAIL162C"\n'),
    leakTokens: ['FAKE162', 'TAIL162'],
  },
  {
    id: 163, group: 'regression-older-leaks', expected: 'PASS', roundTrip: true,
    description: 'Quoted secrets with spaces in rules that read one value',
    input: asa([
      'enable secret "FAKE163 TAIL163"',
      'enable secret 5 "FAKE163 TAIL163"',
      'username u163 secret "FAKE163 TAIL163"',
      'password 7 "FAKE163 TAIL163"',
      'neighbor 192.0.2.9 password 0 "FAKE163 TAIL163"',
      'password "FAKE163 TAIL163" encrypted',
      'set password ENC "FAKE163 TAIL163"',
      'set key ENC "FAKE163 TAIL163"',
      'set user u163 password-hash "FAKE163 TAIL163"',
      'set expert-password-hash "FAKE163 TAIL163"',
      'set snmp usm auth-pass-phrase "FAKE163 TAIL163"',
      'set session-key inbound esp 256 cipher "FAKE163 TAIL163" authenticator "FAKE163 TAIL163"',
    ].join('\n') + '\n'),
    leakTokens: ['FAKE163', 'TAIL163'],
  },
  {
    id: 164, group: 'regression-older-leaks', expected: 'PASS', roundTrip: true,
    description: 'Quoted SNMP communities and keys with spaces or an escaped quote',
    input: asa([
      'snmp-server community "FAKE164 TAIL164" ro',
      'snmp-server community 7 "FAKE164 TAIL164"',
      'snmp-server host 192.0.2.7 version 2c "FAKE164 TAIL164"',
      'snmp-server user u164 g v3 auth sha "FAKE164 TAIL164" priv aes 128 "FAKE164B TAIL164B"',
      'auth sha "FAKE164 TAIL164" priv aes 128 "FAKE164B TAIL164B"',
      'set snmp community "FAKE164 TAIL164"',
      'snmp-community-string "FAKE164 TAIL164"',
      'community "FAKE164 TAIL164" {',
      'set name "FAKE164\\"TAIL164"',
    ].join('\n') + '\n'),
    leakTokens: ['FAKE164', 'TAIL164'],
  },
  {
    id: 165, group: 'regression-older-leaks', expected: 'PASS', roundTrip: true,
    description: 'Text glued to a closing quote is still part of the value',
    input: asa('enable secret "FAKE165"TAIL165\n snmp-server community "FAKE165"TAIL165\n' +
      ' key ascii-text "FAKE165 unterminated\n key hexadecimal "\n'),
    leakTokens: ['FAKE165', 'TAIL165'],
  },
  {
    id: 166, group: 'regression-older-leaks', expected: 'PASS', roundTrip: true,
    description: 'FortiGate manual IPsec keys, quoted, unquoted and ENC',
    input: fortios('config vpn ipsec manualkey-interface\n    edit "m1"\n' +
      '        set auth-key "FAKE166A TAIL166A"\n        set enc-key "FAKE166B\\"TAIL166B"\n' +
      '        set auth-key 5a71aaaa166\n        set enc-key 5a71bbbb166\n        set enc-key ENC FAKE166C==\n' +
      '    next\nend\nconfig vpn ipsec manualkey\n    edit "m2"\n' +
      '        set authkey 5a71cccc166\n        set enckey 5a71dddd166-5a71eeee166\n' +
      '        set authkey "FAKE166D TAIL166D"\n        set enckey "FAKE166E TAIL166E"\n    next\nend\n'),
    leakTokens: ['FAKE166', 'TAIL166', '5a71'],
  },
  {
    id: 167, group: 'regression-older-leaks', expected: 'PASS', roundTrip: true,
    description: 'FortiGate sibling secret fields; enable/disable toggles stay',
    input: fortios([
      'group-authentication-secret', 'authpasswd', 'auth-password-l1', 'auth-password-l2', 'area-password',
      'domain-password', 'authentication-key', 'md5-key 1', 'key-string', 'passphrase', 'sae-password',
      'secondary-secret', 'tertiary-secret', 'rsso-secret', 'secondary-key', 'tertiary-key', 'password2',
      'password5', 'ddns-password', 'ddns-key', 'encryption-password', 'group-password', 'client-secret',
      'secret-key', 'access-key', 'keytab', 'cak',
    ].map((field, index) => `        set ${field} "FAKE167x${index} TAIL167x${index}"\n` +
      `        set ${field} FAKE167y${index}\n        set ${field} ENC FAKE167z${index}==\n`).join('') +
      '        set change-password enable\n        set remember-password disable\n'),
    leakTokens: ['FAKE167', 'TAIL167'],
    mustSurvive: ['set change-password enable', 'set remember-password disable', 'set md5-key 1 '],
  },
];

module.exports = { cases };
