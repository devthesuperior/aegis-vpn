const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const {
  isValidIPv4,
  sanitizeOvpnConfig,
  buildSynthesizedOvpn,
} = require('../src/main/ovpnSanitizer');
const {
  fetchAllServers,
  probeServersBatch,
  resolveRawOvpnForServer,
  saveCustomServer,
  removeCustomServer,
} = require('../src/main/serverService');
const { compareSemver } = require('../src/main/updater');

async function main() {
  console.log('1) Testing IPv4 validator...');
  assert.strictEqual(isValidIPv4('219.100.37.7'), true);
  assert.strictEqual(isValidIPv4('127.0.0.1'), false);
  assert.strictEqual(isValidIPv4('169.254.1.1'), false);
  assert.strictEqual(isValidIPv4('0.0.0.0'), false);
  assert.strictEqual(isValidIPv4('8.8.8.8; calc.exe'), false);

  console.log('2) Testing .ovpn security sanitizer...');
  const maliciousOvpn = `
    client
    dev tun
    proto tcp
    remote 219.100.37.7 443
    script-security 2
    up "cmd.exe /c calc.exe"
    down evil.bat
    plugin /tmp/evil.dll
    setenv FOO bar
    cipher AES-128-CBC
    <ca>
    -----BEGIN CERTIFICATE-----
    MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA
    -----END CERTIFICATE-----
    </ca>
  `;
  const sanitized = sanitizeOvpnConfig(maliciousOvpn, {
    dnsMode: 'quad9',
    blockOutsideDns: true,
    blockIpv6: true,
    useWintun: true,
    platform: 'win32',
  });
  assert.ok(!sanitized.config.includes('calc.exe'), 'Must strip up command');
  assert.ok(!sanitized.config.includes('evil.bat'), 'Must strip down command');
  assert.ok(!sanitized.config.includes('evil.dll'), 'Must strip plugin');
  assert.ok(sanitized.config.includes('script-security 0'), 'Must enforce script-security 0');
  assert.ok(sanitized.config.includes('block-outside-dns'), 'Must enforce block-outside-dns on win32');
  assert.ok(sanitized.config.includes('block-ipv6'), 'Must enforce block-ipv6');
  assert.ok(sanitized.config.includes('windows-driver wintun'), 'Must enforce wintun on win32');
  assert.ok(sanitized.config.includes('dhcp-option DNS 9.9.9.9'), 'Must enforce Quad9 DNS');
  assert.strictEqual(sanitized.meta.strippedCount, 5);

  const linuxSanitized = sanitizeOvpnConfig(maliciousOvpn, {
    dnsMode: 'quad9',
    blockOutsideDns: true,
    blockIpv6: true,
    useWintun: false,
    platform: 'linux',
  });
  assert.ok(!linuxSanitized.config.includes('windows-driver'), 'Must omit windows-driver on linux');
  assert.ok(!linuxSanitized.config.includes('block-outside-dns'), 'Must omit block-outside-dns on linux');
  assert.ok(linuxSanitized.config.includes('script-security 0'), 'Must enforce script-security 0 on linux');

  assert.throws(() => {
    sanitizeOvpnConfig('client\nremote 8.8.8.8 443\ncipher none\n<ca>\n-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n</ca>');
  }, /null cipher/i);

  console.log('3) Testing synthesized VPNGate .ovpn generation...');
  const rawSynth = buildSynthesizedOvpn({ ip: '219.100.37.7', port: 443, proto: 'tcp' });
  const sanSynth = sanitizeOvpnConfig(rawSynth);
  assert.strictEqual(sanSynth.meta.remoteIp, '219.100.37.7');
  assert.strictEqual(sanSynth.meta.remotePort, 443);

  console.log('4) Testing semver comparator & custom .ovpn import...');
  assert.strictEqual(compareSemver('1.0.1', '1.0.0'), 1);
  assert.strictEqual(compareSemver('v1.2.0', '1.2.0'), 0);
  assert.strictEqual(compareSemver('1.0.0', '1.1.0'), -1);

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aegis-test-'));
  const customEntry = saveCustomServer({
    userDataDir: tmpDir,
    name: 'TestRelay',
    rawOvpn: rawSynth,
  });
  assert.strictEqual(customEntry.isCustom, true);
  assert.strictEqual(customEntry.ip, '219.100.37.7');

  console.log('5) Testing live ProxyFreeOnly + VPNGate server fetch, cache, & TCP probe...');
  const { servers, stats } = await fetchAllServers({
    includeVpnGateExtras: true,
    pages: 1,
    userDataDir: tmpDir,
  });
  console.log('   Stats:', stats);
  assert.ok(stats.proxyFreeOnlyCount > 20, 'Expected ProxyFreeOnly servers');
  assert.ok(servers.length >= stats.proxyFreeOnlyCount);
  assert.ok(fs.existsSync(path.join(tmpDir, 'servers-cache.json')), 'Expected local cache file written');
  removeCustomServer(tmpDir, customEntry.id);
  fs.rmSync(tmpDir, { recursive: true, force: true });

  const probeResults = await probeServersBatch(servers.slice(0, 12), { concurrency: 12, timeoutMs: 1800 });
  const reachable = Array.from(probeResults.values()).filter((r) => r.reachable);
  console.log(`   Probed 12 top servers -> ${reachable.length} reachable`);
  assert.ok(reachable.length >= 1, 'Expected at least 1 reachable server in top 12');

  const resolvedRaw = resolveRawOvpnForServer(servers[0]);
  const finalConfig = sanitizeOvpnConfig(resolvedRaw);
  assert.ok(finalConfig.config.includes('<ca>'));

  console.log('ALL TESTS PASSED!');
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
