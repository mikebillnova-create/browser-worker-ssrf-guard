// Egress guard for a browser worker: every connection Chromium makes (page, redirect, iframe, fetch)
// goes through this proxy. It resolves the name itself, checks the address, and connects to that
// exact address, so a redirect or a second DNS answer can't reach the internal network.
const http = require('http'), net = require('net'), dns = require('dns').promises;

const list = new net.BlockList();
for (const [a, p] of [['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16], ['172.16.0.0', 12],
  ['192.0.0.0', 24], ['192.0.2.0', 24], ['192.88.99.0', 24], ['192.168.0.0', 16], ['198.18.0.0', 15], ['198.51.100.0', 24], ['203.0.113.0', 24], ['224.0.0.0', 4], ['240.0.0.0', 4]]) list.addSubnet(a, p, 'ipv4');
for (const [a, p] of [['::', 96], ['64:ff9b::', 96], ['64:ff9b:1::', 48], ['2001::', 32], ['2001:db8::', 32], ['2002::', 16], ['fc00::', 7], ['fe80::', 10], ['fec0::', 10], ['ff00::', 8]]) list.addSubnet(a, p, 'ipv6');

function isBlocked(ip) {
  const v4 = ip.toLowerCase().match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
  if (v4) ip = v4[1];
  const v = net.isIP(ip);
  return !v || list.check(ip, v === 4 ? 'ipv4' : 'ipv6');
}
const lookupAll = async (host) => (await dns.lookup(host, { all: true })).map((r) => r.address);

// Returns the address to connect to, or throws. One private answer in the set rejects the whole host.
async function resolveSafe(host, { lookup = lookupAll, blocked = isBlocked } = {}) {
  host = host.replace(/^\[|\]$/g, '');
  const ips = net.isIP(host) ? [host] : await lookup(host);
  if (!ips.length || ips.some(blocked)) throw new Error('blocked address');
  return ips.find((ip) => net.isIPv4(ip)) || ips[0]; // many servers have no IPv6 route
}

function startGuard(opts = {}) {
  const ports = opts.ports || [80, 443];
  const allow = (p) => { if (!ports.includes(p)) throw new Error('blocked port'); };
  const deny = (s) => s.end('HTTP/1.1 403 Forbidden\r\nX-Guard: blocked\r\nContent-Length: 0\r\nConnection: close\r\n\r\n');
  const srv = http.createServer(async (req, res) => {
    try {
      const u = new URL(req.url); const port = Number(u.port || 80);
      if (u.protocol !== 'http:') throw new Error('blocked scheme');
      allow(port);
      const ip = await resolveSafe(u.hostname, opts);
      const up = http.request({ host: ip, port, method: req.method, path: u.pathname + u.search, headers: { ...req.headers, host: u.host } },
        (r) => { res.writeHead(r.statusCode, r.headers); r.pipe(res); });
      up.on('error', () => { if (!res.headersSent) res.writeHead(502); res.end(); });
      req.pipe(up);
    } catch { res.writeHead(403, { 'X-Guard': 'blocked' }); res.end(); }
  });
  srv.on('connect', async (req, sock, head) => {
    sock.on('error', () => {});
    try {
      const u = new URL('http://' + req.url); const port = Number(req.url.split(':').pop());
      allow(port);
      const up = net.connect(port, await resolveSafe(u.hostname, opts), () => { sock.write('HTTP/1.1 200 OK\r\n\r\n'); up.write(head); up.pipe(sock); sock.pipe(up); });
      up.on('error', () => sock.destroy());
    } catch { deny(sock); }
  });
  return new Promise((ok) => srv.listen(0, '127.0.0.1', () => ok({ url: `http://127.0.0.1:${srv.address().port}`, close: () => srv.close() })));
}
module.exports = { isBlocked, resolveSafe, startGuard };
