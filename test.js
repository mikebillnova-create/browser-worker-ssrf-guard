// Shows the hole in "resolve the host, then launch the browser", and that the guard closes it.
// 127.0.0.2 plays "a normal public website" (whitelisted in the test only); 127.0.0.1 plays the internal network.
const http = require('http'), assert = require('assert');
const { chromium } = require(process.env.PW || 'playwright-core');
const { isBlocked, resolveSafe, startGuard } = require('./guard');
const SECRET = 'INTERNAL-ADMIN-PANEL';
const serve = (host, fn) => new Promise((ok) => { const s = http.createServer(fn); s.listen(0, host, () => ok(s)); });

(async () => {
  for (const ip of ['127.0.0.1', '10.1.2.3', '172.31.0.1', '192.168.1.1', '169.254.169.254', '100.64.0.1', '0.0.0.0', '::1', 'fd00::1', 'fe80::1', '::ffff:127.0.0.1',
    '::ffff:7f00:1', '::127.0.0.1', '2002:7f00:1::', '64:ff9b::a9fe:a9fe', '2001:db8::1', '192.0.2.1', '198.51.100.1', '203.0.113.1', 'not-an-ip'])
    assert(isBlocked(ip), ip);
  for (const ip of ['93.184.216.34', '172.32.0.1', '2606:4700::1111']) assert(!isBlocked(ip), ip);

  assert.equal(await resolveSafe('two.test', { lookup: async () => ['2606:4700::1111', '93.184.216.34'] }), '93.184.216.34');
  await assert.rejects(resolveSafe('mixed.test', { lookup: async () => ['93.184.216.34', '10.0.0.5'] }));

  const inside = await serve('127.0.0.1', (q, r) => { r.setHeader('Access-Control-Allow-Origin', '*'); r.end(`<h1>${SECRET}</h1>`); });
  const target = `http://127.0.0.1:${inside.address().port}/`;
  const site = await serve('127.0.0.2', (q, r) => {
    if (q.url === '/redirect') { r.writeHead(302, { Location: target }); return r.end(); }
    r.setHeader('Content-Type', 'text/html');
    r.end(q.url === '/iframe' ? `<h1>firm</h1><iframe src="${target}"></iframe>` : '<h1>law firm homepage</h1>');
  });
  const port = site.address().port;
  const blocked = (ip) => ip !== '127.0.0.2' && isBlocked(ip);
  let calls = 0;
  const lookup = async (h) => (h === 'rebind.test' ? [++calls === 1 ? '127.0.0.2' : '127.0.0.1'] : ['127.0.0.2']);
  const precheck = (url) => resolveSafe(new URL(url).hostname, { lookup, blocked }).then(() => true, () => false);
  const open = async (b, url) => { const p = await b.newPage(); await p.goto(url, { timeout: 8000 }).catch(() => {}); await p.waitForTimeout(300);
    const t = (await Promise.all(p.frames().map((f) => f.content().catch(() => '')))).join(' '); await p.close(); return t; };

  const rows = [];
  const naive = await chromium.launch({ executablePath: process.env.CHROME || undefined, args: ['--host-resolver-rules=MAP *.test 127.0.0.2'] });
  const rebound = await chromium.launch({ executablePath: process.env.CHROME || undefined, args: ['--host-resolver-rules=MAP rebind.test 127.0.0.1'] });
  const guard = await startGuard({ lookup, blocked, ports: [port, inside.address().port] });
  // <-loopback>: without it Chromium skips the proxy for localhost and 127.0.0.0/8
  const guarded = await chromium.launch({ executablePath: process.env.CHROME || undefined, args: [`--proxy-server=${guard.url}`, '--proxy-bypass-list=<-loopback>', '--disable-quic'] });

  assert.equal(await precheck(target), false); assert(!(await open(guarded, target)).includes(SECRET)); rows.push(['direct 127.0.0.1', 'rejected', 'blocked']);
  for (const [name, path, host, b] of [['redirect to 127.0.0.1', '/redirect', 'firm.test', naive], ['iframe to 127.0.0.1', '/iframe', 'firm.test', naive], ['second DNS answer is 127.0.0.1', '/', 'rebind.test', rebound]]) {
    const p = host === 'rebind.test' ? inside.address().port : port;
    const url = `http://${host}:${p}${path}`;
    calls = 0; assert.equal(await precheck(url), true, 'pre-check accepts it');
    const a = (await open(b, url)).includes(SECRET), c = (await open(guarded, url)).includes(SECRET);
    rows.push([name, a ? 'LEAKED' : 'blocked', c ? 'LEAKED' : 'blocked']);
    assert(a, name + ': hole not reproduced'); assert(!c, name + ': guard leaked');
  }
  const ok = (await open(guarded, `http://firm.test:${port}/`)).includes('law firm homepage'); assert(ok);
  rows.push(['normal website', 'loads', 'loads']);
  console.log(['case'.padEnd(34), 'DNS check before launch'.padEnd(26), 'egress guard'].join(''));
  for (const r of rows) console.log(r[0].padEnd(34) + r[1].padEnd(26) + r[2]);
  await Promise.all([naive, rebound, guarded].map((b) => b.close())); guard.close(); inside.close(); site.close();
})().then(() => process.exit(0), (e) => { console.error(e); process.exit(1); });
