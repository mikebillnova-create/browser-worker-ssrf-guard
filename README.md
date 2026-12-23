# browser-worker-ssrf-guard

[![test](https://github.com/mikebillnova-create/browser-worker-ssrf-guard/actions/workflows/test.yml/badge.svg)](https://github.com/mikebillnova-create/browser-worker-ssrf-guard/actions/workflows/test.yml)

If your server opens web addresses that visitors type in (a site audit, a screenshot service, a PDF maker), a visitor can try to make it open your own internal pages.

The usual advice is to look up the host name first and refuse private addresses. That check is worth having, but the browser makes many more connections after it. This repo shows three ways around the check and a small proxy that closes them. The first column is a worker that only looks up the name before it starts the browser. The second is the same browser behind this guard.

```
case                              DNS check before launch   egress guard
direct 127.0.0.1                  rejected                  blocked
redirect to 127.0.0.1             LEAKED                    blocked
iframe to 127.0.0.1               LEAKED                    blocked
second DNS answer is 127.0.0.1    LEAKED                    blocked
normal website                    loads                     loads
```

## Run it

```bash
npm install
npx playwright-core install chromium-headless-shell
npm test
```

The test starts its own web servers on your machine, and the "normal website" is one of them. No outside site is contacted.

## Use it

```js
const { chromium } = require('playwright-core');
const { startGuard } = require('./guard');

const guard = await startGuard();
const browser = await chromium.launch({
  args: [`--proxy-server=${guard.url}`, '--proxy-bypass-list=<-loopback>', '--disable-quic'],
});
```

`<-loopback>` matters: without it Chromium skips the proxy for localhost and 127.0.0.0/8.

The guard looks up every host name itself, refuses the host if any answer is a private or reserved address, and then connects to the address it just checked. Only ports 80 and 443 are open.

## What it does not cover

- Addresses that are not http or https, such as `file:` and `data:`. They never reach a proxy. Check the scheme before you hand an address to the browser.
- Traffic that ignores the proxy, such as WebRTC over UDP. Block outgoing traffic from the browser container at network level as well, and let it reach only the guard.
- What a page does with your CPU, memory and time. Set limits on the container and close the browser context after every job.
- Your own public addresses. If an admin panel is reachable on a public IP, the guard lets it through.

Node 20 or newer, no runtime dependencies. MIT licence.

Built by Mike Dufour, [Haven Digital Ltd](https://havendigital.co.uk).
