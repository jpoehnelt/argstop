import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const publicDir = path.resolve(__dirname, '..', 'public');
fs.mkdirSync(publicDir, { recursive: true });

// Minimal geometric outlined mark (pure rect/path, zero text elements or unbundled fonts).
const faviconSvg = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" width="64" height="64" fill="none">
  <rect width="64" height="64" rx="14" fill="#0f172a"/>
  <path d="M18 22L28 32L18 42" stroke="#14b8a6" stroke-width="5" stroke-linecap="round" stroke-linejoin="round"/>
  <path d="M34 42H46" stroke="#f8fafc" stroke-width="5" stroke-linecap="round"/>
  <path d="M40 16L48 19V25.5C48 30.2 44.6 34.1 40 35.5C35.4 34.1 32 30.2 32 25.5V19L40 16Z" stroke="#14b8a6" stroke-width="3" stroke-linejoin="round"/>
  <path d="M36.8 25.5L39 27.7L43.5 23.2" stroke="#f8fafc" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round"/>
</svg>
`;

fs.writeFileSync(path.join(publicDir, 'favicon.svg'), faviconSvg);

function resolveChromiumExecutable() {
  const candidates = [];
  const pwCache = process.env.PLAYWRIGHT_BROWSERS_PATH;
  if (pwCache && fs.existsSync(pwCache)) {
    for (const entry of fs.readdirSync(pwCache).sort().reverse()) {
      if (entry.startsWith('chromium_headless_shell-')) {
        candidates.push(
          path.join(pwCache, entry, 'chrome-headless-shell-mac-arm64', 'chrome-headless-shell'),
          path.join(pwCache, entry, 'chrome-mac-arm64', 'chrome-headless-shell'),
          path.join(pwCache, entry, 'chrome-linux', 'headless_shell'),
        );
      } else if (entry.startsWith('chromium-')) {
        candidates.push(
          path.join(pwCache, entry, 'chrome-mac-arm64', 'Google Chrome for Testing.app', 'Contents', 'MacOS', 'Google Chrome for Testing'),
          path.join(pwCache, entry, 'chrome-mac', 'Chromium.app', 'Contents', 'MacOS', 'Chromium'),
          path.join(pwCache, entry, 'chrome-linux', 'chrome'),
        );
      }
    }
  }
  candidates.push('/Applications/Google Chrome.app/Contents/MacOS/Google Chrome');
  return candidates.find((p) => fs.existsSync(p));
}

function pngToIco(pngBuffer, width = 32, height = 32) {
  const header = Buffer.alloc(6);
  header.writeUInt16LE(0, 0); // reserved
  header.writeUInt16LE(1, 2); // type: icon
  header.writeUInt16LE(1, 4); // count: 1 image

  const entry = Buffer.alloc(16);
  entry.writeUInt8(width >= 256 ? 0 : width, 0);
  entry.writeUInt8(height >= 256 ? 0 : height, 1);
  entry.writeUInt8(0, 2); // color palette
  entry.writeUInt8(0, 3); // reserved
  entry.writeUInt16LE(1, 4); // color planes
  entry.writeUInt16LE(32, 6); // bits per pixel
  entry.writeUInt32LE(pngBuffer.length, 8);
  entry.writeUInt32LE(header.length + entry.length, 12);

  return Buffer.concat([header, entry, pngBuffer]);
}

const executablePath = resolveChromiumExecutable();
const browser = await chromium.launch(executablePath ? { executablePath } : {});
try {
  // 1. Render 32x32 PNG for real binary favicon.ico
  const iconPage = await browser.newPage({ viewport: { width: 32, height: 32 }, deviceScaleFactor: 1 });
  await iconPage.setContent(`<!doctype html><html><body style="margin:0;padding:0;background:transparent">${faviconSvg.replace('width="64" height="64"', 'width="32" height="32"')}</body></html>`);
  const iconPng = await iconPage.screenshot({ omitBackground: true });
  fs.writeFileSync(path.join(publicDir, 'favicon.ico'), pngToIco(iconPng, 32, 32));
  await iconPage.close();

  // 2. Render clean flat 1200x630 Open Graph social card
  const ogPage = await browser.newPage({ viewport: { width: 1200, height: 630 }, deviceScaleFactor: 1 });
  await ogPage.setContent(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<style>
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body {
    width: 1200px;
    height: 630px;
    background: #0b1117;
    color: #f1f5f9;
    font-family: ui-sans-serif, -apple-system, BlinkMacSystemFont, "Segoe UI", Helvetica, Arial, sans-serif;
    padding: 58px 84px 52px;
    display: flex;
    flex-direction: column;
    justify-content: space-between;
  }
  .brand {
    display: flex;
    align-items: center;
    gap: 20px;
  }
  .brand-name {
    font-size: 32px;
    font-weight: 600;
    letter-spacing: -0.02em;
    color: #f8fafc;
  }
  h1 {
    font-size: 56px;
    line-height: 1.1;
    letter-spacing: -0.03em;
    font-weight: 700;
    max-width: 900px;
    margin-top: 28px;
    color: #f8fafc;
  }
  .sub {
    font-size: 24px;
    line-height: 1.45;
    color: #94a3b8;
    max-width: 860px;
    margin-top: 18px;
  }
  .terminal {
    background: #111923;
    border: 1px solid #243242;
    border-radius: 10px;
    padding: 26px 32px;
    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    font-size: 21px;
    line-height: 1.75;
  }
  .row { display: flex; justify-content: space-between; gap: 24px; }
  .cmd { color: #e2e8f0; }
  .ok { color: #2dd4bf; }
  .deny { color: #f87171; }
  .gate { color: #fbbf24; }
  .foot {
    font-size: 20px;
    color: #64748b;
    display: flex;
    justify-content: space-between;
  }
</style>
</head>
<body>
  <div>
    <div class="brand">
      ${faviconSvg.replace('width="64" height="64"', 'width="52" height="52"')}
      <span class="brand-name">argstop</span>
    </div>
    <h1>Command-level permissions for AI agents</h1>
    <p class="sub">One typed CLI contract enforced after shell expansion, with configurable Ed25519 approval grants.</p>
  </div>
  <div class="terminal">
    <div class="row"><span class="cmd">$ git status --short</span><span class="ok">exit 0</span></div>
    <div class="row"><span class="cmd">$ git -c core.sshCommand=id status</span><span class="deny">exit 126</span></div>
    <div class="row"><span class="cmd">$ git push --force origin HEAD</span><span class="gate">ApprovalGrant v1</span></div>
  </div>
  <div class="foot">
    <span>20 bundled CLI contracts · Ed25519 approval broker · OpenShell &amp; NOCA ready</span>
    <span>github.com/jpoehnelt/argstop</span>
  </div>
</body>
</html>`);
  await ogPage.screenshot({ path: path.join(publicDir, 'og-image.png') });
  await ogPage.close();
} finally {
  await browser.close();
}

console.log('Generated favicon.svg, favicon.ico, and og-image.png in website/public/');
