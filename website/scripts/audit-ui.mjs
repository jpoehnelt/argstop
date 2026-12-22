import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import AxeBuilder from '@axe-core/playwright';
import { chromium } from 'playwright';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const distDir = path.resolve(__dirname, '..', 'dist');
const outDir =
  process.env.AUDIT_OUT_DIR ||
  path.join(os.tmpdir(), 'argstop-docs-audit');
fs.mkdirSync(outDir, { recursive: true });

const rawBasePath = (process.env.BASE_PATH ?? '/').trim();
const basePath =
  rawBasePath === '' || rawBasePath === '/'
    ? ''
    : `/${rawBasePath.replace(/^\/+|\/+$/g, '')}`;

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.xml': 'application/xml; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.gif': 'image/gif',
  '.ico': 'image/x-icon',
  '.txt': 'text/plain; charset=utf-8',
  '.sh': 'text/plain; charset=utf-8',
  '.wasm': 'application/wasm',
  '.woff2': 'font/woff2',
};

function startStaticServer() {
  return new Promise((resolve) => {
    const server = http.createServer((req, res) => {
      const reqPath = decodeURIComponent((req.url || '/').split('?')[0]);
      let rel = reqPath;
      if (basePath && reqPath.startsWith(basePath)) {
        rel = reqPath.slice(basePath.length) || '/';
      }
      let filePath = path.join(distDir, rel);
      if (fs.existsSync(filePath) && fs.statSync(filePath).isDirectory()) {
        filePath = path.join(filePath, 'index.html');
      }
      if (!fs.existsSync(filePath) || !fs.statSync(filePath).isFile()) {
        res.statusCode = 404;
        res.end(`Not found: ${reqPath}`);
        return;
      }
      const ext = path.extname(filePath).toLowerCase();
      res.setHeader('Content-Type', MIME[ext] || 'application/octet-stream');
      fs.createReadStream(filePath).pipe(res);
    });
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      resolve({ server, origin: `http://127.0.0.1:${addr.port}` });
    });
  });
}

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

const ROUTES = [
  { slug: 'home', path: '/' },
  { slug: 'getting-started', path: '/getting-started/' },
  { slug: 'contracts', path: '/contracts/' },
  { slug: 'contracts-git', path: '/contracts/git/' },
  { slug: 'spec', path: '/reference/spec/' },
  { slug: 'threat-model', path: '/reference/threat-model/' },
  { slug: 'nemoclaw', path: '/guides/nemoclaw/' },
  { slug: 'openclaw', path: '/guides/openclaw/' },
  { slug: 'hermes', path: '/guides/hermes/' },
];

const VIEWPORTS = [
  { name: 'desktop', width: 1280, height: 800 },
  { name: 'mobile', width: 375, height: 812 },
  { name: 'narrow', width: 360, height: 800 },
];

const THEMES = ['dark', 'light'];

const { server, origin } = await startStaticServer();
const executablePath = resolveChromiumExecutable();
const browser = await chromium.launch(executablePath ? { executablePath } : {});
const findings = [];
let shots = 0;

try {
  for (const theme of THEMES) {
    for (const vp of VIEWPORTS) {
      const context = await browser.newContext({
        viewport: { width: vp.width, height: vp.height },
        colorScheme: theme,
        reducedMotion: 'reduce',
      });
      await context.addInitScript((t) => {
        try {
          localStorage.setItem('starlight-theme', t);
        } catch {
          // ignore
        }
      }, theme);
      const page = await context.newPage();

      for (const route of ROUTES) {
        const pageErrors = [];
        const failedRequests = [];
        const onPageErr = (err) => pageErrors.push(err.message);
        const onResp = (resp) => {
          if (resp.status() >= 400) {
            failedRequests.push(`${resp.status()} ${resp.url()}`);
          }
        };
        page.on('pageerror', onPageErr);
        page.on('response', onResp);

        const url = `${origin}${basePath}${route.path}`;
        await page.goto(url, { waitUntil: 'networkidle' });
        await page.evaluate((t) => {
          document.documentElement.dataset.theme = t;
        }, theme);
        await page.waitForTimeout(100);

        const overflow = await page.evaluate(() => ({
          scrollWidth: document.documentElement.scrollWidth,
          clientWidth: document.documentElement.clientWidth,
        }));
        if (overflow.scrollWidth > overflow.clientWidth) {
          findings.push(
            `OVERFLOW [${theme}/${vp.name}] ${route.path}: scrollWidth=${overflow.scrollWidth} > clientWidth=${overflow.clientWidth}`,
          );
        }

        const brokenImgs = await page.evaluate(() =>
          [...document.querySelectorAll('img')]
            .filter((img) => !img.complete || img.naturalWidth === 0)
            .map((img) => img.getAttribute('src')),
        );
        if (brokenImgs.length > 0) {
          findings.push(`BROKEN_IMG [${theme}/${vp.name}] ${route.path}: ${brokenImgs.join(', ')}`);
        }

        if (vp.name !== 'narrow') {
          const axe = await new AxeBuilder({ page })
            .withTags(['wcag2a', 'wcag2aa'])
            .analyze();
          for (const v of axe.violations) {
            findings.push(
              `AXE [${theme}/${vp.name}] ${route.path}: ${v.id} (${v.impact}) x${v.nodes.length} -> ${v.nodes[0]?.html?.slice(0, 100)}`,
            );
          }
        }

        if (pageErrors.length > 0) {
          findings.push(`PAGE_ERROR [${theme}/${vp.name}] ${route.path}: ${pageErrors.join(' | ')}`);
        }
        if (failedRequests.length > 0) {
          findings.push(`HTTP_ERROR [${theme}/${vp.name}] ${route.path}: ${failedRequests.join(' | ')}`);
        }

        // Capture targeted screenshots covering desktop/mobile + dark/light + full-page landing & key docs.
        const shouldCapture =
          (route.slug === 'home' && (vp.name === 'desktop' || vp.name === 'mobile')) ||
          (route.slug === 'contracts' && vp.name === 'desktop' && theme === 'dark') ||
          (route.slug === 'contracts-git' && vp.name === 'desktop' && theme === 'dark') ||
          (route.slug === 'getting-started' && vp.name === 'mobile' && theme === 'light') ||
          (route.slug === 'threat-model' && vp.name === 'desktop' && theme === 'light') ||
          (route.slug === 'nemoclaw' && vp.name === 'desktop' && theme === 'dark') ||
          (route.slug === 'openclaw' && vp.name === 'desktop' && theme === 'dark') ||
          (route.slug === 'hermes' && vp.name === 'desktop' && theme === 'dark');
        if (shouldCapture) {
          const filename = `${route.slug}-${vp.name}-${theme}.png`;
          await page.screenshot({
            path: path.join(outDir, filename),
            fullPage: true,
          });
          shots += 1;
        }

        page.off('pageerror', onPageErr);
        page.off('response', onResp);
      }
      await context.close();
    }
  }
} finally {
  await browser.close();
  server.close();
}

if (findings.length > 0) {
  console.error('UI AUDIT FINDINGS:\n' + findings.map((f) => `  - ${f}`).join('\n'));
  process.exitCode = 1;
} else {
  console.log(`UI_AUDIT_OK routes=${ROUTES.length} viewports=${VIEWPORTS.length} themes=${THEMES.length} screenshots=${shots}`);
}
