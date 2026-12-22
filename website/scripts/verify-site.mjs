import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const distDir = path.resolve(__dirname, '..', 'dist');

const rawSiteUrl = (process.env.SITE_URL || 'https://jpoehnelt.github.io').replace(/\/+$/, '');
const rawBasePath = (process.env.BASE_PATH ?? '/argstop').trim();
const basePath =
  rawBasePath === '' || rawBasePath === '/'
    ? ''
    : `/${rawBasePath.replace(/^\/+|\/+$/g, '')}`;
const fullBase = `${rawSiteUrl}${basePath}`;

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
      } else if (basePath && reqPath !== '/') {
        res.statusCode = 404;
        res.end('Not found');
        return;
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

function collectHtmlFiles(dir, acc = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      collectHtmlFiles(full, acc);
    } else if (entry.name.endsWith('.html')) {
      acc.push(full);
    }
  }
  return acc;
}

function assert(cond, msg) {
  if (!cond) {
    throw new Error(msg);
  }
}

function decodeEntities(s) {
  return s
    .replace(/&amp;/g, '&')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'");
}

const { server, origin } = await startStaticServer();
const errors = [];
try {
  // 1. Sitemap check (flat urlset, zero nested sitemapindex, every URL serves HTTP 200)
  const smRes = await fetch(`${origin}${basePath}/sitemap.xml`);
  assert(smRes.status === 200, `/sitemap.xml returned ${smRes.status}`);
  const smXml = await smRes.text();
  assert(smXml.includes('<urlset'), '/sitemap.xml missing <urlset>');
  assert(!smXml.includes('<sitemapindex'), '/sitemap.xml must not be a nested <sitemapindex>');
  const locs = [...smXml.matchAll(/<loc>([^<]+)<\/loc>/g)].map((m) => m[1]);
  assert(locs.length >= 30, `Expected >=30 sitemap URLs, got ${locs.length}`);
  for (const loc of locs) {
    assert(loc.startsWith(`${fullBase}/`), `Sitemap URL ${loc} does not start with ${fullBase}/`);
    const localUrl = `${origin}${loc.slice(rawSiteUrl.length)}`;
    const r = await fetch(localUrl);
    if (r.status !== 200) {
      errors.push(`Sitemap URL HTTP ${r.status}: ${loc}`);
    }
  }

  // 2. Favicons & OG image binary checks
  const icoRes = await fetch(`${origin}${basePath}/favicon.ico`);
  assert(icoRes.status === 200, `/favicon.ico returned ${icoRes.status}`);
  const icoBuf = Buffer.from(await icoRes.arrayBuffer());
  assert(
    icoBuf.length > 22 && icoBuf[0] === 0 && icoBuf[1] === 0 && icoBuf[2] === 1 && icoBuf[3] === 0,
    '/favicon.ico does not have valid binary ICO header',
  );

  const svgRes = await fetch(`${origin}${basePath}/favicon.svg`);
  assert(svgRes.status === 200, `/favicon.svg returned ${svgRes.status}`);
  const svgTxt = await svgRes.text();
  assert(svgTxt.includes('<svg') && !svgTxt.includes('<text'), '/favicon.svg invalid or contains <text>');

  const ogRes = await fetch(`${origin}${basePath}/og-image.png`);
  assert(ogRes.status === 200, `/og-image.png returned ${ogRes.status}`);
  const ogBuf = Buffer.from(await ogRes.arrayBuffer());
  assert(
    ogBuf.length > 100 && ogBuf[0] === 0x89 && ogBuf[1] === 0x50 && ogBuf[2] === 0x4e && ogBuf[3] === 0x47,
    '/og-image.png does not have valid PNG header',
  );

  const assetsDir = path.resolve(__dirname, '..', '..', 'docs', 'assets');
  const demoGifs = fs.readdirSync(assetsDir).filter((f) => f.endsWith('.gif')).sort();
  assert(demoGifs.length >= 5, `Expected >=5 demo GIFs in docs/assets, found ${demoGifs.length}`);
  for (const file of demoGifs) {
    const gif = `/${file}`;
    const gifRes = await fetch(`${origin}${basePath}${gif}`);
    assert(gifRes.status === 200, `${gif} returned ${gifRes.status}`);
    const gifBuf = Buffer.from(await gifRes.arrayBuffer());
    assert(
      gifBuf.length > 1024 && gifBuf.subarray(0, 4).toString('ascii') === 'GIF8',
      `${gif} does not have valid GIF8 header`,
    );
  }

  // 3. AEO files & resolvable JSON schemas + install.sh
  for (const p of ['/llms.txt', '/llms-full.txt', '/install.sh']) {
    const r = await fetch(`${origin}${basePath}${p}`);
    assert(r.status === 200 && (await r.text()).length > 100, `${p} missing or too short`);
  }
  for (const name of ['contract', 'intent', 'dsse', 'attestation', 'webhook']) {
    for (const p of [`/schemas/${name}.schema.json`, `/${name}/v1.json`]) {
      const r = await fetch(`${origin}${basePath}${p}`);
      assert(r.status === 200, `${p} returned ${r.status}`);
      JSON.parse(await r.text());
    }
  }

  // 4. Every generated HTML page metadata, JSON-LD, single h1, and internal link integrity
  const htmlFiles = collectHtmlFiles(distDir);
  const checkedLinks = new Set();
  for (const file of htmlFiles) {
    const rel = path.relative(distDir, file);
    if (rel === '404.html') continue;
    const html = fs.readFileSync(file, 'utf8');
    const urlPath = rel === 'index.html' ? '/' : `/${rel.replace(/\/index\.html$/, '/')}`;

    const titleMatch = html.match(/<title>([^<]+)<\/title>/);
    if (!titleMatch) {
      errors.push(`${rel}: missing <title>`);
    } else {
      const title = decodeEntities(titleMatch[1]);
      if (title.length > 60) {
        errors.push(`${rel}: <title> exceeds 60 chars (${title.length}): ${title}`);
      }
    }

    const descMatch = html.match(/<meta\s+name="description"\s+content="([^"]*)"/i);
    if (!descMatch) {
      errors.push(`${rel}: missing meta description`);
    } else {
      const desc = decodeEntities(descMatch[1]);
      if (desc.length > 160) {
        errors.push(`${rel}: meta description exceeds 160 chars (${desc.length})`);
      }
    }

    const ogMatch = html.match(/<meta\s+property="og:image"\s+content="([^"]+)"/i);
    if (!ogMatch || !ogMatch[1].startsWith('https://')) {
      errors.push(`${rel}: og:image missing or not absolute https://`);
    }

    const canonMatch = html.match(/<link\s+rel="canonical"\s+href="([^"]+)"/i);
    if (!canonMatch || !canonMatch[1].startsWith('https://')) {
      errors.push(`${rel}: canonical link missing or not absolute https://`);
    }

    const ldMatches = [...html.matchAll(/<script\s+type="application\/ld\+json"[^>]*>([\s\S]*?)<\/script>/gi)];
    if (ldMatches.length === 0) {
      errors.push(`${rel}: missing JSON-LD script`);
    } else {
      for (const m of ldMatches) {
        try {
          const parsed = JSON.parse(m[1]);
          if (!parsed['@context'] || !parsed['@type']) {
            errors.push(`${rel}: JSON-LD missing @context or @type`);
          }
        } catch (err) {
          errors.push(`${rel}: invalid JSON-LD (${err.message})`);
        }
      }
    }

    const h1Count = (html.match(/<h1[\s>]/gi) || []).length;
    if (h1Count !== 1) {
      errors.push(`${rel}: expected 1 <h1>, found ${h1Count}`);
    }

    const hrefs = [...html.matchAll(/\bhref="([^"]+)"/g)].map((m) => decodeEntities(m[1]));
    for (const href of hrefs) {
      if (
        href.startsWith('http://') ||
        href.startsWith('https://') ||
        href.startsWith('mailto:') ||
        href.startsWith('#') ||
        href.startsWith('data:')
      ) {
        continue;
      }
      const cleanHref = href.split('#')[0].split('?')[0];
      if (!cleanHref) continue;
      let targetPath;
      if (cleanHref.startsWith('/')) {
        targetPath = cleanHref;
      } else {
        targetPath = path.posix.normalize(path.posix.join(`${basePath}${urlPath}`, cleanHref));
      }
      if (checkedLinks.has(targetPath)) continue;
      checkedLinks.add(targetPath);
      const r = await fetch(`${origin}${targetPath}`);
      if (r.status !== 200) {
        errors.push(`${rel}: broken internal href "${href}" -> HTTP ${r.status} (${targetPath})`);
      }
    }
  }

  if (errors.length > 0) {
    console.error('SITE VERIFICATION FAILED:\n' + errors.map((e) => `  - ${e}`).join('\n'));
    process.exitCode = 1;
  } else {
    console.log(
      `SITE_VERIFY_OK pages=${htmlFiles.length - 1} sitemap_urls=${locs.length} checked_links=${checkedLinks.size} base=${fullBase}`,
    );
  }
} finally {
  server.close();
}
