import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import YAML from 'yaml';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const siteRoot = path.resolve(__dirname, '..');
const repoRoot = path.resolve(siteRoot, '..');
const docsContentRoot = path.join(siteRoot, 'src', 'content', 'docs');
const publicRoot = path.join(siteRoot, 'public');

const REPO_BLOB = 'https://github.com/jpoehnelt/argstop/blob/main';
const rawSiteUrl = (process.env.SITE_URL || 'https://jpoehnelt.github.io').replace(/\/+$/, '');
const rawBasePath = (process.env.BASE_PATH ?? '/argstop').trim();
const basePath =
  rawBasePath === '' || rawBasePath === '/'
    ? ''
    : `/${rawBasePath.replace(/^\/+|\/+$/g, '')}`;
const fullBase = `${rawSiteUrl}${basePath}`;

const SYNC_DOCS = [
  {
    src: 'examples/claws/terminal-agents/README.md',
    dest: 'guides/terminal-agents.md',
    title: 'Terminal agents and Antigravity',
    description: 'Run Antigravity (agy), Codex CLI, and other terminal agents through argstop shims, PreToolUse hooks, and policy exports.',
  },
  {
    src: 'examples/claws/openclaw/README.md',
    dest: 'guides/openclaw.md',
    title: 'OpenClaw',
    description: 'Pair OpenClaw with the argstop plugin, webhook approval bridge, and Node socket classify client.',
  },
  {
    src: 'examples/claws/hermes/README.md',
    dest: 'guides/hermes.md',
    title: 'Hermes Agent',
    description: 'Integrate argstop with Hermes HostSandbox, gateway approval bridges, and guardian LLM context.',
  },
  {
    src: 'examples/claws/nemoclaw/README.md',
    dest: 'guides/nemoclaw.md',
    title: 'NemoClaw and OpenShell',
    description: 'Derive merged OpenShell blueprint policies, layer argstop-shim under Landlock, and relay remote sockets.',
  },
  {
    src: 'docs/adoption.md',
    dest: 'guides/adoption.md',
    title: 'Adoption guide',
    description: 'Adopt argstop behind transparent PATH shims for existing CLIs or directly inside Rust, Go, and Python frameworks.',
  },
  {
    src: 'examples/frameworks/clap/README.md',
    dest: 'guides/clap.md',
    title: 'Rust clap adapter',
    description: 'Derive v1 contracts and ApprovalGrant enforcement directly from a Rust clap command tree.',
  },
  {
    src: 'examples/frameworks/cobra/README.md',
    dest: 'guides/cobra.md',
    title: 'Go Cobra adapter',
    description: 'Expose v1 contracts and plan and confirm enforcement from Go Cobra CLIs.',
  },
  {
    src: 'examples/frameworks/typer/README.md',
    dest: 'guides/typer.md',
    title: 'Python Typer adapter',
    description: 'Expose v1 contracts and plan and confirm enforcement from Python Typer CLIs.',
  },
  {
    src: 'docs/spec.md',
    dest: 'reference/spec.md',
    title: 'Specification v1.0',
    description: 'Normative spec for Agent Userland Contracts, command lexing, IntentCore digests, ApprovalGrant v1, and standards bindings.',
  },
  {
    src: 'docs/threat-model.md',
    dest: 'reference/threat-model.md',
    title: 'Threat model',
    description: 'Five-control security model, what the gates protect against, TCB split, approval socket rules, and residual risks.',
  },
  {
    src: 'docs/plan-apply.md',
    dest: 'reference/plan-apply.md',
    title: 'Plan and apply',
    description: 'Canonical IntentCore planning, Ed25519 ApprovalGrant tokens, admission policies, and DSSE in-toto verification.',
  },
  {
    src: 'docs/policy-derive.md',
    dest: 'reference/policy-derive.md',
    title: 'Policy derivation',
    description: 'Compile v1 contracts and intents into OpenShell, srt, Antigravity, and Codex policies verified by Z3 proofs.',
  },
  {
    src: 'docs/conformance.md',
    dest: 'reference/conformance.md',
    title: 'Conformance testing',
    description: 'Run the 20 bundled CLI conformance suites and author YAML fixtures for custom tool contracts.',
  },
  {
    src: 'docs/roadmap.md',
    dest: 'reference/roadmap.md',
    title: 'Roadmap',
    description: 'Delivered milestones across v0.1, v0.2, and v1.0, plus upcoming signed OCI tool images and spec freeze.',
  },
];

// Map repo-relative targets to site routes or public URLs.
const REPO_TO_ROUTE = new Map(
  SYNC_DOCS.map((d) => [d.src, `/${d.dest.replace(/\.md$/, '')}/`]),
);
REPO_TO_ROUTE.set('README.md', '/');

function cleanDir(dir) {
  fs.rmSync(dir, { recursive: true, force: true });
  fs.mkdirSync(dir, { recursive: true });
}

function yamlStr(val) {
  return JSON.stringify(String(val));
}

function escapeCell(val) {
  return String(val ?? '')
    .replace(/\|/g, '\\|')
    .replace(/\r?\n/g, ' ');
}

function gitLastMod(relPath) {
  try {
    const out = execFileSync('git', ['log', '-1', '--format=%cI', '--', relPath], {
      cwd: repoRoot,
      encoding: 'utf8',
    }).trim();
    if (out) return out.slice(0, 10);
  } catch {
    // ignore
  }
  return new Date().toISOString().slice(0, 10);
}

function rewriteLinks(markdown, srcRelPath) {
  const srcDir = path.posix.dirname(srcRelPath);
  return markdown.replace(/\]\(([^)#?\s]+)([?#][^)]*)?\)/g, (full, target, suffix = '') => {
    if (
      target.startsWith('http://') ||
      target.startsWith('https://') ||
      target.startsWith('mailto:') ||
      target.startsWith('#')
    ) {
      return full;
    }
    const resolved = path.posix.normalize(path.posix.join(srcDir, target));
    if (REPO_TO_ROUTE.has(resolved)) {
      return `](${basePath}${REPO_TO_ROUTE.get(resolved)}${suffix})`;
    }
    if (resolved.startsWith('schemas/') && resolved.endsWith('.json')) {
      return `](${basePath}/${resolved}${suffix})`;
    }
    if (resolved.startsWith('docs/assets/') && /\.(gif|png|webp|svg)$/i.test(resolved)) {
      return `](${basePath}/${path.posix.basename(resolved)}${suffix})`;
    }
    if (resolved.endsWith('.mjs') || resolved.endsWith('.yaml') || resolved.endsWith('.json')) {
      return `](${REPO_BLOB}/${resolved}${suffix})`;
    }
    return `](${REPO_BLOB}/${resolved}${suffix})`;
  });
}

function stripLeadingH1(markdown) {
  return markdown.replace(/^#\s+[^\n]+\n+/, '');
}

function formatReversible(val) {
  if (val === 'yes' || val === true) return 'Yes';
  if (val === 'partial') return 'Partial';
  if (val === 'no' || val === false) return 'No';
  return 'Unknown';
}

function formatEffect(val) {
  if (!val) return 'Unknown';
  const s = String(val);
  return s.charAt(0).toUpperCase() + s.slice(1);
}

function collectStaticHosts(netList) {
  const hosts = new Set();
  if (!Array.isArray(netList)) return hosts;
  for (const item of netList) {
    if (item && typeof item === 'object' && item.kind === 'static') {
      if (item.endpoint) {
        hosts.add(String(item.endpoint));
      } else if (item.host) {
        hosts.add(item.port ? `${item.host}:${item.port}` : String(item.host));
      }
    }
  }
  return hosts;
}

function summarizeRule(rule) {
  if (!rule || typeof rule !== 'object') return '';
  const when = rule.when || {};
  const then = rule.then || {};
  let cond = '';
  if (when.kind === 'flag') {
    const flags = Array.isArray(when.match_flags) ? when.match_flags.join(', ') : '';
    const vals = Array.isArray(when.value_in) && when.value_in.length > 0 ? ` in ${when.value_in.join(', ')}` : '';
    cond = `flag \`${flags}\`${vals}`;
  } else if (when.kind === 'env_prefix') {
    const prefixes = Array.isArray(when.prefixes) ? when.prefixes.join(', ') : '';
    cond = `env \`${when.name}\` starts with \`${prefixes}\``;
  } else if (when.kind === 'path_exists') {
    cond = `path \`${when.path}\` exists`;
  } else {
    cond = String(when.kind || 'rule');
  }
  const effects = [];
  if (then.effect) effects.push(String(then.effect));
  if (then.requires_confirmation) effects.push('requires approval');
  return `${cond} -> ${effects.join(', ') || 'escalates'}`;
}

function main() {
  for (const dir of ['guides', 'contracts', 'reference', 'schemas']) {
    cleanDir(path.join(docsContentRoot, dir));
  }
  for (const dir of ['schemas', 'contract', 'intent', 'dsse', 'attestation', 'webhook']) {
    cleanDir(path.join(publicRoot, dir));
  }

  const sitemapEntries = [
    { loc: `${fullBase}/`, lastmod: gitLastMod('website/src/content/docs/index.mdx') },
    { loc: `${fullBase}/getting-started/`, lastmod: gitLastMod('website/src/content/docs/getting-started.md') },
  ];

  // 1. Sync Markdown guides & reference docs
  const llmsFullSections = [];
  for (const doc of SYNC_DOCS) {
    const absSrc = path.join(repoRoot, doc.src);
    const raw = fs.readFileSync(absSrc, 'utf8');
    const body = rewriteLinks(stripLeadingH1(raw), doc.src).trim();
    const outPath = path.join(docsContentRoot, doc.dest);
    fs.mkdirSync(path.dirname(outPath), { recursive: true });
    fs.writeFileSync(
      outPath,
      `---\ntitle: ${yamlStr(doc.title)}\ndescription: ${yamlStr(doc.description)}\n---\n\n${body}\n`,
    );
    const route = `/${doc.dest.replace(/\.md$/, '')}/`;
    sitemapEntries.push({ loc: `${fullBase}${route}`, lastmod: gitLastMod(doc.src) });
    if (doc.src.startsWith('docs/')) {
      llmsFullSections.push(`## ${doc.title}\n\nSource: ${fullBase}${route}\n\n${stripLeadingH1(raw).trim()}`);
    }
  }

  // 2. Publish resolvable JSON schemas and install.sh
  const schemaSpecs = [
    {
      name: 'contract',
      uri: 'https://argstop.dev/contract/v1',
      file: 'contract.schema.json',
      summary: 'Unified v1 contract for wrapped and native CLIs.',
    },
    {
      name: 'intent',
      uri: 'https://argstop.dev/intent/v1',
      file: 'intent.schema.json',
      summary: 'Canonical IntentCore digest and MCP ToolAnnotations record.',
    },
    {
      name: 'dsse',
      uri: 'https://argstop.dev/dsse/v1',
      file: 'dsse.schema.json',
      summary: 'DSSE in-toto Statement v1 envelope signed with Ed25519.',
    },
    {
      name: 'attestation',
      uri: 'https://argstop.dev/attestation/v1',
      file: 'attestation.schema.json',
      summary: 'Runtime verification verdict comparing declared intents to observed telemetry.',
    },
    {
      name: 'webhook',
      uri: 'https://argstop.dev/webhook/v1',
      file: 'webhook.schema.json',
      summary: 'Canonical broker webhook approval card request and universal decision response.',
    },
  ];
  for (const s of schemaSpecs) {
    const srcFile = path.join(repoRoot, 'schemas', s.file);
    fs.copyFileSync(srcFile, path.join(publicRoot, 'schemas', s.file));
    fs.copyFileSync(srcFile, path.join(publicRoot, s.name, 'v1.json'));
  }
  fs.copyFileSync(path.join(repoRoot, 'install.sh'), path.join(publicRoot, 'install.sh'));
  const assetsDir = path.join(repoRoot, 'docs', 'assets');
  for (const file of fs.readdirSync(assetsDir).filter((f) => f.endsWith('.gif')).sort()) {
    fs.copyFileSync(path.join(assetsDir, file), path.join(publicRoot, file));
  }

  const schemaRows = schemaSpecs
    .map(
      (s) =>
        `| \`${s.uri}\` | [\`${s.file}\`](${basePath}/schemas/${s.file}) | [\`/${s.name}/v1.json\`](${basePath}/${s.name}/v1.json) | ${s.summary} |`,
    )
    .join('\n');
  fs.writeFileSync(
    path.join(docsContentRoot, 'schemas', 'index.md'),
    `---
title: JSON schemas
description: Download and validate argstop v1 JSON Schemas for contracts, intents, DSSE envelopes, and attestations.
---

Validate contracts, intents, DSSE envelopes, and runtime attestation records against the published v1 JSON Schemas.

| Schema URI | File | Direct JSON | Purpose |
| --- | --- | --- | --- |
${schemaRows}

## Validate locally

Use the built-in validator from the \`argstop\` CLI:

\`\`\`bash
argstop contract schema contract --validate recipes/git.yaml
argstop contract schema intent --validate examples/attestation-events/git-push-intent.json
argstop contract schema dsse --validate examples/attestation-events/git-push-intent.dsse.json
argstop contract schema attestation --validate examples/attestation-events/git-push-match.json
\`\`\`

Print any bundled schema directly to stdout:

\`\`\`bash
argstop contract schema contract
\`\`\`
`,
  );
  sitemapEntries.push({ loc: `${fullBase}/schemas/`, lastmod: gitLastMod('schemas/contract.schema.json') });

  // 3. Generate 20-CLI bundled contracts catalog from recipes/*.yaml
  const recipesDir = path.join(repoRoot, 'recipes');
  const recipeFiles = fs
    .readdirSync(recipesDir)
    .filter((f) => f.endsWith('.yaml'))
    .sort();

  const contractSummaries = [];
  for (const file of recipeFiles) {
    const relPath = `recipes/${file}`;
    const rawYaml = fs.readFileSync(path.join(recipesDir, file), 'utf8');
    const contract = YAML.parse(rawYaml);
    const tool = contract.tool;
    const binary = contract.wrapper?.real_binary || tool;
    const enforcement = contract.enforcement || 'enforce';
    const commands = contract.commands || {};
    const cmdEntries = Object.entries(commands);
    const gatedCount = cmdEntries.filter(
      ([, spec]) => spec.requires_confirmation || (Array.isArray(spec.rules) && spec.rules.some((r) => r.then?.requires_confirmation)),
    ).length;

    const hosts = collectStaticHosts(contract.defaults?.net);
    for (const [, spec] of cmdEntries) {
      for (const h of collectStaticHosts(spec.net)) hosts.add(h);
    }

    const hostList = [...hosts].sort();
    contractSummaries.push({
      tool,
      binary,
      enforcement,
      commandCount: cmdEntries.length,
      gatedCount,
      hosts: hostList,
      relPath,
    });

    const cmdRows = cmdEntries
      .map(([name, spec]) => {
        const approval = spec.requires_confirmation ? 'Required' : 'None';
        const rules = Array.isArray(spec.rules) && spec.rules.length > 0
          ? spec.rules.map(summarizeRule).join('<br>')
          : 'None';
        return `| \`${escapeCell(name)}\` | ${formatEffect(spec.effect)} | ${formatReversible(spec.reversible)} | ${approval} | ${escapeCell(rules)} |`;
      })
      .join('\n');

    const globalFlags = Array.isArray(contract.wrapper?.flags) ? contract.wrapper.flags : [];
    const envVars = contract.wrapper?.env && typeof contract.wrapper.env === 'object'
      ? Object.entries(contract.wrapper.env)
      : [];

    const sections = [
      `---`,
      `title: ${yamlStr(`${tool} contract`)}`,
      `description: ${yamlStr(`Command classifications, approval rules, and safe flags for ${tool} in argstop v1.`)}`,
      `sidebar:`,
      `  label: ${yamlStr(tool)}`,
      `---`,
      ``,
      `| Property | Value |`,
      `| --- | --- |`,
      `| Binary | \`${binary}\` |`,
      `| Schema | \`${contract.schema_version}\` |`,
      `| Enforcement | ${enforcement === 'audit' ? 'Audit' : 'Enforce'} |`,
      `| Commands | ${cmdEntries.length} (${gatedCount} gated or conditionally gated) |`,
      `| Source | [\`${relPath}\`](${REPO_BLOB}/${relPath}) |`,
      `| OpenShell policy | [\`${tool}.openshell.yaml\`](${REPO_BLOB}/examples/openshell-policy/${tool}.openshell.yaml) |`,
      ``,
      `## Try it`,
      ``,
      `\`\`\`bash`,
      `argstop contract describe ${tool}`,
      `argstop policy derive --target openshell ${relPath}`,
      `\`\`\``,
      ``,
      `## Commands`,
      ``,
      `| Command | Effect | Reversible | Approval | Escalation rules |`,
      `| --- | --- | --- | --- | --- |`,
      cmdRows,
    ];

    if (globalFlags.length > 0) {
      const flagRows = globalFlags
        .map(
          (f) =>
            `| \`${escapeCell(f.flag)}\` | ${f.scope === 'global' ? 'Global' : 'Command'} | ${f.takes_value ? 'Yes' : 'No'} |`,
        )
        .join('\n');
      sections.push(
        ``,
        `## Declared flags`,
        ``,
        `| Flag | Scope | Takes value |`,
        `| --- | --- | --- |`,
        flagRows,
      );
    }

    if (envVars.length > 0) {
      const envRows = envVars
        .map(([k, v]) => `| \`${escapeCell(k)}\` | \`${escapeCell(v)}\` |`)
        .join('\n');
      sections.push(
        ``,
        `## Prompt-suppression environment`,
        ``,
        `| Variable | Value |`,
        `| --- | --- |`,
        envRows,
      );
    }

    if (hostList.length > 0) {
      sections.push(
        ``,
        `## Static network targets`,
        ``,
        ...hostList.map((h) => `- \`${h}\``),
      );
    }

    const lineCount = rawYaml.trimEnd().split('\n').length;
    sections.push(
      ``,
      `## Full YAML contract`,
      ``,
      `<details>`,
      `<summary>View ${relPath} (${lineCount} lines)</summary>`,
      ``,
      '```yaml',
      rawYaml.trimEnd(),
      '```',
      ``,
      `</details>`,
      ``,
    );

    fs.writeFileSync(path.join(docsContentRoot, 'contracts', `${tool}.md`), sections.join('\n'));
    sitemapEntries.push({ loc: `${fullBase}/contracts/${tool}/`, lastmod: gitLastMod(relPath) });
  }

  const catalogRows = contractSummaries
    .map((c) => {
      const egress = c.hosts.length > 0 ? c.hosts.map((h) => `\`${h}\``).join(', ') : 'Dynamic or none';
      return `| [\`${c.tool}\`](${basePath}/contracts/${c.tool}/) | \`${c.binary}\` | ${c.commandCount} | ${c.gatedCount} | ${egress} |`;
    })
    .join('\n');

  fs.writeFileSync(
    path.join(docsContentRoot, 'contracts', 'index.md'),
    `---
title: Bundled contracts
description: Browse all 20 bundled v1 CLI contracts shipped inside argstop-shim with commands, gates, and egress targets.
sidebar:
  label: Overview
  order: 0
---

\`argstop-shim\` embeds all ${contractSummaries.length} v1 contracts as precompiled JSON at build time. Select a tool to inspect its command classifications, escalation rules, declared global flags, and full YAML source.

| Tool | Binary | Commands | Gated | Static egress |
| --- | --- | --- | --- | --- |
${catalogRows}

To scaffold a contract for a CLI that is not listed here:

\`\`\`bash
argstop contract init mytool --out ~/.local/share/argstop/contracts/mytool.yaml
\`\`\`
`,
  );
  sitemapEntries.push({ loc: `${fullBase}/contracts/`, lastmod: gitLastMod('recipes') });

  // 4. Generate llms.txt and llms-full.txt for AEO
  const llmsLines = [
    '# argstop',
    '',
    '> One typed CLI contract enforced when commands actually run, with configurable Ed25519 ApprovalGrant v1 tokens.',
    '',
    `Install: curl -fsSL ${fullBase}/install.sh | sh`,
    `Repository: https://github.com/jpoehnelt/argstop`,
    '',
    '## Core documentation',
    `- [Getting started](${fullBase}/getting-started/): Install, smoke test, shell wrappers, IDE hooks, and approval modes`,
    `- [Terminal agents and Antigravity](${fullBase}/guides/terminal-agents/): Agent integration guide`,
    `- [OpenClaw](${fullBase}/guides/openclaw/): OpenClaw plugin, webhook bridge, and Node classify client`,
    `- [Hermes Agent](${fullBase}/guides/hermes/): HostSandbox plugin, approval bridge, and guardian context`,
    `- [NemoClaw and OpenShell](${fullBase}/guides/nemoclaw/): Merged blueprint policies, sandbox Dockerfile, and socket relay`,
    `- [Adoption guide](${fullBase}/guides/adoption/): Wrapping existing CLIs or adopting native adapters`,
    `- [Specification v1.0](${fullBase}/reference/spec/): Normative contract, lexer, hashing, and approval protocol`,
    `- [Threat model](${fullBase}/reference/threat-model/): Five-control security model and residual risks`,
    `- [Plan and apply](${fullBase}/reference/plan-apply/): IntentCore digests, ApprovalGrant v1, and DSSE attestation`,
    `- [Policy derivation](${fullBase}/reference/policy-derive/): OpenShell, srt, Antigravity, and Codex policy compilation`,
    `- [Conformance](${fullBase}/reference/conformance/): Test runner and fixtures`,
    `- [Roadmap](${fullBase}/reference/roadmap/): Delivered milestones and next steps`,
    '',
    '## JSON schemas',
    ...schemaSpecs.map((s) => `- [${s.name} v1](${fullBase}/${s.name}/v1.json): ${s.summary}`),
    '',
    `## Bundled contracts (${contractSummaries.length})`,
    ...contractSummaries.map(
      (c) =>
        `- [${c.tool}](${fullBase}/contracts/${c.tool}/): ${c.commandCount} commands, ${c.gatedCount} gated`,
    ),
    '',
  ];
  fs.writeFileSync(path.join(publicRoot, 'llms.txt'), llmsLines.join('\n'));
  fs.writeFileSync(
    path.join(publicRoot, 'llms-full.txt'),
    [
      '# argstop documentation (full text)',
      '',
      ...llmsFullSections,
      '',
      `## Bundled contract index (${contractSummaries.length})`,
      '',
      ...contractSummaries.map(
        (c) => `- ${c.tool} (${c.binary}): ${c.commandCount} commands, ${c.gatedCount} gated, egress: ${c.hosts.join(', ') || 'dynamic or none'}`,
      ),
      '',
    ].join('\n\n'),
  );

  // 5. Generate flat sitemap.xml (no sitemap index nesting)
  const sitemapXml = [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">',
    ...sitemapEntries.map(
      (e) =>
        `  <url>\n    <loc>${e.loc}</loc>\n    <lastmod>${e.lastmod}</lastmod>\n  </url>`,
    ),
    '</urlset>',
    '',
  ].join('\n');
  fs.writeFileSync(path.join(publicRoot, 'sitemap.xml'), sitemapXml);

  console.log(
    `Synced ${SYNC_DOCS.length} docs, ${contractSummaries.length} contracts, ${schemaSpecs.length} schemas, llms.txt, and ${sitemapEntries.length} sitemap URLs (base=${fullBase || '/'})`,
  );
}

main();
