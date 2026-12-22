import { defineConfig } from 'astro/config';
import starlight from '@astrojs/starlight';

const rawSiteUrl = (process.env.SITE_URL || 'https://jpoehnelt.github.io').replace(/\/+$/, '');
const rawBasePath = (process.env.BASE_PATH ?? '/argstop').trim();
const basePath =
  rawBasePath === '' || rawBasePath === '/'
    ? ''
    : `/${rawBasePath.replace(/^\/+|\/+$/g, '')}`;
const fullBase = `${rawSiteUrl}${basePath}`;

const jsonLd = JSON.stringify({
  '@context': 'https://schema.org',
  '@type': 'SoftwareApplication',
  name: 'argstop',
  description: 'Command-level and flag-level permissions for CLIs that AI agents run.',
  url: `${fullBase}/`,
  codeRepository: 'https://github.com/jpoehnelt/argstop',
  license: 'https://www.apache.org/licenses/LICENSE-2.0',
  applicationCategory: 'SecurityApplication',
  operatingSystem: 'macOS, Linux',
});

export default defineConfig({
  site: rawSiteUrl,
  base: basePath || '/',
  trailingSlash: 'always',
  integrations: [
    starlight({
      title: 'argstop',
      description: 'One typed CLI contract enforced when commands actually run, with configurable Ed25519 approval grants.',
      logo: {
        src: './public/favicon.svg',
        alt: 'argstop',
      },
      favicon: '/favicon.svg',
      customCss: ['./src/styles/custom.css'],
      social: [
        {
          icon: 'github',
          label: 'GitHub',
          href: 'https://github.com/jpoehnelt/argstop',
        },
      ],
      head: [
        {
          tag: 'link',
          attrs: {
            rel: 'icon',
            href: `${basePath}/favicon.ico`,
            sizes: '32x32',
          },
        },
        {
          tag: 'meta',
          attrs: {
            property: 'og:image',
            content: `${fullBase}/og-image.png`,
          },
        },
        {
          tag: 'meta',
          attrs: {
            property: 'og:image:width',
            content: '1200',
          },
        },
        {
          tag: 'meta',
          attrs: {
            property: 'og:image:height',
            content: '630',
          },
        },
        {
          tag: 'meta',
          attrs: {
            name: 'twitter:card',
            content: 'summary_large_image',
          },
        },
        {
          tag: 'meta',
          attrs: {
            name: 'twitter:image',
            content: `${fullBase}/og-image.png`,
          },
        },
        {
          tag: 'script',
          attrs: {
            type: 'application/ld+json',
          },
          content: jsonLd,
        },
        {
          tag: 'script',
          attrs: {
            src: `${basePath}/table-a11y.js`,
            defer: true,
          },
        },
      ],
      sidebar: [
        {
          label: 'Start here',
          items: [{ label: 'Getting started', slug: 'getting-started' }],
        },
        {
          label: 'Agents and frameworks',
          items: [
            { label: 'Terminal agents and Antigravity', slug: 'guides/terminal-agents' },
            { label: 'OpenClaw', slug: 'guides/openclaw' },
            { label: 'Hermes Agent', slug: 'guides/hermes' },
            { label: 'NemoClaw and OpenShell', slug: 'guides/nemoclaw' },
            { label: 'Adoption guide', slug: 'guides/adoption' },
            { label: 'Rust clap adapter', slug: 'guides/clap' },
            { label: 'Go Cobra adapter', slug: 'guides/cobra' },
            { label: 'Python Typer adapter', slug: 'guides/typer' },
          ],
        },
        {
          label: 'Bundled contracts',
          items: [{ autogenerate: { directory: 'contracts' } }],
        },
        {
          label: 'Reference',
          items: [
            { label: 'Specification v1.0', slug: 'reference/spec' },
            { label: 'Threat model', slug: 'reference/threat-model' },
            { label: 'Plan and apply', slug: 'reference/plan-apply' },
            { label: 'Policy derivation', slug: 'reference/policy-derive' },
            { label: 'Conformance', slug: 'reference/conformance' },
            { label: 'JSON schemas', slug: 'schemas' },
            { label: 'Roadmap', slug: 'reference/roadmap' },
          ],
        },
      ],
    }),
  ],
});
