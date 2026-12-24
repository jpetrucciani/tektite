import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vitepress';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const tektiteGrammar = JSON.parse(
  fs.readFileSync(
    path.resolve(__dirname, '../..', 'editors/vscode/syntaxes/tektite.tmLanguage.json'),
    'utf-8',
  ),
);
tektiteGrammar.name = 'tektite';
tektiteGrammar.aliases = ['tek'];

export default defineConfig({
  lang: 'en-US',
  title: 'tektite',
  description:
    'A zero-GC, memory-safe systems language with scripting ergonomics, decidable refinements, Plan 9 namespaces, and native DataFrames',
  base: process.env.VITEPRESS_BASE ?? '/',
  head: [
    ['link', { rel: 'icon', type: 'image/svg+xml', href: '/tektite.svg' }],
    ['meta', { property: 'og:title', content: 'tektite — Systems Speed, Scripting Ergonomics' }],
    [
      'meta',
      {
        property: 'og:description',
        content:
          'Zero-GC Mutable Value Semantics, decidable refinements, Plan 9 9P2000 & rfork, native Arrow/Parquet/SQLite, and sub-50ms incremental checks.',
      },
    ],
    ['meta', { property: 'og:image', content: 'https://tektite.gemologic.dev/tektite.png' }],
  ],
  themeConfig: {
    logo: '/tektite.svg',
    nav: [
      { text: 'Home', link: '/' },
      { text: 'Full-Stack WASM', link: '/fullstack-wasm' },
      { text: 'Live WASM Studio', link: '/studio/index.html', target: '_self' },
      { text: 'Getting Started', link: '/getting-started' },
      { text: 'App Platform', link: '/app-platform' },
      { text: 'Examples', link: '/examples' },
      { text: 'Benchmarks', link: '/BENCHMARKS' },
      { text: 'Verification', link: '/VERIFICATION' },
    ],
    sidebar: [
      {
        text: 'Introduction',
        items: [
          { text: 'Getting Started', link: '/getting-started' },
          { text: 'Full-Stack WASM Guide', link: '/fullstack-wasm' },
          { text: 'Live WASM Component Studio', link: '/studio/index.html', target: '_self' },
          { text: 'Python Libraries (abi3)', link: '/python-libraries' },
          { text: 'App Platform (Web, TUI, DB, MCP)', link: '/app-platform' },
          { text: 'Examples Gallery (01–65)', link: '/examples' },
          { text: 'Benchmarks', link: '/BENCHMARKS' },
        ],
      },
      {
        text: 'Language & Standard Library',
        items: [
          { text: 'Language Reference', link: '/LANGUAGE' },
          { text: 'Standard Library', link: '/STDLIB' },
          { text: 'Plan 9 & Unix Primitives', link: '/plan9-and-unix' },
        ],
      },
      {
        text: 'Tooling, Editor DX & Safety',
        items: [
          { text: 'Unit & E2E Testing', link: '/testing' },
          { text: 'CLI, LSP & Editor Setup', link: '/tooling-and-lsp' },
          { text: 'Formal Verification (TLA+)', link: '/VERIFICATION' },
        ],
      },
      {
        text: 'Architecture & Design Specs',
        items: [
          { text: '01 · Language Spec', link: '/01-language-spec' },
          { text: '02 · Compiler Architecture', link: '/02-compiler-architecture' },
          { text: '03 · DataFrames & Parquet', link: '/03-dataframe-arrow-parquet' },
          { text: '04 · FFI & Python PyCapsule', link: '/04-ffi-and-python' },
          { text: '05 · AI-First DX & DST', link: '/05-ai-first-dx' },
          { text: '06 · Roadmap & Milestones', link: '/06-roadmap-and-milestones' },
          { text: '07 · Packages, Codegen & Nix', link: '/07-packages-and-nix' },
        ],
      },
    ],
    socialLinks: [{ icon: 'github', link: 'https://github.com/jpetrucciani/tektite' }],
    search: {
      provider: 'local',
    },
    editLink: {
      pattern: 'https://github.com/jpetrucciani/tektite/edit/main/docs/:path',
      text: 'Edit this page on GitHub',
    },
  },
  markdown: {
    languages: [tektiteGrammar],
    config: (md) => {
      // Rewrite relative `../<repo-file>` links (used in docs/*.md on GitHub) to GitHub blob URLs
      const defaultRender =
        md.renderer.rules.link_open ||
        ((tokens, idx, options, _env, self) => self.renderToken(tokens, idx, options));
      md.renderer.rules.link_open = (tokens, idx, options, env, self) => {
        const hrefIdx = tokens[idx].attrIndex('href');
        if (hrefIdx >= 0) {
          const href = tokens[idx].attrs?.[hrefIdx]?.[1];
          if (href && href.startsWith('../')) {
            const rel = href.replace(/^\.\.\//, '');
            const kind = rel.endsWith('/') ? 'tree' : 'blob';
            tokens[idx].attrs![hrefIdx][1] =
              `https://github.com/jpetrucciani/tektite/${kind}/main/${rel}`;
          }
        }
        return defaultRender(tokens, idx, options, env, self);
      };
    },
  },
  cleanUrls: true,
  sitemap: {
    hostname: 'https://tektite.gemologic.dev',
    lastmodDateOnly: false,
  },
});
