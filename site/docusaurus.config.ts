import path from 'node:path';
import { fileURLToPath } from 'node:url';
import type { Config } from '@docusaurus/types';
import type * as Preset from '@docusaurus/preset-classic';
import {
	createCodeTheme,
	createConvexioFooter,
	createFasterFuture,
	createMermaidThemeConfig,
	LIGHT_CODE_COLORS
} from '@ops/docs-kit/config';
import { remarkDiagrams, remarkRepoLinks } from '@ops/docs-kit/plugins';
import { themes as prism } from 'prism-react-renderer';

const here = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(here, '..');
const siteUrl = (process.env.SERIESGATE_SITE_URL ?? 'https://docs.seriesgate.dev').replace(/\/+$/, '');
const repoUrl = process.env.SERIESGATE_REPO_URL ?? 'https://github.com/convexio/seriesgate';
const diagrams = remarkDiagrams({ diagramsDir: path.join(repoRoot, 'docs', 'diagrams') });

const config: Config = {
	title: 'Seriesgate',
	tagline: 'Workload-aware Thanos query router, LDAP/OIDC LBAC proxy, Grafana alert backfeed bridge, and Adaptive Metrics engine',
	favicon: 'img/seriesgate-mark.svg',
	url: siteUrl,
	baseUrl: process.env.SERIESGATE_SITE_BASE ?? '/',
	onBrokenLinks: 'throw',
	onBrokenAnchors: 'throw',
	future: createFasterFuture(),
	markdown: {
		format: 'detect',
		mermaid: true,
		hooks: {
			onBrokenMarkdownLinks: 'throw'
		}
	},
	i18n: { defaultLocale: 'en', locales: ['en'] },
	presets: [
		[
			'classic',
			{
				docs: {
					path: 'guides',
					routeBasePath: '/',
					sidebarPath: './sidebars.ts',
					beforeDefaultRemarkPlugins: [
						diagrams,
						remarkRepoLinks({ docsDir: path.join(here, 'guides'), repoRoot, repoUrl })
					]
				},
				blog: false,
				theme: { customCss: './src/css/custom.css' }
			} satisfies Preset.Options
		]
	],
	plugins: [
		[
			'@docusaurus/plugin-content-docs',
			{
				id: 'reference',
				path: '../docs',
				routeBasePath: 'reference',
				sidebarPath: './sidebars.reference.ts',
				include: ['**/*.md'],
				exclude: ['dev/**'],
				beforeDefaultRemarkPlugins: [
					diagrams,
					remarkRepoLinks({ docsDir: path.join(repoRoot, 'docs'), repoRoot, repoUrl })
				]
			}
		]
	],
	themes: [
		'@docusaurus/theme-mermaid',
		[
			'@easyops-cn/docusaurus-search-local',
			{
				hashed: true,
				indexPages: true,
				docsRouteBasePath: ['/', 'reference'],
				docsDir: ['guides', '../docs'],
				docsPluginIdForPreferredVersion: 'default',
				indexBlog: false,
				explicitSearchResultPath: true,
				searchContextByPaths: [{ label: 'Reference', path: 'reference' }],
				highlightSearchTermsOnTargetPage: true
			}
		]
	],
	themeConfig: {
		colorMode: { respectPrefersColorScheme: true },
		tableOfContents: { minHeadingLevel: 2, maxHeadingLevel: 4 },
		navbar: {
			title: 'Seriesgate',
			logo: { alt: '', src: 'img/seriesgate-mark.svg' },
			items: [
				{ type: 'docSidebar', sidebarId: 'guides', position: 'left', label: 'Guides' },
				{ type: 'docSidebar', sidebarId: 'reference', docsPluginId: 'reference', position: 'left', label: 'Reference' },
				{ href: 'https://www.seriesgate.dev/', label: 'Website', position: 'right' },
				{ href: 'https://github.com/convexio/seriesgate', label: 'GitHub', position: 'right' }
			]
		},
		mermaid: createMermaidThemeConfig(),
		footer: createConvexioFooter({
			productName: 'Seriesgate (Apache-2.0)',
			productOrigin: 'https://www.seriesgate.dev',
			columns: [
				{
					title: 'Guides',
					items: [
						{ label: 'Overview', to: '/' },
						{ label: 'Quickstart', to: '/get-started/quickstart' },
						{ label: 'Query Tiers & Splitting', to: '/routing/query-tiers' },
						{ label: 'LBAC & StoreAPI', to: '/security/lbac-and-storeapi' }
					]
				},
				{
					title: 'Operations & Reference',
					items: [
						{ label: 'Alert Backfeed', to: '/backfeed/grafana-alerts' },
						{ label: 'Adaptive Metrics', to: '/adaptive/metrics-and-strataplane' },
						{ label: 'Helm & PQC TLS', to: '/deployment/helm-and-tls' },
						{ label: 'Architecture Spec', to: '/reference/architecture' }
					]
				}
			]
		}),
		prism: {
			theme: createCodeTheme(prism.github, LIGHT_CODE_COLORS),
			darkTheme: createCodeTheme(prism.dracula),
			additionalLanguages: ['toml', 'bash', 'json', 'yaml', 'rust', 'ini']
		}
	} satisfies Preset.ThemeConfig
};

export default config;
