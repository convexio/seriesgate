import '@ops/docs-kit/compat';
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
import { remarkDiagrams, remarkRepoLinks, sortReleases } from "@ops/docs-kit/plugins";
import { themes as prism } from 'prism-react-renderer';

const here = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(here, '..');
const siteUrl = (process.env.SERIESGATE_SITE_URL ?? 'https://docs.seriesgate.dev').replace(/\/+$/, '');
const repoUrl = process.env.SERIESGATE_REPO_URL ?? 'https://github.com/convexio/seriesgate';
const diagrams = remarkDiagrams({ diagramsDir: path.join(repoRoot, 'docs', 'diagrams') });

const config: Config = {
	title: 'Seriesgate',
	tagline: 'Workload-aware Thanos query router, LDAP/OIDC LBAC proxy, Grafana alert backfeed bridge, and Adaptive Metrics engine',
	favicon: 'img/seriesgate-favicon.svg',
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
				blog: {
					path: "releases",
					routeBasePath: "releases",
					blogTitle: "Release notes",
					blogDescription: "Seriesgate features and fixes by version",
					blogSidebarTitle: "Releases",
					blogSidebarCount: "ALL",
					showReadingTime: false,
					onUntruncatedBlogPosts: "ignore",
					processBlogPosts: sortReleases,
					feedOptions: {
						type: ["rss", "atom"],
						title: "Seriesgate Release Notes",
						description: "Features and fixes in each Seriesgate release",
						xslt: true
					}
				},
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
				indexBlog: true,
				blogRouteBasePath: ["releases"],
				blogDir: ["releases"],
				explicitSearchResultPath: true,
				searchContextByPaths: [
					{ label: 'Reference', path: 'reference' },
					{ label: "Releases", path: "releases" }
				],
				highlightSearchTermsOnTargetPage: true
			}
		]
	],
	themeConfig: {
		image: 'img/seriesgate-app-icon-1024.png',
		colorMode: { respectPrefersColorScheme: true },
		tableOfContents: { minHeadingLevel: 2, maxHeadingLevel: 4 },
		navbar: {
			title: 'Seriesgate',
			logo: { alt: '', src: 'img/seriesgate-mark.svg', srcDark: 'img/seriesgate-mark-on-dark.svg' },
			items: [
				{ type: 'docSidebar', sidebarId: 'guides', position: 'left', label: 'Guides' },
				{ type: 'docSidebar', sidebarId: 'reference', docsPluginId: 'reference', position: 'left', label: 'Reference' },
				{ to: "/releases", label: "Releases", position: "right" },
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
						{ label: 'Architecture Spec', to: '/reference/architecture' },
						{ label: "Release notes", to: "/releases" }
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
