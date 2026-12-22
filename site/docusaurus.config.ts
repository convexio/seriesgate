import type { Config } from '@docusaurus/types';
import type * as Preset from '@docusaurus/preset-classic';
import { themes as prism } from 'prism-react-renderer';

const siteUrl = (process.env.SERIESGATE_SITE_URL ?? 'https://docs.seriesgate.dev').replace(/\/+$/, '');

const lightCodeColors: Record<string, string> = {
	'#36acaa': '#167875',
	'#00a4db': '#006e96',
	'#d73a49': '#bd2c3c',
	'#e3116c': '#bd0e5a'
};

const codeTheme = (theme: typeof prism.github, colors: Record<string, string> = {}) => ({
	...theme,
	plain: {
		...theme.plain,
		color: 'var(--sg-foreground)',
		backgroundColor: 'var(--sg-code-background)'
	},
	styles: [
		...theme.styles.map(({ types, style }) => ({
			types,
			style: { ...style, ...(style.color && { color: colors[style.color] ?? style.color }) }
		})),
		{
			types: ['comment', 'prolog', 'doctype', 'cdata'],
			style: { color: 'var(--sg-muted-foreground)' }
		}
	]
});

const config: Config = {
	title: 'Seriesgate',
	tagline: 'Workload-aware Thanos query router, LDAP/OIDC LBAC proxy, Grafana alert backfeed bridge, and Adaptive Metrics engine',
	favicon: 'img/seriesgate-mark.svg',
	url: siteUrl,
	baseUrl: process.env.SERIESGATE_SITE_BASE ?? '/',
	onBrokenLinks: 'throw',
	onBrokenAnchors: 'throw',
	future: {
		v4: {
			removeLegacyPostBuildHeadAttribute: true
		},
		faster: {
			swcJsLoader: true,
			swcJsMinimizer: true,
			swcHtmlMinimizer: true,
			lightningCssMinimizer: true,
			mdxCrossCompilerCache: true,
			rspackBundler: true,
			rspackPersistentCache: true,
			ssgWorkerThreads: true,
			gitEagerVcs: false
		}
	},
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
					sidebarPath: './sidebars.ts'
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
				include: ['**/*.md']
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
		mermaid: { theme: { light: 'neutral', dark: 'dark' } },
		footer: {
			style: 'dark',
			links: [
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
				},
				{
					title: 'Project',
					items: [
						{ label: 'Seriesgate Website', href: 'https://www.seriesgate.dev/' },
						{ label: 'GitHub', href: 'https://github.com/convexio/seriesgate' },
						{ label: 'Convexio', href: 'https://www.convexio.de/' }
					]
				}
			],
			copyright: `© ${new Date().getFullYear()} Convexio GmbH · Seriesgate (Apache-2.0)`
		},
		prism: {
			theme: codeTheme(prism.github, lightCodeColors),
			darkTheme: codeTheme(prism.dracula),
			additionalLanguages: ['toml', 'bash', 'json', 'yaml', 'rust', 'ini']
		}
	} satisfies Preset.ThemeConfig
};

export default config;
