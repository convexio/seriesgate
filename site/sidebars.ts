import type { SidebarsConfig } from '@docusaurus/plugin-content-docs';

const sidebars: SidebarsConfig = {
	guides: [
		'index',
		{
			type: 'category',
			label: 'Get Started',
			collapsed: false,
			items: ['get-started/quickstart']
		},
		{
			type: 'category',
			label: 'Query Routing & Security',
			collapsed: false,
			items: ['routing/query-tiers', 'security/lbac-and-storeapi']
		},
		{
			type: 'category',
			label: 'Backfeed & Adaptive Metrics',
			collapsed: false,
			items: ['backfeed/grafana-alerts', 'adaptive/metrics-and-strataplane']
		},
		{
			type: 'category',
			label: 'Deployment',
			collapsed: false,
			items: ['deployment/helm-and-tls', 'deployment/observability']
		}
	]
};

export default sidebars;
