import { diagram } from '@ops/docs-kit/diagrams';

function thanosRoutes(d) {
	d.zone({ x: 568, y: 6, w: 226, h: 338, label: 'Thanos' });
	const destinations = [
		['operational', 'Operational', 'QFE + Query', 'Recent / raw'],
		['alerting', 'Alerting', 'QFE + Query', 'FromAlert=true'],
		['analytical', 'Analytical', 'QFE + Query', 'Long-range / S3'],
		['receive', 'Receive', 'Alert history and recordings', 'Remote Write']
	];
	for (const [i, [id, title, sub, label]] of destinations.entries()) {
		const y = 36 + i * 78;
		d.node(id, { kind: 'external', x: 582, y, w: 198, h: 60, title, sub });
		d.edge('proxy', id, {
			via: [[462, 183], [462, y + 30]],
			label, labelAt: [522, y + 23]
		});
	}
}

export default [
	diagram('overview', {
		title: 'How Seriesgate routes Grafana traffic',
		desc: 'Seriesgate resolves LDAP or OIDC groups, routes queries to operational, alerting or analytical Thanos pools and forwards Remote Write to Thanos Receive. It can also pull remote configuration and report heartbeat and usage data.',
		height: 350
	}, (d) => {
		d.node('grafana', {
			kind: 'external', x: 8, y: 143, w: 164, h: 80,
			title: 'Grafana', sub: ['Dashboards', 'Unified Alerting']
		});
		d.node('proxy', {
			kind: 'product', x: 240, y: 143, w: 190, h: 80,
			title: 'Seriesgate', sub: ['Access policies', 'Query and write routing']
		});
		d.node('identity', {
			kind: 'external', x: 240, y: 36, w: 190, h: 60,
			title: 'LDAP or OIDC', sub: 'Group membership'
		});
		d.node('config', {
			kind: 'external', x: 240, y: 270, w: 190, h: 60,
			title: 'Remote configuration', sub: 'Optional control plane'
		});
		d.edge('grafana', 'proxy', { label: 'HTTP' });
		d.edge('identity', 'proxy', { sides: 'bt' });
		d.edge('config', 'proxy', {
			sides: 'tb', fromAt: 0.3, toAt: 0.3,
			label: 'Config', labelAt: [286, 250], labelAnchor: 'end'
		});
		d.edge('proxy', 'config', {
			sides: 'bt', fromAt: 0.7, toAt: 0.7, kind: 'data',
			label: ['Heartbeat', 'and usage'], labelAt: [382, 243], labelAnchor: 'start'
		});
		thanosRoutes(d);
	}),
	diagram('http-proxy', {
		title: 'HTTP-only proxy',
		desc: 'Grafana connects to one Seriesgate proxy over HTTPS with mutual TLS. The proxy selects a Thanos Query Frontend for each query and sends writes to Thanos Receive.',
		height: 350
	}, (d) => {
		d.node('grafana', {
			kind: 'external', x: 8, y: 151, w: 124, h: 64,
			title: 'Grafana', sub: 'Queries and writes'
		});
		d.node('proxy', {
			kind: 'product', x: 270, y: 151, w: 160, h: 64,
			title: 'Seriesgate', sub: '--mode proxy'
		});
		d.edge('grafana', 'proxy', { label: 'HTTPS (PQC mTLS)' });
		thanosRoutes(d);
	})
];
