import { diagram } from '@ops/docs-kit/diagrams';

const rangeSplit = diagram('range-split', {
	title: 'Cross-tier range query',
	desc: 'Seriesgate splits a query at a step boundary. It queries Store Gateway for older samples and Receive for recent samples in parallel through separate Thanos pools, then stitches the results into one ordered matrix.',
	height: 230
}, (d) => {
	d.node('split', {
		kind: 'product', x: 8, y: 78, w: 190, h: 74,
		title: 'Seriesgate', sub: ['Split the range query', 'on a step boundary']
	});
	d.zone({ x: 280, y: 6, w: 240, h: 218, label: 'Thanos query pools' });
	d.node('cold', {
		kind: 'external', x: 294, y: 36, w: 212, h: 74,
		title: 'Analytical (cold)', sub: ['Store Gateway', 'Older samples']
	});
	d.node('hot', {
		kind: 'external', x: 294, y: 134, w: 212, h: 74,
		title: 'Operational (hot)', sub: ['Receive', 'Recent samples']
	});
	d.node('stitch', {
		kind: 'product', x: 602, y: 78, w: 190, h: 74,
		title: 'Seriesgate', sub: ['Stitch both results into', 'one ordered matrix']
	});
	for (const [pool, at] of [['cold', 0.25], ['hot', 0.75]]) {
		d.edge('split', pool, { fromAt: at });
		d.edge(pool, 'stitch', { toAt: at, kind: 'data' });
	}
});

const storeFilter = diagram('store-filter', {
	title: 'StoreAPI access control',
	desc: 'Seriesgate filters StoreAPI traffic between Thanos Query and Thanos Store Gateway or Receive. Both connections use gRPC over HTTP/2 with post-quantum mutual TLS.',
	height: 112
}, (d) => {
	d.node('query', {
		kind: 'external', x: 8, y: 20, w: 140, h: 72,
		title: 'Thanos Query'
	});
	d.node('filter', {
		kind: 'product', x: 288, y: 20, w: 170, h: 72,
		title: 'Seriesgate', sub: '--mode store-filter'
	});
	d.node('store', {
		kind: 'external', x: 598, y: 20, w: 194, h: 72,
		title: 'Thanos', sub: 'Store Gateway or Receive'
	});
	d.edge('query', 'filter', { label: 'HTTP/2 gRPC' });
	d.edge('filter', 'store', { label: 'HTTP/2 gRPC' });
	d.text(218, 74, 'PQC mTLS', { anchor: 'middle' });
	d.text(528, 74, 'PQC mTLS', { anchor: 'middle' });
});

export default [rangeSplit, storeFilter];
