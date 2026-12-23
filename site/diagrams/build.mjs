import path from 'node:path';
import { buildDiagrams } from '@ops/docs-kit/diagrams';

const check = process.argv.includes('--check');
const { count, stale } = await buildDiagrams({
	sourceDir: import.meta.dirname,
	outDir: path.resolve(import.meta.dirname, '../../docs/diagrams'),
	check
});

if (stale.length) {
	console.error(`Stale diagrams: ${stale.join(', ')}. Run npm --prefix site run diagrams.`);
	process.exitCode = 1;
} else {
	console.log(`${count} diagrams ${check ? 'up to date' : 'written to docs/diagrams'}`);
}
