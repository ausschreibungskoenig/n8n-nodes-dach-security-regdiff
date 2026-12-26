import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

const rootDir = resolve(dirname(fileURLToPath(import.meta.url)), '..');

interface Wf {
	name: string;
	nodes: Array<{ name: string; type: string }>;
	connections: Record<string, { main?: Array<Array<{ node: string; type: string }>> }>;
	active: boolean;
}

describe('Manifest & Templates', () => {
	it('package.json erfüllt n8n-Anforderungen', () => {
		const pkg = JSON.parse(readFileSync(resolve(rootDir, 'package.json'), 'utf8'));
		expect(pkg.name).toBe('n8n-nodes-dach-security-regdiff');
		expect(pkg.license).toBe('MIT');
		expect(pkg.keywords).toContain('n8n-community-node-package');
		expect(pkg.files).toContain('dist');
		expect(pkg.n8n.n8nNodesApiVersion).toBe(1);
		expect(pkg.n8n.nodes).toEqual(['dist/nodes/DachSecurityRegdiff/DachSecurityRegdiff.node.js']);
		expect(pkg.n8n.credentials).toEqual(['dist/credentials/DachSecurityRegdiffApifyApi.credentials.js']);
	});

	for (const file of ['01-daily-bsi-nis2-security-alert.json', '02-bgbl-eurlex-compliance-sheet.json']) {
		it(`Template ${file} ist valide`, () => {
			const raw = readFileSync(resolve(rootDir, 'templates', file), 'utf8');
			const wf = JSON.parse(raw) as Wf;
			expect(wf.active).toBe(false);
			const names = new Set(wf.nodes.map((n) => n.name));
			expect(wf.nodes.some((n) => n.type === 'n8n-nodes-dach-security-regdiff.dachSecurityRegdiff')).toBe(true);
			for (const [src, c] of Object.entries(wf.connections)) {
				expect(names.has(src)).toBe(true);
				for (const branch of c.main ?? []) for (const e of branch) expect(names.has(e.node)).toBe(true);
			}
			const tokenPattern = new RegExp(['apify', 'api', '[A-Za-z0-9]{8,}'].join('_'));
			expect(raw).not.toMatch(tokenPattern);
		});
	}
});
