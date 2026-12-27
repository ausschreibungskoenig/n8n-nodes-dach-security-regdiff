import type { IDataObject, IExecuteFunctions, INode } from 'n8n-workflow';
import { describe, expect, it, vi } from 'vitest';
import { DachSecurityRegdiffApifyApi } from '../credentials/DachSecurityRegdiffApifyApi.credentials';
import { DachSecurityRegdiff } from '../nodes/DachSecurityRegdiff/DachSecurityRegdiff.node';
import {
	buildActorInputPayload,
	buildApifySyncRunUrl,
	DEFAULT_ACTOR_ID,
	normalizeActorIdForUrl,
	normalizeRegdiffItem,
} from '../nodes/DachSecurityRegdiff/helpers';

function createCtx(options: {
	params?: Record<string, unknown>;
	continueOnFail?: boolean;
	httpResponse?: unknown;
	httpError?: Error;
}) {
	const params: Record<string, unknown> = {
		sources: ['bsi-wid'],
		minSeverity: 'high',
		keywords: 'Linux, Cisco',
		keywordMode: 'any',
		lookbackDays: 7,
		maxResults: 10,
		additionalOptions: {},
		...(options.params ?? {}),
	};
	const httpMock = vi.fn(async () => {
		if (options.httpError) throw options.httpError;
		return options.httpResponse ?? [];
	});
	const node: INode = {
		id: 'n',
		name: 'DACH Security & RegDiff',
		type: 'n8n-nodes-dach-security-regdiff.dachSecurityRegdiff',
		typeVersion: 1,
		position: [0, 0],
		parameters: {},
	};
	const ctx = {
		getInputData: () => [{ json: {} }],
		getNodeParameter: (name: string, _i: number, fallback?: unknown) =>
			name in params ? params[name] : fallback,
		getNode: () => node,
		continueOnFail: () => Boolean(options.continueOnFail),
		helpers: { httpRequestWithAuthentication: httpMock },
	} as unknown as IExecuteFunctions;
	return { ctx, httpMock };
}

describe('Credential', () => {
	it('nutzt Bearer-Auth und /v2/users/me Test', () => {
		const c = new DachSecurityRegdiffApifyApi();
		expect(c.name).toBe('dachSecurityRegdiffApifyApi');
		expect(c.authenticate.properties.headers?.Authorization).toBe('=Bearer {{$credentials.apiToken}}');
		expect(c.test.request.url).toBe('/v2/users/me');
	});
});

describe('Helpers', () => {
	it('baut Payload mit Clamping & Keyword-Dedupe', () => {
		const p = buildActorInputPayload({
			sources: ['bsi-wid', 'eur-lex'],
			minSeverity: 'critical',
			keywords: 'Linux, Linux; Cisco',
			keywordMode: 'all',
			lookbackDays: 99,
			maxResults: 5000,
		});
		expect(p).toEqual({
			sources: ['bsi-wid', 'eur-lex'],
			minSeverity: 'critical',
			keywords: ['Linux', 'Cisco'],
			keywordMode: 'all',
			lookbackDays: 30,
			maxResults: 1000,
		});
	});

	it('normalisiert Actor-ID und URL', () => {
		expect(normalizeActorIdForUrl()).toBe(DEFAULT_ACTOR_ID);
		expect(normalizeActorIdForUrl('a/b')).toBe('a~b');
		const url = buildApifySyncRunUrl({ timeoutSecs: 90, memoryMbytes: 256 });
		expect(url).toContain('/acts/ausschreibungskoenig~dach-security-regdiff-tracker/run-sync-get-dataset-items?');
		expect(url).toContain('timeout=90');
	});

	it('flacht Arrays für Tabellen ab', () => {
		const n = normalizeRegdiffItem({ cveIds: ['CVE-1', 'CVE-2'], affectedProducts: ['A'], subjectAreas: ['X', 'Y'] });
		expect(n.cveIdsText).toBe('CVE-1, CVE-2');
		expect(n.primaryCve).toBe('CVE-1');
		expect(n.subjectAreasText).toBe('X, Y');
	});
});

describe('Node execute()', () => {
	it('sendet Payload und liefert Items mit pairedItem', async () => {
		const { ctx, httpMock } = createCtx({
			httpResponse: [{ id: 'WID-SEC-1', title: 'T', cveIds: ['CVE-1'] }] as IDataObject[],
		});
		const [out] = await new DachSecurityRegdiff().execute.call(ctx);
		expect(httpMock).toHaveBeenCalledWith(
			'dachSecurityRegdiffApifyApi',
			expect.objectContaining({
				method: 'POST',
				body: expect.objectContaining({ sources: ['bsi-wid'], minSeverity: 'high', keywords: ['Linux', 'Cisco'] }),
			}),
		);
		expect(out?.[0]?.json.primaryCve).toBe('CVE-1');
		expect(out?.[0]?.pairedItem).toEqual({ item: 0 });
	});

	it('wirft ohne continueOnFail', async () => {
		const { ctx } = createCtx({ httpError: new Error('401') });
		await expect(new DachSecurityRegdiff().execute.call(ctx)).rejects.toThrow(/401/);
	});

	it('liefert Fehler-Item mit continueOnFail', async () => {
		const { ctx } = createCtx({ continueOnFail: true, httpError: new Error('boom') });
		const [out] = await new DachSecurityRegdiff().execute.call(ctx);
		expect(out?.[0]?.json).toEqual({ error: 'boom' });
	});
});
