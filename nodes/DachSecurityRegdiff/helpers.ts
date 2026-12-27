import type { IDataObject } from 'n8n-workflow';

export const DEFAULT_ACTOR_ID = 'ausschreibungskoenig~dach-security-regdiff-tracker';
export const APIFY_API_BASE_URL = 'https://api.apify.com/v2';

export type RegdiffSource = 'bsi-wid' | 'bgbl-1' | 'eur-lex';
export type MinSeverity = 'all' | 'medium' | 'high' | 'critical';

export interface RegdiffNodeParams {
	sources: RegdiffSource[];
	minSeverity: MinSeverity;
	keywords?: string;
	keywordMode?: 'any' | 'all';
	lookbackDays: number;
	maxResults: number;
}

export interface ApifyActorInputPayload {
	sources: RegdiffSource[];
	minSeverity: MinSeverity;
	keywords: string[];
	keywordMode: 'any' | 'all';
	lookbackDays: number;
	maxResults: number;
}

export function splitCommaSeparated(raw?: string): string[] {
	if (!raw) return [];
	return Array.from(
		new Set(
			raw
				.split(/[,\n;]+/)
				.map((item) => item.trim())
				.filter((item) => item.length > 0),
		),
	);
}

export function normalizeActorIdForUrl(rawActorId?: string): string {
	const trimmed = rawActorId?.trim();
	if (!trimmed) return DEFAULT_ACTOR_ID;
	return trimmed.replace('/', '~');
}

export function buildApifySyncRunUrl(options: {
	actorId?: string;
	timeoutSecs?: number;
	memoryMbytes?: number;
}): string {
	const actorId = normalizeActorIdForUrl(options.actorId);
	const timeoutSecs = Math.min(300, Math.max(15, Math.floor(options.timeoutSecs ?? 120)));
	const memoryMbytes = [128, 256, 512, 1024].includes(options.memoryMbytes ?? 256)
		? (options.memoryMbytes ?? 256)
		: 256;

	const params = new URLSearchParams({
		format: 'json',
		clean: 'true',
		timeout: String(timeoutSecs),
		memory: String(memoryMbytes),
	});

	return `${APIFY_API_BASE_URL}/acts/${encodeURIComponent(actorId)}/run-sync-get-dataset-items?${params.toString()}`;
}

export function buildActorInputPayload(params: RegdiffNodeParams): ApifyActorInputPayload {
	const sources: RegdiffSource[] =
		Array.isArray(params.sources) && params.sources.length > 0
			? params.sources
			: ['bsi-wid', 'bgbl-1', 'eur-lex'];

	return {
		sources,
		minSeverity: params.minSeverity ?? 'all',
		keywords: splitCommaSeparated(params.keywords),
		keywordMode: params.keywordMode === 'all' ? 'all' : 'any',
		lookbackDays: Math.min(30, Math.max(1, Math.floor(params.lookbackDays || 14))),
		maxResults: Math.min(1000, Math.max(1, Math.floor(params.maxResults || 25))),
	};
}

export function normalizeRegdiffItem(raw: IDataObject, flattenForTables = true): IDataObject {
	if (!flattenForTables) return { ...raw };

	const toList = (v: unknown): string[] =>
		Array.isArray(v) ? v.map((x) => String(x)).filter(Boolean) : [];

	const cves = toList(raw.cveIds);
	const products = toList(raw.affectedProducts);
	const areas = toList(raw.subjectAreas);

	return {
		...raw,
		cveIdsText: cves.join(', '),
		primaryCve: cves[0] ?? '',
		affectedProductsText: products.join(', '),
		subjectAreasText: areas.join(', '),
	};
}
