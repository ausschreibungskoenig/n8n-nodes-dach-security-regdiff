import type {
	IDataObject,
	IExecuteFunctions,
	IHttpRequestOptions,
	INodeExecutionData,
	INodeType,
	INodeTypeDescription,
	JsonObject,
} from 'n8n-workflow';
import { NodeApiError, NodeConnectionTypes, NodeOperationError } from 'n8n-workflow';
import {
	buildActorInputPayload,
	buildApifySyncRunUrl,
	DEFAULT_ACTOR_ID,
	normalizeRegdiffItem,
	type MinSeverity,
	type RegdiffSource,
} from './helpers';

export class DachSecurityRegdiff implements INodeType {
	description: INodeTypeDescription = {
		displayName: 'DACH Security & RegDiff',
		name: 'dachSecurityRegdiff',
		icon: 'file:dachSecurityRegdiff.svg',
		group: ['transform'],
		version: 1,
		subtitle: '={{$parameter["minSeverity"]}} ({{$parameter["maxResults"]}} max)',
		description:
			'Fetch official BSI CERT-Bund WID security advisories (NIS2), German Federal Gazette (BGBl I) and EU EUR-Lex legislation via Apify',
		defaults: {
			name: 'DACH Security & RegDiff',
		},
		inputs: [NodeConnectionTypes.Main],
		outputs: [NodeConnectionTypes.Main],
		usableAsTool: true,
		credentials: [
			{
				name: 'dachSecurityRegdiffApifyApi',
				required: true,
			},
		],
		properties: [
			{
				displayName: 'Operation',
				name: 'operation',
				type: 'options',
				noDataExpression: true,
				options: [
					{
						name: 'Get Advisories & Legal Updates',
						value: 'getRecords',
						description: 'Fetch validated, deduplicated security advisories and regulatory updates',
						action: 'Get security advisories and legal updates',
					},
				],
				default: 'getRecords',
			},
			{
				displayName: 'Sources (Quellen)',
				name: 'sources',
				type: 'multiOptions',
				options: [
					{ name: 'BSI CERT-Bund WID – Security Advisories (NIS2)', value: 'bsi-wid' },
					{ name: 'Bundesgesetzblatt Teil I – Recht.bund.de', value: 'bgbl-1' },
					{ name: 'EU EUR-Lex – Parliament & Council Legislation', value: 'eur-lex' },
				],
				default: ['bsi-wid', 'bgbl-1', 'eur-lex'],
				required: true,
				description: 'Official API-key-free sources queried by the Apify Actor',
			},
			{
				displayName: 'Minimum Severity',
				name: 'minSeverity',
				type: 'options',
				options: [
					{ name: 'All Severities', value: 'all' },
					{ name: 'Medium & Above (CVSS ≥ 4.0)', value: 'medium' },
					{ name: 'High & Above (CVSS ≥ 7.0)', value: 'high' },
					{ name: 'Critical Only (CVSS ≥ 9.0)', value: 'critical' },
				],
				default: 'all',
				description:
					'Severity threshold. Note: legal publications (BGBl, EUR-Lex) have severity "info" and are excluded when a threshold above "All" is chosen.',
			},
			{
				displayName: 'Keywords (Stichwörter)',
				name: 'keywords',
				type: 'string',
				default: '',
				placeholder: 'e.g. Linux, Cisco, NIS2, Energie',
				description:
					'Optional comma-separated keywords matched against title, summary, CVE IDs, products and legal references',
			},
			{
				displayName: 'Keyword Matching Mode',
				name: 'keywordMode',
				type: 'options',
				options: [
					{ name: 'Any Keyword (OR)', value: 'any' },
					{ name: 'All Keywords (AND)', value: 'all' },
				],
				default: 'any',
				description: 'Whether a record must match at least one keyword or all keywords',
			},
			{
				displayName: 'Lookback Days',
				name: 'lookbackDays',
				type: 'number',
				typeOptions: { minValue: 1, maxValue: 30 },
				default: 14,
				description: 'Return records published within the last N days',
			},
			{
				displayName: 'Max Results (Budget Guard)',
				name: 'maxResults',
				type: 'number',
				typeOptions: { minValue: 1, maxValue: 1000 },
				default: 25,
				description: 'Hard limit applied BEFORE Apify Pay-Per-Event charging',
			},
			{
				displayName: 'Additional Options',
				name: 'additionalOptions',
				type: 'collection',
				placeholder: 'Add Option',
				default: {},
				options: [
					{
						displayName: 'Custom Actor ID',
						name: 'customActorId',
						type: 'string',
						default: DEFAULT_ACTOR_ID,
						description: 'Override the Apify Actor ID or username~actor-name',
					},
					{
						displayName: 'Flatten Fields for Tables (Google Sheets / CRM)',
						name: 'flattenForTables',
						type: 'boolean',
						default: true,
						description:
							'Whether to add flat string columns (cveIdsText, primaryCve, affectedProductsText, subjectAreasText)',
					},
					{
						displayName: 'Memory Limit (MB)',
						name: 'memoryMbytes',
						type: 'options',
						options: [
							{ name: '128 MB', value: 128 },
							{ name: '256 MB (Recommended)', value: 256 },
							{ name: '512 MB', value: 512 },
						],
						default: 256,
						description: 'Memory allocated to the HTTP-first Apify Actor run',
					},
					{
						displayName: 'Request Timeout (Seconds)',
						name: 'timeoutSecs',
						type: 'number',
						typeOptions: { minValue: 15, maxValue: 300 },
						default: 120,
						description: 'Maximum time to wait for the synchronous Apify Actor run',
					},
				],
			},
		],
	};

	async execute(this: IExecuteFunctions): Promise<INodeExecutionData[][]> {
		const items = this.getInputData();
		const returnData: INodeExecutionData[] = [];

		for (let itemIndex = 0; itemIndex < items.length; itemIndex += 1) {
			try {
				const sources = this.getNodeParameter('sources', itemIndex, [
					'bsi-wid',
					'bgbl-1',
					'eur-lex',
				]) as RegdiffSource[];
				const minSeverity = this.getNodeParameter('minSeverity', itemIndex, 'all') as MinSeverity;
				const keywords = this.getNodeParameter('keywords', itemIndex, '') as string;
				const keywordMode = this.getNodeParameter('keywordMode', itemIndex, 'any') as 'any' | 'all';
				const lookbackDays = this.getNodeParameter('lookbackDays', itemIndex, 14) as number;
				const maxResults = this.getNodeParameter('maxResults', itemIndex, 25) as number;
				const additionalOptions = this.getNodeParameter(
					'additionalOptions',
					itemIndex,
					{},
				) as IDataObject;

				const actorInput = buildActorInputPayload({
					sources,
					minSeverity,
					keywords,
					keywordMode,
					lookbackDays,
					maxResults,
				});

				const timeoutSecs =
					typeof additionalOptions.timeoutSecs === 'number' ? additionalOptions.timeoutSecs : 120;
				const memoryMbytes =
					typeof additionalOptions.memoryMbytes === 'number' ? additionalOptions.memoryMbytes : 256;
				const customActorId =
					typeof additionalOptions.customActorId === 'string'
						? additionalOptions.customActorId
						: DEFAULT_ACTOR_ID;
				const flattenForTables =
					typeof additionalOptions.flattenForTables === 'boolean'
						? additionalOptions.flattenForTables
						: true;

				const requestOptions: IHttpRequestOptions = {
					method: 'POST',
					url: buildApifySyncRunUrl({ actorId: customActorId, timeoutSecs, memoryMbytes }),
					body: actorInput,
					json: true,
					timeout: (timeoutSecs + 15) * 1000,
				};

				const response = await this.helpers.httpRequestWithAuthentication.call(
					this,
					'dachSecurityRegdiffApifyApi',
					requestOptions,
				);

				if (!Array.isArray(response)) {
					throw new NodeOperationError(
						this.getNode(),
						'Unexpected response from Apify Actor (expected a JSON array of records).',
						{ itemIndex },
					);
				}

				for (const rawItem of response) {
					if (rawItem && typeof rawItem === 'object' && !Array.isArray(rawItem)) {
						returnData.push({
							json: normalizeRegdiffItem(rawItem as IDataObject, flattenForTables),
							pairedItem: { item: itemIndex },
						});
					}
				}
			} catch (error) {
				if (this.continueOnFail()) {
					returnData.push({
						json: { error: error instanceof Error ? error.message : String(error) },
						pairedItem: { item: itemIndex },
					});
					continue;
				}
				if (error instanceof NodeOperationError) {
					throw new NodeOperationError(this.getNode(), error, { itemIndex });
				}
				throw new NodeApiError(this.getNode(), error as JsonObject, {
					itemIndex,
					message:
						error instanceof Error
							? `DACH Security & RegDiff request failed: ${error.message}`
							: 'DACH Security & RegDiff request failed',
				});
			}
		}

		return [returnData];
	}
}
