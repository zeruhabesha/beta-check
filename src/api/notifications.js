const OS_API = '/api/opensearch';
const GLOBAL_INDICES = 'tenant-01-siem*,tenant-*-siem*,tenant-01-edr*,tenant-*-edr*,logs-tenant-*';
const EDR_INDICES = 'tenant-01-edr*,tenant-*-edr*';
const IDS_INDICES = 'logs-tenant-*';
const SIEM_INDICES = 'tenant-01-siem*,tenant-*-siem*';
const READ_ALERTS_STORAGE_KEY = 'dashboard-read-alerts-v1';
const READ_ALERT_RETENTION_MS = 30 * 24 * 60 * 60 * 1000;

export const ALERT_READ_STATE_EVENT = 'dashboard-alert-read-state-changed';

const MALWARE_TYPES = ['Malware', 'Ransomware', 'Trojan', 'Rootkit', 'Spyware', 'Adware'];
const HIGH_SEVERITIES = ['Critical', 'High'];
const CONTAINED_STATUSES = ['Quarantined', 'Blocked', 'Investigating'];
const FILE_ACTIONS = ['File Created', 'File Modified', 'File Deleted'];

function canUseAlertStorage() {
    return typeof window !== 'undefined' && typeof window.localStorage !== 'undefined';
}

function parseTimeRangeMs(timeRange = '24h') {
    const match = /^(\d+)([mhd])$/i.exec(String(timeRange).trim());

    if (!match) {
        return 24 * 60 * 60 * 1000;
    }

    const amount = Number(match[1]);
    const unit = match[2].toLowerCase();

    switch (unit) {
        case 'm':
            return amount * 60 * 1000;
        case 'h':
            return amount * 60 * 60 * 1000;
        case 'd':
            return amount * 24 * 60 * 60 * 1000;
        default:
            return 24 * 60 * 60 * 1000;
    }
}

function isTimestampInsideRange(timestamp, timeRange = '24h') {
    const value = new Date(timestamp).getTime();

    if (Number.isNaN(value)) {
        return false;
    }

    return value >= Date.now() - parseTimeRangeMs(timeRange);
}

function buildAlertScopeKey(moduleId, viewId) {
    return `${moduleId || 'global'}:${viewId || 'home'}`;
}

function pruneReadAlertStore(store = {}) {
    const cutoff = Date.now() - READ_ALERT_RETENTION_MS;
    const nextStore = {};

    Object.entries(store || {}).forEach(([scopeKey, entries]) => {
        const nextEntries = Object.fromEntries(
            Object.entries(entries || {}).filter(([, entry]) => {
                const timestamp = new Date(entry?.timestamp || entry?.readAt || 0).getTime();
                return !Number.isNaN(timestamp) && timestamp >= cutoff;
            })
        );

        if (Object.keys(nextEntries).length) {
            nextStore[scopeKey] = nextEntries;
        }
    });

    return nextStore;
}

function readAlertStore() {
    if (!canUseAlertStorage()) {
        return {};
    }

    try {
        const raw = window.localStorage.getItem(READ_ALERTS_STORAGE_KEY);

        if (!raw) {
            return {};
        }

        return pruneReadAlertStore(JSON.parse(raw));
    } catch (error) {
        return {};
    }
}

function writeAlertStore(store = {}) {
    if (!canUseAlertStorage()) {
        return;
    }

    try {
        window.localStorage.setItem(READ_ALERTS_STORAGE_KEY, JSON.stringify(pruneReadAlertStore(store)));
    } catch (error) {
        // Ignore localStorage quota or serialization errors.
    }
}

function dispatchReadStateChanged() {
    if (typeof window === 'undefined') {
        return;
    }

    window.dispatchEvent(new CustomEvent(ALERT_READ_STATE_EVENT));
}

function getReadEntriesForScope({ moduleId, viewId, timeRange = '24h' } = {}) {
    const scopeEntries = readAlertStore()[buildAlertScopeKey(moduleId, viewId)] || {};

    return Object.entries(scopeEntries).filter(([, entry]) => isTimestampInsideRange(entry?.timestamp, timeRange));
}

function getReadCountForScope({ moduleId, viewId, timeRange = '24h' } = {}) {
    return getReadEntriesForScope({ moduleId, viewId, timeRange }).length;
}

function isAlertReadForScope(alertId, { moduleId, viewId, timeRange = '24h' } = {}) {
    if (!alertId) {
        return false;
    }

    return getReadEntriesForScope({ moduleId, viewId, timeRange }).some(([storedId]) => storedId === alertId);
}

function existsClause(field) {
    return { exists: { field } };
}

function termsClause(field, values) {
    return {
        terms: {
            [field]: values
        }
    };
}

function anyOf(clauses) {
    return {
        bool: {
            should: clauses,
            minimum_should_match: 1
        }
    };
}

function actionableResponseClause() {
    return {
        bool: {
            filter: [existsClause('response_action')],
            must_not: [{ term: { 'response_action.keyword': 'None' } }]
        }
    };
}

function buildTimeRangeFilter(timeRange = '24h') {
    return anyOf([
        {
            range: {
                '@timestamp': {
                    gte: `now-${timeRange}`,
                    lte: 'now'
                }
            }
        },
        {
            range: {
                timestamp: {
                    gte: `now-${timeRange}`,
                    lte: 'now'
                }
            }
        }
    ]);
}

function buildGlobalScope() {
    return {
        indices: GLOBAL_INDICES,
        filter: [],
        should: [
            existsClause('threat_type'),
            existsClause('containment_reason'),
            existsClause('collected_artifact'),
            actionableResponseClause(),
            existsClause('alert.signature'),
            { term: { 'event_type.keyword': 'alert' } },
            { term: { 'flow.alerted': true } },
            termsClause('severity.keyword', HIGH_SEVERITIES)
        ]
    };
}

function buildEdrScope(viewId = 'home') {
    switch (viewId) {
        case 'active-threats':
            return {
                indices: EDR_INDICES,
                filter: [termsClause('severity.keyword', HIGH_SEVERITIES)]
            };
        case 'isolation':
            return {
                indices: EDR_INDICES,
                filter: [termsClause('status.keyword', CONTAINED_STATUSES)]
            };
        case 'contained-threats':
            return {
                indices: EDR_INDICES,
                filter: [
                    anyOf([
                        existsClause('containment_reason'),
                        existsClause('xcitium_rating'),
                        termsClause('status.keyword', ['Quarantined', 'Blocked'])
                    ])
                ]
            };
        case 'response-center':
            return {
                indices: EDR_INDICES,
                filter: [
                    anyOf([
                        actionableResponseClause(),
                        {
                            bool: {
                                filter: [
                                    { term: { 'service_name.keyword': 'response-service' } },
                                    anyOf([
                                        existsClause('response_action'),
                                        existsClause('response_artifact'),
                                        existsClause('response_flow_id')
                                    ])
                                ]
                            }
                        },
                        {
                            bool: {
                                filter: [
                                    { term: { 'service_name.keyword': 'playbook-service' } },
                                    anyOf([
                                        existsClause('playbook_result'),
                                        existsClause('policy_name'),
                                        existsClause('cti_lookup_status')
                                    ])
                                ]
                            }
                        }
                    ])
                ]
            };
        case 'playbook-automation':
            return {
                indices: EDR_INDICES,
                filter: [{ term: { 'service_name.keyword': 'playbook-service' } }]
            };
        case 'detection-pipeline':
            return {
                indices: EDR_INDICES,
                filter: [{ term: { 'service_name.keyword': 'detection-service' } }]
            };
        case 'collected-artifacts':
            return {
                indices: EDR_INDICES,
                filter: [
                    { term: { 'service_domain.keyword': 'velociraptor' } },
                    { term: { 'velociraptor_feature.keyword': 'collected_artifacts' } }
                ]
            };
        case 'client-events':
            return {
                indices: EDR_INDICES,
                filter: [
                    { term: { 'service_domain.keyword': 'velociraptor' } },
                    { term: { 'velociraptor_feature.keyword': 'client_events' } }
                ]
            };
        case 'server-events':
            return {
                indices: EDR_INDICES,
                filter: [
                    { term: { 'service_domain.keyword': 'velociraptor' } },
                    { term: { 'velociraptor_feature.keyword': 'server_events' } }
                ]
            };
        case 'malware':
            return {
                indices: EDR_INDICES,
                filter: [termsClause('threat_type.keyword', MALWARE_TYPES)]
            };
        case 'process-tree':
            return {
                indices: EDR_INDICES,
                filter: [
                    anyOf([
                        existsClause('process_name'),
                        existsClause('parent_process'),
                        existsClause('process_id')
                    ])
                ]
            };
        case 'hash-intelligence':
            return {
                indices: EDR_INDICES,
                filter: [existsClause('file_hash')]
            };
        case 'file-integrity':
            return {
                indices: EDR_INDICES,
                filter: [
                    anyOf([
                        existsClause('file_path'),
                        termsClause('action.keyword', FILE_ACTIONS)
                    ])
                ]
            };
        case 'hunting':
            return {
                indices: EDR_INDICES,
                filter: [existsClause('threat_type')]
            };
        case 'endpoints':
            return {
                indices: EDR_INDICES,
                filter: [existsClause('endpoint')]
            };
        case 'home':
        default:
            return {
                indices: EDR_INDICES,
                filter: [],
                should: [
                    existsClause('threat_type'),
                    existsClause('containment_reason'),
                    actionableResponseClause(),
                    termsClause('severity.keyword', HIGH_SEVERITIES)
                ]
            };
    }
}

function buildIdsAlertScope() {
    return {
        indices: IDS_INDICES,
        filter: [],
        should: [
            existsClause('alert.signature'),
            { term: { 'event_type.keyword': 'alert' } },
            { term: { 'flow.alerted': true } }
        ]
    };
}

function buildIdsScope(viewId = 'home') {
    switch (viewId) {
        case 'traffic':
            return {
                indices: IDS_INDICES,
                filter: [
                    anyOf([
                        existsClause('src_ip'),
                        existsClause('source_ip'),
                        existsClause('id.orig_h')
                    ])
                ]
            };
        case 'signatures':
            return {
                indices: IDS_INDICES,
                filter: [
                    anyOf([
                        existsClause('alert.signature'),
                        existsClause('dns.rrname'),
                        existsClause('http.url')
                    ])
                ]
            };
        case 'maps':
            return {
                indices: IDS_INDICES,
                filter: [
                    anyOf([
                        existsClause('src_ip'),
                        existsClause('source_ip'),
                        existsClause('id.orig_h')
                    ])
                ]
            };
        case 'flows':
            return {
                indices: IDS_INDICES,
                filter: [
                    anyOf([
                        existsClause('src_ip'),
                        existsClause('dest_ip'),
                        existsClause('id.orig_h'),
                        existsClause('id.resp_h')
                    ])
                ]
            };
        case 'discover':
            return {
                indices: IDS_INDICES,
                filter: [existsClause('source_type')]
            };
        case 'blocked':
        case 'ids-alerts':
            return buildIdsAlertScope();
        case 'home':
        default:
            return {
                indices: IDS_INDICES,
                filter: [],
                should: [
                    existsClause('alert.signature'),
                    { term: { 'event_type.keyword': 'alert' } },
                    { term: { 'flow.alerted': true } },
                    existsClause('source_type')
                ]
            };
    }
}

function buildSiemScope(viewId = 'home') {
    switch (viewId) {
        case 'malware':
            return {
                indices: SIEM_INDICES,
                filter: [
                    anyOf([
                        existsClause('malware_name'),
                        { term: { 'event_type.keyword': 'Malware Detection' } }
                    ])
                ]
            };
        case 'mitre':
        case 'hunting':
            return {
                indices: SIEM_INDICES,
                filter: [existsClause('mitre_technique')]
            };
        case 'pci':
            return {
                indices: SIEM_INDICES,
                filter: [existsClause('pci_control')]
            };
        case 'gdpr':
            return {
                indices: SIEM_INDICES,
                filter: [existsClause('gdpr_article')]
            };
        case 'overview':
            return {
                indices: SIEM_INDICES,
                filter: [],
                should: [
                    termsClause('severity.keyword', HIGH_SEVERITIES),
                    existsClause('mitre_technique'),
                    existsClause('pci_control'),
                    existsClause('gdpr_article')
                ]
            };
        case 'home':
        default:
            return {
                indices: SIEM_INDICES,
                filter: [existsClause('event_type')],
                should: [termsClause('severity.keyword', HIGH_SEVERITIES)]
            };
    }
}

function buildUnifiedScope(viewId = 'home') {
    switch (viewId) {
        case 'siem-events':
            return buildSiemScope('home');
        case 'malware':
            return buildEdrScope('malware');
        case 'mitre':
            return {
                indices: GLOBAL_INDICES,
                filter: [existsClause('mitre_technique')]
            };
        case 'ids-alerts':
        case 'blocked':
            return buildIdsAlertScope();
        case 'maps':
            return buildIdsScope('maps');
        case 'endpoints':
            return buildEdrScope('endpoints');
        case 'active-threats':
            return buildEdrScope('active-threats');
        case 'isolation':
            return buildEdrScope('isolation');
        case 'containment-response':
            return {
                indices: EDR_INDICES,
                filter: [
                    anyOf([
                        existsClause('containment_reason'),
                        actionableResponseClause()
                    ])
                ]
            };
        case 'automation-ops':
            return {
                indices: EDR_INDICES,
                filter: [
                    anyOf([
                        { term: { 'service_name.keyword': 'response-service' } },
                        { term: { 'service_name.keyword': 'playbook-service' } }
                    ])
                ]
            };
        case 'detection-health':
            return {
                indices: EDR_INDICES,
                filter: [{ term: { 'service_name.keyword': 'detection-service' } }]
            };
        case 'collected-artifacts':
            return buildEdrScope('collected-artifacts');
        case 'client-events':
            return buildEdrScope('client-events');
        case 'server-events':
            return buildEdrScope('server-events');
        case 'incident-timeline':
            return {
                indices: GLOBAL_INDICES,
                filter: [],
                should: [
                    existsClause('incident_id'),
                    existsClause('threat_type'),
                    existsClause('alert.signature'),
                    existsClause('event_type')
                ]
            };
        case 'hunting':
            return buildEdrScope('hunting');
        case 'pci':
            return buildSiemScope('pci');
        case 'gdpr':
            return buildSiemScope('gdpr');
        case 'overview':
            return buildGlobalScope();
        case 'home':
        default:
            return buildGlobalScope();
    }
}

function resolveScope(moduleId, viewId) {
    switch (moduleId) {
        case 'edr':
            return buildEdrScope(viewId);
        case 'ids':
            return buildIdsScope(viewId);
        case 'siem':
            return buildSiemScope(viewId);
        case 'unified':
            return buildUnifiedScope(viewId);
        default:
            return buildGlobalScope();
    }
}

function buildScopedQuery({ timeRange = '24h', moduleId, viewId } = {}) {
    const scope = resolveScope(moduleId, viewId);
    const bool = {
        filter: [buildTimeRangeFilter(timeRange), ...(scope.filter || [])]
    };

    if (scope.should?.length) {
        bool.should = scope.should;
        bool.minimum_should_match = scope.minimum_should_match || 1;
    }

    if (scope.must?.length) {
        bool.must = scope.must;
    }

    if (scope.mustNot?.length) {
        bool.must_not = scope.mustNot;
    }

    return {
        indices: scope.indices,
        query: { bool }
    };
}

function normalizeSeverity(source = {}) {
    const severity = source.severity || source.alert?.severity || source.alert?.category || '';

    if (!severity && (source.alert?.signature || source.event_type === 'alert' || source.flow?.alerted)) {
        return 'High';
    }

    return severity || 'Medium';
}

function buildNotificationTarget(source = {}, context = {}) {
    const preferredModuleId = context.moduleId;

    if (preferredModuleId === 'unified') {
        if (source.service_domain === 'velociraptor' && source.velociraptor_feature === 'collected_artifacts') {
            return { moduleId: 'unified', viewId: 'collected-artifacts' };
        }

        if (source.service_domain === 'velociraptor' && source.velociraptor_feature === 'client_events') {
            return { moduleId: 'unified', viewId: 'client-events' };
        }

        if (source.service_domain === 'velociraptor' && source.velociraptor_feature === 'server_events') {
            return { moduleId: 'unified', viewId: 'server-events' };
        }

        if (source.service_name === 'playbook-service' || source.service_name === 'response-service' || (source.response_action && source.response_action !== 'None')) {
            return { moduleId: 'unified', viewId: 'automation-ops' };
        }

        if (source.service_name === 'detection-service') {
            return { moduleId: 'unified', viewId: 'detection-health' };
        }

        if (source.containment_reason || source.xcitium_rating || source.status === 'Quarantined' || source.status === 'Blocked') {
            return { moduleId: 'unified', viewId: 'containment-response' };
        }

        if (source.alert?.signature || source.event_type === 'alert' || source.flow?.alerted || source.source_type) {
            return { moduleId: 'unified', viewId: 'ids-alerts' };
        }

        if (source.threat_type) {
            if (MALWARE_TYPES.includes(source.threat_type)) {
                return { moduleId: 'unified', viewId: 'malware' };
            }

            if (HIGH_SEVERITIES.includes(source.severity)) {
                return { moduleId: 'unified', viewId: 'active-threats' };
            }

            return { moduleId: 'unified', viewId: 'endpoints' };
        }

        if (source.file_hash) {
            return { moduleId: 'unified', viewId: 'incident-timeline' };
        }

        return { moduleId: 'unified', viewId: 'siem-events' };
    }

    if (source.service_domain === 'velociraptor' && source.velociraptor_feature === 'collected_artifacts') {
        return { moduleId: 'edr', viewId: 'collected-artifacts' };
    }

    if (source.service_domain === 'velociraptor' && source.velociraptor_feature === 'client_events') {
        return { moduleId: 'edr', viewId: 'client-events' };
    }

    if (source.service_domain === 'velociraptor' && source.velociraptor_feature === 'server_events') {
        return { moduleId: 'edr', viewId: 'server-events' };
    }

    if (source.service_name === 'playbook-service') {
        return { moduleId: 'edr', viewId: 'playbook-automation' };
    }

    if (source.service_name === 'detection-service') {
        return { moduleId: 'edr', viewId: 'detection-pipeline' };
    }

    if (source.service_name === 'response-service') {
        return { moduleId: 'edr', viewId: 'response-center' };
    }

    if (source.response_action && source.response_action !== 'None') {
        return { moduleId: 'edr', viewId: 'response-center' };
    }

    if (source.containment_reason || source.xcitium_rating || source.status === 'Quarantined' || source.status === 'Blocked') {
        return { moduleId: 'edr', viewId: 'contained-threats' };
    }

    if (source.threat_type) {
        if (MALWARE_TYPES.includes(source.threat_type)) {
            return { moduleId: 'edr', viewId: 'malware' };
        }

        if (HIGH_SEVERITIES.includes(source.severity)) {
            return { moduleId: 'edr', viewId: 'active-threats' };
        }

        return { moduleId: 'edr', viewId: 'endpoints' };
    }

    if (source.file_hash) {
        return { moduleId: 'edr', viewId: 'hash-intelligence' };
    }

    if (source.alert?.signature || source.event_type === 'alert' || source.flow?.alerted || source.source_type) {
        return { moduleId: 'ids', viewId: 'ids-alerts' };
    }

    return { moduleId: 'unified', viewId: 'siem-events' };
}

function detectSource(source = {}) {
    if (source.service_domain === 'velociraptor') {
        return 'EDR';
    }

    if (source.service_name === 'detection-service') {
        return 'EDR';
    }

    if (source.response_action && source.response_action !== 'None') {
        return 'Response';
    }

    if (source.containment_reason || source.xcitium_rating || source.threat_type) {
        return 'EDR';
    }

    if (source.alert?.signature || source.event_type === 'alert' || source.flow?.alerted || source.source_type) {
        return 'IDS';
    }

    return 'SIEM';
}

function buildTitle(source = {}) {
    if (source.service_domain === 'velociraptor' && source.velociraptor_feature === 'collected_artifacts') {
        return `${source.collected_artifact || source.artifact_name || 'Artifact'} collection`;
    }

    if (source.service_domain === 'velociraptor' && source.velociraptor_feature === 'client_events') {
        return source.client_event_name || 'Client event';
    }

    if (source.service_domain === 'velociraptor' && source.velociraptor_feature === 'server_events') {
        return source.server_event_name || 'Server event';
    }

    if (source.service_name === 'playbook-service') {
        return source.policy_name
            ? `${source.policy_name} policy decision`
            : (source.service_event || 'Playbook automation event');
    }

    if (source.service_name === 'detection-service') {
        return source.service_event || 'Detection pipeline event';
    }

    if (source.service_name === 'response-service' && source.response_action) {
        return `${source.response_action} on ${source.endpoint || source.client_id || 'endpoint'}`;
    }

    if (source.response_action && source.response_action !== 'None') {
        return `${source.response_action} on ${source.endpoint || source.host || 'endpoint'}`;
    }

    if (source.containment_reason) {
        return `${source.threat_type || 'Threat'} contained on ${source.endpoint || 'endpoint'}`;
    }

    if (source.threat_type) {
        return `${source.threat_type} detected on ${source.endpoint || 'endpoint'}`;
    }

    if (source.alert?.signature) {
        return source.alert.signature;
    }

    return source.event_type || source.rule_name || 'Security notification';
}

function buildSummary(source = {}) {
    if (source.service_domain === 'velociraptor' && source.velociraptor_feature === 'collected_artifacts') {
        return `${source.collection_status || 'Completed'} | ${source.response_flow_id || source.collection_id || 'flow'}`;
    }

    if (source.service_domain === 'velociraptor' && source.velociraptor_feature === 'client_events') {
        return `${source.process_name || source.exe_path || 'process'} | ${source.detection_method || source.threat_type || 'event'}`;
    }

    if (source.service_domain === 'velociraptor' && source.velociraptor_feature === 'server_events') {
        return `${source.hostname || source.client_id || 'host'} | ${source.category || source.threat_type || 'event'}`;
    }

    if (source.service_name === 'playbook-service') {
        return `${source.playbook_result || source.service_event || 'Evaluating'} | ${source.cti_lookup_status || source.threat_type || 'policy engine'}`;
    }

    if (source.service_name === 'detection-service') {
        return `${source.service_component || 'pipeline'} | ${source.artifact_name || source.pipeline_mode || 'telemetry'}`;
    }

    if (source.service_name === 'response-service') {
        return `${source.response_artifact || source.response_status || 'Queued'} | ${source.client_id || source.action_id || 'client'}`;
    }

    if (source.response_action && source.response_action !== 'None') {
        return `${source.response_status || 'Pending'} by ${source.action_by || 'automation'}`;
    }

    if (source.containment_reason) {
        return `${source.containment_reason} | ${source.xcitium_rating || source.admin_rating || 'Unknown verdict'}`;
    }

    if (source.threat_type) {
        return `${source.process_name || 'process'} | ${source.file_hash || source.status || 'observed'}`;
    }

    if (source.alert?.signature || source.event_type === 'alert') {
        return `${source.src_ip || source.source_ip || '-'} -> ${source.dest_ip || source.destination_ip || '-'}`;
    }

    return `${source.host || source.endpoint || 'host'} | ${source.user || 'system'}`;
}

function buildTimestamp(source = {}) {
    return source['@timestamp'] || source.timestamp || '';
}

function escapeKqlValue(value) {
    return String(value ?? '')
        .replace(/\\/g, '\\\\')
        .replace(/"/g, '\\"');
}

function buildQuotedClause(field, value) {
    if (value === undefined || value === null || value === '') {
        return '';
    }

    return `${field}:"${escapeKqlValue(value)}"`;
}

function uniqueColumns(columns = []) {
    return [...new Set(columns.filter(Boolean))];
}

function buildAndClause(clauses = []) {
    const filtered = clauses.filter(Boolean);

    if (filtered.length === 0) {
        return '';
    }

    if (filtered.length === 1) {
        return filtered[0];
    }

    return `(${filtered.join(' and ')})`;
}

function buildAlertFocusQuery(hit = {}) {
    const source = hit?._source || {};
    const exactGroups = [
        buildQuotedClause('detection_id', source.detection_id),
        buildQuotedClause('incident_id', source.incident_id),
        buildQuotedClause('action_id', source.action_id),
        buildQuotedClause('event_id', source.event_id),
        buildQuotedClause('response_flow_id', source.response_flow_id),
        buildQuotedClause('collection_id', source.collection_id)
    ].filter(Boolean);

    const relatedGroups = [];

    if (source.service_domain === 'velociraptor' && source.velociraptor_feature === 'collected_artifacts') {
        relatedGroups.push(buildAndClause([
            buildQuotedClause('client_id', source.client_id),
            buildQuotedClause('collected_artifact', source.collected_artifact || source.artifact_name),
            buildQuotedClause('collection_created_at', source.collection_created_at)
        ]));
    }

    if (source.service_domain === 'velociraptor' && source.velociraptor_feature === 'client_events') {
        relatedGroups.push(buildAndClause([
            buildQuotedClause('client_id', source.client_id),
            buildQuotedClause('client_event_name', source.client_event_name),
            buildQuotedClause('process_id', source.process_id),
            buildQuotedClause('command_line', source.command_line)
        ]));
        relatedGroups.push(buildAndClause([
            buildQuotedClause('client_id', source.client_id),
            buildQuotedClause('process_name', source.process_name),
            buildQuotedClause('event_timestamp', source.event_timestamp)
        ]));
    }

    if (source.service_domain === 'velociraptor' && source.velociraptor_feature === 'server_events') {
        relatedGroups.push(buildAndClause([
            buildQuotedClause('client_id', source.client_id),
            buildQuotedClause('server_event_name', source.server_event_name),
            buildQuotedClause('process_id', source.process_id)
        ]));
        relatedGroups.push(buildAndClause([
            buildQuotedClause('hostname', source.hostname),
            buildQuotedClause('server_event_name', source.server_event_name),
            buildQuotedClause('event_timestamp', source.event_timestamp)
        ]));
    }

    if (source.service_name === 'playbook-service') {
        relatedGroups.push(buildAndClause([
            buildQuotedClause('policy_name', source.policy_name),
            buildQuotedClause('client_id', source.client_id),
            buildQuotedClause('playbook_result', source.playbook_result || source.service_event)
        ]));
    }

    if (source.service_name === 'response-service') {
        relatedGroups.push(buildAndClause([
            buildQuotedClause('client_id', source.client_id),
            buildQuotedClause('response_action', source.response_action),
            buildQuotedClause('response_artifact', source.response_artifact)
        ]));
    }

    if ((source.response_action && source.response_action !== 'None') || source.containment_reason || source.threat_type) {
        relatedGroups.push(buildAndClause([
            buildQuotedClause('endpoint', source.endpoint),
            buildQuotedClause('threat_type', source.threat_type),
            buildQuotedClause('process_name', source.process_name)
        ]));
        relatedGroups.push(buildAndClause([
            buildQuotedClause('endpoint', source.endpoint),
            buildQuotedClause('file_hash', source.file_hash),
            buildQuotedClause('response_action', source.response_action)
        ]));
    }

    if (source.alert?.signature || source.event_type === 'alert' || source.flow?.alerted) {
        relatedGroups.push(buildAndClause([
            buildQuotedClause('alert.signature', source.alert?.signature),
            buildQuotedClause('src_ip', source.src_ip || source.source_ip),
            buildQuotedClause('dest_ip', source.dest_ip || source.destination_ip)
        ]));
    }

    const clauses = [...new Set([...exactGroups, ...relatedGroups].filter(Boolean))];

    if (clauses.length === 0) {
        return '';
    }

    if (clauses.length === 1) {
        return clauses[0];
    }

    return clauses.map((clause) => `(${clause})`).join(' or ');
}

function buildAlertFocusDataViewTitles(source = {}, target = {}) {
    if (source.alert?.signature || source.event_type === 'alert' || source.flow?.alerted || source.source_type || target.viewId === 'ids-alerts' || target.viewId === 'blocked') {
        return ['logs-tenant-*', 'logs-*'];
    }

    if (
        source.service_domain === 'velociraptor' ||
        source.service_name === 'playbook-service' ||
        source.service_name === 'response-service' ||
        source.service_name === 'detection-service' ||
        source.response_action ||
        source.containment_reason ||
        source.xcitium_rating ||
        source.threat_type ||
        source.file_hash ||
        ['endpoints', 'active-threats', 'isolation', 'containment-response', 'automation-ops', 'detection-health', 'collected-artifacts', 'client-events', 'server-events', 'malware'].includes(target.viewId)
    ) {
        return ['tenant-*-edr*', 'tenant-01-edr-*', 'edr-endpoints-*'];
    }

    return ['tenant-01-siem*', 'tenant-*-siem*'];
}

function buildAlertFocusColumns(source = {}, target = {}) {
    if (source.service_domain === 'velociraptor' && source.velociraptor_feature === 'collected_artifacts') {
        return uniqueColumns([
            '@timestamp',
            'response_flow_id',
            'collection_id',
            'collected_artifact',
            'collection_status',
            'collection_created_at',
            'collection_last_active_at',
            'collection_creator',
            'collection_duration_seconds',
            'collection_rows',
            'collection_bytes',
            'uploaded_bytes',
            'files_uploaded',
            'client_id',
            'endpoint',
            'response_artifact',
            '_index'
        ]);
    }

    if (source.service_domain === 'velociraptor' && source.velociraptor_feature === 'client_events') {
        return uniqueColumns([
            '@timestamp',
            'client_event_name',
            'artifact_name',
            'threat_type',
            'severity',
            'category',
            'mitre_techniques',
            'client_id',
            'endpoint',
            'process_id',
            'parent_process_id',
            'process_name',
            'exe_path',
            'command_line',
            'parent_name',
            'parent_command_line',
            'username',
            'cwd',
            'detection_method',
            'response_action',
            'response_status',
            '_index'
        ]);
    }

    if (source.service_domain === 'velociraptor' && source.velociraptor_feature === 'server_events') {
        return uniqueColumns([
            '@timestamp',
            'server_event_name',
            'artifact_name',
            'server_time',
            'event_timestamp',
            'client_id',
            'hostname',
            'os',
            'threat_type',
            'severity',
            'severity_num',
            'category',
            'mitre_techniques',
            'process_id',
            'detection_method',
            'response_action',
            'response_status',
            '_index'
        ]);
    }

    if (source.service_name === 'playbook-service') {
        return uniqueColumns([
            '@timestamp',
            'service_name',
            'service_event',
            'event_id',
            'incident_id',
            'policy_name',
            'playbook_result',
            'cti_lookup_status',
            'threat_type',
            'severity',
            'client_id',
            'endpoint',
            'response_action',
            'response_status',
            'response_artifact',
            'action_id',
            '_index'
        ]);
    }

    if (source.service_name === 'response-service') {
        return uniqueColumns([
            '@timestamp',
            'service_name',
            'response_action',
            'response_status',
            'response_artifact',
            'response_duration_ms',
            'client_id',
            'endpoint',
            'action_id',
            'incident_id',
            'response_flow_id',
            'remote_ip',
            'response_params',
            '_index'
        ]);
    }

    if (source.response_action && source.response_action !== 'None') {
        return uniqueColumns([
            '@timestamp',
            'incident_id',
            'endpoint',
            'threat_type',
            'severity',
            'status',
            'response_action',
            'response_status',
            'action_by',
            'policy_name',
            'process_name',
            'file_path',
            'file_hash',
            '_index'
        ]);
    }

    if (source.containment_reason || source.xcitium_rating) {
        return uniqueColumns([
            '@timestamp',
            'incident_id',
            'endpoint',
            'threat_type',
            'severity',
            'status',
            'containment_reason',
            'admin_rating',
            'verdict_source',
            'response_action',
            'response_status',
            'process_name',
            'file_path',
            'file_hash',
            '_index'
        ]);
    }

    if (source.alert?.signature || source.event_type === 'alert' || source.flow?.alerted) {
        return uniqueColumns([
            'timestamp',
            'event_type',
            'alert.signature',
            'alert.category',
            'alert.severity',
            'src_ip',
            'src_port',
            'dest_ip',
            'dest_port',
            'proto',
            'app_proto',
            '_index'
        ]);
    }

    if (source.threat_type || target.moduleId === 'edr') {
        return uniqueColumns([
            '@timestamp',
            'incident_id',
            'endpoint',
            'client_id',
            'threat_type',
            'severity',
            'status',
            'process_name',
            'command_line',
            'file_path',
            'file_hash',
            'response_action',
            'response_status',
            '_index'
        ]);
    }

    return uniqueColumns([
        '@timestamp',
        'timestamp',
        'event_type',
        'severity',
        'host',
        'user',
        'description',
        '_index'
    ]);
}

function buildNotificationId(hit = {}, source = {}) {
    if (hit?._index && hit?._id) {
        return `doc:${hit._index}:${hit._id}`;
    }

    const stableSourceId =
        source.action_id ||
        source.event_id ||
        source.incident_id ||
        source.detection_id ||
        source.response_flow_id ||
        source.collection_id;

    if (stableSourceId) {
        return `src:${stableSourceId}`;
    }

    return `fallback:${source['@timestamp'] || source.timestamp || 'unknown'}:${source.endpoint || source.host || source.client_id || 'item'}:${source.threat_type || source.service_event || source.event_type || 'notification'}`;
}

function normalizeHit(hit, context = {}) {
    const source = hit?._source || {};
    const target = buildNotificationTarget(source, context);
    const timestampField = source['@timestamp'] ? '@timestamp' : 'timestamp';
    const id = buildNotificationId(hit, source);

    return {
        id,
        title: buildTitle(source),
        summary: buildSummary(source),
        severity: normalizeSeverity(source),
        source: detectSource(source),
        timestamp: buildTimestamp(source),
        moduleId: target.moduleId,
        viewId: target.viewId,
        documentId: hit?._id || '',
        documentIndex: hit?._index || '',
        focusQuery: buildAlertFocusQuery(hit),
        focusColumns: buildAlertFocusColumns(source, target),
        focusSortField: timestampField,
        focusDataViewTitles: buildAlertFocusDataViewTitles(source, target)
    };
}

export function markAlertAsRead(alert, contexts = []) {
    if (!alert?.id) {
        return;
    }

    const timestamp = alert.timestamp || new Date().toISOString();
    const scopeCandidates = [
        { moduleId: alert.moduleId, viewId: alert.viewId },
        ...contexts
    ].filter(({ moduleId, viewId }) => moduleId && viewId);

    if (!scopeCandidates.length) {
        return;
    }

    const store = readAlertStore();

    scopeCandidates.forEach(({ moduleId, viewId }) => {
        const scopeKey = buildAlertScopeKey(moduleId, viewId);
        const scopeEntries = store[scopeKey] || {};

        store[scopeKey] = {
            ...scopeEntries,
            [alert.id]: {
                timestamp,
                readAt: new Date().toISOString()
            }
        };
    });

    writeAlertStore(store);
    dispatchReadStateChanged();
}

export async function fetchScopedAlerts({ timeRange = '24h', size = 8, moduleId, viewId } = {}) {
    const scope = buildScopedQuery({ timeRange, moduleId, viewId });
    const response = await fetch(`${OS_API}/${scope.indices}/_search?ignore_unavailable=true&allow_no_indices=true`, {
        method: 'POST',
        headers: {
            'Content-Type': 'application/json'
        },
        body: JSON.stringify({
            size: Math.max(size * 4, 32),
            track_total_hits: true,
            sort: [
                {
                    '@timestamp': {
                        order: 'desc',
                        missing: '_last',
                        unmapped_type: 'date'
                    }
                },
                {
                    timestamp: {
                        order: 'desc',
                        missing: '_last',
                        unmapped_type: 'date'
                    }
                }
            ],
            query: scope.query
        })
    });

    if (!response.ok) {
        const details = await response.text();
        throw new Error(details || `Scoped alert query failed with ${response.status}`);
    }

    const payload = await response.json();
    const normalizedItems = (payload.hits?.hits || []).map((hit) => normalizeHit(hit, { moduleId, viewId }));
    const unreadItems = normalizedItems
        .filter((item) => !isAlertReadForScope(item.id, { moduleId, viewId, timeRange }))
        .slice(0, size);
    const rawTotal = typeof payload.hits?.total === 'number' ? payload.hits.total : (payload.hits?.total?.value || 0);
    const unreadTotal = Math.max(0, rawTotal - getReadCountForScope({ moduleId, viewId, timeRange }));

    return {
        total: unreadTotal,
        items: unreadItems
    };
}

export async function fetchSidebarAlertCounts({ timeRange = '24h', moduleId, viewIds = [] } = {}) {
    const uniqueViewIds = [...new Set((viewIds || []).filter(Boolean))];

    if (!uniqueViewIds.length) {
        return {};
    }

    const entries = await Promise.all(
        uniqueViewIds.map(async (viewId) => {
            try {
                const scope = buildScopedQuery({ timeRange, moduleId, viewId });
                const response = await fetch(`${OS_API}/${scope.indices}/_count?ignore_unavailable=true&allow_no_indices=true`, {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json'
                    },
                    body: JSON.stringify({
                        query: scope.query
                    })
                });

                if (!response.ok) {
                    return [viewId, 0];
                }

                const payload = await response.json();
                const rawCount = payload.count || 0;
                const unreadCount = Math.max(0, rawCount - getReadCountForScope({ moduleId, viewId, timeRange }));
                return [viewId, unreadCount];
            } catch (error) {
                return [viewId, 0];
            }
        })
    );

    return Object.fromEntries(entries);
}
