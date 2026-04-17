const EDR_BASE_QUERY = '((detection_id:* or threat_type:* or endpoint:* or process_name:* or file_hash:* or mitre_technique:*) and not service_domain:*)';
const EDR_RESPONSE_CENTER_QUERY = `((${EDR_BASE_QUERY} and response_action:* and not response_action:"None") or (service_name:"response-service" and (response_action:* or response_artifact:* or response_flow_id:*)) or (service_name:"playbook-service" and (playbook_result:* or policy_name:* or cti_lookup_status:*)))`;
const EDR_PLAYBOOK_QUERY = 'service_name:"playbook-service"';
const EDR_DETECTION_PIPELINE_QUERY = 'service_name:"detection-service"';
const EDR_COLLECTED_ARTIFACTS_QUERY = 'service_domain:"velociraptor" and velociraptor_feature:"collected_artifacts"';
const EDR_CLIENT_EVENTS_QUERY = 'service_domain:"velociraptor" and velociraptor_feature:"client_events"';
const EDR_SERVER_EVENTS_QUERY = 'service_domain:"velociraptor" and velociraptor_feature:"server_events"';

const OPENSEARCH_MODULE_VIEWS = {
    ids: {
        dataViewTitles: ['logs-tenant-*', 'logs-*'],
        views: {
            home: {
                title: 'Operations Home',
                dashboardId: 'ids-home',
                query: 'source_type:*',
                columns: ['timestamp', 'tenant_id', 'source_type', 'event_type', 'proto', 'src_ip', 'dest_ip', '_index']
            },
            traffic: {
                title: 'Traffic Overview',
                query: 'source_type:* and (event_type:* or source:*)',
                columns: ['timestamp', 'tenant_id', 'source_type', 'event_type', 'app_proto', 'proto', 'src_ip', 'src_port', 'dest_ip', 'dest_port']
            },
            blocked: {
                title: 'Blocked Threats',
                dashboardId: 'ids-blocked-threats',
                query: 'event_type:"alert" or flow.alerted:true or alert.signature:*',
                columns: ['timestamp', 'tenant_id', 'source_type', 'event_type', 'src_ip', 'dest_ip', 'dest_port', 'app_proto', '_index']
            },
            'ids-alerts': {
                title: 'Intrusion Alerts',
                dashboardId: 'ids-intrusion-alerts',
                query: '(_index:"logs-*-suricata-*") and (event_type:"alert" or flow.alerted:true or alert.signature:*)',
                columns: ['timestamp', 'tenant_id', 'event_type', 'app_proto', 'src_ip', 'dest_ip', 'dest_port', '_index']
            },
            signatures: {
                title: 'Signatures',
                query: '(_index:"logs-*-suricata-dns" or _index:"logs-*-suricata-http" or _index:"logs-*-suricata-fileinfo")',
                columns: ['timestamp', 'tenant_id', 'event_type', 'dns.rrname', 'http.hostname', 'http.url', 'src_ip', 'dest_ip', '_index']
            },
            discover: {
                title: 'Packet Check',
                query: '',
                columns: ['timestamp', 'tenant_id', 'source_type', 'event_type', 'proto', 'app_proto', 'src_ip', 'dest_ip', '_index']
            },
            maps: {
                title: 'Geo Attack Map',
                app: 'maps',
                query: 'src_ip:* or id.orig_h:*',
                columns: ['timestamp', 'tenant_id', 'source_type', 'src_ip', 'dest_ip', 'id.orig_h', 'id.resp_h', 'proto', 'app_proto', '_index']
            },
            flows: {
                title: 'Network Flows',
                query: '(_index:"logs-*-suricata-flow" or _index:"logs-*-zeek-conn")',
                columns: ['timestamp', 'tenant_id', 'source_type', 'event_type', 'proto', 'app_proto', 'src_ip', 'dest_ip', 'id.orig_h', 'id.resp_h', '_index']
            }
        }
    },
    edr: {
        dataViewTitles: ['tenant-*-edr*', 'tenant-01-edr-*', 'edr-endpoints-*', 'logs-tenant-*', 'logs-*'],
        views: {
            home: {
                title: 'EDR Analysis',
                dashboardId: 'edr-home',
                query: EDR_BASE_QUERY,
                sortField: '@timestamp',
                columns: ['@timestamp', 'endpoint', 'threat_type', 'severity', 'status', 'process_name', 'user', 'file_path', '_index']
            },
            endpoints: {
                title: 'Endpoint Status',
                dashboardId: 'edr-endpoints',
                query: `${EDR_BASE_QUERY} and endpoint:*`,
                sortField: '@timestamp',
                columns: ['@timestamp', 'endpoint', 'user', 'process_name', 'threat_type', 'severity', 'status', '_index']
            },
            'active-threats': {
                title: 'Active Threats',
                dashboardId: 'edr-active-threats',
                query: `${EDR_BASE_QUERY} and (severity:"Critical" or severity:"High" or severity:"critical" or severity:"high")`,
                sortField: '@timestamp',
                columns: ['@timestamp', 'severity', 'endpoint', 'threat_type', 'status', 'mitre_technique', 'process_name', '_index']
            },
            isolation: {
                title: 'Host Isolation',
                dashboardId: 'edr-isolation',
                query: `${EDR_BASE_QUERY} and (status:"Quarantined" or status:"Blocked" or status:"Investigating" or status:"quarantined" or status:"blocked" or status:"investigating")`,
                sortField: '@timestamp',
                columns: ['@timestamp', 'endpoint', 'status', 'action', 'response_action', 'response_status', 'admin_rating', 'verdict_source', 'containment_reason', 'process_name', 'file_path', '_index']
            },
            'contained-threats': {
                title: 'Contained Threats',
                dashboardId: 'edr-contained-threats',
                query: `${EDR_BASE_QUERY} and (containment_reason:* or xcitium_rating:* or status:"Quarantined" or status:"Blocked")`,
                sortField: '@timestamp',
                columns: ['@timestamp', 'endpoint', 'process_name', 'file_path', 'file_hash', 'admin_rating', 'containment_reason', 'verdict_source', 'response_action', 'response_status', '_index']
            },
            malware: {
                title: 'Malware Analysis',
                dashboardId: 'edr-malware',
                query: `${EDR_BASE_QUERY} and (threat_type:"Malware" or threat_type:"Ransomware" or threat_type:"Trojan" or threat_type:"Rootkit" or threat_type:"Spyware" or threat_type:"Adware" or threat_type:"malware" or threat_type:"ransomware" or threat_type:"trojan" or threat_type:"rootkit" or threat_type:"spyware" or threat_type:"adware")`,
                sortField: '@timestamp',
                columns: ['@timestamp', 'threat_type', 'file_hash', 'file_path', 'endpoint', 'severity', 'status', 'admin_rating', 'response_action', 'download_url', '_index']
            },
            'hash-intelligence': {
                title: 'Hash Intelligence',
                dashboardId: 'edr-hash-intelligence',
                query: `${EDR_BASE_QUERY} and file_hash:*`,
                sortField: '@timestamp',
                columns: ['@timestamp', 'file_hash', 'endpoint', 'threat_type', 'severity', 'admin_rating', 'response_action', 'response_status', 'download_url', 'incident_id', '_index']
            },
            'process-tree': {
                title: 'Process Tree',
                dashboardId: 'edr-process-tree',
                query: `${EDR_BASE_QUERY} and (process_name:* or parent_process:* or process_id:*)`,
                sortField: '@timestamp',
                columns: ['@timestamp', 'action', 'endpoint', 'parent_process', 'process_name', 'process_id', 'command_line', 'file_path', 'user', 'status', 'severity', 'mitre_technique', '_index']
            },
            'file-integrity': {
                title: 'File Integrity',
                dashboardId: 'edr-file-integrity',
                query: `${EDR_BASE_QUERY} and (file_path:* or file_hash:* or action:"File Created" or action:"File Modified" or action:"File Deleted" or action:"file_created" or action:"file_modified" or action:"file_deleted")`,
                sortField: '@timestamp',
                columns: ['@timestamp', 'endpoint', 'action', 'file_path', 'file_hash', 'status', 'process_name', '_index']
            },
            hunting: {
                title: 'Threat Hunting',
                dashboardId: 'edr-hunting',
                query: EDR_BASE_QUERY,
                sortField: '@timestamp',
                columns: ['@timestamp', 'endpoint', 'threat_type', 'severity', 'status', 'process_name', 'command_line', 'file_hash', '_index']
            },
            'response-center': {
                title: 'Response Center',
                dashboardId: 'edr-response-center',
                query: EDR_RESPONSE_CENTER_QUERY,
                sortField: '@timestamp',
                columns: ['@timestamp', 'endpoint', 'response_action', 'response_status', 'policy_name', 'response_artifact', 'response_duration_ms', 'client_id', 'response_flow_id', 'incident_id', '_index']
            },
            'playbook-automation': {
                title: 'Playbook Automation',
                dashboardId: 'edr-playbook-automation',
                query: EDR_PLAYBOOK_QUERY,
                sortField: '@timestamp',
                columns: ['@timestamp', 'service_event', 'event_id', 'policy_name', 'playbook_result', 'threat_type', 'severity', 'client_id', 'endpoint', 'cti_lookup_status', '_index']
            },
            'detection-pipeline': {
                title: 'Detection Pipeline',
                dashboardId: 'edr-detection-pipeline',
                query: EDR_DETECTION_PIPELINE_QUERY,
                sortField: '@timestamp',
                columns: ['@timestamp', 'service_event', 'service_component', 'artifact_name', 'pipeline_mode', 'detection_stage', 'service_status', 'cti_url', '_index']
            },
            'collected-artifacts': {
                title: 'Collected Artifacts',
                dashboardId: 'edr-collected-artifacts',
                query: EDR_COLLECTED_ARTIFACTS_QUERY,
                sortField: '@timestamp',
                columns: ['@timestamp', 'response_flow_id', 'collected_artifact', 'collection_created_at', 'collection_last_active_at', 'collection_creator', 'collection_bytes', 'collection_rows', 'collection_status', '_index']
            },
            'client-events': {
                title: 'Client Events',
                dashboardId: 'edr-client-events',
                query: EDR_CLIENT_EVENTS_QUERY,
                sortField: '@timestamp',
                columns: ['@timestamp', 'client_event_name', 'threat_type', 'severity', 'category', 'mitre_techniques', 'process_id', 'parent_process_id', 'process_name', 'exe_path', 'command_line', 'parent_name', 'username', 'cwd', 'client_id', '_index']
            },
            'server-events': {
                title: 'Server Events',
                dashboardId: 'edr-server-events',
                query: EDR_SERVER_EVENTS_QUERY,
                sortField: '@timestamp',
                columns: ['@timestamp', 'server_event_name', 'server_time', 'event_timestamp', 'client_id', 'hostname', 'os', 'threat_type', 'severity', 'severity_num', 'category', 'mitre_techniques', 'process_id', '_index']
            }
        }
    },
    unified: {
        dataViewTitles: ['tenant-01-siem*', 'tenant-*-siem*', 'logs-tenant-*', 'tenant-01-edr*'],
        views: {
            home: {
                title: 'Unified Security Operations Center',
                dashboardId: 'unified-home',
                query: '',
                sortField: '@timestamp',
                columns: ['@timestamp', 'event_type', 'severity', 'host', 'user', 'source_ip', 'mitre_technique']
            },
            overview: {
                title: 'Security Overview',
                dashboardId: 'unified-overview',
                query: '',
                sortField: '@timestamp',
                columns: ['@timestamp', 'event_type', 'severity', 'category', 'pci_control', 'gdpr_article', 'host']
            },
            'siem-events': {
                title: 'Security Events',
                dashboardId: 'unified-siem-events',
                query: 'event_type:*',
                sortField: '@timestamp',
                columns: ['@timestamp', 'event_type', 'severity', 'category', 'host', 'user', 'mitre_technique']
            },
            malware: {
                title: 'Malware Detection',
                dashboardId: 'edr-malware',
                query: 'malware_name:* or threat_type:*',
                sortField: '@timestamp',
                columns: ['@timestamp', 'threat_type', 'file_hash', 'file_path', 'endpoint', 'severity', 'status']
            },
            mitre: {
                title: 'MITRE ATT&CK',
                query: 'mitre_technique:*',
                sortField: '@timestamp',
                columns: ['@timestamp', 'event_type', 'severity', 'mitre_technique', 'host', 'user', 'description']
            },
            'ids-alerts': {
                title: 'Intrusion Alerts',
                dashboardId: 'unified-ids-alerts',
                query: 'event_type:"alert" or flow.alerted:true or alert.signature:*',
                columns: ['timestamp', 'tenant_id', 'event_type', 'alert.signature', 'src_ip', 'dest_ip', 'proto', '_index']
            },
            blocked: {
                title: 'Blocked Threats',
                dashboardId: 'unified-blocked-threats',
                query: 'event_type:"alert" or flow.alerted:true or alert.signature:*',
                columns: ['timestamp', 'tenant_id', 'event_type', 'alert.signature', 'src_ip', 'dest_ip', 'dest_port', '_index']
            },
            maps: {
                title: 'Geo Attack Map',
                app: 'maps',
                query: 'src_ip:* or source_ip:*',
                columns: ['timestamp', 'tenant_id', 'src_ip', 'dest_ip', 'source_ip', 'destination_ip', '_index']
            },
            endpoints: {
                title: 'Endpoint Status',
                dashboardId: 'edr-endpoints',
                query: 'endpoint:*',
                sortField: '@timestamp',
                columns: ['@timestamp', 'endpoint', 'user', 'process_name', 'threat_type', 'severity', 'status']
            },
            'active-threats': {
                title: 'Active Threats',
                dashboardId: 'edr-active-threats',
                query: 'severity:"Critical" or severity:"High"',
                sortField: '@timestamp',
                columns: ['@timestamp', 'endpoint', 'threat_type', 'severity', 'status', 'process_name']
            },
            isolation: {
                title: 'Host Isolation',
                dashboardId: 'edr-isolation',
                query: 'status:"Quarantined" or status:"Blocked" or status:"Investigating"',
                sortField: '@timestamp',
                columns: ['@timestamp', 'endpoint', 'status', 'action', 'user', 'process_name', 'file_path']
            },
            'containment-response': {
                title: 'Containment & Response',
                dashboardId: 'unified-containment-response',
                query: 'containment_reason:* or response_action:*',
                sortField: '@timestamp',
                columns: ['@timestamp', 'incident_id', 'endpoint', 'admin_rating', 'verdict_source', 'containment_reason', 'response_action', 'response_status', 'policy_name', 'response_artifact']
            },
            'automation-ops': {
                title: 'Automation Ops',
                dashboardId: 'unified-automation-ops',
                query: 'service_name:"playbook-service" or service_name:"response-service"',
                sortField: '@timestamp',
                columns: ['@timestamp', 'service_name', 'service_event', 'policy_name', 'response_action', 'response_status', 'playbook_result', 'response_artifact', 'client_id', 'endpoint']
            },
            'detection-health': {
                title: 'Detection Health',
                dashboardId: 'unified-detection-health',
                query: 'service_name:"detection-service"',
                sortField: '@timestamp',
                columns: ['@timestamp', 'service_event', 'service_component', 'artifact_name', 'pipeline_mode', 'detection_stage', 'service_status', 'cti_url', 'memory_scan_enabled']
            },
            'collected-artifacts': {
                title: 'Collected Artifacts',
                dashboardId: 'unified-collected-artifacts',
                query: EDR_COLLECTED_ARTIFACTS_QUERY,
                sortField: '@timestamp',
                columns: ['@timestamp', 'response_flow_id', 'collected_artifact', 'collection_created_at', 'collection_last_active_at', 'collection_creator', 'collection_bytes', 'collection_rows', 'collection_status']
            },
            'client-events': {
                title: 'Client Events',
                dashboardId: 'unified-client-events',
                query: EDR_CLIENT_EVENTS_QUERY,
                sortField: '@timestamp',
                columns: ['@timestamp', 'client_event_name', 'threat_type', 'severity', 'category', 'mitre_techniques', 'process_id', 'parent_process_id', 'process_name', 'exe_path', 'command_line', 'username', 'client_id']
            },
            'server-events': {
                title: 'Server Events',
                dashboardId: 'unified-server-events',
                query: EDR_SERVER_EVENTS_QUERY,
                sortField: '@timestamp',
                columns: ['@timestamp', 'server_event_name', 'server_time', 'event_timestamp', 'client_id', 'hostname', 'os', 'threat_type', 'severity', 'severity_num', 'category', 'mitre_techniques', 'process_id']
            },
            'incident-timeline': {
                title: 'Incident Timeline',
                dashboardId: 'unified-incident-timeline',
                query: 'incident_id:* or threat_type:* or event_type:*',
                sortField: '@timestamp',
                columns: ['@timestamp', 'incident_id', 'event_type', 'threat_type', 'severity', 'host', 'endpoint', 'user', 'policy_name', 'response_action']
            },
            hunting: {
                title: 'Threat Hunting',
                dashboardId: 'edr-hunting',
                query: 'threat_type:*',
                sortField: '@timestamp',
                columns: ['@timestamp', 'endpoint', 'threat_type', 'severity', 'status', 'process_name', 'command_line']
            },
            pci: {
                title: 'PCI DSS',
                query: 'pci_control:*',
                sortField: '@timestamp',
                columns: ['@timestamp', 'event_type', 'severity', 'pci_control', 'host', 'user', 'description']
            },
            gdpr: {
                title: 'GDPR',
                query: 'gdpr_article:*',
                sortField: '@timestamp',
                columns: ['@timestamp', 'event_type', 'severity', 'gdpr_article', 'host', 'user', 'description']
            }
        }
    }
};

function toRisonString(value) {
    const escaped = String(value ?? '')
        .replace(/!/g, '!!')
        .replace(/'/g, "!'");
    return `'${escaped}'`;
}

function toRisonArray(values) {
    return `!(${(values || []).map((value) => toRisonString(value)).join(',')})`;
}

function buildGlobalState(timeRange) {
    return `_g=(filters:!(),refreshInterval:(pause:!t,value:0),time:(from:now-${timeRange},to:now))`;
}

function buildDiscoverAppState(viewConfig, dataViewId, alertFocus) {
    const sortField = alertFocus?.sortField || viewConfig.sortField || 'timestamp';
    const columns = alertFocus?.columns?.length ? alertFocus.columns : viewConfig.columns;

    return `_a=(discover:(columns:${toRisonArray(columns)},interval:auto,sort:!(!(${toRisonString(sortField)},desc))),metadata:(indexPattern:${toRisonString(dataViewId)},view:discover))`;
}

function buildQueryState(viewConfig, searchQuery, alertFocus) {
    const queryParts = alertFocus?.query
        ? [alertFocus.query, searchQuery?.trim()].filter(Boolean)
        : [viewConfig.query, searchQuery?.trim()].filter(Boolean);
    const combinedQuery = queryParts.join(queryParts.length > 1 ? ' and ' : '');
    const queryValue = combinedQuery || '';

    return `_q=(query:(language:kuery,query:${toRisonString(queryValue)}))`;
}

export function getModuleOpenSearchView(moduleId, viewId) {
    return OPENSEARCH_MODULE_VIEWS[moduleId]?.views?.[viewId] || null;
}

export function getModuleDataViewTitles(moduleId) {
    return OPENSEARCH_MODULE_VIEWS[moduleId]?.dataViewTitles || [];
}

export function buildModuleOpenSearchUrl({ moduleId, baseUrl, theme, timeRange, searchQuery, dataViewId, viewId, alertFocus }) {
    const viewConfig = getModuleOpenSearchView(moduleId, viewId);

    if (!viewConfig) {
        return `${baseUrl}/app/data-explorer/discover?embed=true&theme=${theme}`;
    }

    if (viewConfig.app === 'maps') {
        return `${baseUrl}/app/maps-dashboards?embed=true&theme=${theme}#/`;
    }

    if (alertFocus?.query && dataViewId) {
        return `${baseUrl}/app/data-explorer/discover?embed=true&theme=${theme}#?${buildDiscoverAppState(viewConfig, dataViewId, alertFocus)}&${buildQueryState(viewConfig, searchQuery, alertFocus)}&${buildGlobalState(timeRange)}`;
    }

    if (viewConfig.dashboardId) {
        const queryPart = searchQuery?.trim()
            ? `&_a=(query:(language:kuery,query:${toRisonString(searchQuery.trim())}))`
            : '';
        return `${baseUrl}/app/dashboards?embed=true&theme=${theme}#/view/${viewConfig.dashboardId}?${buildGlobalState(timeRange)}${queryPart}`;
    }

    if (!dataViewId) {
        return `${baseUrl}/app/data-explorer/discover?embed=true&theme=${theme}`;
    }

    return `${baseUrl}/app/data-explorer/discover?embed=true&theme=${theme}#?${buildDiscoverAppState(viewConfig, dataViewId, alertFocus)}&${buildQueryState(viewConfig, searchQuery, alertFocus)}&${buildGlobalState(timeRange)}`;
}
