const IDS_OPENSEARCH_VIEWS = {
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

function buildAppState(viewConfig, dataViewId, searchQuery) {
    const combinedQuery = [viewConfig.query, searchQuery?.trim()].filter(Boolean).join(viewConfig.query && searchQuery?.trim() ? ' and ' : '');
    const queryValue = combinedQuery || '';

    return `_a=(columns:${toRisonArray(viewConfig.columns)},index:${toRisonString(dataViewId)},interval:auto,query:(language:kuery,query:${toRisonString(queryValue)}),sort:!((${toRisonString('timestamp')},${toRisonString('desc')})))`;
}

export function getIdsOpenSearchView(viewId) {
    return IDS_OPENSEARCH_VIEWS[viewId] || null;
}

export function buildIdsDiscoverUrl({ baseUrl, theme, timeRange, searchQuery, dataViewId, viewId }) {
    const viewConfig = getIdsOpenSearchView(viewId);

    if (!viewConfig) {
        return `${baseUrl}/app/discover?embed=true&theme=${theme}`;
    }

    if (viewConfig.app === 'maps') {
        return `${baseUrl}/app/maps-dashboards?embed=true&theme=${theme}#/`;
    }

    if (viewConfig.dashboardId) {
        const queryPart = searchQuery?.trim()
            ? `&_a=(query:(language:kuery,query:${toRisonString(searchQuery.trim())}))`
            : '';
        return `${baseUrl}/app/dashboards?embed=true&theme=${theme}#/view/${viewConfig.dashboardId}?${buildGlobalState(timeRange)}${queryPart}`;
    }

    if (!dataViewId) {
        return `${baseUrl}/app/discover?embed=true&theme=${theme}`;
    }

    return `${baseUrl}/app/discover?embed=true&theme=${theme}#/?${buildGlobalState(timeRange)}&${buildAppState(viewConfig, dataViewId, searchQuery)}`;
}
