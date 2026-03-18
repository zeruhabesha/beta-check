const OS_API = '/api/opensearch';

let dataViewCache = null;

export async function findDataViewId(title = 'logs-*') {
    if (dataViewCache) {
        return dataViewCache;
    }

    const response = await fetch(`${OS_API}/.kibana_1/_search?q=type:index-pattern&size=100`, {
        method: 'GET',
        headers: {
            'Content-Type': 'application/json'
        }
    });

    if (!response.ok) {
        throw new Error(`Failed to load OpenSearch data views: ${response.status}`);
    }

    const payload = await response.json();
    const hit = (payload.hits?.hits || []).find((item) => item._source?.['index-pattern']?.title === title);
    const dataViewId = hit?._id?.split(':').slice(1).join(':') || '';

    if (!dataViewId) {
        throw new Error(`OpenSearch data view "${title}" was not found.`);
    }

    dataViewCache = dataViewId;
    return dataViewId;
}
