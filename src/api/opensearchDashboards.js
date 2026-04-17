const OS_API = '/api/opensearch';

const dataViewIdCache = new Map();
let dataViewListPromise = null;

function escapeRegex(value) {
    return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function matchesPattern(title, pattern) {
    if (title === pattern) {
        return true;
    }

    if (!pattern.includes('*')) {
        return false;
    }

    const regex = new RegExp(`^${escapeRegex(pattern).replace(/\\\*/g, '.*')}$`);
    return regex.test(title);
}

async function loadDataViews() {
    if (!dataViewListPromise) {
        dataViewListPromise = fetch(`${OS_API}/.kibana_1/_search?q=type:index-pattern&size=100`, {
            method: 'GET',
            headers: {
                'Content-Type': 'application/json'
            }
        }).then(async (response) => {
            if (!response.ok) {
                throw new Error(`Failed to load OpenSearch data views: ${response.status}`);
            }

            const payload = await response.json();
            return payload.hits?.hits || [];
        });
    }

    return dataViewListPromise;
}

export async function findDataViewId(titles = ['logs-*']) {
    const requestedTitles = Array.isArray(titles) ? titles : [titles];
    const cacheKey = requestedTitles.join('|');

    if (dataViewIdCache.has(cacheKey)) {
        return dataViewIdCache.get(cacheKey);
    }

    const hits = await loadDataViews();
    const hit = requestedTitles
        .map((pattern) => hits.find((item) => matchesPattern(item._source?.['index-pattern']?.title || '', pattern)))
        .find(Boolean);

    const dataViewId = hit?._id?.split(':').slice(1).join(':') || '';

    if (!dataViewId) {
        throw new Error(`OpenSearch data view "${requestedTitles.join(', ')}" was not found.`);
    }

    dataViewIdCache.set(cacheKey, dataViewId);
    return dataViewId;
}
