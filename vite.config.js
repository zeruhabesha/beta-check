import https from 'node:https'
import { execFileSync } from 'node:child_process'
import { defineConfig, loadEnv } from 'vite'
import react from '@vitejs/plugin-react'

function escapeRegex(value) {
    return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
}

function parseKubeConfigBlock(kubeconfig) {
    return {
        target: kubeconfig.match(/server:\s*(.+)/)?.[1]?.trim(),
        caData: kubeconfig.match(/certificate-authority-data:\s*(.+)/)?.[1]?.trim(),
        certData: kubeconfig.match(/client-certificate-data:\s*(.+)/)?.[1]?.trim(),
        keyData: kubeconfig.match(/client-key-data:\s*(.+)/)?.[1]?.trim()
    }
}

function decodeBase64(value) {
    return value ? Buffer.from(value, 'base64').toString('utf8') : undefined
}

function loadKindDockerConfig() {
    try {
        const publishedPort = execFileSync('docker', ['port', 'tenant-ids-dev-control-plane', '6443/tcp'], {
            encoding: 'utf8',
            stdio: ['ignore', 'pipe', 'ignore']
        }).trim()
        const kubeconfig = execFileSync('docker', ['exec', 'tenant-ids-dev-control-plane', 'cat', '/etc/kubernetes/admin.conf'], {
            encoding: 'utf8',
            stdio: ['ignore', 'pipe', 'ignore']
        })
        const parsed = parseKubeConfigBlock(kubeconfig)
        const hostTarget = publishedPort ? `https://${publishedPort}` : parsed.target
        return {
            ...parsed,
            target: hostTarget
        }
    } catch (_error) {
        return {}
    }
}

function loadWslKindConfig() {
    try {
        const kubeconfig = execFileSync('wsl', ['-d', 'Ubuntu', 'sh', '-lc', 'cat ~/.kube/config'], {
            encoding: 'utf8',
            stdio: ['ignore', 'pipe', 'ignore']
        })
        const currentContext = kubeconfig.match(/^current-context:\s*(.+)$/m)?.[1]?.trim()
        const kindContext = currentContext?.startsWith('kind-')
            ? currentContext
            : kubeconfig.match(/^  name:\s*(kind-[^\s]+)$/m)?.[1]

        if (!kindContext) {
            return {}
        }

        const clustersSection = kubeconfig.split(/\ncontexts:\n/)[0]
        const usersSection = kubeconfig.split(/\nusers:\n/)[1] || ''
        const clusterMatch = clustersSection.match(new RegExp(`- cluster:\\n([\\s\\S]*?)\\n  name: ${escapeRegex(kindContext)}`))
        const userMatch = usersSection.match(new RegExp(`- name: ${escapeRegex(kindContext)}\\n  user:\\n([\\s\\S]*?)(?=\\n- name: |$)`))

        return parseKubeConfigBlock(`${clusterMatch?.[1] || ''}\n${userMatch?.[1] || ''}`)
    } catch (_error) {
        return {}
    }
}

function createKubernetesAgent(config) {
    const ca = decodeBase64(config.caData)
    const cert = decodeBase64(config.certData)
    const key = decodeBase64(config.keyData)

    if (!ca && !cert && !key) {
        return undefined
    }

    return new https.Agent({
        ca,
        cert,
        key,
        rejectUnauthorized: false
    })
}

const dashboardsProxyPath = '/api/v1/namespaces/logging/services/http:opensearch-dashboards:5601/proxy'

function rewriteToDashboards(path) {
    return `${dashboardsProxyPath}${path}`
}

// https://vitejs.dev/config/
export default defineConfig(({ mode }) => {
    const env = loadEnv(mode, process.cwd(), '')
    const discoveredKindConfig = loadKindDockerConfig()
    const discoveredWslKindConfig = Object.keys(discoveredKindConfig).length === 0 ? loadWslKindConfig() : {}
    const openSearchTarget = env.VITE_OPENSEARCH_PROXY_TARGET || env.OPENSEARCH_PROXY_TARGET || 'http://localhost:9200'
    const openSearchUsername = env.VITE_OPENSEARCH_PROXY_USERNAME || env.OPENSEARCH_PROXY_USERNAME
    const openSearchPassword = env.VITE_OPENSEARCH_PROXY_PASSWORD || env.OPENSEARCH_PROXY_PASSWORD
    const kubernetesTarget = env.VITE_KUBERNETES_PROXY_TARGET || env.KUBERNETES_PROXY_TARGET || discoveredKindConfig.target || discoveredWslKindConfig.target || 'http://127.0.0.1:8001'
    const kubernetesToken = env.VITE_KUBERNETES_PROXY_TOKEN || env.KUBERNETES_PROXY_TOKEN
    const openSearchHeaders = {}
    const kubernetesHeaders = {}
    const kubernetesAgent = createKubernetesAgent({
        caData: env.KUBERNETES_PROXY_CA_DATA || env.VITE_KUBERNETES_PROXY_CA_DATA || discoveredKindConfig.caData || discoveredWslKindConfig.caData,
        certData: env.KUBERNETES_PROXY_CLIENT_CERT_DATA || env.VITE_KUBERNETES_PROXY_CLIENT_CERT_DATA || discoveredKindConfig.certData || discoveredWslKindConfig.certData,
        keyData: env.KUBERNETES_PROXY_CLIENT_KEY_DATA || env.VITE_KUBERNETES_PROXY_CLIENT_KEY_DATA || discoveredKindConfig.keyData || discoveredWslKindConfig.keyData
    })

    if (openSearchUsername && openSearchPassword) {
        openSearchHeaders['Authorization'] = 'Basic ' + Buffer.from(`${openSearchUsername}:${openSearchPassword}`).toString('base64')
    }

    if (kubernetesToken) {
        kubernetesHeaders['Authorization'] = `Bearer ${kubernetesToken}`
    }

    return {
        plugins: [react()],
        server: {
            host: true,
            proxy: {
                '/api/opensearch': {
                    target: openSearchTarget,
                    changeOrigin: true,
                    secure: false,
                    timeout: 10000,
                    proxyTimeout: 10000,
                    rewrite: (path) => path.replace(/^\/api\/opensearch/, ''),
                    headers: openSearchHeaders,
                    configure: (proxy, _options) => {
                        proxy.on('proxyRes', (proxyRes, _req, _res) => {
                            // Remove CSP headers that cause inline script issues
                            delete proxyRes.headers['content-security-policy'];
                            delete proxyRes.headers['content-security-policy-report-only'];
                            delete proxyRes.headers['x-content-security-policy'];
                        });
                    }
                },
                '/api/kubernetes': {
                    target: kubernetesTarget,
                    changeOrigin: true,
                    secure: false,
                    timeout: 10000,
                    proxyTimeout: 10000,
                    rewrite: (path) => path.replace(/^\/api\/kubernetes/, ''),
                    headers: kubernetesHeaders,
                    agent: kubernetesAgent
                },
                '/api/v1': {
                    target: kubernetesTarget,
                    changeOrigin: true,
                    secure: false,
                    timeout: 10000,
                    proxyTimeout: 10000,
                    headers: kubernetesHeaders,
                    agent: kubernetesAgent
                },
                '/app': {
                    target: kubernetesTarget,
                    changeOrigin: true,
                    secure: false,
                    timeout: 10000,
                    proxyTimeout: 10000,
                    rewrite: (path) => rewriteToDashboards(path),
                    headers: kubernetesHeaders,
                    agent: kubernetesAgent
                },
                '/bootstrap.js': {
                    target: kubernetesTarget,
                    changeOrigin: true,
                    secure: false,
                    timeout: 10000,
                    proxyTimeout: 10000,
                    rewrite: (path) => rewriteToDashboards(path),
                    headers: kubernetesHeaders,
                    agent: kubernetesAgent
                },
                '/ui': {
                    target: kubernetesTarget,
                    changeOrigin: true,
                    secure: false,
                    timeout: 10000,
                    proxyTimeout: 10000,
                    rewrite: (path) => rewriteToDashboards(path),
                    headers: kubernetesHeaders,
                    agent: kubernetesAgent
                },
                '/translations': {
                    target: kubernetesTarget,
                    changeOrigin: true,
                    secure: false,
                    timeout: 10000,
                    proxyTimeout: 10000,
                    rewrite: (path) => rewriteToDashboards(path),
                    headers: kubernetesHeaders,
                    agent: kubernetesAgent
                },
                '^/node_modules/@osd/': {
                    target: kubernetesTarget,
                    changeOrigin: true,
                    secure: false,
                    timeout: 10000,
                    proxyTimeout: 10000,
                    rewrite: (path) => rewriteToDashboards(path),
                    headers: kubernetesHeaders,
                    agent: kubernetesAgent
                },
                '/internal': {
                    target: kubernetesTarget,
                    changeOrigin: true,
                    secure: false,
                    timeout: 10000,
                    proxyTimeout: 10000,
                    rewrite: (path) => rewriteToDashboards(path),
                    headers: kubernetesHeaders,
                    agent: kubernetesAgent
                },
                '/goto': {
                    target: kubernetesTarget,
                    changeOrigin: true,
                    secure: false,
                    timeout: 10000,
                    proxyTimeout: 10000,
                    rewrite: (path) => rewriteToDashboards(path),
                    headers: kubernetesHeaders,
                    agent: kubernetesAgent
                },
                '^/\\d+/': {
                    target: kubernetesTarget,
                    changeOrigin: true,
                    secure: false,
                    timeout: 10000,
                    proxyTimeout: 10000,
                    rewrite: (path) => rewriteToDashboards(path),
                    headers: kubernetesHeaders,
                    agent: kubernetesAgent
                },
                '/api': {
                    target: kubernetesTarget,
                    changeOrigin: true,
                    secure: false,
                    timeout: 10000,
                    proxyTimeout: 10000,
                    rewrite: (path) => rewriteToDashboards(path),
                    headers: kubernetesHeaders,
                    agent: kubernetesAgent
                }
            }
        }
    }
})
