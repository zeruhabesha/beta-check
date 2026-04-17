import React, { useState } from 'react';
import { Sidebar } from './components/Layout/Sidebar';
import { Navbar } from './components/Layout/Navbar';
import { Login } from './components/Auth/Login';
import { TeamSelector } from './components/Onboarding/TeamSelector';
import { Tenants } from './components/Pages/Tenants';
import { IndexOverview } from './components/Dashboard/IndexOverview';
import { LogOut } from 'lucide-react';

import { MODULE_CONFIG } from './config/moduleConfig';
import { buildModuleOpenSearchUrl, getModuleDataViewTitles, getModuleOpenSearchView } from './config/opensearchViews';
import { findDataViewId } from './api/opensearchDashboards';
import { clearKeycloakSession, initializeKeycloakSession, logoutFromKeycloak, startKeycloakLogin } from './auth/keycloak';

const DEFAULT_ROUTE_PATH = '/select';
const MODULE_ROUTE_PATHS = {
    siem: '/siem',
    ids: '/ids',
    edr: '/edr',
    unified: '/unifild'
};

const APP_ROUTE_CONFIG = {
    '/': { appState: 'team-select', canonicalPath: DEFAULT_ROUTE_PATH },
    '/select': { appState: 'team-select', canonicalPath: '/select' },
    '/siem': { appState: 'dashboard', moduleId: 'siem', canonicalPath: '/siem' },
    '/ids': { appState: 'dashboard', moduleId: 'ids', canonicalPath: '/ids' },
    '/edr': { appState: 'dashboard', moduleId: 'edr', canonicalPath: '/edr' },
    '/unifild': { appState: 'dashboard', moduleId: 'unified', canonicalPath: '/unifild' },
    '/unified': { appState: 'dashboard', moduleId: 'unified', canonicalPath: '/unifild' }
};

function normalizePathname(pathname = '/') {
    const normalizedPath = pathname.replace(/\/+$/, '');
    return normalizedPath || '/';
}

function getRouteConfig(pathname) {
    return APP_ROUTE_CONFIG[normalizePathname(pathname)] || APP_ROUTE_CONFIG['/'];
}

function getModuleRoutePath(moduleId) {
    return MODULE_ROUTE_PATHS[moduleId] || DEFAULT_ROUTE_PATH;
}

function App() {
    const [appState, setAppState] = useState('login'); // 'login' | 'team-select' | 'dashboard'
    const [activeModuleId, setActiveModuleId] = useState('siem');
    // activeView is now local to the module, assume default to start
    const [activeView, setActiveView] = useState(MODULE_CONFIG.siem?.defaultView || 'home');
    const [currentPath, setCurrentPath] = useState(() => {
        if (typeof window === 'undefined') {
            return DEFAULT_ROUTE_PATH;
        }

        return normalizePathname(window.location.pathname);
    });

    // Theme State (Default to Dark)
    const [isDarkMode, setIsDarkMode] = useState(true);

    const toggleTheme = () => {
        setIsDarkMode(!isDarkMode);
        if (isDarkMode) {
            document.documentElement.classList.remove('dark');
        } else {
            document.documentElement.classList.add('dark');
        }
    };

    // Initialize Theme
    React.useEffect(() => {
        if (isDarkMode) {
            document.documentElement.classList.add('dark');
        } else {
            document.documentElement.classList.remove('dark');
        }
    }, [isDarkMode]);

    const [timeRange, setTimeRange] = useState('24h');
    const [searchQuery, setSearchQuery] = useState('');
    const [alertFocus, setAlertFocus] = useState(null);
    const [user, setUser] = useState(null);
    const [isSidebarCollapsed, setIsSidebarCollapsed] = useState(false);
    const [isLogoutDialogOpen, setIsLogoutDialogOpen] = useState(false);
    const [activeDataViewId, setActiveDataViewId] = useState('');
    const [authStatus, setAuthStatus] = useState('loading');
    const [authError, setAuthError] = useState('');
    const skipNextRouteStateSyncRef = React.useRef(false);
    const pageShellStyle = isDarkMode
        ? { background: 'rgba(15, 23, 42, 0.55)' }
        : { background: 'linear-gradient(180deg, rgba(255,255,255,0.84) 0%, rgba(248,250,252,0.94) 100%)' };
    const moduleOpenSearchView = getModuleOpenSearchView(activeModuleId, activeView);
    const activeAlertFocus = alertFocus?.moduleId === activeModuleId && alertFocus?.viewId === activeView ? alertFocus : null;
    const isAlertFocusedView = Boolean(activeAlertFocus?.query);
    const isDiscoverLikeView = Boolean((moduleOpenSearchView && !moduleOpenSearchView.dashboardId && moduleOpenSearchView.app !== 'maps') || isAlertFocusedView);
    const activeRouteConfig = React.useMemo(() => getRouteConfig(currentPath), [currentPath]);
    const iframeClassName = isAlertFocusedView
        ? 'absolute left-0 -top-[110px] w-full h-[calc(100%+110px)] border-0 block opacity-100 transition-opacity duration-500 bg-white'
        : isDiscoverLikeView
            ? 'absolute inset-0 w-full h-full border-0 block opacity-100 transition-opacity duration-500 bg-white'
            : 'absolute w-[calc(100%+20px)] h-[calc(100%+80px)] -top-[100px] -left-[10px] border-0 block opacity-100 transition-opacity duration-500';

    const syncBrowserPath = React.useCallback((nextPath, options = {}) => {
        if (typeof window === 'undefined') {
            return;
        }

        const { replace = false, stateDriven = false } = options;
        const normalizedPath = normalizePathname(nextPath);

        if (window.location.pathname !== normalizedPath) {
            if (stateDriven) {
                skipNextRouteStateSyncRef.current = true;
            }

            window.history[replace ? 'replaceState' : 'pushState']({}, document.title, normalizedPath);
        }

        setCurrentPath(normalizedPath);
    }, []);

    React.useEffect(() => {
        let cancelled = false;
        const dataViewTitles = activeAlertFocus?.dataViewTitles?.length
            ? activeAlertFocus.dataViewTitles
            : getModuleDataViewTitles(activeModuleId);

        if (!dataViewTitles.length) {
            setActiveDataViewId('');
            return undefined;
        }

        findDataViewId(dataViewTitles)
            .then((dataViewId) => {
                if (!cancelled) {
                    setActiveDataViewId(dataViewId);
                }
            })
            .catch(() => {
                if (!cancelled) {
                    setActiveDataViewId('');
                }
            });

        return () => {
            cancelled = true;
        };
    }, [activeModuleId, activeAlertFocus]);

    React.useEffect(() => {
        const handlePopState = () => {
            setCurrentPath(normalizePathname(window.location.pathname));
        };

        window.addEventListener('popstate', handlePopState);

        return () => {
            window.removeEventListener('popstate', handlePopState);
        };
    }, []);

    React.useEffect(() => {
        if (activeRouteConfig.canonicalPath !== currentPath) {
            syncBrowserPath(activeRouteConfig.canonicalPath, { replace: true });
        }
    }, [activeRouteConfig.canonicalPath, currentPath, syncBrowserPath]);

    React.useEffect(() => {
        let cancelled = false;

        initializeKeycloakSession()
            .then((session) => {
                if (cancelled) {
                    return;
                }

                if (session?.user) {
                    setUser(session.user.displayName || session.user.username || 'admin');
                    setAuthStatus('authenticated');
                    setAuthError('');
                    return;
                }

                setAppState('login');
                setAuthStatus('unauthenticated');
            })
            .catch((error) => {
                if (cancelled) {
                    return;
                }

                clearKeycloakSession();
                setAppState('login');
                setAuthStatus('unauthenticated');
                setAuthError(error.message || 'Keycloak authentication failed.');
            });

        return () => {
            cancelled = true;
        };
    }, []);

    React.useEffect(() => {
        if (authStatus !== 'authenticated') {
            return;
        }

        if (skipNextRouteStateSyncRef.current) {
            skipNextRouteStateSyncRef.current = false;
            return;
        }

        if (activeRouteConfig.appState === 'team-select') {
            setAlertFocus(null);
            setSearchQuery('');
            setAppState('team-select');
            return;
        }

        const nextModuleId = activeRouteConfig.moduleId || 'siem';

        setAlertFocus(null);
        setSearchQuery('');
        setAppState('dashboard');
        setActiveModuleId(nextModuleId);
        setActiveView(MODULE_CONFIG[nextModuleId]?.defaultView || 'home');
    }, [activeRouteConfig.appState, activeRouteConfig.moduleId, authStatus]);

    React.useEffect(() => {
        if (authStatus !== 'authenticated' || appState === 'login') {
            return;
        }

        const expectedPath = appState === 'team-select'
            ? DEFAULT_ROUTE_PATH
            : getModuleRoutePath(activeModuleId);

        if (expectedPath !== currentPath) {
            syncBrowserPath(expectedPath, { stateDriven: true });
        }
    }, [activeModuleId, appState, authStatus, currentPath, syncBrowserPath]);

    // Get current module config
    const activeModuleConfig = MODULE_CONFIG[activeModuleId] || MODULE_CONFIG.siem;

    const clearAlertFocus = () => {
        setAlertFocus(null);
    };

    const handleAlertNavigate = (alert) => {
        if (!alert) {
            return;
        }

        setSearchQuery('');
        setAlertFocus({
            moduleId: alert.moduleId,
            viewId: alert.viewId,
            query: alert.focusQuery || '',
            columns: alert.focusColumns || [],
            sortField: alert.focusSortField || '',
            dataViewTitles: alert.focusDataViewTitles || []
        });

        if (alert.moduleId && alert.moduleId !== activeModuleId) {
            setActiveModuleId(alert.moduleId);
        }

        if (alert.viewId) {
            setActiveView(alert.viewId);
        }
    };

    const handleLogout = () => {
        setIsLogoutDialogOpen(false);
        setUser(null);
        setAlertFocus(null);
        setSearchQuery('');
        setAppState('login');
        setAuthStatus('unauthenticated');

        try {
            logoutFromKeycloak();
        } catch (_error) {
            clearKeycloakSession();
        }
    };

    // Construct iframe URL for OpenSearch views
    const getDashboardUrl = () => {
        const baseUrl =
            window._env_?.OPENSEARCH_URL ??
            window._env_?.OPENSEARCH_DASHBOARDS_URL ??
            '';
        // Pass theme param to OpenSearch Dashboards
        const themeParam = isDarkMode ? 'dark' : 'light';

        if (moduleOpenSearchView) {
            return buildModuleOpenSearchUrl({
                moduleId: activeModuleId,
                baseUrl,
                theme: themeParam,
                timeRange,
                searchQuery,
                dataViewId: activeDataViewId,
                viewId: activeView,
                alertFocus: activeAlertFocus
            });
        }

        // Global state for time range
        const globalState = `_g=(filters:!(),refreshInterval:(pause:!t,value:0),time:(from:now-${timeRange},to:now))`;

        // App state for search query
        const appState = searchQuery ? `&_a=(query:(language:kuery,query:'${encodeURIComponent(searchQuery)}'))` : '';

        // Map views to OpenSearch Dashboard apps/pages
        const viewRoutes = {
            // Explore section - Use OpenSearch Dashboard apps
            // Note: embed=true usually comes before hash. We explicitly add theme.
            'discover': `${baseUrl}/app/discover?embed=true&theme=${themeParam}#/?${globalState}${appState}`,
            'dashboards': `${baseUrl}/app/dashboards?embed=true&theme=${themeParam}#/list`,
            'visualize': `${baseUrl}/app/visualize?embed=true&theme=${themeParam}#/?${globalState}${appState}`,
            'reporting': `${baseUrl}/app/reports-dashboards?embed=true&theme=${themeParam}#/`,
            'alerting': `${baseUrl}/app/alerting?embed=true&theme=${themeParam}#/`,
            'anomaly': `${baseUrl}/app/anomaly-detection-dashboards?embed=true&theme=${themeParam}#/`,
            'maps': `${baseUrl}/app/maps-dashboards?embed=true&theme=${themeParam}#/`,

            // For all other views, use team-specific dashboard pages
            'default': `${baseUrl}/app/dashboards?embed=true&theme=${themeParam}#/view/${activeModuleId}-${activeView}?${globalState}${appState}`
        };

        // Return the specific route or default to dashboard page
        return viewRoutes[activeView] || viewRoutes['default'];
    };

    // --- Authentication Flow ---
    if (appState === 'login') {
        return (
            <Login
                error={authError}
                isAuthenticating={authStatus === 'loading' || authStatus === 'redirecting'}
                onStartLogin={async () => {
                    if (authStatus === 'redirecting') {
                        return;
                    }

                    try {
                        setAuthError('');
                        setAuthStatus('redirecting');
                        await startKeycloakLogin();
                    } catch (error) {
                        setAuthStatus('unauthenticated');
                        setAuthError(error.message || 'Keycloak redirect failed.');
                    }
                }}
            />
        );
    }

    if (appState === 'team-select') {
        return (
            <TeamSelector
                onSelectTeam={(moduleId) => {
                    clearAlertFocus();
                    setSearchQuery('');
                    setActiveModuleId(moduleId);
                    setActiveView(MODULE_CONFIG[moduleId]?.defaultView || 'home');
                    setAppState('dashboard');
                }}
            />
        );
    }

    // --- Main Dashboard ---
    return (
        <div className="flex bg-bg-body text-text-main h-screen w-screen overflow-hidden font-sans transition-colors duration-300">
            {/* Left Sidebar */}
            <Sidebar
                menuStructure={activeModuleConfig.menuStructure}
                activeView={activeView}
                moduleId={activeModuleId}
                activeTimeRange={timeRange}
                onViewChange={(viewId) => {
                    clearAlertFocus();
                    setActiveView(viewId);
                }}
                isCollapsed={isSidebarCollapsed}
                onToggleCollapse={() => setIsSidebarCollapsed(!isSidebarCollapsed)}
            />

            {/* Main Content Area */}
            <div className="flex-1 flex flex-col min-w-0 overflow-hidden relative z-0">
                <Navbar
                    activeTimeRange={timeRange}
                    onTimeChange={setTimeRange}
                    onSearch={(value) => {
                        clearAlertFocus();
                        setSearchQuery(value);
                    }}
                    user={user}
                    activeModuleConfig={activeModuleConfig}
                    activeView={activeView}
                    onModuleChange={(moduleId) => {
                        if (moduleId !== activeModuleId) {
                            clearAlertFocus();
                            setActiveModuleId(moduleId);
                            setActiveView(MODULE_CONFIG[moduleId]?.defaultView || 'overview');
                        }
                    }}
                    onRequestLogout={() => setIsLogoutDialogOpen(true)}
                    isDarkMode={isDarkMode}
                    onToggleTheme={toggleTheme}
                    onAlertNavigate={handleAlertNavigate}
                />

                {/* Centered Logout Confirmation Dialog */}
                {isLogoutDialogOpen && (
                    <div className="fixed inset-0 z-[200] flex items-center justify-center p-4">
                        <div 
                            className="absolute inset-0 bg-slate-950/60 backdrop-blur-sm animate-in fade-in duration-300" 
                            onClick={() => setIsLogoutDialogOpen(false)}
                        />
                        <div className="relative w-full max-w-sm bg-bg-sidebar border border-border-subtle rounded-2xl shadow-xl p-6 animate-in zoom-in duration-200">
                            <div className="flex items-center gap-4 mb-6">
                                <div className="w-12 h-12 rounded-full bg-status-critical/10 flex items-center justify-center text-status-critical">
                                    <LogOut size={24} />
                                </div>
                                <div>
                                    <h3 className="text-lg font-bold text-text-main">Sign Out?</h3>
                                    <p className="text-sm text-text-muted">You will be logged out of your session.</p>
                                </div>
                            </div>
                            <div className="flex gap-3">
                                <button
                                    onClick={() => setIsLogoutDialogOpen(false)}
                                    className="flex-1 px-4 py-2 rounded-xl border border-border-subtle text-sm font-semibold text-text-main hover:bg-white/5 transition-colors"
                                >
                                    Cancel
                                </button>
                                <button
                                    onClick={handleLogout}
                                    className="flex-1 px-4 py-2 rounded-xl bg-status-critical text-white text-sm font-semibold hover:bg-status-critical/90 transition-colors"
                                >
                                    Logout
                                </button>
                            </div>
                        </div>
                    </div>
                )}

                {/* Dashboard Content */}
                <main className="flex-1 flex overflow-hidden relative">

                    {activeView === 'tenants' ? (
                        <div className="flex-1 overflow-y-auto p-6" style={pageShellStyle}>
                            <Tenants />
                        </div>
                    ) : activeView === 'indices' ? (
                        <div className="flex-1 overflow-y-auto p-6" style={pageShellStyle}>
                            <IndexOverview />
                        </div>
                    ) : (
                        /* OpenSearch Dashboards Frame */
                        <div className="flex-1 overflow-hidden relative p-4 bg-bg-body">
                            <div className="w-full h-full relative overflow-hidden bg-slate-950 rounded-xl shadow-2xl">
                                <iframe
                                    key={`${activeModuleId}-${activeView}-${activeDataViewId}-${timeRange}-${searchQuery}-${activeAlertFocus?.query || 'default'}`}
                                    src={getDashboardUrl()}
                                    className={iframeClassName}
                                    title={`OpenSearch Dashboard - ${activeView}`}
                                    sandbox="allow-scripts allow-same-origin allow-forms allow-popups"
                                />
                            </div>
                        </div>
                    )}

                </main>
            </div>
        </div>
    );
}


export default App;
