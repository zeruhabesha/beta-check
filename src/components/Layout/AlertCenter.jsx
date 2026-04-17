import React from 'react';
import { createPortal } from 'react-dom';
import { AlertTriangle, Bell, RefreshCw, ShieldAlert } from 'lucide-react';
import clsx from 'clsx';
import { ALERT_READ_STATE_EVENT, fetchScopedAlerts, markAlertAsRead } from '../../api/notifications';

function formatRelativeTime(value) {
    if (!value) {
        return 'Unknown time';
    }

    const timestamp = new Date(value).getTime();

    if (Number.isNaN(timestamp)) {
        return 'Unknown time';
    }

    const seconds = Math.max(0, Math.floor((Date.now() - timestamp) / 1000));

    if (seconds < 60) {
        return `${seconds}s ago`;
    }

    const minutes = Math.floor(seconds / 60);
    if (minutes < 60) {
        return `${minutes}m ago`;
    }

    const hours = Math.floor(minutes / 60);
    if (hours < 24) {
        return `${hours}h ago`;
    }

    const days = Math.floor(hours / 24);
    return `${days}d ago`;
}

function severityTone(severity = '') {
    switch (String(severity).toLowerCase()) {
        case 'critical':
            return 'text-status-critical bg-status-critical/10 border-status-critical/30';
        case 'high':
            return 'text-orange-500 dark:text-orange-300 bg-orange-500/10 border-orange-500/30';
        case 'medium':
            return 'text-yellow-600 dark:text-yellow-300 bg-yellow-500/10 border-yellow-500/30';
        default:
            return 'text-sky-600 dark:text-sky-300 bg-sky-500/10 border-sky-500/30';
    }
}

function sourceTone(source = '') {
    switch (source) {
        case 'EDR':
            return 'bg-cyan-500/10 text-cyan-700 dark:text-cyan-300';
        case 'IDS':
            return 'bg-emerald-500/10 text-emerald-700 dark:text-emerald-300';
        case 'Response':
            return 'bg-violet-500/10 text-violet-700 dark:text-violet-300';
        default:
            return 'bg-blue-500/10 text-blue-700 dark:text-blue-300';
    }
}

function buildScopeLabel({ moduleId, moduleTitle, viewLabel }) {
    if (moduleId === 'unified') {
        return ['Home', 'Unified Dashboard', 'Security Overview', 'Dashboard List'].includes(viewLabel)
            ? 'All Teams'
            : `Unified / ${viewLabel}`;
    }

    if (!viewLabel || viewLabel === 'Home') {
        return moduleTitle || 'Current Team';
    }

    return `${moduleTitle || 'Current Team'} / ${viewLabel}`;
}

export function AlertCenter({ activeTimeRange, moduleId, viewId, moduleTitle, viewLabel, onNavigate }) {
    const [isOpen, setIsOpen] = React.useState(false);
    const [alerts, setAlerts] = React.useState([]);
    const [totalAlerts, setTotalAlerts] = React.useState(0);
    const [isLoading, setIsLoading] = React.useState(false);
    const [error, setError] = React.useState('');
    const [panelStyle, setPanelStyle] = React.useState({ top: 72, left: 16, width: 380 });
    const triggerRef = React.useRef(null);
    const panelRef = React.useRef(null);

    const scopeLabel = buildScopeLabel({ moduleId, moduleTitle, viewLabel });

    const updatePanelPosition = React.useCallback(() => {
        if (!triggerRef.current || typeof window === 'undefined') {
            return;
        }

        const rect = triggerRef.current.getBoundingClientRect();
        const width = Math.min(380, window.innerWidth - 32);
        const left = Math.min(
            Math.max(16, rect.right - width),
            Math.max(16, window.innerWidth - width - 16)
        );

        setPanelStyle({
            top: rect.bottom + 12,
            left,
            width
        });
    }, []);

    const loadAlerts = React.useCallback(async () => {
        try {
            setIsLoading(true);
            setError('');
            const payload = await fetchScopedAlerts({
                timeRange: activeTimeRange,
                size: 8,
                moduleId,
                viewId
            });
            setAlerts(payload.items);
            setTotalAlerts(payload.total);
        } catch (loadError) {
            setError(loadError.message || 'Failed to load alerts');
        } finally {
            setIsLoading(false);
        }
    }, [activeTimeRange, moduleId, viewId]);

    React.useEffect(() => {
        loadAlerts();

        const intervalId = window.setInterval(() => {
            loadAlerts();
        }, 60000);

        return () => {
            window.clearInterval(intervalId);
        };
    }, [loadAlerts]);

    React.useEffect(() => {
        const handleReadStateChange = () => {
            loadAlerts();
        };

        window.addEventListener(ALERT_READ_STATE_EVENT, handleReadStateChange);

        return () => {
            window.removeEventListener(ALERT_READ_STATE_EVENT, handleReadStateChange);
        };
    }, [loadAlerts]);

    React.useEffect(() => {
        if (!isOpen) {
            return undefined;
        }

        updatePanelPosition();

        const handleWindowChange = () => {
            updatePanelPosition();
        };

        const handleClickOutside = (event) => {
            if (triggerRef.current?.contains(event.target) || panelRef.current?.contains(event.target)) {
                return;
            }

            setIsOpen(false);
        };

        window.addEventListener('resize', handleWindowChange);
        window.addEventListener('scroll', handleWindowChange, true);
        document.addEventListener('mousedown', handleClickOutside);

        return () => {
            window.removeEventListener('resize', handleWindowChange);
            window.removeEventListener('scroll', handleWindowChange, true);
            document.removeEventListener('mousedown', handleClickOutside);
        };
    }, [isOpen, updatePanelPosition]);

    const panel = isOpen ? createPortal(
        <div
            ref={panelRef}
            className="fixed rounded-2xl border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 shadow-2xl overflow-hidden z-[320]"
            style={panelStyle}
        >
            <div className="flex items-start justify-between px-4 py-3 border-b border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900">
                <div>
                    <div className="text-sm font-semibold text-slate-900 dark:text-slate-100">Alert Center</div>
                    <div className="text-xs text-slate-500 dark:text-slate-400">
                        {totalAlerts} notifications for {scopeLabel} in the last {activeTimeRange}
                    </div>
                </div>

                <button
                    onClick={loadAlerts}
                    className="p-2 rounded-full text-slate-500 hover:text-accent-primary hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
                    title="Refresh alerts"
                >
                    <RefreshCw size={16} className={clsx(isLoading && 'animate-spin')} />
                </button>
            </div>

            <div className="max-h-[420px] overflow-y-auto bg-white dark:bg-slate-900">
                {error && (
                    <div className="px-4 py-6 text-sm text-status-critical flex items-center gap-2">
                        <AlertTriangle size={16} />
                        <span>{error}</span>
                    </div>
                )}

                {!error && !isLoading && alerts.length === 0 && (
                    <div className="px-4 py-8 text-sm text-slate-500 dark:text-slate-400 flex items-center gap-2">
                        <ShieldAlert size={16} />
                        <span>No unread notifications in this scope.</span>
                    </div>
                )}

                {!error && alerts.map((alert) => (
                    <button
                        key={alert.id}
                        onClick={() => {
                            markAlertAsRead(alert, [{ moduleId, viewId }]);
                            setAlerts((current) => current.filter((item) => item.id !== alert.id));
                            setTotalAlerts((current) => Math.max(0, current - 1));
                            setIsOpen(false);
                            onNavigate?.(alert);
                        }}
                        className="w-full text-left px-4 py-3 border-b border-slate-200 dark:border-slate-800 hover:bg-slate-50 dark:hover:bg-slate-800/80 transition-colors bg-white dark:bg-slate-900"
                    >
                        <div className="flex items-start justify-between gap-3">
                            <div className="min-w-0">
                                <div className="flex items-center gap-2 mb-1">
                                    <span className={clsx('px-2 py-0.5 rounded-full text-[10px] font-semibold uppercase tracking-wide', sourceTone(alert.source))}>
                                        {alert.source}
                                    </span>
                                    <span className={clsx('px-2 py-0.5 rounded-full border text-[10px] font-semibold uppercase tracking-wide', severityTone(alert.severity))}>
                                        {alert.severity}
                                    </span>
                                </div>
                                <div className="text-sm font-semibold text-slate-900 dark:text-slate-100 truncate">
                                    {alert.title}
                                </div>
                                <div className="text-xs text-slate-500 dark:text-slate-400 mt-1 max-h-10 overflow-hidden">
                                    {alert.summary}
                                </div>
                            </div>

                            <div className="text-[11px] text-slate-500 dark:text-slate-400 whitespace-nowrap pt-0.5">
                                {formatRelativeTime(alert.timestamp)}
                            </div>
                        </div>
                    </button>
                ))}
            </div>
        </div>,
        document.body
    ) : null;

    return (
        <>
            <button
                ref={triggerRef}
                onClick={() => setIsOpen((current) => !current)}
                className="relative text-text-muted hover:text-accent-primary transition-colors p-1.5 hover:bg-bg-input rounded-full"
                title={`Alert Center - ${scopeLabel}`}
            >
                <Bell size={18} />
                {totalAlerts > 0 && (
                    <span className="absolute -top-1 -right-1 min-w-[18px] h-[18px] px-1 rounded-full bg-status-critical text-white text-[10px] font-bold flex items-center justify-center border border-white dark:border-slate-900">
                        {totalAlerts > 99 ? '99+' : totalAlerts}
                    </span>
                )}
            </button>
            {panel}
        </>
    );
}
