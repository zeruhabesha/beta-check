import React from 'react';
import { AlertCircle, ArrowRight, Shield, KeyRound } from 'lucide-react';

export function Login({ onStartLogin, error, isAuthenticating = false }) {
    const hasStartedRef = React.useRef(false);

    React.useEffect(() => {
        if (!onStartLogin || error || isAuthenticating || hasStartedRef.current) {
            return;
        }

        hasStartedRef.current = true;

        const timerId = window.setTimeout(() => {
            onStartLogin();
        }, 150);

        return () => {
            window.clearTimeout(timerId);
        };
    }, [error, isAuthenticating, onStartLogin]);

    return (
        <div className="h-screen w-screen flex items-center justify-center bg-slate-50 overflow-hidden relative font-sans text-slate-800">
            <div className="absolute inset-0 bg-[linear-gradient(to_right,#8080800a_1px,transparent_1px),linear-gradient(to_bottom,#8080800a_1px,transparent_1px)] bg-[size:32px_32px]" />

            <div className="relative z-10 w-full max-w-[420px] mx-4">
                <div className="bg-white border border-slate-200 shadow-sm rounded-2xl p-8 relative overflow-hidden transition-all">
                    <div className="absolute top-0 left-0 right-0 h-1 bg-blue-600" />

                    <div className="text-center mb-8">
                        <div className="inline-flex items-center justify-center w-16 h-16 rounded-xl bg-slate-900 mb-4 shadow-md border border-slate-900/10">
                            <Shield className="text-white" size={28} />
                        </div>
                        <h1 className="text-2xl font-bold tracking-tight text-slate-900 mb-2">Sign In With Keycloak</h1>
                        <p className="text-slate-500 text-sm">
                            Authentication is handled by your Keycloak realm. You will be redirected to continue.
                        </p>
                    </div>

                    {error && (
                        <div className="mb-5 p-3 bg-red-50 border border-red-100 rounded-lg flex items-start gap-3 text-red-600 text-sm">
                            <AlertCircle size={18} className="shrink-0 mt-0.5" />
                            <span className="font-medium">{error}</span>
                        </div>
                    )}

                    <div className="space-y-4">
                        <button
                            type="button"
                            onClick={onStartLogin}
                            disabled={isAuthenticating}
                            className={`
                                w-full flex items-center justify-center gap-2 bg-slate-900 hover:bg-slate-800 text-white font-semibold py-3.5 rounded-xl transition-all shadow-sm
                                ${isAuthenticating ? 'opacity-80 cursor-not-allowed' : 'active:translate-y-[1px]'}
                            `}
                        >
                            {isAuthenticating ? (
                                <>
                                    <div className="w-4 h-4 border-2 border-white/30 border-t-white rounded-full animate-spin" />
                                    <span>Redirecting to Keycloak...</span>
                                </>
                            ) : (
                                <>
                                    <KeyRound size={18} />
                                    <span>Continue With Keycloak</span>
                                    <ArrowRight size={18} />
                                </>
                            )}
                        </button>

                        <div className="rounded-xl border border-slate-200 bg-slate-50 px-4 py-3 text-xs text-slate-500">
                            If the redirect does not start automatically, use the button above.
                        </div>
                    </div>
                </div>
            </div>
        </div>
    );
}

export default Login;
