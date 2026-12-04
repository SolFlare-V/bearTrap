import React, { useCallback, useEffect, useState } from 'react';
import FakeAdminLogin from '@/pages/FakeAdminLogin.jsx';
import FakeInternalPortal from '@/pages/FakeInternalPortal.jsx';
import FakeTerminal from '@/pages/FakeTerminal.jsx';

/** First tab stop on every page: jumps keyboard and screen-reader users past the navigation to the main content. */
function SkipLink() {
  const go = (e) => {
    e.preventDefault();
    const main = document.querySelector('main');
    if (main) {
      main.setAttribute('tabindex', '-1');
      main.focus();
    }
  };
  return (
    <a
      href="#main"
      onClick={go}
      className="sr-only focus:not-sr-only focus:fixed focus:left-3 focus:top-3 focus:z-50 focus:rounded-md focus:bg-pine-800 focus:px-4 focus:py-2 focus:text-sm focus:font-semibold focus:text-white"
    >
      Skip to main content
    </a>
  );
}

const KNOWN_PATHS = new Set(['/', '/admin', '/login', '/index.html', '/terminal']);

function NotFound({ onHome }) {
  return (
    <main className="flex min-h-screen flex-col items-center justify-center bg-work px-6 text-center font-sans text-ink">
      <p className="font-mono text-sm text-ink-3">Error 404</p>
      <h1 className="mt-2 text-[26px] font-bold tracking-tight">This page could not be found</h1>
      <p className="mt-2 max-w-md text-[15px] text-ink-2">
        The address may be mistyped, or the page may have moved during the last gateway release. Return to the Ops Console to continue.
      </p>
      <button type="button" onClick={onHome} className="mt-6 rounded-md bg-pine-800 px-4 py-2.5 text-[15px] font-semibold text-white hover:bg-pine-700">
        Back to the console
      </button>
    </main>
  );
}

function SessionSkeleton() {
  return (
    <div className="min-h-screen bg-work p-6" role="status" aria-live="polite">
      <span className="sr-only">Restoring your session</span>
      <div className="mx-auto max-w-5xl space-y-4" aria-hidden="true">
        <div className="h-8 w-56 animate-pulse rounded bg-line motion-reduce:animate-none" />
        <div className="grid gap-4 sm:grid-cols-3">
          {[0, 1, 2].map((i) => (
            <div key={i} className="h-24 animate-pulse rounded-lg bg-line/70 motion-reduce:animate-none" />
          ))}
        </div>
        <div className="h-56 animate-pulse rounded-lg bg-line/70 motion-reduce:animate-none" />
      </div>
    </div>
  );
}

function readRoute() {
  const path = window.location.pathname.replace(/\/+$/, '') || '/';
  return { path, search: window.location.search };
}

export default function PortalApp() {
  const [route, setRoute] = useState(readRoute);
  const [portalSession, setPortalSession] = useState(null);
  const [checkingSession, setCheckingSession] = useState(() => readRoute().path !== '/terminal');

  useEffect(() => {
    const onPopState = () => setRoute(readRoute());
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
  }, []);

  // Restore authenticated portal session across reloads if the HttpOnly cookie is still valid.
  useEffect(() => {
    if (route.path === '/terminal' || portalSession) {
      setCheckingSession(false);
      return;
    }
    let cancelled = false;
    fetch('/api/v1/console/overview', { method: 'GET', credentials: 'include' })
      .then(async (res) => {
        if (!res.ok || cancelled) return;
        const data = await res.json().catch(() => null);
        if (data && !cancelled) {
          setPortalSession({
            sessionId: data.session_id || '',
            username: 'admin',
            portalData: data,
          });
        }
      })
      .catch(() => {})
      .finally(() => {
        if (!cancelled) setCheckingSession(false);
      });
    return () => {
      cancelled = true;
    };
  }, [route.path, portalSession]);

  const navigate = useCallback((to) => {
    window.history.pushState(null, '', to);
    setRoute(readRoute());
  }, []);

  const handleLoginSuccess = useCallback(({ sessionId, username, portalData }) => {
    setPortalSession({ sessionId, username, portalData });
  }, []);

  const handleSignOut = useCallback(async () => {
    try {
      await fetch('/api/v1/auth/logout', { method: 'POST', credentials: 'include' });
    } catch {
      // Clear local UI state even if network request fails
    }
    setPortalSession(null);
    navigate('/admin');
  }, [navigate]);

  if (route.path === '/terminal') {
    return (
      <FakeTerminal
        onBackToConsole={() => navigate('/admin')}
      />
    );
  }

  if (!KNOWN_PATHS.has(route.path)) {
    return (
      <>
        <SkipLink />
        <NotFound onHome={() => navigate('/admin')} />
      </>
    );
  }

  if (checkingSession) return <SessionSkeleton />;

  if (portalSession) {
    return (
      <>
      <SkipLink />
      <FakeInternalPortal
        sessionId={portalSession.sessionId}
        username={portalSession.username}
        portalData={portalSession.portalData}
        onOpenTerminal={(sid) =>
          navigate(`/terminal?sid=${encodeURIComponent(sid)}`)
        }
        onSignOut={handleSignOut}
      />
      </>
    );
  }

  return (
    <>
      <SkipLink />
      <FakeAdminLogin onLoginSuccess={handleLoginSuccess} />
    </>
  );
}
