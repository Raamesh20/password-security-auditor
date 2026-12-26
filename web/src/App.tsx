import { useCallback, useEffect, useMemo, useState } from 'react';
import { api, isDemo } from './api';
import { applyFixes } from './model';
import { Accounts } from './screens/Accounts';
import { AttackMap } from './screens/AttackMap';
import { Check } from './screens/Check';
import { Generate } from './screens/Generate';
import { Import } from './screens/Import';
import { Overview } from './screens/Overview';
import { PolicyReview } from './screens/PolicyReview';
import type { Audit } from './types';

const SCREENS = [
  ['overview', 'Overview'],
  ['map', 'Attack map'],
  ['accounts', 'Accounts'],
  ['check', 'Check a password'],
  ...(isDemo ? [] : [['generate', 'Generate']]),
  ['policy', 'Company policy'],
] as [string, string][];

const currentScreen = () => {
  const id = window.location.hash.slice(1);
  return SCREENS.some(([screen]) => screen === id) ? id : 'overview';
};

/** Lives in memory only. Closing or reloading the page forgets everything. */
interface Session {
  audit: Audit;
  csv: string;
  checkBreaches: boolean;
  isSample: boolean;
}

export function App() {
  const [screen, setScreen] = useState(currentScreen);
  const [session, setSession] = useState<Session | null>(null);
  const [fixed, setFixed] = useState<ReadonlySet<number>>(new Set());
  const [origin, setOrigin] = useState<number | null>(null);

  useEffect(() => {
    const onHash = () => {
      setScreen(currentScreen());
      window.scrollTo(0, 0);
    };
    window.addEventListener('hashchange', onHash);
    return () => window.removeEventListener('hashchange', onHash);
  }, []);

  const start = useCallback(async (csv: string, checkBreaches: boolean, isSample: boolean) => {
    const audit = await api.audit(csv, checkBreaches);
    setFixed(new Set());
    setOrigin(null);
    setSession({ audit, csv, checkBreaches, isSample });
  }, []);

  useEffect(() => {
    if (isDemo) void start('', true, true);
  }, [start]);

  const view = useMemo(() => (session ? applyFixes(session.audit, fixed) : null), [session, fixed]);

  const toggleFixed = (id: number) =>
    setFixed((previous) => {
      const next = new Set(previous);
      if (!next.delete(id)) next.add(id);
      return next;
    });

  const openMap = (id: number) => {
    setOrigin(id);
    window.location.hash = 'map';
  };

  let content;
  if (screen === 'check') content = <Check />;
  else if (screen === 'generate') content = <Generate />;
  else if (screen === 'policy') content = <PolicyReview />;
  else if (!session || !view) content = isDemo ? null : <Import onStart={start} />;
  else if (screen === 'map')
    content = (
      <AttackMap view={view} origin={origin} onOrigin={setOrigin} fixed={fixed} onToggle={toggleFixed} />
    );
  else if (screen === 'accounts')
    content = <Accounts view={view} fixed={fixed} onToggle={toggleFixed} onMap={openMap} />;
  else
    content = (
      <Overview
        audit={session.audit}
        view={view}
        fixed={fixed}
        isSample={session.isSample}
        onToggle={toggleFixed}
        onMap={openMap}
        onReport={() => api.auditReport(session.csv, session.checkBreaches)}
        onClose={() => setSession(null)}
      />
    );

  return (
    <>
      <a className="skip" href="#main" onClick={(event) => {
        event.preventDefault();
        document.getElementById('main')?.focus();
      }}>
        Skip to content
      </a>
      <header className="bar">
        <a className="brand" href="#overview">
          <img src="./icon.svg" alt="" width="30" height="30" />
          Password Security Auditor
        </a>
        <nav aria-label="Main">
          {SCREENS.map(([id, label]) => (
            <a key={id} href={`#${id}`} aria-current={screen === id ? 'page' : undefined}>
              {label}
            </a>
          ))}
        </nav>
      </header>
      {isDemo && (
        <p className="demo">Demo with fictional accounts. Do not enter real passwords on any website.</p>
      )}
      <main id="main" tabIndex={-1}>{content}</main>
    </>
  );
}
