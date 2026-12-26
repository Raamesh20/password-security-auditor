import { Eye, EyeSlash } from '@phosphor-icons/react';
import { useEffect, useState } from 'react';
import { api, demoData, isDemo } from '../api';
import type { CheckResult } from '../types';

const CARDS = [1, 10, 100, 1000];
const YEAR = 86400 * 365.25;
/** Log scale from one second to a billion years. */
const barWidth = (seconds: number) =>
  Math.max(1, Math.min(100, (Math.log10(Math.max(1, seconds)) / Math.log10(1e9 * YEAR)) * 100));

export function Check() {
  const [password, setPassword] = useState('');
  const [examples, setExamples] = useState<string[]>([]);
  const [visible, setVisible] = useState(isDemo);
  const [cards, setCards] = useState(1);
  // The password this leak check was asked for. Editing the text cancels it.
  const [leakFor, setLeakFor] = useState<string | null>(null);
  const [result, setResult] = useState<{ password: string; data: CheckResult } | null>(null);
  const [error, setError] = useState('');

  useEffect(() => {
    if (!isDemo) return;
    void demoData().then((data) => {
      setExamples(data.checks.map((c) => c.password));
      setPassword(data.checks[0]!.password);
    });
  }, []);

  const withLeaks = isDemo || (leakFor !== null && leakFor === password);
  useEffect(() => {
    if (!password) return;
    const controller = new AbortController();
    const timer = setTimeout(() => {
      api.check(password, withLeaks, cards, controller.signal).then(
        (data) => {
          if (controller.signal.aborted) return;
          setResult({ password, data });
          setError('');
        },
        (problem: Error) => !controller.signal.aborted && setError(problem.message),
      );
    }, withLeaks ? 0 : 250);
    return () => {
      clearTimeout(timer);
      controller.abort();
    };
  }, [password, withLeaks, cards]);

  const shown = password && result?.password === password ? result.data : null;
  const breach = shown?.breach;

  return (
    <>
      <h1>How would an attacker guess it?</h1>
      {isDemo ? (
        <fieldset className="choices">
          <legend>Example password</legend>
          {examples.map((example) => (
            <label key={example}>
              <input type="radio" name="example" checked={password === example}
                onChange={() => setPassword(example)} />
              <code>{example}</code>
            </label>
          ))}
        </fieldset>
      ) : (
        <form className="entry" onSubmit={(event) => { event.preventDefault(); setLeakFor(password); }}>
          <label className="field">
            Password to check
            <span className="reveal">
              <input type={visible ? 'text' : 'password'} value={password} maxLength={1000}
                autoComplete="off" spellCheck={false} onChange={(event) => setPassword(event.target.value)} />
              <button type="button" onClick={() => setVisible(!visible)}
                aria-label={visible ? 'Hide password' : 'Show password'}>
                {visible ? <EyeSlash size={20} aria-hidden /> : <Eye size={20} aria-hidden />}
              </button>
            </span>
          </label>
          <button className="primary" disabled={!password}>Check for leaks</button>
        </form>
      )}
      <p className="error" role="alert">{error}</p>

      {!password && <p className="sub">Type a password to see its weak points. It stays on this computer.</p>}
      {shown && breach && (
        <div className="split">
          <section>
            <p className={`verdict ${shown.band}`} aria-live="polite">
              {shown.label}
              <span>
                {breach.status === 'found' && `Seen ${breach.count.toLocaleString('en')} times in known leaks`}
                {breach.status === 'not_found' && 'Not found in known leaks'}
                {breach.status === 'unknown' && 'Leak lookup failed, so this is not confirmed safe'}
                {breach.status === 'skipped' && 'Not checked for leaks yet'}
              </span>
            </p>
            <h2>What an attacker sees</h2>
            <ol className="segments">
              {shown.segments.map((segment) => {
                const part = [...password].slice(segment.start, segment.end);
                return (
                  <li key={segment.start} className={segment.kind === 'random' ? 'unknown' : 'known'}>
                    <code>{visible ? part.join('').replaceAll(' ', '\u00a0') : '•'.repeat(part.length)}</code>
                    <span>{segment.explanation}</span>
                  </li>
                );
              })}
            </ol>
            <h2>What to do</h2>
            <ul className="advice">{shown.advice.map((tip) => <li key={tip}>{tip}</li>)}</ul>
          </section>
          <section>
            <h2>Time to crack, by how the site stores it</h2>
            <fieldset className="choices compact">
              <legend>Attacker's graphics cards</legend>
              {CARDS.map((count) => (
                <label key={count}>
                  <input type="radio" name="cards" checked={cards === count} onChange={() => setCards(count)} />
                  {count.toLocaleString('en')}
                </label>
              ))}
            </fieldset>
            <ul className="times">
              {shown.attack.map((row) => (
                <li key={row.id}>
                  <span>{row.name}</span><b>{row.display}</b>
                  <i style={{ width: `${barWidth(row.seconds)}%` }}
                    className={row.seconds < 86400 * 30 ? 'fast' : row.seconds < YEAR * 100 ? 'mid' : 'slow'} />
                  <small>{row.basis === 'measured' && 'Measured speed. '}{row.note}.</small>
                </li>
              ))}
            </ul>
            <p className="note">
              {breach.status === 'found' && 'A leaked password is tried first, so real times are far shorter. '}
              Bars use a log scale up to a billion years. Speeds are for the RTX 4090, from
              the <a href={shown.speed_source} target="_blank" rel="noreferrer">public hashcat benchmark</a>.
            </p>
          </section>
        </div>
      )}
    </>
  );
}
