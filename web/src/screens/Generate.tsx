import { useState } from 'react';
import { api } from '../api';
import type { GenerateOptions } from '../types';

const DEFAULTS: GenerateOptions = {
  kind: 'password', length: 20, lower: true, upper: true, digits: true, symbols: true,
  avoid_ambiguous: false, words: 5, separator: '-', capitalise: false,
};
const KINDS = [
  ['lower', 'Lowercase'], ['upper', 'Uppercase'], ['digits', 'Numbers'], ['symbols', 'Symbols'],
  ['avoid_ambiguous', 'Leave out look-alikes such as 0 and O'],
] as const;

export function Generate() {
  const [options, setOptions] = useState(DEFAULTS);
  const [result, setResult] = useState<{ value: string; bits: number } | null>(null);
  const [status, setStatus] = useState('');
  const [error, setError] = useState('');
  const set = (change: Partial<GenerateOptions>) => {
    setOptions({ ...options, ...change });
    setResult(null);
    setStatus('');
  };
  const phrase = options.kind === 'passphrase';

  const create = async () => {
    setError('');
    setStatus('');
    try {
      setResult(await api.generate(options));
    } catch (problem) {
      setError((problem as Error).message);
    }
  };
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(result!.value);
      setStatus('Copied. Paste it, then copy something else to clear it.');
    } catch {
      setStatus('Copy was blocked. Select the text and copy it yourself.');
    }
  };

  return (
    <div className="narrow">
      <h1>Create a new password</h1>
      <fieldset className="choices compact">
        <legend>Kind</legend>
        <label><input type="radio" name="kind" checked={!phrase} onChange={() => set({ kind: 'password' })} />Random characters</label>
        <label><input type="radio" name="kind" checked={phrase} onChange={() => set({ kind: 'passphrase' })} />Words you can remember</label>
      </fieldset>
      {phrase ? (
        <>
          <label className="field">Words: {options.words}
            <input type="range" min={4} max={12} value={options.words} onChange={(e) => set({ words: Number(e.target.value) })} />
          </label>
          <label className="tick">
            <input type="checkbox" checked={options.capitalise} onChange={(e) => set({ capitalise: e.target.checked })} />
            <span>Capitalise each word</span>
          </label>
        </>
      ) : (
        <>
          <label className="field">Length: {options.length}
            <input type="range" min={8} max={64} value={options.length} onChange={(e) => set({ length: Number(e.target.value) })} />
          </label>
          {KINDS.map(([key, label]) => (
            <label className="tick" key={key}>
              <input type="checkbox" checked={options[key]} onChange={(e) => set({ [key]: e.target.checked })} />
              <span>{label}</span>
            </label>
          ))}
        </>
      )}
      <button className="primary" onClick={() => void create()}>Generate</button>
      <p className="error" role="alert">{error}</p>
      {result && (
        <div className="output">
          <code>{result.value}</code>
          <p>{result.bits} bits of randomness{result.bits < 60 && '. Go longer for important accounts'}</p>
          <button onClick={() => void copy()}>Copy</button>
        </div>
      )}
      <p className="sub" role="status">{status}</p>
    </div>
  );
}
