export type Category = 'email' | 'money' | 'work' | 'social' | 'shopping' | 'other';
export type Band = 'leaked' | 'very_weak' | 'weak' | 'fair' | 'strong' | 'very_strong';
export type BreachStatus = 'found' | 'not_found' | 'unknown' | 'skipped';
export type Via = 'same' | 'similar' | 'reset';

export interface Account {
  id: number;
  name: string;
  host: string;
  username: string;
  category: Category;
  category_label: string;
  score: number;
  band: Band;
  band_label: string;
  length: number;
  breach: BreachStatus;
  breach_count: number;
  reused: boolean;
  similar: boolean;
  reach: number;
  risk: number;
}

export interface Links {
  same: number[][];
  similar: number[][];
  resets: { inbox: number; accounts: number[] }[];
}

export interface RiskModel {
  leaked: number;
  reused: number;
  similar: number;
  band: Record<Band, number>;
  reach_each: number;
  reach_max: number;
  category: Record<Category, number>;
}

export interface Audit {
  health: number;
  accounts: Account[];
  plan: number[];
  links: Links;
  summary: {
    total: number;
    skipped: number;
    leaked: number;
    breach_unknown: number;
    breach_skipped: number;
    reused: number;
    similar: number;
    weak: number;
    worst_reach: number;
  };
  model: RiskModel;
}

export interface CheckResult {
  score: number;
  band: Band;
  label: string;
  guesses_log10: number;
  length: number;
  segments: { start: number; end: number; kind: string; explanation: string }[];
  advice: string[];
  breach: { status: BreachStatus; count: number };
  attack: { id: string; name: string; basis: string; note: string; seconds: number; display: string }[];
  speed_source: string;
}

export interface Policy {
  min_length: number;
  max_length: number;
  mfa_required: boolean;
  composition_rules: boolean;
  expiry_days: number;
  blocklist: boolean;
  hints: boolean;
  security_questions: boolean;
  allows_paste: boolean;
  allows_all_characters: boolean;
  checks_whole_password: boolean;
  failed_attempt_limit: number;
  storage: string;
}

export interface PolicyResult {
  findings: {
    id: string;
    title: string;
    level: 'SHALL' | 'SHOULD';
    section: string;
    passed: boolean;
    why: string;
    fix: string | null;
  }[];
  passed: number;
  total: number;
  failed_required: number;
  failed_recommended: number;
  source: string;
}

export interface GenerateOptions {
  kind: 'password' | 'passphrase';
  length: number;
  lower: boolean;
  upper: boolean;
  digits: boolean;
  symbols: boolean;
  avoid_ambiguous: boolean;
  words: number;
  separator: string;
  capitalise: boolean;
}
