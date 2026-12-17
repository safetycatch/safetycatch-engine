// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0

import type { RiskLevel, Verdict } from './types.ts';

const EXIT: Readonly<Record<RiskLevel, number>> = { safe: 0, low: 0, medium: 1, high: 2, critical: 2 };

/**
 * The CLI's exit code for a verdict: 0 safe/low, 1 medium, 2 high/critical, and (0.1.36) 3 when the check could
 * not finish and found nothing serious, so a script can tell "incomplete" from "safe".
 */
export function exitCodeFor(v: Pick<Verdict, 'level' | 'meta'>): number {
  const code = EXIT[v.level] ?? 2;
  return code === 0 && v.meta?.['incomplete'] === true ? 3 : code;
}
