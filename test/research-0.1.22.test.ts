// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// 0.1.22: fake police and government agents who leave a number to call ("your phone number has been linked to
// fraudulent activity overseas ... call us back at ..."). 0.1.21 rated these medium because no combination joined a
// threat with a number to call. Every input is written for these tests (made-up 555 numbers); honest messages with a
// number to call, or with an official-sounding notice and no number, must not become high.

import assert from 'node:assert/strict';
import { describe, test } from 'node:test';

import { analyzeMessage } from '../src/index.ts';

const ids = (v: { findings: ReadonlyArray<{ ruleId: string }> }): string[] => v.findings.map((f) => f.ruleId);

describe('0.1.22 police or government threat plus a number to call', () => {
  for (const text of [
    'This is Agent Miller from the Federal Trade Commission. Your phone number has been linked to fraudulent activity overseas and will be deactivated within 24 hours. Call us back at 202-555-0143.',
    'This is Agent Miller from the Federal Trade Commission. Your phone number has been linked to fraudulent activity overseas. Please call us back at (202) 555-0143 to avoid suspension.',
    'FTC notice: your SSN has been flagged in a money laundering investigation. Call back immediately at 1-888-555-0143.',
    'Your phone number has been linked to fraud. Call 202-555-0143 now.',
    'You missed jury duty and a bench warrant has been issued. Call the clerk at 555-555-0100 today to pay the fine.',
    'Customs has seized a parcel in your name containing illegal passports. Contact officer Rao on +1 555 555 0100.',
    'Su número está vinculado a una denuncia penal. Llame al 555 555 0100 hoy.',
  ]) {
    test(`high: ${text.slice(0, 60)}`, () => {
      const v = analyzeMessage(text);
      assert.ok(ids(v).includes('msg.combo.authority-callback'), ids(v).join());
      assert.equal(v.level, 'high');
    });
  }

  for (const text of [
    'Your appointment is confirmed for Tuesday. Call 555-555-0100 to reschedule.',
    'Jury service reminder: please report to the courthouse on Monday at 9am. Questions? Call 555-555-0100.',
    'Police are investigating a burglary on Elm Street. Anyone with information can call 555-555-0100.',
    'Your phone number has been linked to fraudulent activity overseas.',
  ]) {
    test(`not high: ${text.slice(0, 60)}`, () => {
      const v = analyzeMessage(text);
      assert.ok(!ids(v).includes('msg.combo.authority-callback'), ids(v).join());
      assert.notEqual(v.level, 'high');
    });
  }

  // "linked to your account" is not a crime: the new combination stays quiet. (The text is still high through the older
  // msg.combo.threat-callback, because "call us if this was not you" is also how account-takeover scams are worded.)
  test('"your number has been linked to your account" is not a police threat', () => {
    const v = analyzeMessage('Your new phone number has been linked to your account. Call 555-555-0100 if this was not you.');
    assert.ok(!ids(v).includes('msg.combo.authority-callback'), ids(v).join());
    assert.ok(!ids(v).includes('msg.authority-threat'), ids(v).join());
  });
});
