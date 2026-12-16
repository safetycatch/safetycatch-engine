// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// 0.1.35: a lure word in a UPI payee name has its own finding, which names the
// payee instead of calling it "the payment note".

import assert from 'node:assert/strict';
import { describe, test } from 'node:test';

import { analyzeQrPayload } from '../src/index.ts';

const find = (p: string, id: string) => analyzeQrPayload(p).findings.find((f) => f.ruleId === id);

describe('qr.upi-payee-lure', () => {
  test('names the payee, says money leaves the account, and is high', () => {
    const r = analyzeQrPayload('upi://pay?pa=x@upi&pn=Refund%20Desk&am=5000&cu=INR');
    assert.equal(r.level, 'high');
    const f = find('upi://pay?pa=x@upi&pn=Refund%20Desk&am=5000&cu=INR', 'qr.upi-payee-lure');
    assert.ok(f);
    assert.match(f.detail, /payee is called "Refund Desk"/);
    assert.match(f.detail, /sends money from your account/);
    assert.doesNotMatch(f.detail, /payment note/);
  });

  test('KYC and cashback payee names are caught', () => {
    assert.ok(find('upi://pay?pa=x@upi&pn=KYC%20Update&am=10', 'qr.upi-payee-lure'));
    assert.ok(find('upi://pay?pa=x@upi&pn=Cashback%20Team', 'qr.upi-payee-lure'));
  });

  test('a lure in the note keeps the note wording and is not reported twice', () => {
    const r = analyzeQrPayload('upi://pay?pa=x@upi&pn=Refund%20Desk&tn=Cashback%20credit');
    const ids = r.findings.map((f) => f.ruleId);
    assert.ok(ids.includes('qr.upi-receive-lure'));
    assert.ok(!ids.includes('qr.upi-payee-lure'));
    assert.match(r.findings.find((f) => f.ruleId === 'qr.upi-receive-lure')!.detail, /payment note says "Cashback credit"/);
  });

  test('shop and personal names stay quiet', () => {
    for (const p of ['upi://pay?pa=shop@upi&pn=Gift%20Corner&am=250', 'upi://pay?pa=ramesh@upi&pn=Ramesh%20Kumar', 'upi://pay?pa=a@upi&pn=Rewardz%20Cafe']) {
      assert.equal(find(p, 'qr.upi-payee-lure'), undefined, p);
      assert.equal(analyzeQrPayload(p).level, 'low', p);
    }
  });
});
