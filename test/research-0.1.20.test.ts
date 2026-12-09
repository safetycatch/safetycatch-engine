// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// 0.1.20 research additions: eSIM activation codes, fake support numbers inside a real brand's page, fake developer
// interviews, hotel-booking card checks, "I reported your account by mistake", global Git hooks. Every input is
// written for these tests (defanged hosts, made-up numbers); each block also lists honest inputs that must stay quiet.

import assert from 'node:assert/strict';
import { describe, test } from 'node:test';

import { analyzeCommand, analyzeMessage, analyzeQrPayload, analyzeUrl } from '../src/index.ts';

const ids = (v: { findings: ReadonlyArray<{ ruleId: string }> }): string[] => v.findings.map((f) => f.ruleId);

describe('0.1.20 eSIM activation codes', () => {
  test('an LPA code is a medium eSIM finding naming the server, without the secret part', () => {
    const v = analyzeQrPayload('LPA:1$smdp.example.invalid$K2-ABCDE-FGHIJ-KLMNO');
    const f = v.findings.find((x) => x.ruleId === 'qr.esim-activation');
    assert.ok(f, ids(v).join());
    assert.equal(f.severity, 'medium');
    assert.equal(v.meta?.['type'], 'esim');
    assert.match(f.detail, /smdp\.example\.invalid/);
    assert.ok(!JSON.stringify(v).includes('K2-ABCDE'), 'the matching id must not be echoed');
  });
  test('a malformed LPA code still warns, with an unknown provider', () => {
    const v = analyzeQrPayload('lpa:garbage');
    assert.ok(ids(v).includes('qr.esim-activation'));
  });
  for (const text of [
    'Dear customer, your SIM will be blocked today. Upgrade your SIM to eSIM now: hxxps://esim-upgrade.example.invalid',
    'Your eSIM activation is pending. Click the link to scan the code: https://esim-activate.example.invalid/go',
  ]) {
    test(`eSIM lure with a link is an account scare: ${text.slice(0, 40)}`, () => {
      const v = analyzeMessage(text);
      assert.ok(['high', 'critical'].includes(v.level), `${v.level} ${ids(v).join()}`);
    });
  }
  test('an honest operator note about eSIM support gets no warning', () => {
    const v = analyzeMessage('Good news: eSIM is now available on all our plans. Visit any of our stores to find out more.');
    assert.equal(v.level, 'safe', ids(v).join());
  });
});

describe('0.1.20 fake support numbers placed in a real brand page', () => {
  for (const url of [
    'https://www.netflix.com/search?q=Call%20Netflix%20Support%20%2B1-888-555-0199',
    'https://www.paypal.com/us/smarthelp/search?q=paypal+customer+service+toll+free+1+(888)+555+0123+call+now',
    'https://support.microsoft.com/en-us/search/results?query=Microsoft%20Tech%20Support%20Helpline%201-800-555-0147',
  ]) {
    test(`flags ${url.slice(8, 40)}`, () => {
      const v = analyzeUrl(url);
      assert.ok(ids(v).includes('url.brand-site-injected-phone'), ids(v).join());
      assert.equal(v.level, 'high');
    });
  }
  for (const url of [
    'https://www.netflix.com/search?q=stranger%20things',
    'https://www.paypal.com/us/smarthelp/contact-us',
    'https://www.amazon.com/s?k=amazon+customer+service+phone+number',
    'https://www.paypal.com/signin?returnUri=%2Fmyaccount%2Fsummary&ref=support_1234567890',
    'https://www.amazon.com/dp/B0CHX1W1XY?ref=ppx_yo2ov_dt_b_fed_asin_title&th=1&psc=1&order=112-1234567-1234567',
    'https://example.com/?q=call+support+1-888-555-0199',
  ]) {
    test(`quiet on ${url.slice(8, 60)}`, () => {
      assert.ok(!ids(analyzeUrl(url)).includes('url.brand-site-injected-phone'));
    });
  }
});

describe('0.1.20 fake developer interviews', () => {
  for (const text of [
    'Hi! I am a recruiter at a Web3 startup. We have a senior blockchain developer role for you. As part of the interview process, please clone the repo from https://bitbucket.example.invalid/acme/test-task and run npm install and npm start, then fix the bug in the wallet page.',
    'Thanks for your time today. For the technical assessment, please download the project from github.com/acme-labs/assessment, run the project locally on your machine and send us a screenshot.',
    'We were impressed by your profile. Next step is a take-home task: git clone the repository below and run yarn start.',
  ]) {
    test(`combination: ${text.slice(0, 50)}`, () => {
      const v = analyzeMessage(text);
      assert.ok(ids(v).includes('msg.combo.interview-run-code'), ids(v).join());
      assert.ok(['medium', 'high', 'critical'].includes(v.level));
    });
  }
  for (const text of [
    'Our technical interview will be a live coding session over video. No preparation needed.',
    'To build the docs, run npm install and then npm run docs.',
    'Can you clone the repo and run the tests before the release on Friday?',
  ]) {
    test(`no combination: ${text.slice(0, 50)}`, () => {
      assert.ok(!ids(analyzeMessage(text)).includes('msg.combo.interview-run-code'));
    });
  }
});

describe('0.1.20 hotel booking card checks', () => {
  const scams: Array<[string, string]> = [
    ['en', 'Dear guest, your reservation will be cancelled within 12 hours unless you verify your card here: https://booking-confirm.example.invalid/r/88123'],
    ['en', 'Please confirm your payment details within 24 hours or your booking will be cancelled.'],
    ['es', 'Estimado huésped, su reserva será cancelada si no verifica su tarjeta en las próximas 12 horas.'],
    ['fr', 'Votre réservation sera annulée si vous ne confirmez pas votre carte bancaire dans les 12 heures.'],
    ['de', 'Ihre Buchung wird storniert, wenn Sie Ihre Kreditkarte nicht innerhalb von 12 Stunden bestätigen.'],
    ['it', 'La sua prenotazione sarà cancellata se non verifica la sua carta entro 12 ore.'],
    ['pt', 'Sua reserva será cancelada se você não confirmar o seu cartão em 12 horas.'],
    ['nl', 'Uw reservering wordt geannuleerd als u uw kaart niet binnen 12 uur bevestigt.'],
  ];
  for (const [lang, text] of scams) {
    test(`${lang}: ${text.slice(0, 45)}`, () => {
      assert.ok(ids(analyzeMessage(text)).includes('msg.booking-card-check'));
    });
  }
  test('with an unofficial link it is high', () => {
    assert.equal(analyzeMessage(scams[0]![1]).level, 'high');
  });
  for (const text of [
    'Your reservation at Hotel Example is confirmed. Free cancellation until 12 May.',
    'Your booking was cancelled at your request. The refund will reach your card in 5 days.',
  ]) {
    test(`quiet: ${text.slice(0, 45)}`, () => {
      assert.ok(!ids(analyzeMessage(text)).includes('msg.booking-card-check'));
    });
  }
});

describe('0.1.20 "I reported your account by mistake"', () => {
  for (const text of [
    'yo sorry bro i accidentally reported your discord account, talk to this admin so you dont get banned: @mod_helper',
    'Hey, I think I reported you by mistake on Steam. Contact Steam support agent Mike to fix it before your account gets banned.',
  ]) {
    test(`flags: ${text.slice(0, 45)}`, () => {
      assert.ok(ids(analyzeMessage(text)).includes('msg.accidental-report'));
    });
  }
  test('quiet on an ordinary report', () => {
    assert.ok(!ids(analyzeMessage('I reported your bug to the developers, they will fix it next week.')).includes('msg.accidental-report'));
  });
});

describe('0.1.20 global Git hooks', () => {
  for (const cmd of [
    'git config --global init.templateDir ~/.git-templates',
    'git config --global core.hooksPath /home/user/.config/hooks',
    'git config init.templatedir ~/.tpl --global',
    'git config --system --add core.hooksPath C:\\ProgramData\\hooks',
  ]) {
    test(`medium: ${cmd}`, () => {
      const v = analyzeCommand(cmd);
      assert.ok(ids(v).includes('cmd.git-global-hooks'), ids(v).join());
    });
  }
  for (const cmd of ['git config core.hooksPath .husky', 'git config --global user.name "Example"', 'git config --global --get init.templateDir']) {
    test(`quiet: ${cmd}`, () => {
      assert.ok(!ids(analyzeCommand(cmd)).includes('cmd.git-global-hooks'));
    });
  }
});
