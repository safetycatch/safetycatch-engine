// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// 0.1.25 research addition: the code-relay guard ("what is this code for?"). Lighthouse toll and parcel kits,
// WhatsApp "GhostPairing" (Gen Digital, Dec 2025) and fake Apple support all end with the victim typing a
// genuine code into the criminal's page. The company's own code message says what the code really does.
//
// Genuine wording used below, where it could be confirmed (research notes, 2026-12-10): Google's issuer
// template "Enter 123456 to verify your [bank name] card for Google Wallet"; WhatsApp's registration SMS
// "Your WhatsApp code: 591-059 ... Don't share this code with others"; Apple's "Your Apple Account Code is:
// ... Don't share it with anyone." with the domain-bound line "@apple.com #123456 %apple.com"; WhatsApp's
// linking codes are 8 characters shown as XXXX-XXXX. The other messages are written for these tests in the
// usual wording of such messages (555 numbers, example.test hosts); they are not real messages.

import assert from 'node:assert/strict';
import { describe, test } from 'node:test';

import { analyzeMessage, analyzePageText, localize, readCodeMessage } from '../src/index.ts';

const ids = (v: { findings: ReadonlyArray<{ ruleId: string }> }): string[] => v.findings.map((f) => f.ruleId);

/** Genuine code messages and the purpose each one states. */
const GENUINE: Array<[string, string]> = [
  ['Enter 482913 to verify your Example Bank card for Google Wallet.', 'wallet'],
  ['Chase: Your one-time code to add your card ending 4821 to Apple Pay is 382910. Never share this code. If you did not request this, call 1-800-555-0142.', 'wallet'],
  ['NatWest: 771204 is your one-time passcode. Only use it if you are activating Apple Pay or Google Pay. Never share it.', 'wallet'],
  ['Use 482913 to add your card to Samsung Wallet. If this was not you, call us on 0800 555 0142.', 'wallet'],
  ["Your WhatsApp code: 591-059. Don't share this code with others", 'register'],
  ['<#> Your WhatsApp Business code: 123-456. Don\'t share this code with others', 'register'],
  ['Your Signal verification code: 482-913. Do not share this code.', 'register'],
  ['Your Apple Account Code is: 482913. Don\'t share it with anyone.\n\n@apple.com #482913 %apple.com', 'sign-in'],
  ['G-482913 is your Google verification code.', 'sign-in'],
  ['Telegram code: 48291. Do not give this code to anyone, even if they say they are from Telegram! This code can be used to log in to your Telegram account.', 'sign-in'],
  ['Use 4829 as Microsoft account security code. Do not share it.', 'sign-in'],
  ['Enter code to link new device: K7QX-9M2D. Only enter it if you are linking WhatsApp Web yourself.', 'device-link'],
  ['482913 is your Microsoft account password reset code', 'reset'],
  ['OTP for txn of Rs 5,000.00 at AMAZON on HDFC Bank card xx1234 is 482913. Valid for 5 mins. Do not share it with anyone.', 'payment'],
  ['Your 3-D Secure code for a purchase of EUR 49.99 at SHOPNAME is 552910. Never share this code.', 'payment'],
  ['Your SIM swap verification code is 830412. If you did not request it, call 0800 555 0199 from another phone.', 'sim-change'],
  ['Your verification code is 482913. Do not share it.', 'generic'],
  ['Tu código de WhatsApp: 123-456. No compartas este código con nadie.', 'register'],
  ['Seu código do WhatsApp: 123-456. Não compartilhe este código.', 'register'],
  ['Utilisez le code 482913 pour ajouter votre carte à Apple Pay. Ne le partagez jamais.', 'wallet'],
  ['Kode verifikasi Anda 482913. Jangan berikan kode ini kepada siapa pun.', 'generic'],
  ['Uw verificatiecode is 482913. Deel deze code met niemand.', 'generic'],
];

describe('0.1.25 code purpose', () => {
  for (const [text, purpose] of GENUINE) {
    test(`${purpose}: ${text.slice(0, 50)}`, () => {
      const code = readCodeMessage(text);
      assert.equal(code?.purpose, purpose, JSON.stringify(code));
      const v = analyzeMessage(text);
      assert.notEqual(v.level, 'high', `${text}: ${ids(v).join(',')}`);
      assert.notEqual(v.level, 'critical');
      assert.ok(ids(v).includes(`msg.code.${purpose}`), ids(v).join(','));
      assert.deepEqual(v.meta?.['code'], code);
    });
  }

  test('the wallet code with "if this was not you, call" is no longer an account scare', () => {
    const v = analyzeMessage(GENUINE[1]?.[0] ?? '');
    assert.equal(v.level, 'medium');
    assert.ok(!ids(v).includes('msg.combo.threat-callback'), ids(v).join(','));
    assert.ok(v.advice.some((a) => a.includes('printed on your card')), v.advice.join(' | '));
  });

  test('reads card, amount, shop, issuer and the domain-bound line', () => {
    assert.deepEqual(readCodeMessage(GENUINE[1]?.[0] ?? ''), { purpose: 'wallet', code: '382910', doNotShare: true, issuer: 'Chase', cardEnding: '4821' });
    const pay = readCodeMessage(GENUINE[13]?.[0] ?? '');
    assert.equal(pay?.amount, 'Rs 5,000.00');
    assert.equal(pay?.merchant, 'AMAZON');
    assert.equal(pay?.issuer, 'HDFC Bank');
    assert.equal(pay?.cardEnding, '1234');
    const apple = readCodeMessage(GENUINE[7]?.[0] ?? '');
    assert.equal(apple?.boundDomain, 'apple.com');
    assert.equal(apple?.issuer, 'Apple');
  });

  test('scams that copy a code message keep their own warnings', () => {
    const v = analyzeMessage('Your account has been suspended. Call 1-888-555-0199 now. Your code is 123456');
    assert.equal(v.level, 'high');
    assert.ok(ids(v).includes('msg.combo.threat-callback'));
    const ask = analyzeMessage('Hi, I accidentally sent my code to your number, can you send it to me please?');
    assert.ok(ids(ask).includes('msg.otp-request'));
  });

  test('promo codes, postcodes, tracking numbers and phone numbers are not security codes', () => {
    for (const text of [
      'Use promo code 2024 for 20% off today!',
      'Your parcel will arrive Tuesday. Pin code 110001.',
      'Your tracking code is 12345678.',
      'Call us on 0800 555 0142 between 9:00 and 17:00.',
      'Your order 48291375 has shipped.',
      'Meeting moved to 14:30 on 12/12/2026.',
    ]) {
      assert.equal(readCodeMessage(text), undefined, text);
      assert.ok(!ids(analyzeMessage(text)).some((id) => id.startsWith('msg.code.')), text);
    }
  });

  test('code findings are translated', () => {
    const v = localize(analyzeMessage(GENUINE[0]?.[0] ?? ''), 'es');
    assert.ok(v.findings.some((f) => f.title.includes('billetera')), JSON.stringify(v.findings));
  });

  test('readCodeMessage never throws', () => {
    assert.equal(readCodeMessage(undefined as unknown as string), undefined);
    assert.equal(readCodeMessage('x'.repeat(200_000)), undefined);
  });
});

describe('0.1.25 code-relay pages', () => {
  const relay: Array<[string, string]> = [
    ['Facebook Photo Viewer. Verify to view the photo. Enter your phone number. Open WhatsApp on your phone and enter this code in WhatsApp: K7QX-9M2D', 'page.combo.code-relay-link'],
    ['Shared album. Log in to view this content. Open WhatsApp, tap Settings, Linked devices, Link a device, then Link with phone number instead.', 'page.combo.code-relay-link'],
    ['Vote for Maria in the school dance contest! Open Telegram and type the code below to confirm your vote: 4KD9-2XQ7', 'page.combo.code-relay-link'],
    ['Enter your phone number. Then open WhatsApp and enter this code in WhatsApp: R3TB-8KQW', 'page.combo.code-relay-phone'],
    ['E-ZPass: Pay your outstanding toll of $4.95. Your bank has sent a verification code to your phone. Enter the code to complete your toll payment.', 'page.combo.code-relay-bank'],
    ['Redelivery fee $1.99. Card number. Expiry date. CVV. Enter the code sent by your bank to confirm.', 'page.combo.code-relay-bank'],
    ['Apple Support. Case ID 102938475. Call 1-888-555-0123. Enter the code we sent to your phone to close the case.', 'page.combo.code-relay-case'],
    ['Introduce el código en tu WhatsApp para ver la foto. Verifica para ver la foto.', 'page.combo.code-relay-link'],
  ];
  for (const [text, id] of relay) {
    test(`high: ${text.slice(0, 50)}`, () => {
      const v = analyzePageText(text, { url: 'https://example.test/view' });
      assert.ok(ids(v).includes(id), ids(v).join(','));
      assert.equal(v.level, 'high');
    });
  }

  test('a code request alone is medium', () => {
    const v = analyzePageText('Your bank has sent you a verification code. Enter it below to confirm this purchase.');
    assert.equal(v.level, 'medium');
  });

  test('honest pages stay quiet', () => {
    for (const [text, url] of [
      ['How to use WhatsApp on your computer: open WhatsApp on your phone, tap Linked devices, then Link a device. You can also choose Link with phone number instead.', 'https://blog.example.test/whatsapp-web'],
      ['Enter code on phone. Link with phone number instead. Open WhatsApp on your phone, tap Linked devices, Link a device, then enter this code in WhatsApp.', 'https://web.whatsapp.com/'],
      ['Checkout. Your bank may ask you to confirm this payment with a one-time code.', 'https://shop.example.test/checkout'],
      ['We sent a code to your phone ending 1234. Enter it to finish signing in.', 'https://accounts.example.test/'],
      ['Pay your toll online. Card number, expiry date and CVV are required.', 'https://www.example.test/tolls'],
      ['Your case 102938475 is closed. Thank you for contacting Apple Support.', 'https://getsupport.apple.com/'],
    ] as const) {
      const v = analyzePageText(text, { url });
      assert.equal(v.level, 'safe', `${text}: ${ids(v).join(',')}`);
    }
  });
});
