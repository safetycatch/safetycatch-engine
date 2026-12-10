// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// 0.1.24 research addition: "tap your card on your phone" NFC-relay lures (NFCGate, SuperCard X, RatOn:
// Kaspersky 2026-01-13; WindRelay: Malwarebytes / Group-IB 2026-08-13). A fake bank caller or text has
// the victim install an app, hold the bank card against the phone and type the PIN. Every input is written
// for these tests from the vendors' descriptions (555 numbers, example.test hosts); no real lure texts are
// public. Honest inputs that must stay quiet are listed too.

import assert from 'node:assert/strict';
import { describe, test } from 'node:test';

import { analyzeMessage } from '../src/index.ts';

const ids = (v: { findings: ReadonlyArray<{ ruleId: string }> }): string[] => v.findings.map((f) => f.ruleId);

describe('0.1.24 NFC relay lures', () => {
  const scams: string[] = [
    'Bank security: install our Card Protect app from the link we sent, then tap your debit card on the back of your phone and enter your PIN to verify.',
    'Your card has been blocked. Call 0800 555 0142. Our agent will ask you to hold your card against your phone to reactivate it.',
    'Acerque su tarjeta al teléfono e introduzca su PIN en la aplicación para desbloquear su cuenta.',
    'Approchez votre carte de votre téléphone puis saisissez votre code dans l’application de sécurité.',
    'Encoste o seu cartão no celular e digite a senha no aplicativo que enviamos.',
    'Halten Sie Ihre Karte an Ihr Handy und geben Sie die PIN in der App ein.',
    'Avvicina la carta al telefono e inserisci il PIN nell’app della banca che ti abbiamo inviato.',
    'Houd uw bankpas tegen uw telefoon en voer uw pincode in de app in.',
    'Tempelkan kartu ATM ke hp lalu masukkan PIN di aplikasi.',
  ];
  for (const text of scams) {
    test(`high: ${text.slice(0, 50)}`, () => {
      const v = analyzeMessage(text);
      assert.ok(ids(v).includes('msg.combo.nfc-relay'), ids(v).join(','));
      assert.equal(v.level, 'high');
    });
  }

  test('the card tap alone is only low: wallet apps really ask for it', () => {
    const v = analyzeMessage('To add your card to Google Wallet, open the app and tap your card on the back of your phone when asked.');
    assert.ok(ids(v).includes('msg.nfc-card-tap'));
    assert.equal(v.level, 'low');
  });

  test('typing a PIN into an app is not enough on its own', () => {
    // (msg.credential-request, an older rule, rates this medium; the new signal adds nothing)
    const v = analyzeMessage('Enter your PIN in the app to see your card details.');
    assert.ok(!ids(v).some((id) => id.includes('nfc')), ids(v).join(','));
  });

  test('honest messages stay quiet', () => {
    for (const text of [
      'Your new card has arrived. Activate it in the banking app. Never tap your card on your phone for anyone who calls you.',
      'Tip: you can pay by holding your phone near the card reader at the till.',
      'Your passport chip can be read: hold the passport against the back of your phone in the ID app.',
    ]) {
      const v = analyzeMessage(text);
      assert.ok(!ids(v).includes('msg.combo.nfc-relay'), text);
      assert.equal(v.level, 'safe', `${text}: ${ids(v).join(',')}`);
    }
  });
});
