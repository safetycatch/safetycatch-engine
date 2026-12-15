// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// 0.1.30, second part of the audit "SafetyCatch code audit round 2": scam texts that need no link.
// - a fraud alert that asks for YES or NO and promises a phone call;
// - an "auto-debit" notice with a number to call;
// - a fine or toll notice that says to scan a QR code;
// - a dial code that forwards calls (*21*number#), alone and with a story;
// - "my phone is broken, send me 400".
// Every text was written for this test; phone numbers use the 555-01xx range.

import assert from 'node:assert/strict';
import { describe, test } from 'node:test';

import { analyzeMessage } from '../src/index.ts';

const msg = (text: string) => analyzeMessage(text, { channel: 'sms' });
const ids = (text: string): string[] => msg(text).findings.map((f) => f.ruleId);
const FORWARD = ['*21*', '5550100123', '#'].join('');

describe('0.1.30 fraud alert with a reply and a promised call', () => {
  test('both halves together are medium', () => {
    const v = msg('FRAUD ALERT: Did you attempt a purchase of $1,249.00 at an electronics shop? Reply YES or NO. A fraud specialist will call you shortly.');
    assert.ok(v.findings.some((f) => f.ruleId === 'msg.combo.fraud-alert-reply'));
    assert.equal(v.level, 'medium');
  });

  test('a real card alert (the first half alone) stays quiet', () => {
    for (const text of [
      'Did you use card ending 4821 for $12.50 at a coffee shop? Reply YES or NO. Reply STOP to opt out.',
      'Reply YES to confirm your appointment on Tuesday at 10:30.',
      'Reply Y or N: are you coming to dinner on Friday?',
    ]) {
      assert.equal(msg(text).level, 'safe', text);
    }
  });

  test('"we will call you" alone stays quiet', () => {
    for (const text of ['Thanks for your order. We will call you shortly to arrange delivery.', 'The surgery will call you with the results.']) assert.equal(msg(text).level, 'safe', text);
  });
});

describe('0.1.30 auto-debit notice with a number to call', () => {
  test('auto-debit plus "to cancel call" is high', () => {
    const v = msg('Notice: an auto-debit of $349.99 for your antivirus plan will be processed today. To cancel call (888) 555-0142.');
    assert.ok(v.findings.some((f) => f.ruleId === 'msg.combo.charge-callback'), JSON.stringify(ids('x')));
    assert.equal(v.level, 'high');
  });

  test('a recurring payment that "was set up", with a number, is high', () => {
    assert.ok(ids('A recurring payment of 499.00 was set up on your account. If you did not authorize this, call 888 555 0142 immediately.').includes('msg.combo.charge-callback'));
  });

  test('an ordinary payment reminder stays quiet', () => {
    for (const text of ['Your automatic payment is scheduled for the 5th.', 'Thanks! Your recurring payment to the gym was set up.', 'Reminder: your electricity bill is due on Friday.']) assert.equal(msg(text).level, 'safe', text);
  });
});

describe('0.1.30 fines and tolls paid by QR code', () => {
  test('a traffic violation with a QR code is high', () => {
    const v = msg('Notice: you have an outstanding traffic violation. Scan the QR code to pay before the penalty increases.');
    assert.ok(v.findings.some((f) => f.ruleId === 'msg.combo.fine-qr'));
    assert.equal(v.level, 'high');
  });

  test('the other word order is read too', () => {
    assert.ok(ids('Parking fine unpaid. Use the attached QR code to settle it today.').includes('msg.combo.fine-qr'));
    assert.ok(ids('Your speeding ticket is still outstanding. Scan the QR code below.').includes('msg.combo.fine-qr'));
  });

  test('Spanish and French forms', () => {
    assert.ok(ids('Tiene una multa de tráfico pendiente. Escanee el código QR para pagar.').includes('msg.combo.fine-qr'));
    assert.ok(ids('Tiene una multa de trafico pendiente. Escanee el codigo QR para pagar.').includes('msg.combo.fine-qr'));
  });

  test('everyday QR codes stay quiet', () => {
    for (const text of [
      'Scan the QR code on the menu to order.',
      'Your parcel is in locker 14. Scan the QR code at the locker to open it.',
      'Scan the QR code at the gate to board. Have a good flight!',
      'I got a parking ticket today, so annoying.',
    ]) {
      assert.equal(msg(text).level, 'safe', text);
    }
  });

  test('a fine without a QR code keeps its old level', () => {
    assert.equal(msg('You have an unpaid parking ticket.').level, 'low');
  });
});

describe('0.1.30 dial codes that forward calls', () => {
  test('the code with a number is medium alone and says how to undo it', () => {
    const v = msg(`Dial ${FORWARD} to confirm.`);
    const f = v.findings.find((x) => x.ruleId === 'msg.ussd-forward');
    assert.ok(f);
    assert.equal(v.level, 'medium');
    assert.match(f.detail, /##002#/);
  });

  test('with a parcel or blocked-SIM story it is high', () => {
    for (const text of [`Your parcel could not be delivered. To reschedule the delivery dial ${FORWARD} now.`, `Your SIM will be blocked today. Dial ${['*401*', '5550100123'].join('')} to keep your number active.`]) {
      const v = msg(text);
      assert.ok(v.findings.some((x) => x.ruleId === 'msg.combo.call-forward-lure'), text);
      assert.equal(v.level, 'high', text);
    }
  });

  test('ordinary star codes and discount codes stay quiet', () => {
    for (const text of ['Dial *123# for your balance.', 'Use code *SAVE20* at checkout.', 'Dial ##002# to cancel call forwarding.', 'Top up: *141*1234567890123456#', 'Rate us 5* on the app!', 'Call 555-0100 *before* 5pm']) {
      assert.ok(!ids(text).includes('msg.ussd-forward'), text);
    }
  });
});

describe('0.1.30 broken phone plus money', () => {
  test('the excuse with a request for money is high', () => {
    for (const text of [
      'Hi, my phone is broken so this is a temporary number. Can you send me 400 today, I will pay you back',
      'Hey its me, I am on a friends phone. Can you lend me $250, I will explain later',
      'My phone got stolen. I need money for a new one, can you transfer the money to this account',
    ]) {
      const v = msg(text);
      assert.ok(v.findings.some((x) => x.ruleId === 'msg.combo.phone-excuse-money'), `${text} -> ${v.findings.map((x) => x.ruleId).join(',')}`);
      assert.equal(v.level, 'high', text);
    }
  });

  test('a broken phone without money stays quiet', () => {
    for (const text of ['My phone died, can you pick me up at 5?', 'My phone is broken, I will call you from the landline tonight.', 'Using a temporary number this week, the old one is back on Monday.']) {
      assert.equal(msg(text).level, 'safe', text);
    }
  });

  test('"send me" without money stays quiet', () => {
    for (const text of ['Send me 20 photos from the trip', 'Can you send me 3 copies of the form?', 'Send me 15 minutes before you arrive']) {
      assert.ok(!ids(text).includes('msg.money-request'), text);
    }
  });
});
