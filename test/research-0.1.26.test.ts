// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// 0.1.26 research addition: wider code-relay page rules, checked against honest pages that also ask for codes.
//
// Scam wording (research notes, 2026-12-11, "SafetyCatch code relay wording"): kits ask for the code "to verify the
// card" or "to confirm the payment" after a card form (Krebs 2025-04-10 and 2025-12-04; Lighthouse sells "OTP
// verification"); GhostPairing pages say "enter this in WhatsApp to confirm the login and see the photo" (Gen Digital
// 2025-12-15) and call the menu "Connected devices" (Kaspersky 2025-10-02); fake Telegram vote pages call themselves
// "Vote Verification System"; fake support asks for the code "to cancel the transactions" or "to close out this
// ticket". Full kit pages were not available as text, so the pages below are written for these tests in that wording.
//
// Honest wording (same notes): on honest checkouts the bank's code box is inside the bank's or the payment
// provider's frame, whose text is not part of the shop's page; official toll and postal sites do not ask for a
// text-message code (DHL Express, on dhl.com, does for duties). Indian "native OTP" puts the real bank code on the
// shop's own page; Apple Support asks for a Support PIN; T-Mobile tells you to give a port-out PIN to the new carrier.
// Hosts are made up (.example, .test) unless a company's own site is the point of the case.

import assert from 'node:assert/strict';
import { describe, test } from 'node:test';

import { analyzePageText } from '../src/index.ts';

const relay = (text: string, url = 'https://pay-now.example/'): string[] =>
  analyzePageText(text, { url }).findings.map((f) => f.ruleId).filter((id) => id.startsWith('page.code-relay.') || id.startsWith('page.combo.code-relay-'));
const levelOf = (text: string, url = 'https://pay-now.example/'): string => analyzePageText(text, { url }).level;

describe('0.1.26 code-relay pages', () => {
  const SCAMS: Array<[string, string]> = [
    ['Unpaid toll balance: $6.99. Card number. Expiry date. CVV. To verify your card, your bank will send you a verification code. Enter the code below.', 'page.combo.code-relay-card-otp'],
    ['E-ZPass. Outstanding toll. Name on card. Card number. We have sent a verification code to your phone number ending in 4821. Enter the 6-digit code to confirm the payment.', 'page.combo.code-relay-card-otp'],
    ['Your parcel is held at our depot. Pay the redelivery fee of 0.30. Card number. CVV. Please enter the one-time password (OTP) from your bank SMS.', 'page.combo.code-relay-bank'],
    ['Paquete retenido en aduana. Número de tarjeta. Fecha de caducidad. Introduce el código de verificación que te hemos enviado por SMS.', 'page.combo.code-relay-card-otp'],
    ['Hey, I just found your photo! Open WhatsApp, go to Connected devices, then Link a device, and enter this in WhatsApp to confirm the login and see the photo: K7QX-9M2D', 'page.combo.code-relay-link'],
    ['Vote Verification System. Vote for Adeline in the contest. Enter the login code you received in Telegram.', 'page.combo.code-relay-app'],
    ['Telegram Premium gift! Claim your gift: enter your phone number, then enter the code Telegram sent you.', 'page.combo.code-relay-app'],
    ['Coinbase Support. Your withdrawal is pending. To cancel the transaction, give the agent the 6-digit code we sent you.', 'page.code-relay.case-code'],
    ['Microsoft Support case 48213. To stop the transaction, please provide the verification code sent to your phone.', 'page.code-relay.case-code'],
  ];
  for (const [text, rule] of SCAMS) {
    test(`warns: ${text.slice(0, 60)}`, () => {
      assert.ok(relay(text).includes(rule), `${rule} expected, got ${relay(text).join(', ')}`);
      assert.ok(['medium', 'high'].includes(levelOf(text)), levelOf(text));
    });
  }

  test('the two bank-code stories on one page count once: high, not critical', () => {
    const text = 'Unpaid toll balance $6.99. Card number. CVV. Enter the verification code. The code was sent by your bank.';
    assert.equal(levelOf(text), 'high');
    assert.ok(!relay(text).includes('page.combo.code-relay-card-otp'));
  });

  const HONEST: Array<[string, string?]> = [
    // Indian native OTP: the real bank code on the shop's own page, without a toll or parcel story.
    ['Checkout. Delivery charge Rs 40. Card number. Expiry date. Enter the OTP sent by HDFC Bank to your mobile number ending 1234. Resend OTP.'],
    // Ordinary sign-in with a code, and a shop that sends its own code on WhatsApp.
    ['Sign in. Enter the 6-digit verification code we sent to your phone. Did not get it? Resend.'],
    ['Enter the code sent to you@example.com. Change. Sent on WhatsApp.'],
    // Support pages that honestly ask you to give a code to someone.
    ['When Apple requests your Support PIN, give the four-digit number shown on this page to the advisor.', 'https://support.apple.com/en-us/102654'],
    ['To switch carriers, create a port-out PIN and provide it to your new service provider.', 'https://www.t-mobile.com/support/account/port-out'],
    // Safety advice that names the trick.
    ['Never share these details: one-time passwords (OTP) from your bank, full card numbers or CVV codes. Scammers may say your parcel is held or your toll is unpaid.'],
    ['Never give the code to anyone. No bank will ask you for the code to cancel a transaction.'],
    // A real company's own pages.
    ['Pay duties and taxes for your shipment. Card number. Expiry date. Enter the one-time code we sent to your mobile number.', 'https://www.dhl.com/sg-en/home/our-divisions/express.html'],
    ['Log in by phone number. Enter the code we sent to your Telegram app.', 'https://web.telegram.org/a/'],
    // How-to article on linking WhatsApp.
    ['How to use WhatsApp on a computer: open WhatsApp on your phone, tap Linked devices, then Link a device. You can also choose Link with phone number instead and enter the code shown on your computer.'],
    // An official-style toll payment page with a card form and no code.
    ['Pay a toll bill. Enter your invoice number. Card number. Expiration date. Name on card. Pay now.', 'https://www.e-zpassny.example/pay'],
  ];
  for (const [text, url] of HONEST) {
    test(`quiet: ${text.slice(0, 60)}`, () => {
      const found = relay(text, url ?? 'https://shop.example/');
      assert.deepEqual(found, [], found.join(', '));
    });
  }
});
