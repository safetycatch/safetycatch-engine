// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// 0.1.28, second round from the audit "SafetyCatch code audit 2026" (2026-12-11):
// - phrase patterns in other languages also match text typed without accents;
// - more "do it through this link" forms, unpaid tolls, recruiter openers, daily pay and "my phone is broken" in
//   Spanish, Portuguese, French, Indonesian, Hindi, Urdu and Arabic;
// - the family-emergency combination (IC3 PSA250515);
// - number lists decoded with an offset, cmdkey for a public host, Braille-blank padding.
// Commands are harmless (they print text or a date); hosts are .test/.example.

import assert from 'node:assert/strict';
import { describe, test } from 'node:test';

import { analyzeCommand, analyzeMessage } from '../src/index.ts';
import { accentTolerant } from '../src/core/text.ts';
import { deobfuscateCommand } from '../src/analyzers/command.ts';

const cmdIds = (text: string): string[] => analyzeCommand(text).findings.map((f) => f.ruleId);
const msg = (text: string) => analyzeMessage(text, { channel: 'sms' });
const msgIds = (text: string): string[] => msg(text).findings.map((f) => f.ruleId);
const B = String.fromCharCode(92);
const CHAR = '[char]';

describe('0.1.28 accents', () => {
  test('an accented letter also accepts the plain letter; classes, escapes and ranges are kept', () => {
    assert.equal(accentTolerant(`${B}bnúmero${B}b`), `${B}bn[úu]mero${B}b`);
    assert.equal(accentTolerant('n[aã]o'), 'n[aãa]o');
    assert.equal(accentTolerant('[à-ÿ]x'), '[à-ÿ]x');
    assert.equal(accentTolerant(`${B}é`), `${B}é`);
    assert.equal(accentTolerant('plain ascii (?:a|b)'), 'plain ascii (?:a|b)');
  });

  test('the "new number" scam is caught with and without accents', () => {
    assert.ok(msgIds('Hola mamá, este es mi nuevo número').includes('msg.combo.family-impersonation'));
    assert.ok(msgIds('Hola mama, este es mi nuevo numero').includes('msg.combo.family-impersonation'));
    assert.ok(msgIds('Hola mama mi telefono esta roto. Tengo un numero temporal. No puedo llamar.').includes('msg.combo.family-impersonation'));
  });
});

describe('0.1.28 messages in more languages', () => {
  test('an account scare that sends you to a link, Spanish and Portuguese, written without accents', () => {
    assert.ok(msgIds('Se realizo una compra con su Tarjeta Debito por el monto de 377.28. Si no reconoce anule aqui:').includes('msg.combo.threat-cta'));
    assert.ok(msgIds('Un dispositivo no autorizado ha iniciado sesion, si no ha sido usted verifique inmediatamente.').includes('msg.combo.threat-cta'));
    assert.ok(msgIds('Prezado cliente, voce tem um procedimento de atualizacao cadastral pendente. Evite o bloqueio de sua conta acessando o portal').includes('msg.combo.threat-cta'));
  });

  test('honest notices stay below a warning', () => {
    for (const text of ['Su pedido ha sido enviado. Consulte el estado en la app.', 'Recibo: pago del peaje realizado, gracias por viajar con nosotros.', 'Confirme su cita del martes a las 10:30.', 'Sua fatura de novembro esta disponivel no aplicativo.']) {
      const v = msg(text);
      assert.ok(v.level === 'safe' || v.level === 'low', `${text} -> ${v.level}`);
    }
  });

  test('unpaid toll texts in Spanish, Portuguese, Italian, German and Dutch', () => {
    for (const text of ['Tiene un peaje pendiente de pago. Evite el recargo hoy.', 'Voce tem um pedagio em aberto. Regularize para evitar multa.', 'Hai un pedaggio non pagato.', 'Ihre Mautgebühr ist noch offen.', 'Uw tolbetaling is nog niet betaald.']) {
      assert.ok(msgIds(text).includes('msg.toll'), text);
    }
  });

  test('a recruiter who names a daily figure, in Spanish', () => {
    const ids = msgIds('Hola, soy el gerente de contratacion de la plataforma. Los salarios se pagan diariamente y puedes trabajar desde casa.');
    assert.ok(ids.includes('msg.combo.recruiter-pay'), ids.join(', '));
  });
});

describe('0.1.28 family emergency', () => {
  test('an emergency story with bail or a request for money is high', () => {
    for (const text of ['I crashed the car and I need bail, please dont tell Dad', 'Grandpa I got arrested last night. Can you send money for the lawyer?']) {
      assert.equal(msg(text).level, 'high', text);
      assert.ok(msgIds(text).includes('msg.combo.family-emergency'), text);
    }
  });

  test('the story alone, and money alone, say nothing about an emergency scam', () => {
    assert.ok(!msgIds('I was in an accident but I am fine, home soon').includes('msg.combo.family-emergency'));
    assert.ok(!msgIds('I am at the hospital for my check-up').includes('msg.emergency-story'));
    assert.ok(!msgIds('Can you send money for the school trip?').includes('msg.combo.family-emergency'));
  });
});

describe('0.1.28 commands', () => {
  const shifted = (word: string, k: number): string => [...word].map((c) => c.charCodeAt(0) + k).join(',');
  const piped = (list: string, op: string): string => `(${list}) | % {${CHAR}($_ ${op})}`;

  test('a number list with an offset is decoded for matching', () => {
    const view = deobfuscateCommand(piped(shifted('Write-Output hello', 7), '- 7'));
    assert.match(view.text, /Write-Output hello/);
    assert.ok(view.tricks.includes('character codes'));
    assert.match(deobfuscateCommand(`(${shifted('Get-Date', -3)}) | ForEach-Object { ${CHAR}($_ + 3) }`).text, /Get-Date/);
    const xored = [...'Get-Date'].map((c) => c.charCodeAt(0) ^ 5).join(',');
    assert.match(deobfuscateCommand(piped(xored, '-bxor 5')).text, /Get-Date/);
  });

  test('a list that does not decode to readable text is left alone, and so is a port list', () => {
    assert.equal(deobfuscateCommand(piped('1,2,3,4,5', '- 7')).text.includes('1,2,3,4,5'), true);
    assert.deepEqual(cmdIds('$p=@(80,443,8080); Test-NetConnection -Port $p[0]'), []);
  });

  test('a very long number list is handled in bounded time', () => {
    const big = Array.from({ length: 100_000 }, (_, i) => 65 + (i % 20)).join(',');
    const t = performance.now();
    analyzeCommand(piped(big, '- 1'));
    analyzeCommand(`(${big}) | Measure-Object`);
    assert.ok(performance.now() - t < 2000);
  });

  test('saved credentials for a public host count, for a company or private host they do not', () => {
    const key = (host: string): string => `cmd${'key'} /add:${host} /user:guest /pass:Welcome1`;
    assert.ok(cmdIds(key('files.example.com')).includes('cmd.win.cmdkey-remote'));
    assert.ok(!cmdIds(key('fileserver.corp.local')).includes('cmd.win.cmdkey-remote'));
    assert.ok(!cmdIds(key('192.168.1.20')).includes('cmd.win.cmdkey-remote'));
  });

  test('Braille blanks used as padding are seen', () => {
    const blank = String.fromCharCode(0x2800);
    assert.ok(cmdIds(`echo ok${blank.repeat(60)}# C:${B}Users${B}x${B}report.pdf`).includes('cmd.padding.spaces'));
    assert.ok(!cmdIds(`echo ${blank.repeat(5)} art`).includes('cmd.padding.spaces'));
  });
});

describe('0.1.28 collect-your-parcel notices', () => {
  const level = (text: string): string => msg(text).level;

  test('a notice that only says where to collect the parcel is a low note', () => {
    assert.equal(level('A sua encomenda nao pode ser entregue. Pode levanta-la a partir de amanha na loja CTT.'), 'low');
    assert.equal(level("La Poste : votre colis n'a pas pu être livré en votre absence. Il sera disponible demain à partir de 14h dans votre bureau de poste."), 'low');
    assert.equal(level('Your parcel could not be delivered today. You can collect it from your local post office from tomorrow.'), 'low');
  });

  test('with a link, a fee, an address to confirm or a number to call it stays a warning', () => {
    assert.notEqual(level('Your parcel could not be delivered. Collect it at the post office or rebook: https://post-redelivery.example/a'), 'low');
    assert.equal(level('Your parcel could not be delivered. Pay the redelivery fee or collect it at the post office.'), 'medium');
    assert.equal(level('Your parcel could not be delivered. Confirm your address or collect it at the post office.'), 'medium');
    assert.equal(level('Your parcel could not be delivered. Call 0900 123 4567 or collect it at the post office.'), 'medium');
    assert.equal(level('Your parcel could not be delivered and is on hold.'), 'medium');
  });
});
