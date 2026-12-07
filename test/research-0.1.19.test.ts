// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// 0.1.19: the 0.1.18 scam combinations (fake charge with a number to call, "storage full", sextortion, paid "recovery")
// in the app's other languages. The texts are written for these tests (machine-written, need native review); public
// data in these languages has few or none of these scams. The last six are honest texts that must not get a combination.

import assert from 'node:assert/strict';
import { describe, test } from 'node:test';

import { analyzeMessage } from '../src/index.ts';

const cases: Array<[string, string, string]> = [
    ['charge-callback', 'es', 'Su suscripción de Norton ha sido renovada por 299,99 €. Para cancelar, llame al 900 123 456.'],
  ['charge-callback', 'pt', 'Sua assinatura McAfee foi renovada no valor de R$ 549,90. Para cancelar ligue 0800 123 4567.'],
  ['charge-callback', 'fr', 'Votre abonnement Norton a été renouvelé pour 299,99 €. Pour annuler, appelez le 01 23 45 67 89.'],
  ['charge-callback', 'de', 'Ihr Norton-Abonnement wurde automatisch verlängert, 299,99 € werden abgebucht. Zum Stornieren rufen Sie 0800 123 4567 an.'],
  ['charge-callback', 'nl', 'Uw Norton abonnement is automatisch verlengd, € 299,99 wordt afgeschreven. Voor annuleren bel 020 123 4567.'],
  ['charge-callback', 'it', 'Il tuo abbonamento Norton è stato rinnovato per 299,99 €. Per annullare chiama il 02 1234 5678.'],
  ['charge-callback', 'id', 'Langganan Norton anda telah diperpanjang, transaksi sebesar Rp 2.499.000. Untuk membatalkan hubungi 0812 3456 7890.'],
  ['charge-callback', 'hi', 'आपके खाते से ₹4999 काटे गए हैं। रद्द करने के लिए 98765 43210 पर कॉल करें।'],
  ['charge-callback', 'ar', 'تم تجديد اشتراكك في نورتون بمبلغ 299 دولار. لإلغاء الاشتراك اتصل على 0501234567'],
  ['charge-callback', 'ur', 'آپ کے اکاؤنٹ سے 4999 روپے کٹ گئے۔ منسوخ کرنے کے لیے 03001234567 پر کال کریں'],
  ['storage-scare', 'es', 'Su almacenamiento de iCloud está lleno. Sus fotos y vídeos serán eliminados en 24 horas.'],
  ['storage-scare', 'pt', 'Seu armazenamento do iCloud está cheio. Suas fotos e vídeos serão apagados em 24 horas.'],
  ['storage-scare', 'fr', 'Votre stockage iCloud est plein. Vos photos et vidéos seront supprimées dans 24 heures.'],
  ['storage-scare', 'de', 'Ihr iCloud-Speicher ist voll. Ihre Fotos und Videos werden in 24 Stunden gelöscht.'],
  ['storage-scare', 'nl', 'Uw iCloud opslag is vol. Uw foto\'s en video\'s worden binnen 24 uur verwijderd.'],
  ['storage-scare', 'it', 'Il tuo spazio iCloud è pieno. Le tue foto e i video saranno eliminati entro 24 ore.'],
  ['storage-scare', 'id', 'Penyimpanan iCloud anda penuh. Foto dan video anda akan dihapus dalam 24 jam.'],
  ['storage-scare', 'hi', 'आपका आईक्लाउड स्टोरेज भर गया है। आपकी फोटो और वीडियो डिलीट हो जाएंगे।'],
  ['storage-scare', 'ar', 'مساحة التخزين في آي كلاود ممتلئة. سيتم حذف صورك خلال 24 ساعة.'],
  ['storage-scare', 'ur', 'آپ کا آئی کلاؤڈ اسٹوریج بھر گیا ہے۔ آپ کی تصاویر ڈیلیٹ ہو جائیں گی'],
  ['sextortion', 'es', 'He hackeado tu dispositivo y te grabé con tu cámara mientras veías sitios para adultos. Enviaré el video a todos tus contactos si no pagas 1500 USD en bitcoin.'],
  ['sextortion', 'pt', 'Hackeei seu computador e gravei você pela câmera vendo sites para adultos. Vou enviar o vídeo para todos os seus contatos.'],
  ['sextortion', 'fr', 'J\'ai piraté votre ordinateur et je vous ai filmé avec votre caméra sur des sites pour adultes. J\'enverrai la vidéo à tous vos contacts.'],
  ['sextortion', 'de', 'Ich habe Ihr Gerät gehackt und Sie über die Kamera beim Ansehen von Erwachsenenseiten gefilmt. Ich werde das Video an alle Ihre Kontakte senden.'],
  ['sextortion', 'nl', 'Ik heb je apparaat gehackt en je gefilmd via je camera op volwassenensites. Ik stuur de video naar al je contacten.'],
  ['sextortion', 'it', 'Ho hackerato il tuo dispositivo e ti ho filmato con la webcam mentre guardavi siti per adulti. Invierò il video a tutti i tuoi contatti.'],
  ['sextortion', 'id', 'Saya telah meretas perangkat anda dan merekam anda lewat kamera saat menonton situs dewasa. Bayar 500 USDT atau video akan saya sebarkan ke semua kontak.'],
  ['sextortion', 'hi', 'tumhara video call record kar liya hai, nanga video hai. 20000 nahi bheje to sab contacts ko bhej dunga, viral kar dunga'],
  ['sextortion', 'ar', 'لقد اخترقت جهازك وسجلت فيديو لك عبر الكاميرا وأنت تشاهد مواقع للبالغين. سأرسل الفيديو إلى جميع جهات اتصالك.'],
  ['sextortion', 'ur', 'تمہاری ویڈیو ریکارڈ ہے جس میں تم ننگے ہو۔ پیسے نہ دیے تو تمہارے دوستوں کو بھیج دوں گا'],
  ['recovery-fee', 'es', 'Podemos recuperar su dinero perdido en estafas de criptomonedas. Pague una tarifa de 200 USDT para iniciar.'],
  ['recovery-fee', 'pt', 'Recuperamos o dinheiro perdido no golpe. Para liberar, pague a taxa de R$ 500 em bitcoin.'],
  ['recovery-fee', 'fr', 'Nous pouvons récupérer votre argent perdu. Payez les frais de 300 € en bitcoin pour commencer.'],
  ['recovery-fee', 'de', 'Wir holen Ihr verlorenes Geld zurück. Zahlen Sie die Gebühr von 300 € in Bitcoin.'],
  ['recovery-fee', 'it', 'Possiamo recuperare i tuoi soldi persi. Paga la commissione di 300 € in bitcoin.'],
  ['-', 'es', 'Se ha realizado un cargo de 45,00 € con su tarjeta. Si no lo reconoce, llame al 900 123 456.'],
  ['-', 'de', 'Ihr Paket wurde zugestellt. Bei Fragen rufen Sie 0800 123 4567 an.'],
  ['-', 'fr', 'Votre commande de 45 € a été expédiée. Merci de votre achat.'],
  ['-', 'nl', 'Je hebt bijna geen opslag meer. Ruim je foto\'s op via Instellingen.'],
  ['-', 'pt', 'Sua fatura de R$ 120,00 foi paga. Obrigado.'],
  ['-', 'it', 'Ciao, ti mando le foto della festa a tutti i tuoi amici del gruppo?'],
];

describe('0.1.19 scam combinations in other languages', () => {
  for (const [expected, lang, text] of cases) {
    test(`${lang}: ${expected === '-' ? 'honest text gets no combination' : expected}: ${text.slice(0, 50)}`, () => {
      const ids = analyzeMessage(text).findings.map((f) => f.ruleId);
      if (expected === '-') assert.ok(!ids.some((i) => i.startsWith('msg.combo.')), ids.join(','));
      else assert.ok(ids.includes(`msg.combo.${expected}`), ids.join(','));
    });
  }
});
