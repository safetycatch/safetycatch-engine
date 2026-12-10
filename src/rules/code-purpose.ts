// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: CC-BY-4.0
//
// Phrase tables for the code-purpose reader (analyzers/code.ts): what a security code a company sent you
// actually does. A wallet-enrolment code is sent because a card is being added to a phone wallet; a WhatsApp
// registration code because someone is setting WhatsApp up with your number. The criminal controls the
// story ("pay this toll", "close your case"); the company's own message tells the truth about the code.
// Text is normalised (lower case, NFKC) before matching. English is the source language; the other
// languages are machine-written and flagged `needsNativeReview` by `phrase`.

import { type LangPattern, phrase } from './types.ts';

const L = (lang: string, source: string): LangPattern => phrase(lang, source);

/** What a security code does, most specific first. */
export type CodePurpose = 'wallet' | 'sim-change' | 'device-link' | 'payment' | 'reset' | 'register' | 'sign-in' | 'generic';

/** Words for "code" (a message without one is not a code message). */
export const CODE_WORD: readonly LangPattern[] = [
  L('en', '\\b(?:code|otp|passcode|one[- ]time (?:password|pin)|pin)\\b'),
  L('es', '\\b(?:código|clave)\\b'),
  L('pt', '\\b(?:código|senha)\\b'),
  L('fr', '\\bcode\\b'),
  L('id', '\\b(?:kode|otp)\\b'),
  L('nl', '\\b(?:code|verificatiecode|beveiligingscode|registratiecode)\\b'),
  L('de', '\\b(?:code|bestätigungscode|sicherheitscode|tan)\\b'),
  L('it', '\\b(?:codice|otp)\\b'),
  L('hi', '(?:कोड|ओटीपी)'),
  L('ur', '(?:کوڈ|او ٹی پی)'),
  L('ar', '(?:رمز|كود)'),
];

/**
 * Purposes in priority order: the first that matches wins. Wallet comes before payment because
 * wallet messages mention the card; device-link before sign-in because "log in on a new device" is both.
 */
export const PURPOSE_PATTERNS: ReadonlyArray<readonly [CodePurpose, readonly LangPattern[]]> = [
  [
    'wallet',
    [
      L('*', '\\b(?:apple pay|google pay|google wallet|samsung (?:pay|wallet)|garmin pay|fitbit pay|apple wallet|paze|click to pay)\\b'),
      L('en', '\\b(?:digital|mobile|phone|electronic) wallet\\b|\\badd(?:ing)? (?:your |the |this )?(?:debit |credit )?card\\b[^.!?\\n]{0,30}\\bto (?:a |your |the )?(?:wallet|phone|device|watch)\\b|\\bcard (?:enrol?ment|provisioning|tokeni[sz]ation)\\b|\\btokeni[sz]'),
      L('es', '\\b(?:añadir|agregar|vincular|registrar) (?:tu |su |la )?tarjeta\\b[^.!?\\n]{0,30}\\b(?:billetera|cartera|monedero|wallet|móvil)\\b|\\b(?:billetera|cartera|monedero) (?:digital|móvil|virtual)\\b'),
      L('pt', '\\b(?:adicionar|cadastrar|vincular|incluir) (?:o |seu )?cart[ãa]o\\b[^.!?\\n]{0,30}\\b(?:carteira|wallet|celular)\\b|\\bcarteira (?:digital|virtual|m[óo]vel)\\b'),
      L('fr', '\\b(?:ajouter|enregistrer|associer) (?:votre |ta |la )?carte\\b[^.!?\\n]{0,30}\\b(?:portefeuille|wallet|téléphone|mobile)\\b|\\bportefeuille (?:numérique|mobile|électronique)\\b'),
      L('id', '\\b(?:tambah(?:kan)?|menambahkan|daftarkan|mendaftarkan|hubungkan) kartu\\b[^.!?\\n]{0,30}\\b(?:dompet|wallet|ponsel|hp)\\b|\\bdompet (?:digital|elektronik)\\b'),
      L('nl', '\\bkaart\\b[^.!?\\n]{0,30}\\b(?:toevoegen|koppelen) aan\\b[^.!?\\n]{0,20}\\b(?:wallet|telefoon)\\b|\\bdigitale (?:portemonnee|wallet)\\b'),
      L('de', '\\bkarte\\b[^.!?\\n]{0,30}\\b(?:wallet|smartphone|handy)\\b[^.!?\\n]{0,20}\\b(?:hinzufügen|hinterlegen|hinzuzufügen|hinterlegt)\\b|\\bdigitale(?:n|s)? (?:geldbörse|brieftasche|wallet)\\b'),
      L('it', '\\b(?:aggiungere|associare|registrare|attivare) (?:la |tua |la tua )?carta\\b[^.!?\\n]{0,30}\\b(?:wallet|portafoglio|smartphone|telefono)\\b|\\bportafoglio (?:digitale|elettronico)\\b'),
      L('ar', '(?:محفظة (?:رقمية|إلكترونية|الهاتف)|إضافة (?:بطاقتك|البطاقة) إلى)'),
      L('hi', '(?:डिजिटल वॉलेट|कार्ड (?:को )?वॉलेट में जोड़)'),
      L('ur', '(?:ڈیجیٹل والیٹ|کارڈ (?:کو )?والیٹ میں (?:شامل|ایڈ))'),
    ],
  ],
  [
    'sim-change',
    [
      L('en', '\\b(?:e-?sim|sim(?: card)?)\\b[^.!?\\n]{0,30}\\b(?:swap|change|replacement|transfer|activation|activate|upgrade|conversion)\\b|\\b(?:new|replacement) (?:e-?sim|sim)\\b|\\bport(?:ing)? (?:out|your number)\\b|\\b(?:number|line) (?:transfer|port(?:ing)?)\\b|\\btransfer (?:your |this )?(?:phone )?number\\b'),
      L('es', '\\b(?:cambio|duplicado|reemplazo|activación) de (?:tu |la |su )?(?:e?sim|tarjeta sim|chip|línea)\\b|\\bportabilidad\\b|\\bnueva e?sim\\b'),
      L('pt', '\\b(?:troca|substituição|ativação) d[eo] (?:seu |o )?(?:e?sim|chip|número|linha)\\b|\\bportabilidade\\b|\\bnov[oa] (?:chip|e?sim)\\b'),
      L('fr', '\\b(?:changement|remplacement|activation) (?:de |d\'une |de la |de votre )?(?:carte sim|e?sim)\\b|\\bportabilité\\b|\\bnouvelle (?:carte )?e?sim\\b|\\bcode rio\\b'),
      L('id', '\\b(?:ganti|penggantian|aktivasi|migrasi) (?:kartu )?e?sim\\b|\\be?sim baru\\b'),
      L('nl', '\\b(?:nieuwe|vervangende) (?:e?sim|simkaart)\\b|\\be?sim (?:wissel|omzetten|activeren)\\b|\\bnummerbehoud\\b'),
      L('de', '\\b(?:neue|ersatz-?) ?(?:e?sim|sim-karte)\\b|\\be?sim[- ]?(?:wechsel|tausch|aktivierung|profil)\\b|\\brufnummernmitnahme\\b'),
      L('it', '\\b(?:cambio|sostituzione|attivazione) (?:della |di )?(?:e?sim|sim)\\b|\\bnuova e?sim\\b|\\bportabilità\\b'),
      L('ar', '(?:(?:استبدال|تغيير|تفعيل|نقل) (?:الشريحة|شريحة|esim|sim|الرقم)|شريحة (?:جديدة|بديلة))'),
      L('hi', '(?:सिम (?:बदल|स्वैप|रिप्लेस)|नया सिम|ई-?सिम|पोर्ट)'),
      L('ur', '(?:سم (?:تبدیل|سواپ|بدل)|نئی سم|ای سم|ڈپلیکیٹ سم)'),
    ],
  ],
  [
    'device-link',
    [
      L('en', '\\blink(?:ing)? (?:a |your |this |another )?(?:new )?(?:device|computer|browser|desktop|tablet)\\b|\\blinked devices?\\b|\\blink with (?:your )?phone number\\b|\\b(?:whatsapp|telegram) web\\b|\\b(?:telegram|signal|whatsapp) desktop\\b|\\bpair(?:ing)? (?:a |your |this )?(?:new )?(?:device|computer|browser)\\b|\\bconnect (?:a |your )?new device\\b|\\b(?:log ?in|sign ?in)\\b[^.!?\\n]{0,20}\\b(?:on|to|from) (?:a |another )(?:new )?(?:device|computer|browser)\\b'),
      L('es', '\\bvincular (?:un |el |este |otro )?(?:nuevo )?(?:dispositivo|ordenador|computador|navegador)\\b|\\bdispositivos vinculados\\b|\\bvincular con (?:el )?número de teléfono\\b'),
      L('pt', '\\b(?:conectar|vincular) (?:um |o |outro )?(?:novo )?(?:aparelho|dispositivo|computador)\\b|\\b(?:aparelhos|dispositivos) conectados\\b|\\bconectar com (?:o )?número de telefone\\b'),
      L('fr', '\\b(?:associer|lier|connecter) (?:un |cet |votre |un autre )?(?:nouvel? )?(?:appareil|ordinateur|navigateur)\\b|\\bappareils (?:connectés|associés)\\b|\\bassocier avec (?:le )?numéro de téléphone\\b'),
      L('id', '\\b(?:tautkan|menautkan|hubungkan) (?:perangkat|komputer)\\b|\\bperangkat (?:tertaut|terhubung)\\b|\\btautkan dengan nomor telepon\\b'),
      L('nl', '\\b(?:apparaat|computer) koppelen\\b|\\bgekoppelde apparaten\\b|\\bkoppelen met telefoonnummer\\b'),
      L('de', '\\b(?:gerät|computer) (?:verknüpfen|koppeln|verbinden)\\b|\\b(?:verknüpfte|gekoppelte|verbundene) geräte\\b|\\bmit telefonnummer verknüpfen\\b'),
      L('it', '\\b(?:collega|collegare) (?:un |il |questo )?(?:nuovo )?(?:dispositivo|computer)\\b|\\bdispositivi collegati\\b|\\bcollega con (?:il )?numero di telefono\\b'),
      L('ar', '(?:(?:ربط|اربط) (?:جهاز|الجهاز|الأجهزة)|الأجهزة المرتبطة)'),
      L('hi', '(?:डिवाइस (?:लिंक|जोड़)|लिंक (?:किए गए|किया गया) डिवाइस)'),
      L('ur', '(?:ڈیوائس (?:لنک|منسلک)|لنک (?:شدہ|کیے گئے) (?:ڈیوائس|آلات))'),
    ],
  ],
  [
    'payment',
    [
      L('*', '\\b(?:3-?d ?secure|verified by visa|visa secure|mastercard (?:identity check|securecode)|safekey|upi)\\b'),
      L('en', '\\b(?:approve|authori[sz]e|confirm|complete|verify)\\b[^.!?\\n]{0,30}\\b(?:payment|purchase|transaction|transfer|txn|order)\\b|\\b(?:payment|purchase|transaction|txn|transfer|spend) (?:of|for|at)\\b|\\bfor (?:the |your |a )?(?:txn|transaction|purchase|payment)\\b|\\bonline (?:payment|purchase|shopping)\\b|\\b(?:beneficiary|payee)\\b'),
      L('es', '\\b(?:compra|pago|transacción|operación|transferencia|cargo) (?:de|por|en)\\b|\\bconfirmar (?:la |tu |su )?(?:compra|operación|pago|transferencia)\\b'),
      L('pt', '\\b(?:compra|pagamento|transação|transferência) (?:de|no valor|em)\\b|\\bpix\\b'),
      L('fr', '\\b(?:paiement|achat|transaction|virement|opération) (?:de|d\'un montant|chez|sur)\\b|\\bconfirm\\w* (?:votre |le |l\')?(?:paiement|achat|virement|opération)\\b'),
      L('id', '\\b(?:transaksi|pembayaran|pembelian|transfer) (?:sebesar|senilai|rp|di|ke)\\b'),
      L('nl', '\\b(?:betaling|aankoop|transactie|overboeking|overschrijving) (?:van|bij|naar)\\b|\\bideal\\b'),
      L('de', '\\b(?:zahlung|kauf|transaktion|überweisung|auftrag|lastschrift) (?:über|von|bei|in höhe|an)\\b|\\b(?:push|mobile|sms)-?tan\\b'),
      L('it', '\\b(?:pagamento|acquisto|transazione|bonifico|operazione|addebito) (?:di|da|presso|su)\\b'),
      L('ar', '(?:(?:عملية|معاملة|دفع|شراء|تحويل) (?:بقيمة|بمبلغ|لدى|من)|عملية شراء)'),
      L('hi', '(?:लेनदेन|भुगतान|ट्रांजैक्शन|खरीदारी)'),
      L('ur', '(?:ادائیگی|ٹرانزیکشن|لین دین|خریداری)'),
    ],
  ],
  [
    'reset',
    [
      L('en', '\\breset (?:your |the )?(?:password|pin|passcode)\\b|\\b(?:password|pin) reset\\b|\\brecover(?:y)? (?:of )?(?:your )?(?:account|password)\\b|\\baccount recovery\\b|\\bchange (?:your |the )?(?:password|pin)\\b|\\bforgot (?:your )?password\\b'),
      L('es', '\\b(?:restablecer|cambiar|recuperar) (?:tu |su |la )?(?:contraseña|clave|cuenta)\\b|\\b(?:cambio|recuperación) de (?:contraseña|clave|cuenta)\\b'),
      L('pt', '\\b(?:redefinir|alterar|recuperar) (?:sua |a )?(?:senha|conta)\\b|\\b(?:alteração|recuperação|redefinição) de (?:senha|conta)\\b'),
      L('fr', '\\b(?:réinitialis|modifi|récupér)\\w* (?:votre |le |de |du )?(?:mot de passe|compte|code secret)\\b'),
      L('id', '\\b(?:atur ulang|reset|ubah|lupa) (?:kata sandi|password|pin)\\b|\\bpemulihan akun\\b'),
      L('nl', '\\bwachtwoord (?:herstellen|resetten|wijzigen|opnieuw instellen|vergeten)\\b|\\baccount herstellen\\b'),
      L('de', '\\bpasswort (?:zurücksetzen|ändern|wiederherstellen|vergessen)\\b|\\bkonto wiederherstellen\\b'),
      L('it', '\\b(?:reimposta|recupera|cambia|modifica)\\w* (?:la |della )?password\\b|\\brecupero (?:dell\'account|della password|password)\\b'),
      L('ar', '(?:(?:إعادة تعيين|استعادة|تغيير) (?:كلمة (?:المرور|السر)|الحساب))'),
      L('hi', '(?:पासवर्ड (?:रीसेट|बदल)|पिन (?:रीसेट|बदल))'),
      L('ur', '(?:پاس ورڈ (?:ری سیٹ|تبدیل)|پن (?:ری سیٹ|تبدیل))'),
    ],
  ],
  [
    'register',
    [
      L('*', '\\b(?:whatsapp|signal|viber|imo|wechat|line)(?: business)? (?:code|verification code|registration code|código|codice|kode|registratiecode)\\b|\\b(?:código|codice|code|kode|verificatiecode|bestätigungscode)\\b (?:de |do |di |du |von |van )?(?:whatsapp|signal|viber)\\b'),
      L('en', '\\bregist(?:er|ering|ration)\\b[^.!?\\n]{0,25}\\b(?:phone )?number\\b|\\bregistration code\\b|\\bverify your (?:phone )?number\\b|\\bset ?up (?:whatsapp|signal|viber)\\b'),
      L('es', '\\bcódigo de registro\\b|\\bregistrar (?:tu |su )?número\\b'),
      L('pt', '\\bcódigo de (?:registro|cadastro)\\b|\\b(?:registrar|cadastrar) (?:seu |o )?número\\b'),
      L('fr', '\\bcode (?:d\'enregistrement|d\'inscription)\\b|\\benregistrer (?:votre )?numéro\\b'),
      L('id', '\\bkode (?:registrasi|pendaftaran)\\b|\\bdaftarkan nomor\\b'),
      L('nl', '\\bregistratiecode\\b|\\bnummer registreren\\b'),
      L('de', '\\bregistrierungs-?code\\b|\\bnummer registrieren\\b'),
      L('it', '\\bcodice di registrazione\\b|\\bregistrare (?:il )?(?:tuo )?numero\\b'),
      L('ar', '(?:رمز (?:واتساب|التسجيل)|تسجيل رقم)'),
      L('hi', '(?:व्हाट्सएप कोड|पंजीकरण कोड|रजिस्ट्रेशन कोड)'),
      L('ur', '(?:واٹس ایپ کوڈ|رجسٹریشن کوڈ)'),
    ],
  ],
  [
    'sign-in',
    [
      L('*', '\\b(?:google|microsoft|apple|facebook|instagram|amazon|paypal|tiktok|linkedin|netflix|uber|snapchat|discord|steam|yahoo|outlook|telegram|icloud|apple account|apple id)\\b[^.!?\\n]{0,30}\\b(?:code|código|codice|kode|verificatiecode|bestätigungscode)\\b|\\bg-\\d{6}\\b'),
      L('en', '\\b(?:sign[- ]?in|signing in|log[- ]?in|logging in|login)\\b|\\b(?:two|2)[- ]?(?:step|factor)\\b|\\b2fa\\b|\\bmfa\\b|\\baccount (?:security )?code\\b'),
      L('es', '\\b(?:iniciar|inicio de) sesión\\b|\\bacceder a tu cuenta\\b|\\bcódigo de acceso\\b'),
      L('pt', '\\b(?:fazer |iniciar |de )?login\\b|\\bentrar na (?:sua )?conta\\b|\\bcódigo de acesso\\b'),
      L('fr', '\\b(?:se connecter|connexion)\\b|\\bcode de connexion\\b'),
      L('id', '\\b(?:masuk ke|login ke) (?:akun|aplikasi)\\b|\\bkode (?:masuk|login)\\b'),
      L('nl', '\\b(?:inloggen|aanmelden|inlogcode)\\b'),
      L('de', '\\b(?:anmelden|anmeldung|einloggen|login|anmeldecode)\\b'),
      L('it', '\\b(?:accedere|accesso al (?:tuo )?account|codice di accesso)\\b'),
      L('ar', '(?:تسجيل الدخول|رمز الدخول)'),
      L('hi', '(?:लॉग ?इन|लॉगिन)'),
      L('ur', '(?:لاگ ان)'),
    ],
  ],
];

/** "Do not share this code", which most companies print next to the code. */
export const DO_NOT_SHARE: readonly LangPattern[] = [
  L('en', '\\b(?:do not|don\'?t|never)\\b[^.!?\\n]{0,15}\\b(?:share|give|tell|forward|disclose|send)\\b|\\bno one (?:from|at)\\b[^.!?\\n]{0,30}\\bwill (?:ever )?ask\\b'),
  L('es', '\\b(?:no|nunca) (?:lo |la )?(?:compartas|comparta|des|dé|reveles|facilites)\\b'),
  L('pt', '\\b(?:não|nunca) (?:o |a )?(?:compartilhe|informe|passe|forneça|repasse)\\b'),
  L('fr', '\\bne (?:le |la )?(?:partagez|communiquez|donnez|transmettez)\\b'),
  L('id', '\\bjangan (?:berikan|bagikan|beritahu|beritahukan|sebarkan)\\b|\\brahasiakan\\b'),
  L('nl', '\\bdeel (?:deze code )?(?:met niemand|nooit)\\b|\\bnooit (?:delen|doorgeven)\\b'),
  L('de', '\\b(?:nie|niemals|nicht) weiter(?:geben|gegeben)?\\b|\\bgeben sie (?:diesen code )?(?:nie|niemals|nicht) weiter\\b'),
  L('it', '\\bnon (?:condividere|comunicare|fornire)\\b'),
  L('ar', '(?:لا (?:تشارك|تشاركه|تعطي|تفصح))'),
  L('hi', '(?:शेयर न करें|साझा न करें|किसी को न बताएं)'),
  L('ur', '(?:شیئر نہ کریں|کسی کو نہ بتائیں|کسی کو مت بتائیں)'),
];

/** Who sent the code, when the message names them. Checked in order; the first match wins. */
export const ISSUERS: ReadonlyArray<readonly [string, RegExp]> = [
  ['WhatsApp', /\bwhats ?app\b|واتساب|واٹس ایپ|व्हाट्सएप/],
  ['Telegram', /\btelegram\b|تيليجرام|ٹیلیگرام/],
  ['Signal', /\bsignal\b(?= (?:code|verification|registration|desktop|messenger))|^signal\b/],
  ['Viber', /\bviber\b/],
  ['Apple', /\b(?:apple account|apple id|icloud|apple)\b(?! (?:pay|wallet|card)\b)/],
  ['Google', /\bgoogle\b(?! (?:pay|wallet)\b)|\bg-\d{6}\b/],
  ['Microsoft', /\b(?:microsoft|outlook|hotmail)\b/],
  ['Samsung', /\bsamsung account\b/],
  ['Facebook', /\bfacebook\b/],
  ['Instagram', /\binstagram\b/],
  ['PayPal', /\bpaypal\b/],
  ['Amazon', /\bamazon\b/],
  ['TikTok', /\btiktok\b/],
  ['Uber', /\buber\b/],
];
