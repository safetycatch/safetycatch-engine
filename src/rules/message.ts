// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: CC-BY-4.0
//
// Scam-message rules for SMS, WhatsApp, Telegram, email and social messages.
// Text is normalised (lower case, NFKC, invisible characters removed) before
// matching. English is the source language; other languages are machine-written
// and flagged `needsNativeReview`.

import { type LangPattern, phrase, type RuleDef } from './types.ts';

/** Language-tagged pattern, compiled on first use. Messages are lower-cased before matching, so no `i` flag. */
const L = (lang: string, source: string): LangPattern => phrase(lang, source);
const m = (r: Omit<RuleDef, 'analyzer'>): RuleDef => ({ analyzer: 'message', ...r });

/** Indonesian "this is the account, in the name of ...": used by two rules. */
const PAY_ID = '\\b(?:ini|ni)\\b[^!?\\n]{0,12}\\brek(?:ening)?(?:nya)?\\b[^!?\\n]{0,70}\\ba[\\/.]?n\\b|\\b(?:transfer|kirim|dikirim|di kirim|ditransfer)\\b[^!?\\n]{0,50}\\b(?:rek|rekening|bri|bca|bni|mandiri)\\b[^!?\\n]{0,70}\\ba[\\/.]?n\\b';

const SMISHING_REFS =['https://unit42.paloaltonetworks.com/global-smishing-campaign/'];

/**
 * 0.1.29: words that turn a sentence into safety advice ("we will never ask you to buy gift cards",
 * "fraudsters may ask you to install AnyDesk", "if someone asks you to..."). Looked for in the same
 * sentence, before the match. An instruction in the next sentence ("Do not tell anyone. Buy three gift
 * cards") is not covered by it.
 */
const ADVICE_GUARD =
  /(?:\bdo not|\bdon'?t|\bnever|\bnobody|\bno one|\bnot to|\bwill not|\bwon'?t|\b(?:fraudsters|scammers|criminals|impostors|con artists)\b[^.!?]{0,25}\b(?:may|might|will|often|can|could|try to)|\bif (?:someone|anyone|somebody|a caller|a stranger)\b|\bbeware of|\bnunca|\bjam[aá]s|\bjamais|\bne\b[^.!?]{0,20}\bpas|\bn[aã]o\b|\bjangan|\bniemals|\bmai\b)[^.!?]{0,80}$/i;

export const MESSAGE_RULES: readonly RuleDef[] = [
  m({
    id: 'msg.urgency',
    severity: 'low',
    weight: 10,
    title: 'Pressure to act fast',
    detail: 'The message pushes you to act immediately. Scammers rush people so they do not stop to check.',
    tags: ['urgency'],
    patterns: [
      L('en', '\\b(?:urgent(?:ly)?|immediately|right away|asap|within (?:1|2|12|24|48|72) (?:hours?|hrs?)|in the next (?:\\d{1,2}) hours|final (?:notice|warning|reminder)|last (?:warning|chance|notice|reminder)|act now|expires? (?:today|tonight)|today only|before midnight|time[- ]sensitive)\\b'),
      // 0.1.18: "all you have is 48 hours" (sextortion and fine texts).
      L('en', '\\b(?:you have|all you have is|you\'ve got|you get) (?:only )?(?:\\d{1,2}|twenty[- ]four|forty[- ]eight|seventy[- ]two) (?:hours|hrs)\\b'),
      // 0.1.23 (fake "duplicate Apple Pay charge" texts, Aug-Nov 2026): "35-MINUTE DEADLINE", "will auto-approve in 35
      // minutes", "this is your only warning". Minutes only next to a deadline word: "your driver arrives in 5 minutes" stays out.
      L('en', '\\b\\d{1,3}[- ]minute (?:deadline|window|limit)\\b|\\b(?:deadline|auto[- ]?approves?|will be (?:approved|processed|charged|blocked|suspended|completed))\\b[^.!?\\n]{0,20}\\bin (?:\\d{1,3}|fifteen|thirty) (?:minutes|mins)\\b|\\bthis is your only (?:warning|notice)\\b'),
      L('es', '\\b(?:urgente|inmediatamente|de inmediato|en las próximas 24 horas|último aviso|aviso final)\\b'),
      L('pt', '\\b(?:urgente|imediatamente|nas próximas 24 horas|último aviso|aviso final)\\b'),
      L('fr', '\\b(?:urgent|immédiatement|dans les 24 heures|dernier avertissement|dernier rappel)\\b'),
      L('id', '\\b(?:segera|mendesak|dalam 24 jam|peringatan terakhir)\\b'),
      L('hi', '(?:तुरंत|24 घंटे के भीतर|अंतिम चेतावनी)'),
      L('ur', '(?:فوری طور پر|فوراً|24 گھنٹ\\S{1,3} (?:کے اندر|میں)|آخری (?:وارننگ|نوٹس|موقع|تنبیہ))'),
      L('ar', '(?:عاجل|فوراً|فورًا|خلال 24 ساعة|(?:التحذير|الإشعار|التنبيه) الأخير)'),
      // 0.1.9: Dutch, German, Italian.
      L('nl', '\\b(?:dringend|onmiddellijk|per direct|zo snel mogelijk|vandaag nog|binnen 24 uur|laatste (?:waarschuwing|herinnering|kans))\\b'),
      L('de', '\\b(?:dringend|sofort|umgehend|unverzüglich|innerhalb von 24 stunden|letzte (?:mahnung|warnung|chance|möglichkeit|erinnerung))\\b'),
      L('it', '\\b(?:urgente|urgentemente|immediatamente|entro 24 ore|ultimo avviso|secondo avviso)\\b'),
    ],
  }),
  m({
    id: 'msg.account-threat',
    severity: 'low',
    weight: 20,
    title: 'Says your account is in trouble',
    detail: 'The message claims your account, card or SIM is blocked, suspended or showing unusual activity.',
    tags: ['account-threat'],
    patterns: [
      L('en', '\\b(?:account|card|profile|wallet|sim|mailbox|apple id|bank account|access|subscription|membership)\\b[^.!?]{0,40}\\b(?:suspended|locked|blocked|disabled|deactivated|restricted|limited|terminated|frozen|on hold|compromised)\\b'),
      L('en', '\\b(?:unusual|suspicious|unauthori[sz]ed) (?:activity|sign[- ]?in|login|log-in|transaction|access|payment)\\b'),
      L('en', '\\bverify your (?:account|identity|details|information)\\b'),
      L('en', '\\b(?:update|complete) your (?:kyc|pan|details|information|billing|payment (?:details|information|method))\\b'),
      L('en', '\\bkyc\\b[^.!?]{0,30}\\b(?:expired?|pending|update|suspend\\w*|block\\w*)\\b'),
      // 0.1.18: "Your Apple Pay has been suspended", "Google Pay is disabled".
      L('en', '\\b(?:apple pay|google pay|google wallet|apple wallet|samsung pay)\\b[^.!?]{0,40}\\b(?:suspended|disabled|deactivated|locked|blocked|restricted|on hold|frozen)\\b'),
      // 0.1.2: "your ATM card has been de-activated", "your account will block within 24 hr".
      L('en', '\\b(?:account|card|atm card|debit card|credit card|sim)\\b[^.!?]{0,40}\\b(?:de-activated|will block|will be blocked|will be suspended|will be closed|will be deactivated)\\b'),
      // 0.1.8 (reported smishing, IMC25 dev split): fake security alerts ("if this was not you, visit ..."),
      // service-cut threats and "document verification pending".
      L('en', '\\b(?:if (?:this|it|that)(?: was| is|\'s)? ?(?:not|n\'t) (?:done by |made by |from )?you|if (?:this|it) wasn\'?t you|not you\\?|if you (?:did not|didn\'?t|do not|don\'?t) (?:request|make|authori[sz]e|recogni[sz]e|initiate|attempt) (?:this|it|the))'),
      L('en', '\\b(?:log-?in|sign-?in) attempt\\b|\\bpaired a new device\\b|\\bnew device (?:was |has been )?(?:paired|registered|added|linked)\\b|\\b(?:new )?payee (?:request|(?:was|has been) (?:added|set ?up|created))\\b|\\brequested money from you\\b'),
      L('en', '\\b(?:account|netbanking|net banking|banking|services?|number|sim|electricity|power|connection|card|subscription)\\b[^.!?]{0,50}\\b(?:will|shall)(?: be)? (?:blocked|block|suspended|disconnected|cancell?ed|cancel|deactivated|terminated|restricted)\\b'),
      L('en', '\\b(?:documents?|kyc|e-?kyc|pan(?: ?card)?|aadhaa?r)\\b[^.!?]{0,30}\\b(?:verification|update)\\b[^.!?]{0,25}\\b(?:pending|required|incomplete|expired)\\b'),
      L('en', '\\b(?:a\\/c|a-c|acct|k ?y ?c|s\\.?i\\.?m|documents?)\\b[^.!?]{0,40}\\b(?:suspended|deactivated?|dactivated?|expired|blocked|on hold|pending|panding)\\b'),
      L('en', '\\b(?:needs? to be (?:updated|verified)|re-?verify your|complete your verification|verify (?:yourself|here)|required to verify)\\b'),
      // 0.1.23 (pension and benefit texts, Nov 2026): "your benefit payments will be suspended unless you verify".
      L('en', '\\b(?:pension|benefits?|benefit payments?|allowance|social security (?:payments?|benefits?))\\b[^.!?]{0,50}\\b(?:will (?:be )?(?:stopped|suspended|cancell?ed|withheld|paused|stop)|(?:has been|have been|was|were) (?:stopped|suspended|withheld|paused))\\b'),
      L('es', '\\bsi no (?:ha sido usted|has sido t[uú]|fuiste t[uú]|fue usted|reconoces?|realizaste|ha realizado|lo ha autorizado)\\b'),
      L('es', '\\b(?:acceso|intento de acceso|inicio de sesi[oó]n|cargo|pre-cargo|actividad|movimiento|compra|transferencia)\\b[^.!?]{0,25}\\b(?:sospechos[oa]|no autorizad[oa]|inusual|retenid[oa])\\b|\\bhemos retenido una transferencia\\b'),
      L('es', '\\b(?:cuenta|tarjeta|banca online|banca digital|acceso)\\b[^.!?]{0,50}\\b(?:suspendid[oa]|bloquead[oa]|desactivad[oa]|restringid[oa]|limitad[oa]|inhabilitad[oa])\\b'),
      L('es', '\\b(?:reactivar(?:la|lo)?|activar (?:su|tu) (?:cuenta|tarjeta)|evitar (?:el |posibles? )?bloqueos?|verifi(?:que|car|ca) (?:su|tu|sus) (?:identidad|datos|tel[eé]fono|cuenta)|valide (?:sus )?datos|nuev[oa] sistema de seguridad)\\b'),
      // 0.1.13 (IMC25 Spanish dev): "un dispositivo no autorizado se ha conectado", "a partir del ... no podrá utilizar su
      // cuenta", "si no lo reconoce verifique inmediatamente". "Si no la reconoces, llama al 900 ..." is how real banks
      // end every card alert, so "if you do not recognise it" counts only when it asks you to verify or click.
      L('es', '\\bdispositivo (?:no autorizado|desconocido)\\b|\\b(?:se ha|ha sido) (?:vinculado|conectado|registrado|a[nñ]adido) (?:un|otro) (?:nuevo )?dispositivo\\b|\\bnuevo dispositivo (?:vinculado|conectado|registrado)\\b'),
      L('es', '\\bno (?:puedes|podr[aáà]s?|podr[aáà]n?) (?:utilizar|usar|operar con|acceder a) (?:su|tu|sus|tus) (?:cuenta|tarjeta|banca|tarjetas|productos)\\b'),
      // Colombian "clave dinámica ... actívela de inmediato aquí", and "toque el enlace para cancelar" a payment.
      L('es', '\\bclave din[aá]mica\\b[^!?\\n]{0,60}\\b(?:bloquead\\w*|activ\\w+|vencid\\w*|suspendid\\w*|desactivad\\w*)|\\bact[ií]v(?:ala|ela|e) (?:de inmediato|ahora|aqu[ií])\\b|\\b(?:toca|toque|pulsa|pulse) el enlace para (?:cancelar|anular)\\b|\\bpara anular realice\\b|\\bconfirme o niegue\\b|\\brechaza esta deducci[oó]n\\b'),
      L('es', '\\bsi no (?:lo |la |le )?(?:reconoce|reconoces|reconoce este \\w+|reconoce esta \\w+)\\b[^.!?\\n]{0,30}\\b(?:verifi\\w+|valid\\w+|confirm\\w+|acced\\w+|ingres\\w+|haga clic|pulse|anule|cancele)\\b'),
      L('fr', '\\b(?:compte|carte|abonnement|espace client|acc[eè]s|services?)\\b[^.!?]{0,50}\\b(?:suspendue?|bloqu[ée]e?|restreinte?|interrompue?|d[ée]sactiv[ée]e?|suspension|expir[ée]e?|expiration)\\b'),
      L('fr', '\\b(?:mise? [aà] jour|mettre [aà] jour|mettez [aà] jour)\\b[^.!?]{0,40}\\b(?:informations?|coordonn[ée]es|espace client|carte vitale|facturation|dossier)\\b'),
      L('fr', '\\bcarte vitale\\b[^.!?]{0,60}\\b(?:disponible|expir\\w+|renouvel\\w+|nouvelle demande)\\b|\\bsi (?:vous n[\'’][eê]tes pas|ce n[\'’]est pas vous)\\b'),
      // 0.1.13 (IMC25 French dev): "veuillez mettre vos informations à jour", "suspension de vos droits", "restriction
      // sur votre compte", "votre dernier paiement a été refusé, vos services prendront fin".
      L('fr', '\\b(?:mettre|mettez|actualiser|actualisez|confirmer|confirmez|v[ée]rifier|v[ée]rifiez|r[ée]gulariser|r[ée]gularisez)\\s+(?:vos|votre)\\s+(?:informations|coordonn[ée]es|donn[ée]es|dossier|situation|compte|identit[ée])\\b'),
      L('fr', '\\bsuspension de (?:vos|votre) (?:droits|services?|ligne|compte|carte)\\b|\\b(?:une )?restriction sur votre compte\\b|\\bd[ée]bloquer votre (?:compte|carte|acc[eè]s)\\b|\\bservices? prendront fin\\b'),
      // Roman Urdu: "bank account ki BVS tasdeeq", "account band/block ho jaye ga".
      L('ur', '\\b(?:bank )?(?:account|ac|a\\/c|atm|card|sim)\\b[^.!?]{0,40}\\b(?:tasdeeq|tasdiq|band (?:kar|ho)|block (?:kar|ho))'),
      L('ur', '(?:تصدیق)[^.!?۔]{0,30}(?:کروائیں|کرائیں|کریں)'),
      L('es', '\\bsu cuenta (?:ha sido |será |está )?(?:suspendida|bloqueada|desactivada|restringida)\\b'),
      L('es', '\\bactividad (?:inusual|sospechosa)\\b'),
      L('pt', '\\bsua conta (?:foi |será |está )?(?:suspensa|bloqueada|desativada|restrita)\\b'),
      L('pt', '\\batividade (?:incomum|suspeita)\\b'),
      L('fr', '\\bvotre compte (?:a été |sera |est )?(?:suspendu|bloqué|désactivé|restreint)\\b'),
      L('fr', '\\bactivité (?:inhabituelle|suspecte)\\b'),
      L('id', '\\bakun anda (?:telah |akan )?(?:diblokir|ditangguhkan|dinonaktifkan)\\b'),
      L('id', '\\baktivitas (?:mencurigakan|tidak biasa)\\b'),
      L('hi', '(?:आपका|आपके) (?:बैंक |एटीएम |डेबिट |क्रेडिट )?(?:खाता|अकाउंट|कार्ड|सिम)[^.!?]{0,30}(?:बंद|ब्लॉक|निलंबित)'),
      L('hi', '\\b(?:aapka|apka) (?:account|khata|card|sim)\\b[^.!?]{0,30}\\b(?:band|block|suspend)'),
      L('ar', '(?:حسابك|بطاقتك)[^.!?]{0,30}(?:إيقاف|تعليق|حظر|قفل)'),
      L('ur', 'آپ کا (?:بینک |بنک )?(?:اکاؤنٹ|کارڈ|سم|شناختی کارڈ|اے ٹی ایم کارڈ)[^.!?۔]{0,30}(?:بند|بلاک|معطل)'),
      // 0.1.9 (IMC25 dev split). Dutch: "uw betaalpas vervalt, vraag gratis een nieuwe aan", "voorkom blokkade",
      // "in de quarantainezone geplaatst", "verdachte inlogpoging".
      L('nl', '\\b(?:betaalpas|betaalspas|bankpas|pinpas|bankkaart|digipas|kaartlezer|simkaart|sim-kaart|betaalproducten|rabo scanner)\\b[^!?\\n]{0,70}\\b(?:vervalt|vervallen|verlopen|verloopt|verouderd|vervangen|gedeactiveerd|geblokkeerd|blokkeren)\\b'),
      L('nl', '\\bvoorkom(?:en)?\\b[^.!?]{0,30}\\b(?:blokkades?|afsluiting|beperking|serviceonderbreking)\\b|\\bblokkades? (?:te )?voorkomen\\b|\\bquarantaine ?zone\\b|\\bquarantrainezone\\b|\\bin beperking\\b'),
      L('nl', '\\b(?:rekening|account|toegang|abonnement|app|digid|authenticatie|registratie|omgeving|card|diensten)\\b[^!?\\n]{0,50}\\b(?:geblokkeerd|opgeschort|beperkt|gedeactiveerd|verloopt|verlopen|vervalt|vervallen|stopzetten)\\b'),
      L('nl', '\\b(?:verdachte|vreemde|ongebruikelijke) (?:inlogpoging|activiteit(?:en)?|transactie)\\b|\\b(?:gegevens|registratie) bijwerken\\b|\\bverleng uw toegang\\b|\\bopnieuw (?:te )?(?:worden geverifieerd|verifi[eë]ren|activeren)\\b'),
      // 0.1.23: "vul uw gegevens aan ... anders ontvangt u uw pensioen niet meer" (Mijn Pensioen texts, Nov 2026) and the
      // iDEAL-to-Wero switch ("iDEAL is bijgewerkt naar Wero, verifieer om toegang te behouden").
      L('nl', '\\b(?:pensioen|uitkering|toeslag(?:en)?|aow)\\b[^!?\\n]{0,60}\\b(?:niet meer|stopgezet|stopt|gestopt|opgeschort|ingetrokken)\\b|\\bvul (?:uw|je) gegevens aan\\b|\\bgegevens aanvullen\\b|\\btoegang (?:te )?behouden\\b'),
      L('nl', '\\bideal\\b[^!?\\n]{0,40}\\bwero\\b|\\b(?:activeer|activeren|verifieer|verifi[eë]ren|koppel|koppelen)\\b[^!?\\n]{0,20}\\bwero\\b|\\bwero\\b[^!?\\n]{0,30}\\b(?:activeren|verifi[eë]ren|koppelen)\\b'),
      L('nl', '\\bvraag\\b[^!?\\n]{0,40}\\b(?:betaalpas|betalpas|bankpas|pas|digipas|bankkaart|betaalproducten|simkaart|sim-kaart)\\b[^!?\\n]{0,40}\\baan\\b|\\b(?:nieuwe|vernieuwde|vervangende) (?:rabobank )?(?:betaalpas|betalpas|betaalspas|bankpas|digipas|bankkaart)\\b|\\bverouderde? (?:betaalpas|betaalproduct|versleuteling|kaartlezer)\\b'),
      L('nl', '\\bblokkades?\\b|\\bblokkering\\b|\\bdeblokke(?:er|ren)\\b|\\btijdelijk onderbroken\\b|\\bverifieer (?:direct |nu )?uw\\b|\\b(?:onbekende|ongebruikelijke) (?:inlogpoging|locatie)\\b|\\bvan uw rekening af(?:geschreven| te schrijven)\\b|\\b(?:identificatie|organisatiegegevens)\\b[^!?\\n]{0,30}\\b(?:vervalt|vervallen)\\b'),
      // German: "Ihr pushTAN-Verfahren läuft am ... ab", "Konto wurde eingeschränkt", "Zahlung wurde abgelehnt".
      L('de', '\\b(?:konto|karte|zugang|zugriff|account|abonnement|vertrag|legitimation|registrierung|verfahren|app)\\b[^!?\\n]{0,50}\\b(?:gesperrt|eingeschränkt|eingefroren|gekündigt|abgelaufen|deaktiviert|endet am|läuft (?:am |bald |heute )?[^!?\\n]{0,24}\\bab)\\b'),
      L('de', '(?:pushtan|phototan|securego|best ?sign)[^!?\\n]{0,80}(?:läuft|endet|aktualisier|umstell|umzustellen|erneuer|verlänger|aktivier|\\bum\\b)|\\bauf pushtan\\b'),
      L('de', '\\bwero\\b[^!?\\n]{0,30}\\b(?:aktivier\\w*|freischalt\\w*|verifizier\\w*)|\\b(?:aktivier|freischalt|verifizier)\\w*\\b[^!?\\n]{0,20}\\bwero\\b'),
      L('de', '\\b(?:ungewöhnliche|verdächtige|unregelmäßige|unbefugte) (?:aktivität(?:en)?|anmeldung|zugriffe?|transaktion)\\b|\\b(?:zahlung|lastschrift|abbuchung)\\b[^.!?]{0,30}\\b(?:abgelehnt|fehlgeschlagen)\\b'),
      L('de', '\\b(?:aktualisieren|bestätigen|verifizieren|verlängern) sie ihre (?:daten|zahlungsinformationen|zahlungsdaten|identität|angaben|legitimation)\\b|\\b(?:persönlichen )?daten aktualisieren\\b|\\berneut (?:verifizieren|aktivieren)\\b|\\bum eine sperr\\w+ zu (?:vermeiden|umgehen)\\b|\\bkontoinformationen\\b[^.!?]{0,20}\\baktualisieren\\b|\\baktualisieren sie ihre kontoinformationen\\b'),
      // Italian: "risulta un'anomalia sul suo conto", "per evitare il blocco", "se non sei tu".
      L('it', '\\b(?:conto|carta|account|utenza|utenze|profilo|accesso)\\b[^.!?]{0,50}\\b(?:bloccat[oaie]|sospes[oaie]|limitat[oaie]|disattivat[oaie])\\b|\\bper evitare\\b[^.!?]{0,12}\\b(?:blocco|sospensione|sospeso|limitazione)\\b|\\bevitare il blocco\\b|\\bprocedura di (?:sblocco|verifica)\\b'),
      L('it', '\\b(?:un\')?anomalia\\b|\\b(?:accesso|dispositivo|collegamento)\\b[^.!?]{0,40}\\b(?:anomal[oi]|non autorizzat[oi]|sospett[oi]|non certificato)\\b|\\bse non (?:sei tu|sei stato tu|[eè] stat[oa] lei|riconosc\\w+)\\b|\\brisulta (?:collegat[oa]|associat[oa]|conness[oa])\\b|\\bnuovo dispositivo\\b'),
      L('it', '\\b(?:aggiorn\\w+|verific\\w+|conferm\\w+)\\b[^.!?]{0,20}\\b(?:i (?:suoi|tuoi) dati|dati bancari|la (?:sua|tua) identit[aà])\\b|\\baggiornamento (?:dei (?:suoi )?dati|dati)\\b|\\bmancat[oa] (?:aggiornamento|attivazione|sicurezza)\\b|\\bsicurezza web\\b'),
      L('it', '\\b(?:sbloccar\\w*|riattiv\\w+|abbiamo bloccato)\\b|\\btemporaneamente (?:disabilitat[oa]|sospes[oa]|bloccat[oa])\\b|\\bsospeso (?:temporaneamente )?(?:il suo|la sua|le sue)\\b|\\btentativo di (?:accesso|bonifico)\\b|\\bnegare l[’\']operazione\\b|\\baltrimenti il tuo account\\b|\\bse non (?:è|e\'?) stat[oa]\\b'),
      L('pt', '\\btoken\\b[^.!?]{0,30}\\bexpirou\\b|\\btentou abrir sua conta\\b|\\bdados (?:est[aã]o )?desatualizados\\b|\\bbloquear sua conta\\b|\\bpara cancelar\\b[^.!?]{0,30}\\b(?:avisa|acesse|digite|em:)'),
      // Portuguese (Brazil and Portugal, usually typed without accents): "evite o bloqueio", "atualizacao cadastral pendente".
      L('pt', '\\b(?:conta|cart[aã]o|acesso|utilizador|pin|senhas?|assinatura eletr[oô]nica)\\b[^.!?]{0,50}\\b(?:bloquead[oa]s?|suspens[oa]s?|desa[c]?tivad[oa]s?|expirad[oa]|expirou|cancelad[oa])\\b'),
      L('pt', '\\bevit[ea]r?\\b[^.!?]{0,12}\\b(?:bloqueio|suspens[aã]o|cancelamento|multa|corte)\\b|\\batualiza[cç][aã]o cadastral\\b|\\batualiz\\w+ (?:agora )?(?:mesmo )?(?:os )?(?:seus |sua |seu )?(?:dados|cadastro)\\b|\\bregulariz\\w+'),
      L('pt', '\\bbenef[ií]cio\\b[^.!?]{0,40}\\b(?:ser[aá] |foi |est[aá] )?(?:suspenso|cortado|bloqueado|cancelado)\\b|\\bprova de vida\\b'),
      L('pt', '\\bcompra\\b[^!?\\n]{0,40}\\baprovada\\b[^!?\\n]{0,40}\\b(?:reconhe[cç]a|ligue|cancel\\w+)\\b|\\bse n[aã]o (?:foi voc[eê]|reconhec\\w+)\\b|\\b(?:compra|transa[cç][aã]o) suspeita\\b'),
      // Arabic: the verb can come before the account ("تم ايقاف حسابك"), "محظورة", "لعدم التحديث".
      L('ar', '(?:ايقاف|إيقاف|حظر|تعليق|تجميد|قفل)[^.!?]{0,20}(?:حساب|بطاق)|(?:حساب|بطاق)[^.!?]{0,40}(?:محظور|موقوف|مجمد)|لعدم التحديث|للتحديث الفوري'),
      L('id', '\\b(?:akun|rekening|kartu)\\b[^.!?]{0,40}\\b(?:diblokir|terblokir|dibekukan|bermasalah)\\b|\\bverifikasi (?:akun|data)\\b'),
    ],
  }),
  m({
    id: 'msg.delivery-fee',
    severity: 'medium',
    weight: 30,
    title: 'Parcel problem or delivery fee',
    detail: 'The message says a parcel is on hold or needs a fee or address update. This is one of the most common text-message scams.',
    tags: ['delivery'],
    patterns: [
      L('en', '\\b(?:parcel|package|shipment|delivery|consignment)\\b[^.!?]{0,60}\\b(?:on hold|held|could not be delivered|couldn\'t be delivered|undeliverable|unsuccessful|suspended|returned to (?:the )?sender|awaiting payment|pending (?:payment|fee))\\b'),
      L('en', '\\b(?:redelivery|re-delivery|customs|shipping|delivery|handling|postage|import) (?:fee|charge|payment|duty)\\b'),
      L('en', '\\b(?:update|confirm|verify) (?:your )?(?:delivery |shipping )?address\\b'),
      L('en', '\\b(?:incomplete|incorrect|invalid|unclear) (?:delivery |shipping )?address\\b'),
      // 0.1.8: "is waiting for delivery, please confirm", "at your local depot since nobody answered", duty and taxes.
      L('en', '\\b(?:parcel|package|shipment|order|pack|item)\\b[^.!?]{0,60}\\b(?:waiting for delivery|at (?:your|our) local depot|nobody (?:was (?:home|in)|answered)|no one was (?:home|in|available)|missed (?:you|delivery)|requires? (?:your )?payment)\\b'),
      L('en', '\\b(?:reschedule|rebook|rearrange) (?:your |a |the )?(?:delivery|redelivery|parcel|package)\\b|\\bdut(?:y|ies) and tax(?:es)?\\b'),
      L('en', '\\b(?:can\'?t|cannot|could not|couldn\'?t) find your address\\b|\\baddress\\b[^.!?]{0,30}\\b(?:do(?:es)? not match|problems?)\\b|\\b(?:package|parcel|pckg)\\b[^.!?]{0,20}\\bwaiting\\b|\\bshipping fees\\b'),
      L('es', '\\b(?:paquete|env[ií]o|pedido)\\b[^.!?]{0,60}\\b(?:listo para (?:la )?entrega|no se ha podido|costos? de env[ií]o|gastos de env[ií]o)\\b|\\bpago de aduanas\\b'),
      L('fr', '\\b(?:colis|livraison)\\b[^.!?]{0,60}\\b(?:n[\'’]a pas pu|reprogrammer|frais|affranchissement insuffisant)\\b'),
      L('es', '\\b(?:paquete|envío|pedido)\\b[^.!?]{0,60}\\b(?:retenido|no pudo ser entregado|pendiente de pago)\\b'),
      L('es', '\\b(?:tasa|tarifa|gastos) de (?:envío|aduana|entrega)\\b'),
      // 0.1.13 (IMC25 Spanish dev): plural "tasas de aduanas", "paquete temporalmente bloqueado", "no se pudo entregar".
      L('es', '\\b(?:tasas|tarifas|aranceles) (?:de )?(?:env[ií]os?|aduanas?|entrega)\\b|\\b(?:paquete|env[ií]o|pedido)\\b[^!?\\n]{0,60}\\b(?:temporalmente bloqueado|bloqueado en|no (?:se )?pudo entregar|no podr[aá] entregarse|falta un n[uú]mero)'),
      L('pt', '\\b(?:encomenda|pacote|entrega|objeto)\\b[^.!?]{0,60}\\b(?:retid[oa]|não (?:pôde ser|foi) entregue|aguardando pagamento|taxad[oa])\\b'),
      L('pt', '\\btaxa (?:de )?(?:entrega|alfândega|importação|envio|reentrega)\\b'),
      L('fr', '\\b(?:colis|livraison|envoi)\\b[^.!?]{0,60}\\b(?:en attente|bloqué|retenu)\\b'),
      // 0.1.13 (IMC25 French dev): Chronopost-style "problème d'acheminement", "aucun affranchissement", "livraison
      // interrompue ... régularisez", "échec de livraison ... programmer votre livraison".
      L('fr', '\\bprobl[eè]me d[\'’]acheminement\\b|\\baucun affranchissement\\b|\\baffranchissement (?:manquant|insuffisant)\\b|\\bne respecte pas le poids\\b|\\b(?:livraison|colis)\\b[^!?\\n]{0,40}\\b(?:interrompue?|en [ée]chec|a rencontr[ée] une erreur|rencontre une erreur)\\b|\\b[ée]chec de (?:la )?livraison\\b|\\bactualiser vos informations de livraison\\b|\\bconfirmer l[\'’]acheminement\\b'),
      L('fr', '\\bfrais (?:de (?:livraison|douane|réexpédition)|douaniers)\\b'),
      L('id', '\\b(?:paket|kiriman)\\b[^.!?]{0,60}\\b(?:ditahan|gagal dikirim|tertunda)\\b'),
      L('id', '\\bbiaya (?:pengiriman|bea cukai)\\b'),
      L('hi', '(?:पार्सल|पैकेज|कूरियर)[^.!?]{0,60}(?:रोक|डिलीवर नहीं)'),
      L('ur', '(?:پارسل|کوریئر|پیکج)[^.!?۔]{0,60}(?:روک|ڈیلیور نہیں|ڈیلیوری فیس|پتہ نامکمل)'),
      L('ar', '(?:شحنتك|طردك|الطرد|الشحنة)[^.!?]{0,60}(?:معلق|معلّقة|تعذر|رسوم)'),
      // 0.1.9: only a fee, a hold or a failed delivery counts; "your parcel is on its way" does not.
      L('nl', '\\b(?:pakket|pakje|zending|parcel|bestelling)\\b[^!?\\n]{0,60}\\b(?:verzendkosten|invoerkosten|invoerrechten|douanekosten|niet (?:kunnen )?(?:afleveren|bezorgen)|wachten op een actie)\\b|\\b(?:verzendkosten|invoerkosten|douanekosten|inklaringskosten)\\b[^!?\\n]{0,40}\\b(?:betaal|betalen|voldoen|voldoe)\\b|\\bprobleem\\b[^.!?]{0,30}\\blevering\\b|\\buw pakket af te leveren\\b'),
      L('de', '\\b(?:paket|sendung|lieferung|päckchen)\\b[^!?\\n]{0,60}\\b(?:zollgebühr\\w*|zusatzkosten|versandkosten|vom zoll (?:festgehalten|einbehalten)|zurückgeschickt|zurückgesendet|nicht gültig)\\b|\\bzollgebühr\\w*|\\beinfuhrzölle\\b|\\bletzte (?:chance|möglichkeit) (?:es |sie )?abzuholen\\b|\\bzusatzkosten\\b[^!?\\n]{0,30}\\bbegleichen\\b|\\bvom zoll (?:festgehalten|einbehalten|zurückgehalten)\\b|\\bkein porto\\b|\\bzusätzlichen gebühren\\b'),
      L('it', '\\b(?:pacco|spedizione|consegna|ordine)\\b[^!?\\n]{0,60}\\b(?:in sospeso|in giacenza|spese di spedizione|spese doganali|non (?:è stato possibile|siamo riusciti)|bloccat[oa]|trattenut[oa])\\b|\\briprogrammare la consegna\\b|\\bspese (?:doganali|di dogana)\\b'),
      L('pt', '\\b(?:encomenda|pacote|entrega)\\b[^.!?]{0,60}\\b(?:pres[oa]|n[aã]o pode ser enviad[ao]|endere[cç]o n[aã]o confirmado)\\b|\\bn[aã]o havia ningu[eé]m em casa\\b|\\bremarcamos sua entrega\\b|\\bdireitos de importa[cç][aã]o\\b'),
      L('ar', '(?:طلبك|شحن)[^.!?]{0,60}(?:رسوم|غير مدفوع)'),
    ],
    refs: SMISHING_REFS,
  }),
  m({
    id: 'msg.toll',
    severity: 'medium',
    weight: 35,
    title: 'Unpaid road toll',
    detail: 'The message claims you owe a road toll. Fake toll texts are sent by the millions; toll agencies do not threaten you by text.',
    tags: ['toll'],
    patterns: [
      L('en', '\\b(?:unpaid|outstanding|overdue|pending) (?:road )?(?:tolls?|toll charges?|toll balance|toll fees?|toll invoice)\\b'),
      L('en', '\\btoll (?:violation|balance|invoice|charges? due|payment (?:due|required)|services?)\\b'),
      // 0.1.12: FASTag left out. Indian drivers get an honest FASTag SMS at every toll plaza; the FASTag scams in
      // IMC25 dev (8) are all caught by other rules.
      // 0.1.29: a toll brand counts only next to a debt word. The name alone fired on "add money to the SunPass" and
      // on "good to go for tomorrow"; "good to go", "i-pass" and "the toll roads" are everyday words and are left out.
      L('en', '\\b(?:e-?zpass|fastrak|sunpass|txtag|peach pass|pikepass|ntta|dart charge)\\b(?:[^.!?]|\\.\\d){0,60}\\b(?:unpaid|outstanding|overdue|past due|balance due|amount due|you owe|final (?:notice|reminder)|late fees?|penalt(?:y|ies)|violation|invoice|suspend\\w*)\\b'),
      L('en', '\\b(?:unpaid|outstanding|overdue|past due|you owe|final (?:notice|reminder)|late fees?|violation)\\b(?:[^.!?]|\\.\\d){0,60}\\b(?:e-?zpass|fastrak|sunpass|txtag|peach pass|pikepass|ntta|dart charge)\\b'),
      // 0.1.8: French fine and unpaid-bill texts (ANTAI, Crit'Air).
      L('fr', '\\b(?:retard de paiement|paiement en retard|dossier d[\'’]infraction|amende (?:impay[ée]e|major[ée]e|non r[ée]gl[ée]e)|vignette (?:r[ée]glementaire|crit[\'’ ]?air))\\b'),
      // 0.1.13 (IMC25 French dev): fake ANTAI fines, "vous avez une contravention à payer ... veuillez la régler via".
      L('fr', '\\bcontravention (?:[àa] payer|impay[ée]e|en attente|rattach[ée]e)\\b|\\b(?:infraction|contravention|amende)\\b[^!?\\n]{0,60}\\b(?:en attente de r[èe]glement|r[ée]gler via|la r[ée]gler|r[èe]glement de votre)\\b'),
      // 0.1.28 (code audit): unpaid-toll texts outside English and French (Unit 42: tolls are the largest smishing lure worldwide).
      L('es', '\\bpeajes?\\b[^.!?\\n]{0,40}\\b(?:pendientes?|impagad[oa]s?|sin pagar|no pagad[oa]s?|adeudad[oa]s?|vencid[oa]s?)\\b|\\b(?:deuda|impago) de(?:l)? peajes?\\b'),
      L('pt', '\\bpedágios?\\b[^.!?\\n]{0,40}\\b(?:pendentes?|em aberto|não pagos?|vencidos?|em atraso|em débito)\\b|\\bportagens?\\b[^.!?\\n]{0,40}\\b(?:por pagar|em dívida|não pagas?|pendentes?|em atraso)\\b'),
      L('it', '\\bpedaggi[oi]\\b[^.!?\\n]{0,40}\\b(?:non pagat[oi]|insolut[oi]|in sospeso|scadut[oi]|da pagare)\\b|\\bmancato pagamento del pedaggio\\b'),
      L('de', '\\b(?:maut|mautgebühr\\w*|mautrechnung)\\b[^.!?\\n]{0,40}\\b(?:offen\\w*|ausstehend\\w*|unbezahlt\\w*|nicht bezahlt|überfällig\\w*)\\b'),
      L('nl', '\\b(?:tolgeld|tolheffing|tolbetaling|tolfactuur)\\b[^.!?\\n]{0,40}\\b(?:openstaand\\w*|onbetaald\\w*|niet betaald|achterstallig\\w*)\\b'),
      L('id', '\\b(?:tarif|biaya|tagihan|denda) tol\\b[^.!?\\n]{0,40}\\b(?:belum (?:di)?bayar|tertunggak|menunggak|jatuh tempo)\\b|\\btunggakan (?:tarif |biaya )?tol\\b'),
      L('ar', '(?:رسوم|مخالفة|فاتورة) (?:الطريق|الطرق|العبور|سالك|درب)[^.!?\\n]{0,40}(?:غير مدفوع|مستحق|متأخر)|سالك[^.!?\\n]{0,60}(?:غير مدفوع|رسوم مستحقة|مخالف)'),
      L('hi', '\\btoll (?:tax |shulk )?(?:baki|bakaya|pending)\\b|टोल[^.!?।\\n]{0,40}(?:बकाया|लंबित|भुगतान नहीं)'),
    ],
    refs: SMISHING_REFS,
  }),
  // 0.1.15: fake DMV / traffic-ticket texts, the FTC's mid-2025 wave ("DMV Final Notice ... your driving privileges
  // will be suspended ... Administrative Code 15C-16.003"). Court-date reminders and "I got a parking ticket" stay out.
  m({
    id: 'msg.gov-fine',
    severity: 'low',
    weight: 20,
    title: 'Unpaid traffic ticket or motor-vehicle fine',
    detail: 'The message says you owe a traffic or parking fine. Motor-vehicle offices and courts send fines by post, not by text with a payment link.',
    tags: ['gov-fine'],
    patterns: [
      L('en', '\\b(?:outstanding|unpaid|overdue) (?:traffic |parking |speeding )?(?:tickets?|citations?|violations?|fines?)\\b'),
      L('en', '\\b(?:dmv|bmv|mva|department of motor vehicles|motor vehicle (?:division|administration))\\b[^!?\\n]{0,60}\\b(?:final notice|enforcement|penalt\\w+|unpaid|outstanding|overdue)\\b'),
      L('en', '\\badministrative code \\d{1,3}[a-z]?-\\d'),
      // 0.1.30: the other word order ("parking fine unpaid", "your traffic ticket is still outstanding").
      L('en', '\\b(?:traffic|parking|speeding|red[- ]light|toll) (?:tickets?|citations?|violations?|fines?)\\b[^.!?\\n]{0,30}\\b(?:unpaid|outstanding|overdue|past due|not (?:been )?paid)\\b'),
      // 0.1.18 (research review): UK penalty charge notices and the same fine texts in other languages.
      L('en', '\\bpenalty charge notice\\b|\\bpcn\\b[^!?\\n]{0,40}\\b(?:unpaid|outstanding|overdue|pay)\\b|\\b(?:congestion charge|ulez|clean air zone)\\b[^!?\\n]{0,60}\\b(?:unpaid|outstanding|penalty|overdue)\\b'),
      L('es', '\\b(?:multa|sanci[oó]n|infracci[oó]n)(?: de tr[aá]fico)? (?:pendiente|impagada|no pagada|sin pagar|sin abonar)\\b|\\bdgt\\b[^!?\\n]{0,60}\\b(?:multa|sanci[oó]n)\\b'),
      L('pt', '\\b(?:multa|infra[cç][aã]o)(?: de tr[aâ]nsito)? (?:pendente|em aberto|n[aã]o paga|vencida)\\b|\\b(?:detran|portage(?:m|ns))\\b[^!?\\n]{0,60}\\b(?:pendente|em d[ií]vida|regularize)\\b'),
      L('it', '\\b(?:multa|sanzione|contravvenzione|verbale)(?: stradale)? (?:non pagat[ao]|in sospeso|da pagare|scadut[ao])\\b|\\bpedaggio (?:non pagato|in sospeso|scaduto|da pagare)\\b'),
      L('de', '\\b(?:bu(?:ß|ss)geld\\w*|strafzettel|verwarnungsgeld|mautgebühr\\w*)\\b[^!?\\n]{0,60}\\b(?:offen\\w*|ausstehend\\w*|unbezahlt\\w*|begleichen|fällig)\\b'),
      L('nl', '\\b(?:verkeersboete|tolheffing|tolgeld)\\b[^!?\\n]{0,40}\\b(?:openstaand\\w*|onbetaald\\w*|achterstallig\\w*|voldoen|verhoogd)\\b'),
      L('ar', '(?:مخالف[ةه]|غرام[ةه]) (?:مروري[ةه]|غير مدفوع[ةه]|مستحق[ةه])'),
      // 0.1.28 (code audit): Indian e-challan and Indonesian e-tilang texts (PIB warning on fake challan links; "surat tilang" app files).
      L('hi', '\\b(?:e-?challan|challan|chalan)\\b[^.!?\\n]{0,50}\\b(?:pending|unpaid|baki|bakaya|bhugtan|jama)\\b|(?:ई-?चालान|चालान)[^.!?।\\n]{0,50}(?:लंबित|बकाया|भुगतान|जमा)'),
      L('id', '\\b(?:denda|surat) tilang\\b|\\be-?tilang\\b|\\btilang elektronik\\b'),
    ],
    refs: ['https://consumer.ftc.gov/consumer-alerts/2025/07/text-about-overdue-traffic-ticket-probably-scam'],
  }),
  m({
    id: 'msg.licence-threat',
    severity: 'low',
    weight: 20,
    title: 'Threatens your driving licence or credit score',
    detail: 'The message threatens to suspend your driving licence or registration, or to hurt your credit score, unless you pay.',
    tags: ['gov-threat'],
    patterns: [
      L('en', '\\b(?:suspend\\w*|revok\\w*|cancel\\w*)\\b[^.!?\\n]{0,30}\\b(?:driving privileges|driver\'?s licen[cs]e|driving licen[cs]e|vehicle registration|registration)\\b'),
      L('en', '\\b(?:driving privileges|driver\'?s licen[cs]e|driving licen[cs]e|vehicle registration)\\b[^.!?\\n]{0,30}\\b(?:will be|may be|to be) (?:suspended|revoked|cancell?ed)\\b'),
      L('en', '\\bcredit (?:score|rating) (?:will|may|could) be (?:affected|impacted|damaged|lowered)\\b'),
    ],
  }),
  // 0.1.15: "Reply Y, then exit and reopen this message to activate the link." Messaging apps disable links from
  // unknown senders until you reply, so smishing kits ask you to reply first (BleepingComputer, Malwarebytes 2025).
  m({
    id: 'msg.link-reactivate',
    severity: 'medium',
    weight: 45,
    title: 'Asks you to reply so its link starts working',
    detail: 'Your phone turns off links in texts from unknown senders. This message asks you to reply and reopen it to turn the link back on, a trick used by mass scam texts. Honest companies do not ask this.',
    tags: ['reactivate'],
    patterns: [
      L('en', '\\breply\\s+(?:with\\s+)?["\'“]?(?:y|yes|1)["\'”]?(?:\\s|[,.;:)(-])[^!?\\n]{0,60}?\\b(?:re-?open|exit|close|activate)\\b[^!?\\n]{0,40}?\\b(?:message|text|sms|link)\\b'),
      // 0.1.18: "reply Y to open the payment portal".
      L('en', '\\breply\\s+(?:with\\s+)?["\'“]?(?:y|yes|1)["\'”]?\\s+(?:to|and) (?:open|access|unlock|get) (?:the |your )?(?:payment |secure |online )?(?:portal|payment page|link)\\b'),
      L('en', '\\b(?:to|and) (?:re-?activate|activate|enable) the link\\b|\\blink (?:is not|isn\'?t) (?:clickable|active)\\b|\\bif the link (?:is not|isn\'?t|cannot be|can\'?t be) (?:clickable|opened|active)\\b[^!?\\n]{0,40}\\breply\\b'),
    ],
    advice: ['advice.msg.dont-click'],
    refs: ['https://www.bleepingcomputer.com/news/security/phishing-texts-trick-apple-imessage-users-into-disabling-protection/'],
  }),
  // 0.1.15: recruiter-style job openers with a daily pay figure (FTC top text scams 2024). Silent parts of a combo:
  // honest recruiters mention your profile, but almost never a pay rate per day.
  // 0.1.17 (IMC25 dev half): "Recover your account immediately, click link below",
  // "Si no reconoce este acceso verifique inmediatamente:". An account scare that
  // sends you to a link stayed low (account threat 20 + urgency 10) when the link
  // itself looks harmless, was shortened, or (as in this dataset) was removed.
  // Silent: only the combination below is shown.
  m({
    id: 'msg.link-cta',
    severity: 'safe',
    weight: 0,
    silent: true,
    title: 'Asks you to act through a link',
    detail: 'The message tells you to click, tap or follow a link, or to verify "here" or "below".',
    tags: ['link-cta'],
    patterns: [
      L('en', '\\b(?:click|tap|press|follow|open|use|visit)\\b[^.!?]{0,20}\\b(?:link|url|here|below|bellow)\\b'),
      L('en', '\\b(?:verify|confirm|recover|restore|reactivate|unlock|update|validate|secure)\\b[^.!?\\n]{0,40}\\b(?:here|below|bellow|via (?:the|this) link|at (?:the|this) link)\\b'),
      L('en', '\\b(?:verify|confirm|recover|restore|reactivate|unlock|update|validate)\\b[^.!?\\n]{0,40}\\b(?:now|immediately|today|asap) ?:'),
      L('en', '\\blog ?in\\b[^.!?]{0,20}\\b(?:via|using|through|at)\\b[^.!?]{0,15}\\blink\\b'),
      // 0.1.18: "scan the QR code to pay / verify" (quishing by text and letter).
      L('en', '\\bscan (?:the|this) (?:qr(?: code)?|code)\\b[^.!?\\n]{0,60}\\b(?:pay|verify|confirm|update|log ?in|sign ?in|unlock|reactivate|claim)\\b'),
      L('es', '\\bverifique?(?:se)?\\b[^.!?\\n]{0,25}(?:inmediatamente|ahora|aqu[ií]|en) ?:|\\bact[ií]v[ae]l[ao]\\b[^.!?\\n]{0,30}\\baqu[ií]\\b|\\b(?:ingrese|ingresa|acceda|accede|haga clic|pulse|pincha|entra)\\b[^.!?\\n]{0,20}\\b(?:aqu[ií]|enlace|link)\\b'),
      L('fr', '\\bvia ?:|\\bci-dessous\\b|\\bsuivez le lien\\b|\\bcliquez (?:ici|sur le lien)\\b|\\b(?:connecter|connectez-vous) ici\\b|\\brendez-vous (?:vite )?sur ?:|\\b(?:mettre à jour|mettez à jour|confirmer|confirmez|vérifier|vérifiez|restaurer|régulariser)\\b[^.!?\\n]{0,50}(?:suivant|sur|ici)? ?:'),
      L('de', '\\b(?:unter|über) folgende[nm]? link\\b|\\bklicken sie (?:hier|auf den link)\\b|\\b(?:aktualisieren|verlängern|bestätigen|erneuern|aktivieren|umzustellen|umstellen|aufzuheben|freischalten|entsperren)\\b[^.!?\\n]{0,40}(?:unter|hier|bei)? ?:'),
      L('it', '\\b(?:al|il) (?:seguente )?link\\b|\\bseguente link\\b|\\b(?:verificare|verifica|bloccalo|bloccala|aggiornare|aggiorna|compili|compila|segua|segui|sbloccarlo|sbloccare|accedi|acceda)\\b[^.!?\\n]{0,40}(?:tramite|portal[e]?|form|seguente|qui)? ?:'),
      L('nl', '\\bvolg (?:onze stappen|de link|deze link)\\b|\\bklik (?:hier|op de link)\\b|\\bvia (?:de |deze )?(?:onderstaande )?link\\b|\\b(?:bijwerken|verifi[eë]ren|bevestigen|controleren|vernieuwen|activeren)\\b[^.!?\\n]{0,40}(?:via|op)? ?:'),
      L('pt', '\\b(?:acesse|acessando|acessar|clique|regularize)\\b[^.!?\\n]{0,25}(?:\\baqui\\b|\\blink\\b|\\bagora\\b|\\babaixo\\b| ?:|https?:|www\\.|\\b[a-z0-9-]+\\.[a-z]{2,}\\b)'),
      // 0.1.28 (code audit): more ways of saying "do it through this link", and the first Indonesian, Hindi, Urdu and Arabic forms.
      L('es', '\\b(?:sigue|siga)\\b[^.!?\\n]{0,25}\\b(?:enlace|link|pasos)\\b|\\b(?:anule|anular(?:la|lo)?|cancele|cancelar(?:la|lo)?|verifique|valide|confirme|re-?activar(?:la|lo)?|desbloquear(?:la|lo)?|actualice|complete|acceda|revisa|consulte)\\b[^.!?\\n]{0,45}(?:\\b(?:aquí|enlace|link)\\b| ?:)|\\bdesde aquí\\b'),
      L('pt', '\\bsiga os passos\\b|\\b(?:link|referência)\\b[^.!?\\n]{0,12}\\babaixo\\b|\\b(?:evite|evitar)\\b[^.!?\\n]{0,40}\\bacessando\\b|\\b(?:atualize|actualize|desbloqueie|confirme|verifique|efectue|efetue|libere|resgate)\\b[^.!?\\n]{0,40}(?:\\b(?:aqui|link|abaixo|agora)\\b| ?:)|\\bacesse ?:'),
      L('id', '\\bklik\\b[^.!?\\n]{0,25}\\b(?:link|tautan|di ?sini|berikut|di bawah)\\b|\\b(?:link|tautan) (?:berikut|di bawah(?: ini)?|ini)\\b|\\bmelalui (?:link|tautan)\\b'),
      L('hi', '\\blink (?:par|pe) (?:click|jaye|jayen|jaaye|jaiye)\\b|\\bclick kar(?:e|en|ein|o)\\b|लिंक[^.!?।\\n]{0,20}(?:क्लिक|खोलें|पर जाएं)|(?:क्लिक|टैप) करें'),
      L('ur', 'لنک[^.!?۔\\n]{0,20}(?:کلک|کھولیں)|(?:کلک|ٹیپ) کریں'),
      L('ar', '(?:اضغط|انقر|إضغط|أنقر)[^.!?\\n]{0,20}(?:الرابط|هنا)|(?:عبر|على|من خلال) الرابط'),
      L('es', '\\b(?:en|el) siguiente enlace\\b|\\benlace ?:|\\blink para\\b|\\bclick aquí\\b|\\b(?:ingres+a|revisar|revise|entra|entre) aquí\\b|\\b(?:ingrese|ingresa|acceda|accede|entre) a ?:?\\s*(?:$|https?:|www\\.)|\\bdesde ?:?\\s*(?:$|https?:|www\\.)|\\bverifíque(?:se)? inmediatamente\\b|\\bverifique(?:se)? inmediatamente\\b|\\b(?:active|activar|actívelos?)\\b[^.!?\\n]{0,45}\\b(?:en|aquí) ?:'),
    ],
  }),
  m({
    id: 'msg.recruiter-opener',
    severity: 'safe',
    weight: 0,
    silent: true,
    title: 'Recruiter-style opener',
    detail: 'The message opens like a recruiter who found your profile.',
    tags: ['recruiter'],
    patterns: [
      L('en', '\\bfrom (?:the )?[a-z0-9&\' ]{2,30} (?:recruiting|recruitment|hr|hiring|talent) team\\b|\\b(?:impressed|interested) (?:with|in|by) your (?:profile|resume|cv|background)\\b|\\byour (?:resume|cv|profile) (?:was|has been) (?:recommended|shortlisted|selected|referred)\\b'),
      // 0.1.28 (code audit): the recruiter opener in Spanish, Portuguese, French and Indonesian.
      L('es', '\\b(?:equipo|departamento|área) de (?:reclutamiento|selección|recursos humanos|rr\\.?hh\\.?|contratación)\\b|\\b(?:soy|somos) (?:reclutador[a]?|de recursos humanos)\\b|\\b(?:tu|su) (?:perfil|currículum|cv) (?:ha sido|fue) (?:seleccionado|recomendado|preseleccionado)\\b'),
      L('pt', '\\b(?:equipe|departamento|setor) de (?:recrutamento|rh|recursos humanos|contratação)\\b|\\bsou (?:recrutador[a]?|do rh)\\b|\\bseu (?:perfil|currículo) foi (?:selecionado|recomendado)\\b'),
      L('fr', '\\b(?:équipe|service|département) (?:de |du )?(?:recrutement|rh|ressources humaines)\\b|\\bvotre (?:profil|cv) a (?:été )?(?:retenu|sélectionné|recommandé)\\b|\\bje suis (?:recruteur|recruteuse|chargée? de recrutement)\\b'),
      L('id', '\\b(?:departemen|tim|bagian|manajer|staf) (?:sdm|hrd?|rekrutmen|perekrutan)\\b|\\bprofil anda (?:telah )?(?:terpilih|direkomendasikan|lolos)\\b|\\bmenawarkan pekerjaan (?:online|paruh waktu|sampingan)\\b'),
      L('es', '\\b(?:gerente|responsable|encargad[oa]|director[a]?) de (?:la )?(?:reclutamiento|contratación|recursos humanos|selección)\\b'),
    ],
  }),
  // 0.1.18 (FTC job-scam alerts, 2025): "We have a remote assessor position ... reply YES to learn more".
  m({
    id: 'msg.job-role',
    severity: 'safe',
    weight: 0,
    silent: true,
    title: 'Offers a vague remote role',
    detail: 'The message offers a remote or online role without naming an employer.',
    tags: ['job-role'],
    patterns: [L('en', '\\b(?:remote|online|part[- ]time|flexible|work[- ]from[- ]home) (?:assessor|evaluator|reviewer|data annotator|order (?:taker|processor)|app tester|product tester|position|role|assistant|opportunit(?:y|ies))\\b')],
  }),
  m({
    id: 'msg.job-reply',
    severity: 'safe',
    weight: 0,
    silent: true,
    title: 'Asks you to reply to hear about a job',
    detail: 'The message asks you to reply "yes" or "interested" to learn more.',
    tags: ['job-reply'],
    patterns: [L('en', '\\b(?:if (?:you are|you\'re) interested|interested\\?)[^!?\\n]{0,40}\\b(?:reply|respond|text)\\b|\\b(?:reply|respond|text) (?:with )?["\'“]?(?:yes|interested|y)["\'”]? (?:to|for) (?:learn more|know more|more (?:info|details|information)|details|apply|get started|start)\\b')],
  }),
  // 0.1.20: fake developer interviews ("Contagious Interview", Microsoft, March 2026): a recruiter sends a "technical
  // assessment" repository; installing or starting it runs malware that steals browser passwords and crypto wallets.
  m({
    id: 'msg.dev-interview',
    severity: 'safe',
    weight: 0,
    silent: true,
    title: 'Talks about a developer interview or test task',
    detail: 'The message mentions a coding test, a take-home task or a developer role.',
    tags: ['dev-interview'],
    patterns: [
      L('en', '\\b(?:technical|coding|skills?|programming|dev) (?:assessment|test|challenge|task|exercise|interview)\\b|\\btake[- ]home (?:task|assignment|test|project|challenge)\\b|\\b(?:interview|hiring) (?:process|task|stage|round)\\b|\\b(?:developer|engineer|programmer) (?:role|position|opening|opportunity|vacancy)\\b'),
    ],
  }),
  m({
    id: 'msg.run-project',
    severity: 'safe',
    weight: 0,
    silent: true,
    title: 'Asks you to download and run a code project',
    detail: 'The message asks you to clone, install or start a code project on your own computer.',
    tags: ['run-project'],
    patterns: [
      L('en', '\\b(?:git )?clone (?:the|this|our|my|a) (?:repo|repository|project|code ?base)\\b|\\bgit clone\\b|\\b(?:npm|yarn|pnpm|bun) (?:install|i|start|run dev|run start)\\b|\\brun (?:the|this|our) (?:project|code|app|repo|repository|application)\\b[^.!?\\n]{0,30}\\b(?:locally|on your (?:machine|computer|pc|laptop|device))\\b|\\b(?:download|clone|pull|set up|setup)\\b[^.!?\\n]{0,60}\\b(?:github\\.com|gitlab\\.com|bitbucket\\.org)\\/'),
    ],
  }),
  // 0.1.20: "upgrade your SIM to eSIM" lures (I4C India, August 2025; eSIM swapping). Counts as an account scare, so a
  // link or a number to call next to it makes the usual combinations.
  m({
    id: 'msg.esim-lure',
    severity: 'safe',
    weight: 0,
    silent: true,
    title: 'Asks you to switch or activate an eSIM',
    detail: 'The message asks you to upgrade your SIM card to an eSIM or to activate one.',
    tags: ['account-threat'],
    patterns: [
      L('en', '\\b(?:upgrade|convert|switch|change|migrate|port)\\b[^.!?\\n]{0,30}\\b(?:sim|sim card|number)\\b[^.!?\\n]{0,15}\\bto (?:an? )?e-?sim\\b|\\be-?sim (?:activation|upgrade|conversion)\\b[^!?\\n]{0,60}\\b(?:link|click|code|scan|call|reply)\\b|\\b(?:activate|scan)\\b[^.!?\\n]{0,20}\\b(?:your|the|new) e-?sim\\b'),
      L('hi', '(?:ई-?सिम|e-?sim)[^।!?\\n]{0,40}(?:अपग्रेड|एक्टिवेट|सक्रिय|बदल)'),
    ],
  }),
  // 0.1.20: fake hotel-booking messages, often inside the real booking app's chat after a hotel account was taken over
  // (DomainTools 2025, Which? 2025): "your reservation will be cancelled unless you verify your card". Medium alone,
  // because genuine "we could not charge your card" notices exist; with an unofficial link it becomes an account scare
  // plus a link.
  m({
    id: 'msg.booking-card-check',
    severity: 'medium',
    weight: 40,
    title: 'Booking "will be cancelled" unless you confirm your card',
    detail: 'The message says your hotel or travel booking will be cancelled unless you verify or re-enter your card. Scammers send this from hacked hotel accounts, even inside the booking app. Check the booking in the official app or website yourself, and never type your card into a link from a message.',
    tags: ['account-threat'],
    advice: ['advice.msg.dont-click'],
    refs: ['https://www.which.co.uk/news/article/why-you-cant-trust-that-booking.com-message-aNQwx7T2ltWs'],
    patterns: [
      L('en', '\\b(?:reservation|booking|stay)\\b[^.!?\\n]{0,60}\\b(?:will|would|may|could|is going to) be (?:automatically )?(?:cancell?ed|suspended|released)\\b[^!?\\n]{0,120}\\b(?:verify|confirm|validate|update|re-?enter|re-?verify)\\b[^.!?\\n]{0,25}\\b(?:card|payment details|payment method|billing details)\\b'),
      L('en', '\\b(?:verify|confirm|validate|update|re-?enter)\\b[^.!?\\n]{0,25}\\b(?:card|payment details|payment method)\\b[^!?\\n]{0,120}\\b(?:reservation|booking)\\b[^.!?\\n]{0,40}\\b(?:cancell?ed|suspended)\\b'),
      L('es', '\\breserva\\b[^.!?\\n]{0,60}\\b(?:será|sera|podría ser) cancelada\\b[^!?\\n]{0,120}\\btarjeta\\b'),
      L('fr', '\\bréservation\\b[^.!?\\n]{0,60}\\bsera (?:automatiquement )?annulée[^!?\\n]{0,120}\\bcarte\\b'),
      L('de', '\\b(?:buchung|reservierung)\\b[^.!?\\n]{0,60}\\b(?:storniert|annulliert)\\b[^!?\\n]{0,120}\\b(?:karte|kreditkarte|zahlungsdaten|zahlungsmethode)\\b'),
      L('it', '\\bprenotazione\\b[^.!?\\n]{0,60}\\b(?:sarà|verrà) (?:automaticamente )?(?:cancellata|annullata)\\b[^!?\\n]{0,120}\\bcarta\\b'),
      L('pt', '\\breserva\\b[^.!?\\n]{0,60}\\bser[áa] cancelada\\b[^!?\\n]{0,120}\\bcart(?:ão|ao)'),
      L('nl', '\\b(?:boeking|reservering)\\b[^.!?\\n]{0,60}\\b(?:wordt|zal worden) (?:automatisch )?geannuleerd\\b[^!?\\n]{0,120}\\b(?:kaart|creditcard|betaalgegevens)\\b'),
    ],
  }),
  // 0.1.20: gamer account scam (Bitdefender, Malwarebytes 2025-2026): "I accidentally reported your Discord / Steam
  // account, talk to this admin to fix it" - the "admin" then takes the account or asks for payment.
  m({
    id: 'msg.accidental-report',
    severity: 'medium',
    weight: 45,
    title: '"I reported your account by mistake" scam',
    detail: 'Someone says they reported your Discord, Steam or game account by accident and that you must contact an "admin" or "support" person to stop a ban. This is a known account-theft trick: the "admin" asks for your login, a code or a payment. Real platforms never handle reports through a stranger.',
    tags: ['account-threat'],
    advice: ['advice.msg.never-share-codes'],
    refs: ['https://www.bitdefender.com/en-us/blog/hotforsecurity/discord-scam-accidentally-reported'],
    patterns: [
      L('en', '\\b(?:accidentally|accidently|mistakenly|by mistake|by accident|wrongly)\\b[^.!?\\n]{0,20}\\breported (?:you|your|ur)\\b|\\breported (?:you|your|ur)\\b[^.!?\\n]{0,40}\\b(?:by (?:mistake|accident)|accidentally|accidently|mistakenly)\\b'),
    ],
  }),
  m({
    id: 'msg.daily-pay',
    severity: 'safe',
    weight: 0,
    silent: true,
    title: 'Offers pay per day',
    detail: 'The message promises a daily pay figure.',
    tags: ['daily-pay'],
    patterns: [
      // 0.1.18: weekly figures too ("$800-$1,500 per week").
      L('en', '[$€£₹]\\s?\\d[\\d,]{2,5}(?:\\s?(?:-|to)\\s?[$€£₹]?\\d[\\d,]{2,6})?\\s?(?:per|a|\\/)\\s?week\\b|\\b(?:weekly|daily) (?:pay|salary|income|earnings) of [$€£₹]?\\s?\\d'),
      L('en', '[$€£₹]\\s?\\d{2,4}(?:\\s?(?:-|to)\\s?[$€£₹]?\\d{2,5})?\\s?(?:per|\\/)\\s?day\\b|[$€£₹]\\s?\\d{3,4}(?:\\s?(?:-|to)\\s?[$€£₹]?\\d{3,5})?\\s?a\\s?day\\b|\\b(?:earn|make|get|salary|pay)\\b[^.!?\\n]{0,20}\\b\\d{2,4}(?:\\s?(?:-|to)\\s?\\d{2,5})?\\s?(?:usd|dollars|euros?|pounds|rupees|rs\\.?|inr)\\s?(?:per|a|\\/)\\s?day\\b'),
      // 0.1.28 (code audit): a daily pay figure in Spanish, Portuguese, French and Indonesian.
      L('es', '(?:[$€]\\s?\\d{2,6}|\\b\\d{2,6}\\s?(?:€|euros?|usd|dólares|pesos|soles))[^.!?\\n]{0,10}\\b(?:al día|por día|diarios)\\b'),
      L('pt', '(?:r\\$|€)\\s?\\d{2,6}[^.!?\\n]{0,12}\\b(?:por dia|ao dia|diários)\\b|\\b\\d{2,6}\\s?(?:reais|euros)\\s?(?:por|ao) dia\\b'),
      L('fr', '\\b\\d{2,5}\\s?(?:€|euros?)\\s?(?:par|\\/)\\s?jour\\b'),
      L('id', '\\b(?:rp\\.?\\s?)?\\d{2,4}(?:\\.\\d{3})*\\s?(?:rb|ribu|k|jt|juta)\\s?(?:per|\\/|se)\\s?hari\\b|\\b(?:gaji|penghasilan|komisi) harian\\b'),
      L('es', '\\b(?:se pagan?|pago|salarios?|sueldos?|ganancias?)\\b[^.!?\\n]{0,20}\\b(?:diariamente|diari[oa]s?)\\b'),
    ],
  }),
  // 0.1.12: three scam families common in India, from the English IMC25 dev half. Checked against 24 honest
  // Indian service messages written by hand (bench/honest-service-sms.json, en-in), which include KYC reminders,
  // a KYC account freeze, planned power cuts, disconnection notices and reward-point reminders.
  m({
    id: 'msg.kyc-block',
    severity: 'medium',
    weight: 40,
    title: 'Says your bank account will be blocked unless you update KYC or PAN',
    detail: 'The message says your account is or will be blocked, suspended or closed and asks you to update your KYC or PAN card details. Banks ask you to update KYC in their own app or at the branch, never through a link or a number in a text message.',
    tags: ['account-threat'],
    patterns: [
      L('en', '\\b(?:pan ?card|pan ?no|pan number|pancard|e-?kyc|kyc)\\b[^!?\\n]{0,80}\\b(?:blocked|block|suspended|suspend|on hold|be hold|closed|close|deactivated|deactivate)\\b'),
      L('en', '\\b(?:blocked|block|suspended|suspend|hold|closed|close|deactivated|deactivate)\\b[^!?\\n]{0,80}\\b(?:update|updat\\w*|verif\\w*|link)\\w*\\b[^!?\\n]{0,20}\\b(?:pan ?card|pan ?no|pan number|pancard|pan|e-?kyc|kyc)\\b'),
    ],
    advice: ['advice.msg.dont-click'],
    refs: SMISHING_REFS,
  }),
  m({
    id: 'msg.power-cutoff',
    severity: 'medium',
    weight: 40,
    title: 'Says your electricity will be cut tonight',
    detail: 'The message says your electricity will be disconnected tonight, often because a bill "was not updated", and asks you to call an "electricity officer". Power companies send notices days ahead and do not ask you to call a mobile number or install an app. Pay only in your power company\'s own app or office.',
    tags: ['account-threat'],
    patterns: [
      L('en', '\\b(?:electricity|electric|electri ?city|power|bijli)\\b[^!?\\n]{0,60}\\b(?:disconnect\\w*|cut)\\b[^!?\\n]{0,40}\\b(?:tonight|to night|at \\d{1,2}[.:]\\d{2} ?pm)'),
      L('en', '\\bbill (?:is|was) not (?:updat\\w*|update)\\b|\\belectricity officer\\b|\\b(?:call|contact)\\b[^.!?\\n]{0,25}\\belectricity office\\b'),
    ],
    advice: ['advice.msg.call-back'],
    refs: SMISHING_REFS,
  }),
  m({
    id: 'msg.reward-points-cash',
    severity: 'medium',
    weight: 35,
    title: 'Reward points to "redeem in cash" through a link',
    detail: 'The message says your card\'s reward points are about to expire and asks you to redeem them in cash or through a link. The link leads to a page that asks for your card details and one-time code. Check your points only in your bank\'s own app.',
    tags: ['prize'],
    patterns: [
      // 0.1.13: also "credit card points worth INR", "rewards coins ... convert coins in cash", "redeem in cashback by clicking".
      L('en', '\\b(?:rewards?|credit card|card) (?:points?|coins?)\\b[^!?\\n]{0,80}\\b(?:in cash|into cash|in cashback)\\b'),
      L('en', '\\b(?:rewards?|credit card|card) (?:points?|coins?)\\b[^!?\\n]{0,60}\\b(?:expir\\w*|redeem\\w*)\\b[^!?\\n]{0,60}\\b(?:click\\w*|link|https?)\\b'),
    ],
    advice: ['advice.msg.dont-click'],
    refs: SMISHING_REFS,
  }),
  m({
    id: 'msg.tax-refund',
    severity: 'medium',
    weight: 30,
    title: 'Tax refund offer',
    detail: 'The message offers a tax refund. Tax agencies do not send refunds through text-message links.',
    tags: ['tax-refund'],
    patterns: [
      L('en', '\\b(?:tax|hmrc|irs|ato|cra) (?:refund|rebate|reimbursement)\\b'),
      L('en', '\\b(?:you are|you\'re) (?:eligible|entitled) (?:for|to) (?:a |an )?(?:tax )?(?:refund|rebate)\\b'),
      L('en', '\\b(?:pending|outstanding|approved) (?:tax )?refund\\b'),
      L('es', '\\b(?:devolución|reembolso) de impuestos\\b'),
      // 0.1.13: "pulse aquí para recibir la devolución de 17844 €" (fake Agencia Tributaria).
      L('es', '\\b(?:recibir|reclamar|cobrar) (?:la|su|tu) (?:devoluci[oó]n|reembolso)\\b'),
      L('pt', '\\brestituição (?:do|de) imposto\\b'),
      L('fr', '\\bremboursement (?:d\'impôts?|fiscal)\\b'),
      L('fr', '\\bremboursement\\b[^.!?]{0,40}\\b(?:en attente|ameli|sant[ée]|disponible)\\b'),
      // 0.1.13 (IMC25 French dev): "vous avez droit à un remboursement", "remplir le formulaire de remboursement".
      L('fr', '\\b(?:vous avez droit [àa] (?:un |au )?|b[ée]n[ée]ficier d[\'’]un |b[ée]n[ée]ficier du )remboursement\\b|\\bformulaire de remboursement\\b|\\bremboursement d[\'’]imp[oô]ts?\\b'),
      L('en', '\\b(?:unclaimed|overdue) (?:tax[- ])?refund\\b|\\b(?:we have|has) issued a payment of\\b'),
      // 0.1.18: tariff, stimulus and relief "rebates" (FTC alerts, 2025).
      L('en', '\\b(?:tariff|stimulus|inflation relief) (?:rebate|refund|check|cheque|payment)s?\\b[^!?\\n]{0,60}\\b(?:claim|eligible|pending|approved|unclaimed|apply|recipient)\\b|\\b(?:claim|eligible for|recipient of|unclaimed) (?:your |a |the )?(?:[$€£]\\d[\\d,]{0,6} )?(?:tariff|stimulus|inflation relief) (?:rebate|refund|check|cheque|payment)\\b'),
      L('hi', '(?:आयकर|इनकम टैक्स) (?:रिफंड|वापसी)'),
      // 0.1.9: Dutch "u ontvangt nog een teruggave", Italian INPS payment texts, German.
      L('nl', '\\b(?:belasting)?teruggave\\b|\\bclaim uw compensatie\\b|\\bterugbetaling\\b[^!?\\n]{0,60}\\b(?:bevestig|ontvang|claim|aanvragen)\\b'),
      L('de', '\\b(?:steuererstattung|steuerrückerstattung)\\b|\\brückerstattung\\b[^.!?]{0,40}\\b(?:erhalten|beantragen|anspruch|ausstehend)\\b'),
      L('it', '\\brimborso\\b[^.!?]{0,40}\\b(?:fiscale|inps|agenzia delle entrate|in attesa|disponibile)\\b|\\binps\\b[^!?\\n]{0,90}\\b(?:fallito|verifica anagrafica|aggiornamento dati|rimborso)\\b'),
    ],
  }),
  m({
    id: 'msg.otp-request',
    severity: 'high',
    weight: 65,
    title: 'Asks you to share a one-time code',
    detail: 'The message asks you to send or read out a verification code. That code is the key to your account; no real company or friend needs it.',
    tags: ['otp-request'],
    notAfter: /(?:\bdo not|\bdon'?t|\bnever|\bnobody|\bno one|\bnot to|\bnunca|\bjamás|\bjamais|\bne\b[^.!?]{0,20}\bpas|\bjangan|\bmat\b|कभी|न करें)[^.!?]{0,30}$/i,
    patterns: [
      L('en', '\\b(?:send|share|forward|tell|give|read(?: out)?|text|reply with|provide)(?: me| us| it)?(?: back)?(?: the| that| your| this)?(?: (?:4|5|6|8)[- ]digit| six[- ]digit| one[- ]time)? (?:code|otp|one[- ]time (?:code|password|pin)|verification code|security code|confirmation code|passcode|pin(?: number)?)\\b' +
        // 0.1.34: everyday codes and pins are not one-time codes: a gate, door or wifi code, code for a pull request
        // or review, a promo code ("share the code save20"), a map pin ("send me the pin and I'll come"), a postal
        // pin code for a delivery.
        '(?! (?:for (?:the |your |our |my )?(?:gate|door|front door|wifi|wi-fi|lock|locker|building|alarm|garage|parking|apartment|flat|entrance|keypad|bike lock|pr|pull request|review)\\b' +
        '|when (?:the |your |my )?(?:pr|pull request|build|branch|commit|patch|review)\\b' +
        '|(?=[a-z]{0,12}\\d)(?=\\d{0,12}[a-z])[a-z0-9]{4,14}\\b' +
        '|with (?:your |all (?:your )?)?friends\\b' +
        '|(?:and|so) i(?:\'ll| will| can) (?:come|find|meet|pick)\\b' +
        '|code\\b[^.!?]{0,30}\\b(?:deliver|address|area|postal|shipping|courier)))'),
      L('en', '\\b(?:code|otp)\\b[^.!?]{0,40}\\b(?:you (?:just )?(?:received|got)|sent to (?:your|you))\\b[^.!?]{0,40}\\b(?:send|share|forward|tell|give|read)\\b'),
      L('en', '\\b(?:accidentally|mistakenly|by mistake) sent (?:a |my |the |you )?(?:code|otp)\\b'),
      L('es', '\\b(?:envíame|envíe|comparte|dime|reenvía)(?:me)? (?:el )?(?:código|otp|pin)\\b'),
      L('pt', '\\b(?:me envi[ae]|envie|compartilhe|me passa|me diga|repasse) (?:o )?(?:código|otp|pin)\\b'),
      L('fr', '\\b(?:envoie|envoyez|transférez|donnez|communiquez)(?:-moi)? (?:le )?(?:code|otp)\\b'),
      L('id', '\\b(?:kirim(?:kan)?|berikan|bagikan|sebutkan) (?:kode|otp)\\b'),
      L('hi', '\\b(?:otp|code)\\b[^.!?]{0,20}\\b(?:bhejo|bhej do|batao|bata do|share karo|bataiye|bhejiye)\\b'),
      L('hi', '(?:ओटीपी|कोड)[^.!?]{0,20}(?:भेजें|बताएं|शेयर करें|भेज दो|बता दो)'),
      L('ar', '(?:أرسل|ارسل|شارك)(?:لي)? (?:الرمز|الكود|رمز التحقق)'),
      L('ur', '(?:کوڈ|او ٹی پی|پن کوڈ)(?:(?! نہ | مت | نہیں )[^.!?۔]){0,24}(?:بھیج|بتا|شیئر کر)'),
      L('id', '\\b(?:kode|otp)\\b(?:(?!\\bjangan\\b)[^.!?]){0,20}\\b(?:kirim(?:kan)?|kasih|sebutkan|bagikan|infokan)\\b'),
    ],
    advice: ['advice.msg.never-share-codes'],
  }),
  m({
    id: 'msg.gift-card',
    severity: 'high',
    weight: 60,
    // 0.1.29: safety advice is not the scam ("we never ask customers to...", "fraudsters may ask you to...").
    notAfter: ADVICE_GUARD,
    title: 'Asks for payment in gift cards',
    detail: 'The message asks you to buy gift cards or send their codes. No real company, government or employer takes payment in gift cards.',
    tags: ['gift-card'],
    patterns: [
      L('en', '\\b(?:buy|purchase|get|send|pay (?:with|in|using|by)|scratch(?: off)?)\\b[^.!?]{0,40}\\b(?:gift ?cards?|itunes cards?|apple gift cards?|google play (?:gift )?cards?|steam (?:gift |wallet )?cards?|amazon (?:gift )?cards?|ebay (?:gift )?cards?|vanilla (?:visa )?(?:gift )?cards?|razer gold)\\b'),
      // 0.1.34: card codes only with a send or share verb ("Got you an Amazon gift card, code is in the card!" is a present).
      L('en', '\\b(?:gift ?cards?|google play cards?|itunes cards?|steam cards?)\\b[^.!?]{0,40}\\b(?:codes?|numbers?|pictures?|photos?|pins?)\\b[^.!?]{0,30}\\b(?:send|text|share|give|read|tell|forward|email|whatsapp)\\b'),
      L('en', '\\b(?:send|text|share|give|read|tell|forward|email|whatsapp|scratch)\\b[^.!?]{0,30}\\b(?:gift ?cards?|google play cards?|itunes cards?|steam cards?)\\b[^.!?]{0,40}\\b(?:codes?|numbers?|pictures?|photos?|pins?|scratch)\\b'),
      L('es', '\\b(?:compra|comprar|envía|enviar)\\b[^.!?]{0,30}\\btarjetas? de regalo\\b'),
      L('pt', '\\b(?:compre|comprar|envie|enviar)\\b[^.!?]{0,30}\\b(?:cartões?|cartao) (?:de )?presente\\b'),
      L('fr', '\\b(?:achetez|acheter|envoyez)\\b[^.!?]{0,30}\\bcartes? cadeaux?\\b'),
    ],
    advice: ['advice.msg.no-gift-cards'],
  }),
  m({
    id: 'msg.crypto-payment',
    severity: 'medium',
    weight: 35,
    // 0.1.29: safety advice is not the scam ("we never ask customers to...", "fraudsters may ask you to...").
    notAfter: ADVICE_GUARD,
    title: 'Asks for cryptocurrency',
    detail: 'The message asks you to send or deposit cryptocurrency. Crypto payments cannot be reversed, which is why scammers want them.',
    tags: ['crypto-payment'],
    patterns: [
      L('en', '\\b(?:send|pay|deposit|transfer|buy)\\b(?:[^.!?]|\\.\\d){0,30}\\b(?:bitcoin|btc|usdt|tether|ethereum|crypto(?:currency)?)\\b'),
      L('en', '\\bbitcoin (?:atm|machine|kiosk)\\b'),
      // 0.1.18: "a small fee in USDT is required".
      L('en', '\\b(?:fee|payment|deposit|charge)s?\\b[^.!?]{0,20}\\b(?:in|via|with|using) (?:bitcoin|btc|usdt|tether|ethereum|crypto(?:currency)?)\\b'),
      L('en', '\\b(?:crypto|bitcoin|usdt|btc) (?:wallet )?address\\b'),
      // 0.1.19: other languages
      L('*', '\\b(?:bitcoin|btc|usdt|crypto|cripto|krypto)\\w*[- ]?(?:adresse|adres|indirizzo|direcci[oó]n|endere[cç]o|alamat|portefeuille|cartera|carteira|portafoglio)\\b|\\b(?:adresse|adres|indirizzo|direcci[oó]n|endere[cç]o|alamat|dompet|portefeuille|cartera|carteira|portafoglio)\\b[^.!?\\n]{0,15}\\b(?:bitcoin|btc|usdt|crypto|cripto|krypto)'),
      L('es', '\\b(?:env[ií]a|enviar|paga|pagar|deposita|depositar|transfier\\w*|compra|comprar)\\b(?:[^.!?]|\\.\\d){0,30}\\b(?:bitcoin|btc|usdt|ethereum|cripto\\w*)\\b'),
      L('pt', '\\b(?:envie|enviar|pague|pagar|deposite|depositar|transfira|transferir|compre|comprar)\\b(?:[^.!?]|\\.\\d){0,30}\\b(?:bitcoin|btc|usdt|ethereum|cripto\\w*)\\b'),
      L('fr', '\\b(?:envoyez|envoyer|payez|payer|déposez|virez|achetez|acheter)\\b(?:[^.!?]|\\.\\d){0,30}\\b(?:bitcoin|btc|usdt|ethereum|crypto\\w*)\\b'),
      L('de', '(?:\\b(?:senden|zahlen|bezahlen|kaufen|einzahlen)|überweisen)\\b(?:[^.!?]|\\.\\d){0,30}\\b(?:bitcoin|btc|usdt|ethereum|krypto\\w*)\\b|\\b(?:bitcoin|btc|usdt|krypto\\w*)\\b(?:[^.!?]|\\.\\d){0,30}(?:\\b(?:senden|zahlen|bezahlen|kaufen|einzahlen)\\b|überweisen)'),
      L('nl', '\\b(?:stuur|betaal|koop|overmaken|betalen|sturen|storten)\\b(?:[^.!?]|\\.\\d){0,30}\\b(?:bitcoin|btc|usdt|ethereum|crypto\\w*)\\b|\\b(?:bitcoin|btc|usdt|crypto\\w*)\\b(?:[^.!?]|\\.\\d){0,30}\\b(?:overmaken|betalen|sturen|storten)\\b'),
      L('it', '\\b(?:invia|inviare|paga|pagare|deposita|versa|trasferisci|acquista)\\b(?:[^.!?]|\\.\\d){0,30}\\b(?:bitcoin|btc|usdt|ethereum|cripto\\w*)\\b'),
      L('id', '\\b(?:kirim|bayar|transfer|setor|beli|deposit)\\b(?:[^.!?]|\\.\\d){0,30}\\b(?:bitcoin|btc|usdt|ethereum|kripto)\\b'),
      L('hi', '\\b(?:bitcoin|btc|usdt|crypto)\\b[^.!?]{0,30}\\b(?:bhejo|bhejein|bhejiye|bhej do|pay karo|pay karein|jama karo|jama karein)\\b|(?:बिटकॉइन|क्रिप्टो|यूएसडीटी)[^.!?।]{0,30}(?:भेज|भुगतान|जमा)'),
      L('ar', '(?:ادفع|أرسل|ارسل|حوّل|حول|اشتر|إيداع|ايداع)[^.!?]{0,30}(?:بيتكوين|بتكوين|usdt|bitcoin|btc|عملات? رقمية|العملة الرقمية|كريبتو)'),
      L('ur', '(?:بٹ ?کوائن|bitcoin|btc|usdt|کرپٹو)[^.!?۔]{0,30}(?:بھیج|ادا|جمع|ٹرانسفر)'),
    ],
    advice: ['advice.msg.no-gift-cards'],
  }),
  m({
    id: 'msg.wire-transfer',
    severity: 'medium',
    weight: 30,
    // 0.1.29: safety advice is not the scam ("we never ask customers to...", "fraudsters may ask you to...").
    notAfter: ADVICE_GUARD,
    title: 'Asks for a money transfer',
    detail: 'The message asks for a wire, Zelle, Cash App or similar transfer, which is very hard to get back once sent.',
    tags: ['wire'],
    patterns: [
      // 0.1.34: a remittance brand alone is not an ask ("picked up the parcel from the Western Union counter").
      L('en', '\\bwire transfer\\b'),
      L('en', '\\b(?:send|pay|transfer|wire|deposit)\\b[^.!?]{0,40}\\b(?:western union|moneygram|remitly|worldremit)\\b|\\b(?:western union|moneygram|remitly|worldremit)\\b[^.!?]{0,40}\\b(?:send|pay|transfer|deposit)\\b'),
      L('en', '\\b(?:zelle|cash ?app|venmo)\\b[^.!?]{0,30}\\b(?:send|pay|transfer)\\b'),
      L('en', '\\b(?:send|pay|transfer)\\b[^.!?]{0,30}\\b(?:zelle|cash ?app|venmo)\\b'),
    ],
  }),
  m({
    id: 'msg.new-number',
    severity: 'medium',
    weight: 30,
    title: 'Claims to be someone you know on a new number',
    detail: 'The sender says they have a new number or lost their phone. The "Hi Mum" scam starts exactly like this.',
    tags: ['new-number'],
    patterns: [
      L('en', '\\b(?:this is|it\'s|its|it is) my new (?:number|phone|mobile|whatsapp)\\b'),
      L('en', '\\bmy new (?:number|phone number|mobile number)\\b'),
      L('en', '\\b(?:lost|broke|dropped|damaged|smashed) my (?:phone|mobile)\\b'),
      L('en', '\\b(?:save|delete) (?:this|my|the) (?:new |old )?number\\b'),
      L('es', '\\bmi (?:nuevo número|número nuevo)\\b'),
      L('es', '\\bse me (?:rompió|perdió) el (?:teléfono|celular|móvil)\\b'),
      L('pt', '\\bmeu (?:novo número|número novo)\\b'),
      L('pt', '\\b(?:perdi|quebrei) (?:o )?meu (?:celular|telemóvel|telefone)\\b'),
      L('fr', '\\bmon nouveau numéro\\b'),
      L('fr', '\\bj\'ai (?:perdu|cassé) mon (?:téléphone|portable)\\b'),
      L('id', '\\bnomor baru (?:aku|saya)\\b'),
      L('id', '\\bhp (?:aku|saya) (?:rusak|hilang)\\b'),
      L('id', '\\b(?:nomor|no|nmr) (?:baru(?:nya)?|hp baru)\\b|\\bhp(?:nya)? orang\\b[^.!?]{0,20}\\bpinjam\\b'),
      L('hi', '\\b(?:mera|ye mera|yeh mera) (?:naya|new) (?:number|no)\\b'),
      L('hi', '(?:मेरा|यह मेरा) नया नंबर'),
      L('ur', '(?:میرا|یہ میرا) نیا نمبر'),
      L('ar', '(?:رقمي الجديد|هذا رقمي الجديد)'),
      // 0.1.9: "Hallo mama, mijn telefoon is kapot, dit is mijn nieuwe nummer", "Hallo Mama, mein Handy ist kaputt".
      L('nl', '\\b(?:mijn|m\'n|mn) nieuwe? (?:mobiele |gsm ?)?(?:nummer|telefoonnummer|06)\\b|\\bik heb een nieuw nummer\\b|\\b(?:telefoon|mobiel|toestel|gsm)\\b[^.!?]{0,20}\\b(?:kwijt\\w*|kapot|gevallen|gestolen)\\b|\\bleentoestel\\b|\\b(?:deze|dit nummer) opslaan\\b'),
      L('de', '\\bmeine neue (?:handynummer|nummer|telefonnummer)\\b|\\bmein handy ist (?:kaputt|weg|verloren|ins wasser gefallen)\\b|\\b(?:diese|die|dieser) nummer (?:ein)?speichern\\b'),
      L('it', '\\bmio nuov[oi] numero\\b|\\bquesto nuovo numero\\b|\\bil mio telefono (?:è|e\'|e) (?:rotto|caduto|perso)\\b|\\bho (?:rotto|perso) il (?:telefono|cellulare)\\b'),
      // 0.1.28 (code audit): "my phone is broken, this is a temporary number" as written in Spanish, Portuguese and French scam texts.
      L('es', '\\bmi (?:otro )?(?:teléfono|celular|móvil) (?:está roto|se (?:rompió|dañó|cayó|perdió|estropeó))\\b|\\bnúmero (?:temporal|provisional)\\b|\\beste es (?:mi|el) nuevo número\\b|\\b(?:guarda|guárdalo|guardar|guardarlo) (?:este |mi |el )?(?:nuevo )?número\\b'),
      L('pt', '\\bmeu (?:celular|telemóvel|telefone) (?:quebrou|estragou|caiu|avariou|está (?:partido|avariado|quebrado))\\b|\\bnúmero (?:temporário|provisório)\\b|\\b(?:salva|guarda|grava) (?:este|esse|o meu novo) número\\b'),
      L('fr', '\\bmon (?:téléphone|portable) est (?:cassé|tombé|hs)\\b|\\bnuméro (?:temporaire|provisoire)\\b|\\b(?:enregistre|note) (?:ce|mon nouveau) numéro\\b'),
    ],
    advice: ['advice.msg.call-back'],
  }),
  // 0.1.30 (second audit, FTC "top text scams" data spotlight): a fake fraud alert needs no link. "Did you attempt
  // $1,234 at ...? Reply YES or NO", then "a fraud specialist will call you". Real banks send the first half, so
  // both halves are silent and only the pair is shown, at medium.
  m({
    id: 'msg.fraud-alert-reply',
    severity: 'safe',
    weight: 0,
    silent: true,
    title: 'Asks you to reply YES or NO',
    detail: 'The message asks you to answer YES or NO by text.',
    tags: ['yes-no-reply'],
    patterns: [
      L('en', '\\b(?:reply|respond|text|answer)\\b[^.!?\\n]{0,25}\\b(?:yes|y)\\b[^.!?\\n]{0,15}(?:\\bor\\b|\\/)[^.!?\\n]{0,8}\\b(?:no|n)\\b'),
      L('es', '\\b(?:responda|responde|conteste|contesta)\\b[^.!?\\n]{0,25}\\bs[ií]\\b[^.!?\\n]{0,10}\\bo\\b[^.!?\\n]{0,6}\\bno\\b'),
    ],
  }),
  m({
    id: 'msg.agent-will-call',
    severity: 'safe',
    weight: 0,
    silent: true,
    title: 'Says someone will phone you',
    detail: 'The message says an agent, a specialist or a department will call you.',
    tags: ['agent-call'],
    patterns: [
      L('en', '\\b(?:fraud|security|bank|card|account|verification) (?:specialist|agent|team|department|officer|representative|advisor|adviser)s?\\b[^.!?\\n]{0,40}\\bwill (?:call|contact|phone|ring|reach out to|be calling)\\b'),
      L('en', '\\b(?:agent|representative|specialist|officer|advisor|adviser|member of our team) will (?:call|phone|ring|be calling) you\\b|\\b(?:expect|await|please answer|stay available for) (?:a|our|the) (?:phone )?call\\b|\\bwe will (?:call|phone|ring) you (?:shortly|soon|back|within|in the next)\\b'),
      L('es', '\\b(?:un|una|nuestro|nuestra) (?:agente|especialista|asesor|asesora|ejecutivo|ejecutiva)\\b[^.!?\\n]{0,40}\\b(?:le|lo|la|te) (?:llamar[aá]|contactar[aá])\\b'),
    ],
  }),
  // 0.1.30 (FTC alert of April 2026 on traffic-violation texts; Malwarebytes): the fine text now carries a QR code
  // in place of a link. Silent; the warning is the combination with a fine, a toll or a licence threat.
  m({
    id: 'msg.qr-cta',
    severity: 'safe',
    weight: 0,
    silent: true,
    title: 'Asks you to scan a QR code',
    detail: 'The message tells you to scan a QR code.',
    tags: ['qr-cta'],
    patterns: [
      L('en', '\\b(?:scan|use)(?:ning)? (?:the |this |our |your )?(?:attached |following |enclosed )?qr(?:[- ]?code)?\\b|\\bqr[- ]?code\\b[^.!?\\n]{0,40}\\b(?:to pay|to settle|to resolve|to avoid|below|attached|above)\\b'),
      L('es', '\\b(?:escanee|escanea|escanear)\\b[^.!?\\n]{0,20}\\b(?:c[oó]digo )?qr\\b'),
      L('pt', '\\b(?:escaneie|escaneia|escanear|leia|aponte)\\b[^.!?\\n]{0,25}\\b(?:c[oó]digo )?qr(?: ?code)?\\b'),
      L('fr', '\\b(?:scannez|scanne|scanner|flashez)\\b[^.!?\\n]{0,20}\\b(?:code )?qr(?: ?code)?\\b'),
      L('de', '\\b(?:scannen sie|scanne|scannen)\\b[^.!?\\n]{0,20}\\bqr[- ]?code\\b'),
      L('it', '\\b(?:scansiona|scansioni|scansionare|inquadra)\\b[^.!?\\n]{0,20}\\b(?:codice )?qr(?: ?code)?\\b'),
      L('nl', '\\bscan\\b[^.!?\\n]{0,20}\\bqr[- ]?code\\b'),
      L('id', '\\b(?:scan|pindai)\\b[^.!?\\n]{0,20}\\b(?:kode )?(?:qr|qris)\\b'),
    ],
  }),
  // 0.1.30 (I4C alert on courier calls, India 2025-2026): "to reschedule your delivery dial *21*<number>#". The code
  // forwards every incoming call, so the caller receives the bank's and the chat app's voice codes. A forwarding
  // code followed by a full phone number is rare in honest texts; medium alone, high with a story.
  m({
    id: 'msg.ussd-forward',
    severity: 'medium',
    weight: 45,
    title: 'Asks you to dial a code that forwards your calls',
    detail: 'The message contains a dial code such as *21* or *401* followed by a phone number. Dialling it sends your incoming calls to that number, including the calls that read out bank and chat-app sign-in codes. No courier, bank or phone company asks for this. If you already dialled it, dial ##002# to switch call forwarding off (this works on most networks) and tell your bank.',
    tags: ['ussd-forward'],
    patterns: [{ re: /(?:^|[^\d*#])\*{1,2}(?:21|61|62|67|002|004|401)\*\+?\d{7,15}(?:\*\d{1,3})?#?(?![\d*])/, lang: '*' }],
    advice: ['advice.msg.caution'],
  }),
  // 0.1.30 (local run in the second audit; police figures from Singapore and Hong Kong on chat-account takeovers):
  // "my phone is broken, this is a temporary number, send me 400". The excuse also explains why you cannot call.
  // Silent: honest people break phones. The warning is the combination with a request for money.
  m({
    id: 'msg.phone-excuse',
    severity: 'safe',
    weight: 0,
    silent: true,
    title: 'Says their phone is broken, lost or borrowed',
    detail: 'The sender says their phone is broken, lost, stolen or borrowed.',
    tags: ['phone-excuse'],
    patterns: [
      L('en', '\\bmy (?:phone|mobile|cell|cellphone|iphone) (?:is|got|was|has been|just) (?:broken|broke|smashed|stolen|damaged|dead|died|lost|being repaired|in for repair|in the repair shop)\\b'),
      L('en', '\\b(?:temporary|temp|borrowed) (?:number|phone|mobile)\\b|\\b(?:a|my) (?:friend|colleague|coworker|classmate|roommate)\'?s? (?:phone|number|mobile)\\b|\\bsomeone else\'?s (?:phone|number)\\b'),
      L('en', '\\b(?:phone|mobile) (?:screen )?(?:broke|is broken|is cracked|fell in(?:to)? (?:the )?(?:water|toilet|sink))\\b|\\bcan\'?t (?:call|talk|make calls|answer calls)\\b[^.!?\\n]{0,40}\\b(?:mic|microphone|speaker|screen|phone)\\b'),
    ],
  }),
  // 0.1.28 (IC3 PSA250515, FTC family-emergency alerts): "I crashed the car, I need bail, don't tell Dad". The story
  // and the bail request are silent on their own; together, or with any request for money, they are the
  // "grandparent scam", with or without a "new number".
  m({
    id: 'msg.emergency-story',
    severity: 'safe',
    weight: 0,
    silent: true,
    title: 'Says the sender had an accident or was arrested',
    detail: 'The sender says they were in an accident, in hospital or arrested.',
    tags: ['emergency'],
    patterns: [
      L('en', '\\b(?:i|we)(?:\'m| am|\'ve been| have been| was| were| got| just got)? (?:been )?(?:in|into) (?:a |an )?(?:bad |serious |car |terrible )?(?:accident|crash|wreck)\\b|\\b(?:crashed|wrecked|totall?ed) (?:the|my|a|dad\'?s|mom\'?s|mum\'?s) car\\b|\\b(?:i\'?m|i am|i was|i\'?ve been|i got) (?:arrested|in jail|in custody|detained|locked up|in the (?:hospital|er|emergency room))\\b'),
      L('es', '\\b(?:tuve|he tenido|sufrí) un accidente\\b|\\b(?:estoy|me tienen) (?:detenid[oa]|arrestad[oa]|en la comisaría|en la cárcel|en el hospital|en urgencias)\\b'),
      L('pt', '\\b(?:sofri|tive) um acidente\\b|\\bestou (?:pres[oa]|detid[oa]|na delegacia|na esquadra|no hospital)\\b'),
      L('fr', '\\bj\'ai eu un accident\\b|\\bje suis (?:en garde à vue|au commissariat|à l\'hôpital|aux urgences)\\b'),
    ],
  }),
  m({
    id: 'msg.bail-request',
    severity: 'safe',
    weight: 0,
    silent: true,
    title: 'Asks for bail or lawyer money',
    detail: 'The message asks for bail money or money for a lawyer.',
    tags: ['bail'],
    patterns: [
      L('en', '\\b(?:need|post|pay|for|make)\\b[^.!?\\n]{0,12}\\bbail\\b|\\bbail (?:money|bond|bondsman)\\b|\\b(?:lawyer|attorney|public defender)\\b[^.!?\\n]{0,30}\\b(?:needs?|fees?|retainer|says i need)\\b'),
      L('es', '\\b(?:pagar|para|de) la fianza\\b|\\bdinero para (?:el abogado|la fianza)\\b'),
      L('pt', '\\b(?:pagar|para) a fiança\\b|\\bdinheiro para (?:o advogado|a fiança)\\b'),
      L('fr', '\\bpayer (?:la|une|ma) caution\\b|\\bargent pour (?:l\'avocat|la caution)\\b'),
    ],
  }),
  m({
    id: 'msg.family-greeting',
    severity: 'low',
    weight: 10,
    title: 'Greets you as a family member',
    detail: 'The message addresses you as Mum, Dad or another relative.',
    tags: ['family-greeting'],
    patterns: [
      L('en', '\\b(?:hi|hello|hey|hiya) (?:mum|mom|mummy|mommy|dad|daddy|mama|papa|grandma|grandpa|nan|nana)\\b'),
      L('es', '\\bhola (?:mamá|mama|papá|papa)\\b'),
      L('pt', '\\boi (?:mãe|mae|pai|mainha)\\b'),
      L('fr', '\\bsalut (?:maman|papa)\\b'),
      L('id', '\\bhalo (?:ma|mah|pa|pah|bu|bunda|ayah)\\b'),
      L('nl', '\\b(?:hoi|hey|hallo|hi|hee|dag) (?:mam|mama|mams|pap|papa|paps)\\b'),
      L('de', '\\b(?:hallo|hi|hey) (?:mama|papa|mutti|vati)\\b'),
      L('it', '\\b(?:ciao|ehi) (?:mamma|papà|papa)\\b'),
    ],
  }),
  m({
    id: 'msg.money-request',
    severity: 'low',
    weight: 20,
    title: 'Asks you to send money',
    detail: 'The message asks you to send money or pay a bill for someone.',
    tags: ['money-request'],
    patterns: [
      L('en', '\\bcan you (?:send|transfer|pay|lend)\\b[^.!?]{0,30}\\b(?:money|cash|bill|payment|rent|fee|invoice)\\b'),
      L('en', '\\b(?:i|we) (?:urgently )?need (?:some )?(?:money|cash)\\b'),
      L('en', '\\b(?:pay|settle) (?:a|this|an urgent|my) (?:bill|invoice|payment)\\b[^.!?]{0,20}\\bfor me\\b'),
      L('en', '\\b(?:transfer|send) (?:me|the money|it) (?:now|today|asap|urgently)\\b'),
      // 0.1.30: an amount with a currency ("send me $400", "lend me 300 euros"), or a bare amount that ends the clause.
      L('en', '\\b(?:send|lend|transfer|wire|zelle|venmo|cashapp|paypal) me (?:[$€£₹] ?\\d{2,6}\\b|\\d{2,6} ?(?:dollars|bucks|euros?|pounds|quid|usd|eur|gbp|rupees|rs)\\b|\\d{2,6}(?= ?(?:$|[.,!?]|today\\b|now\\b|asap\\b|please\\b|pls\\b|until\\b|till\\b|and i\\b|i\'?ll\\b|i will\\b)))'),
      L('es', '\\bme puedes (?:prestar|enviar|transferir|pasar) (?:dinero|plata)\\b'),
      L('pt', '\\b(?:pode|consegue) (?:me )?(?:fazer um pix|transferir|mandar dinheiro|emprestar)\\b'),
      L('pt', '\\bfaz um pix\\b'),
      L('fr', '\\btu peux (?:me )?(?:prêter|envoyer|virer)\\b'),
      L('id', '\\b(?:bisa|tolong) (?:transfer|kirim(?:in)?) (?:uang|dana|duit)\\b'),
      // 0.1.8: "belikan dulu mama pulsa", "ditransfer saja uangnya ke rekening ...".
      L('id', '\\b(?:belikan|beliin|kirim(?:kan|in)?|isikan|isiin)\\b[^.!?]{0,30}\\bpulsa\\b|\\b(?:di ?)?transfer (?:saja |aja )?(?:uang(?:\'?nya)? )?ke (?:rek|rekening|no rek)\\b'),
      L('hi', '\\b(?:paise|paisa|rupaye) (?:bhej|chahiye|transfer)'),
      L('hi', '(?:पैसे|रुपये) (?:भेज|चाहिए)'),
      L('ur', '(?:پیسے|روپے) (?:بھیج|چاہی)'),
      L('nl', '\\bkun(?: je|t u| jij)\\b[^.!?]{0,30}\\b(?:overmaken|voorschieten|lenen)\\b'),
      L('de', '\\bkannst du\\b[^.!?]{0,30}\\b(?:überweisen|leihen|auslegen)\\b'),
      L('it', '\\b(?:puoi|potresti)\\b[^.!?]{0,30}\\b(?:bonifico|prestar\\w+|mandarmi dei soldi)\\b'),
      // 0.1.28 (code audit): requests through local payment apps (Bizum; JazzCash, Easypaisa, UPI apps; DANA, OVO, GoPay). Low, like the other forms.
      L('es', '\\b(?:hazme|me haces|envíame|mándame|pásame)\\b[^.!?\\n]{0,25}\\bbizum\\b|\\b(?:necesito|me urge) que me (?:prestes|envíes|transfieras|mandes)\\b'),
      L('hi', '\\b(?:jazz ?cash|easy ?paisa|paytm|phonepe|gpay|google pay|upi)\\b[^.!?\\n]{0,30}\\b(?:bhej|send kar|transfer kar)\\w*'),
      L('id', '\\b(?:transfer|kirim|tf)(?:kan|in)?\\b[^.!?\\n]{0,25}\\b(?:ke )?(?:dana|ovo|gopay|shopeepay)\\b'),
    ],
  }),
  // 0.1.10 (MOZ-Smishing and Rahmi & Wibisono, dev halves): "send the amount to this number, it comes in the name of X".
  // 0.1.11: alone it is a note, not a warning. Honest people send the same payment instructions in the same
  // words (MOZ-Smishing, honest half: 1.3 to 1.8% flagged in 0.1.10). The warning is the combo below.
  m({
    id: 'msg.pay-other-name',
    severity: 'low',
    weight: 20,
    title: 'Asks you to pay into a number or account in another name',
    detail: 'The message gives a number or account to send money to and says whose name will appear. If you did not expect this, call the person on the number you already have before you pay.',
    tags: ['money-request', 'pay-redirect'],
    patterns: [
      L('pt', '\\b(?:mand\\w+|envi\\w+|transf\\w+)\\b[^!?\\n]{0,60}\\d{8,}[^!?\\n]{0,70}\\bnome\\b|\\b(?:valor|dinheiro)\\b[^!?\\n]{0,60}\\d{8,}[^!?\\n]{0,70}\\bnome\\b'),
      L('id', PAY_ID),
    ],
    advice: ['advice.msg.call-back'],
  }),
  m({
    id: 'msg.pay-redirect-reason',
    severity: 'safe',
    weight: 0,
    silent: true,
    title: 'Explains why the usual number or name is not used',
    detail: 'The message says the usual account has a problem, that the money must not go to the number used before, or that the payment confirmation will show another name.',
    tags: ['pay-reason'],
    patterns: [
      L('pt', '\\b(?:conta|numero|número|nr|vodacom|mpesa|m-pesa|telefone|celular)\\b[^.!?\\n]{0,25}\\b(?:tem|teve|est[aá]|com)\\s+(?:um\\s+)?probl\\w*|\\b(?:atingiu (?:o )?limite|est[aá] desligad\\w*|foi suspens\\w*|foi suspenç\\w*|est[aá] bloquead\\w*)|\\bn[aã]o (?:manda|mandes|envia|envies)\\b[^.!?\\n]{0,10}\\b(?:naquele|nesse|no outro|para aquele|pra aquele)\\b|\\bmelhor mandar\\b'),
      L('pt', '\\b(?:vem|vêm|vém|ve|vé|vê|sai|aparece)\\b[^.!?\\n]{0,15}\\bnome\\b|\\bconfirma\\w*\\b[^.!?\\n]{0,30}\\bnome\\b'),
      // Indonesian: "ini rekeningnya ... a/n ..." sent without being asked is itself the script (Rahmi & Wibisono dev: 13 fraud, 0 of 285 normal).
      L('id', PAY_ID),
    ],
  }),
  m({ id: 'msg.combo.pay-redirect', severity: 'medium', weight: 45, title: 'Asks you to pay a different number, with an excuse', detail: 'The message asks you to send money to a number or account in another person\'s name and explains why: the usual account "has a problem", the money must not go to the number used before, or the confirmation "will come in the name of" someone else. Someone who has taken over a chat, or who pretends to be a seller, a relative or a boss, writes exactly this. Before you pay, call the person on the number you already have.', tags: ['combo'], when: [['pay-redirect'], ['pay-reason']], advice: ['advice.msg.call-back'] }),
  m({
    id: 'msg.job-scam',
    severity: 'low',
    weight: 20,
    title: 'Too-good-to-be-true job offer',
    detail: 'The message offers easy pay for simple online tasks. Task and part-time job scams end with you paying "deposits" to unlock your earnings.',
    tags: ['job-scam'],
    patterns: [
      L('en', '\\b(?:work|earn|job) from home\\b'),
      L('en', '\\bpart[- ]time (?:job|work|position|opportunity)\\b'),
      L('en', '\\b(?:earn|make|salary of|income of)\\b[^.!?]{0,15}\\d[\\d,.]{1,8}[^.!?]{0,8}\\b(?:per|a|each) (?:day|hour|task)\\b'),
      L('en', '\\bdaily (?:salary|income|pay|payment|earnings)\\b'),
      L('en', '\\b(?:like|rate|review|subscribe to) (?:videos|posts|products|hotels|apps)\\b[^.!?]{0,20}\\b(?:earn|get paid|make money|commission)\\b'),
      L('en', '\\bno experience (?:needed|required|necessary)\\b'),
      L('en', '\\btask[- ]based (?:job|work|income)\\b'),
      L('es', '\\btrabajo (?:desde casa|a tiempo parcial)\\b'),
      L('pt', '\\btrabalho (?:em casa|home office|de meio período|meio período)\\b'),
      L('fr', '\\btravail (?:à domicile|à temps partiel)\\b'),
      L('id', '\\bkerja (?:dari rumah|paruh waktu|sampingan)\\b'),
      L('id', '\\bgaji harian\\b'),
      L('hi', '(?:घर बैठे|पार्ट टाइम) (?:काम|जॉब|कमाएं)'),
      L('hi', '\\bghar baithe\\b'),
      L('ur', '(?:گھر بیٹھے|پارٹ ٹائم) (?:کام|جاب|کمائیں|کمائی|نوکری)'),
      L('ar', '(?:العمل من المنزل|دوام جزئي|عمل جزئي)'),
      // 0.1.9: "راتب إضافي ... بدون ترك عملك" (an extra salary without leaving your job).
      L('ar', '(?:راتب|دخل) (?:إضافي|اضافي)|(?:بدون|دون) ترك عملك'),
      L('nl', '\\b(?:thuiswerk|vanuit huis werken|bijverdienste)\\b'),
      L('de', '\\b(?:nebenjob|heimarbeit|von zu hause (?:aus )?arbeiten|nebenverdienst)\\b'),
      L('it', '\\blavor\\w+ (?:da casa|part[- ]time)\\b'),
    ],
  }),
  m({
    id: 'msg.investment-scam',
    severity: 'medium',
    weight: 35,
    title: 'Promises guaranteed investment profits',
    detail: 'The message promises guaranteed or very high returns. Real investments never guarantee profits.',
    tags: ['investment-scam'],
    patterns: [
      L('en', '\\bguaranteed (?:returns?|profits?|income|earnings)\\b'),
      L('en', '\\b(?:double|triple) your (?:money|investment|crypto|bitcoin)\\b'),
      L('en', '\\brisk[- ]free (?:investment|returns?|profits?|trading)\\b'),
      L('en', '\\b\\d{2,4} ?% (?:profit|returns?|roi|interest)\\b[^.!?]{0,30}\\b(?:daily|weekly|monthly|per day|a day|guaranteed)\\b'),
      L('en', '\\b(?:crypto|forex|bitcoin|stock|trading) (?:mentor|signals?|trading group|expert|coach)\\b'),
      L('es', '\\b(?:ganancias|rendimientos?) garantizad[oa]s?\\b'),
      L('pt', '\\b(?:lucros?|rendimentos?) garantid[oa]s?\\b'),
      L('fr', '\\b(?:profits?|rendements?) garantis?\\b'),
      L('id', '\\bkeuntungan (?:pasti|dijamin)\\b'),
      L('hi', 'गारंटीड (?:रिटर्न|मुनाफा)'),
      L('en', '\\b(?:teacher|professor|mentor|analyst|assistant)\\b[^.!?]{0,40}\\b(?:stock|trading|investment|crypto) (?:group|class|tips|picks|recommendations)\\b'),
      L('id', '\\b(?:profit|untung|keuntungan) \\d{1,3} ?%[^.!?]{0,20}\\b(?:per hari|sehari|setiap hari|harian)\\b'),
      L('ur', '(?:یقینی|گارنٹی شدہ|گارنٹیڈ) (?:منافع|آمدنی)'),
      L('ar', '(?:أرباح|ارباح|عوائد) (?:مضمونة|يومية مضمونة)'),
    ],
  }),
  m({
    id: 'msg.prize',
    severity: 'medium',
    weight: 30,
    title: 'Says you won a prize',
    detail: 'The message says you won something or were selected for a reward. Prize messages usually ask for a "fee" or your details.',
    tags: ['prize'],
    patterns: [
      L('en', '\\byou(?:\'ve| have)? (?:won|been selected|been chosen)\\b'),
      L('en', '\\bcongratulations\\b[^.!?]{0,60}\\b(?:won|winner|selected|prize|reward|gift)\\b'),
      L('en', '\\bclaim (?:your|the) (?:prize|reward|gift|winnings|bonus|cashback)\\b'),
      L('en', '\\b(?:lucky draw|lottery|jackpot|sweepstakes?|giveaway winner)\\b'),
      // 0.1.8: "claim your 100 dollars", "registration charge" for a prize car. (Reward points moved to
      // msg.reward-points-cash in 0.1.12: banks send honest "your points expire, redeem them" reminders.)
      L('en', '\\bclaim your \\$?\\d|\\b(?:lucky winner|you win|you(?:r| a)re selected|randomly (?:selected|picked|chosen))\\b|\\bregistration charges?\\b'),
      // 0.1.2: "Your number was awarded a £2000 bonus prize ... call 09... to claim" (also text-speak "U have won").
      L('en', '\\b(?:won|awarded|winner|selected to receive|chosen to receive)\\b[^.!?]{0,60}\\b(?:prize|award|bonus|cash|reward|voucher|holiday)\\b[\\s\\S]{0,120}?\\b(?:call|claim|txt|text|collect)\\b'),
      L('es', '\\b(?:has ganado|ha ganado|felicidades)\\b[^.!?]{0,40}\\b(?:premio|ganador|sorteo)\\b'),
      L('pt', '\\b(?:você ganhou|parabéns)\\b[^.!?]{0,40}\\b(?:prêmio|sorteio|ganhador)\\b'),
      L('fr', '\\b(?:vous avez gagné|félicitations)\\b[^.!?]{0,40}\\b(?:prix|gagnant|cadeau)\\b'),
      L('id', '\\b(?:selamat|anda memenangkan)\\b[^.!?]{0,40}\\b(?:hadiah|pemenang|undian)\\b'),
      L('hi', '(?:आपने जीता|इनाम|लॉटरी)'),
      L('ur', '(?:انعام (?:نکلا|جیت)|آپ کا انعام|لاٹری|قرعہ اندازی)'),
      L('hi', '\\b(?:inaam|inam) (?:nikla|jeeta|jita)\\b'),
      L('ar', '(?:لقد ربحت|ربحت معنا|مبروك[^.!?]{0,40}(?:جائزة|ربحت|فزت))'),
      // 0.1.8: Indonesian text-speak ("resmi terpilih m-dpt hadiah", "pin pemenang").
      L('id', '\\b(?:terpilih|pemenang|m-?dpt|mendapatkan|mndptkn|mendpt|memenangkan)\\b[^.!?]{0,40}\\b(?:hadiah|undian|cek)\\b|\\bpin pemenang\\b'),
      L('id', '\\b(?:hadiah|pemenang)\\b[^.!?]{0,60}\\b(?:undian|unit|juta|jt)\\b'),
      // 0.1.8: Pakistan, Roman Urdu and Urdu script: TV game-show prizes and government aid "approved, call this number".
      L('ur', '\\b(?:jeeto pakistan|game show|lucky (?:number|draw|bumper|prize)|bumper prize)\\b'),
      L('ur', '\\b(?:cash|bike|gold|car|laptop|check|cheque|inaam|inam|prize)\\b[^.!?]{0,30}\\b(?:nikla|nikli|mubarak|jeet (?:chuke|chukey|gaye|gay))\\b'),
      L('ur', '\\b(?:bisp|benazir income|e?h?[ae]h?sa+s (?:program|emdad|imdad|kafa+lat)|hasas program|insaa?fi? imdad|imdad program|8171)\\b[^.!?]{0,120}\\b(?:call|cl|rabta|rabita|milne|manzoor|fund)\\b'),
      // 0.1.9: Dutch, German, Italian, more Portuguese, Arabic and Indonesian text-speak ("m-dptkan hadiah", "u/info klik").
      L('nl', '\\b(?:u heeft|je hebt|u hebt) gewonnen\\b|\\bgefeliciteerd\\b[^.!?]{0,60}\\b(?:gewonnen|winnaar|prijs|cadeau)\\b'),
      L('de', '\\b(?:sie haben|du hast) gewonnen\\b|\\bglückwunsch\\b[^.!?]{0,60}\\b(?:gewonnen|gewinner|gewinn|preis|geschenk)\\b|\\bgewinnerliste\\b|\\bgratis punkte\\b|\\bauslosung\\b'),
      L('it', '\\b(?:hai vinto|ha vinto|congratulazioni)\\b[^.!?]{0,60}\\b(?:premio|vincitore|fortunat[oa]|selezionat[oa])\\b|\\b(?:riscuoti|ritira) il (?:tuo )?premio\\b|\\bpremio non reclamato\\b|\\bvincitori di questa settimana\\b'),
      L('pt', '\\b(?:acaba de ganhar|voc[eê] ganhou|pegar o seu pr[eê]mio|seu pr[eê]mio:)|\\b(?:pontos|pts|milhas)\\b[^!?\\n]{0,40}\\b(?:vencem|vencidos|expiram)\\b|\\bvencedores desta semana\\b|\\bpe[cç]a o seu pr[eê]mio\\b|\\blugar no (?:nosso )?sorteio\\b'),
      L('ar', '(?:تهانينا|مبروك)[^.!?]{0,60}(?:ريال|دينار|درهم|\\$|جائزة)'),
      L('id', '\\b(?:me?n?-?dpt\\w*|mendpt\\w*|meraihh?|terpilih dapat)\\b[^!?\\n]{0,50}\\b(?:hadiah|cek|rp|toyota|tabungan|bonus|unit|mobil|juta|jt)\\b|\\b(?:no\\.? ?pin|pin ?:|kode cek)[^!?\\n]{0,40}\\b(?:u\\/info|info|klik|hub)\\b'),
      L('ur', '(?:امداد|رقم|قسط)[^.!?۔]{0,20}منظور|(?:احساس|بینظیر|بے نظیر|انصافی? امداد|8171)[^.!?۔]{0,80}(?:کال|رابطہ|منظور|مبارک)|(?:چیک|سونا|نقد|موٹر ?سائیکل|گاڑی)[^.!?۔]{0,20}(?:مبارک|نکل)'),
    ],
  }),
  m({
    id: 'msg.authority-threat',
    severity: 'medium',
    weight: 35,
    title: 'Threatens police, court or arrest',
    detail: 'The message threatens arrest, legal action or a police case. Officials do not demand payment or video calls by message ("digital arrest" scams).',
    tags: ['authority'],
    patterns: [
      L('en', '\\b(?:arrest warrant|warrant for your arrest|legal action|court summons|criminal (?:case|charges)|police case)\\b'),
      L('en', '\\bdigital arrest\\b'),
      L('en', '\\b(?:police|court|customs|cyber ?crime|cbi|fbi|ncb|interpol|narcotics)\\b[^.!?]{0,40}\\b(?:warrant|arrest|summons|seized|illegal)\\b'),
      // 0.1.12: "was used" left out: "Your Aadhaar was used for authentication" is UIDAI's routine notice.
      L('en', '\\byour (?:aadhaar|ssn|social security number|national id|pan(?: card)?) (?:is|has been|was) (?:suspended|blocked|misused|linked)\\b'),
      L('es', '\\b(?:orden de arresto|acción legal|denuncia penal)\\b'),
      L('pt', '\\b(?:mandado de prisão|ação judicial)\\b'),
      L('fr', '\\b(?:mandat d\'arrêt|poursuites judiciaires)\\b'),
      L('hi', '(?:गिरफ्तार|डिजिटल अरेस्ट|पुलिस केस)'),
      L('hi', '\\bgiraftar\\w*\\b'),
      L('en', '\\b(?:parcel|package|courier|sim|number|aadhaar|cnic|account|identity|id card)\\b[^.!?]{0,40}\\b(?:in|under|on|with) your name\\b[^.!?]{0,60}\\b(?:drugs?|narcotics|illegal|contraband|money laundering|passports?|terror\\w*)\\b'),
      L('en', '\\bmoney[- ]laundering (?:case|investigation|charges?)\\b'),
      // 0.1.21 (fake FTC / FCC agent calls and texts, AVASC briefings Oct-Nov 2026): "your phone number has been
      // linked to fraudulent activity overseas and will be deactivated".
      L('en', '\\byour (?:phone number|mobile number|number|phone line|sim|ssn|social security number|identity|name|bank account)\\b (?:is|has been|was|were|got) (?:linked|connected|associated|tied|flagged)\\b[^.!?\\n]{0,30}\\b(?:fraud\\w*|criminal|illegal|money laundering|drug\\w*|trafficking|scam\\w*|investigation)\\b'),
      // 0.1.18: "you missed jury duty, a warrant has been issued" (US courts' warnings, 2025).
      L('en', '\\b(?:missed|failed to (?:appear|report) for|failure to (?:appear|report) for) (?:your )?(?:jury (?:duty|service|summons)|court (?:date|appearance|hearing))\\b|\\bbench warrant\\b|\\bwarrant (?:has been |was )?issued\\b'),
      L('id', '\\b(?:surat (?:perintah )?penangkapan|proses hukum|panggilan (?:polisi|pengadilan))\\b'),
      L('ur', '(?:آپ کے خلاف|آپ کے نام)[^.!?۔]{0,40}(?:وارنٹ|ایف آئی آر|مقدمہ|گرفتاری|قانونی کارروائی)'),
      L('ar', '(?:مذكرة (?:توقيف|اعتقال)|إجراء(?:ات)? قانوني(?:ة)?)[^.!?]{0,30}(?:بحقك|ضدك|باسمك)'),
      // 0.1.9: Dutch fake bailiff and tax-debt texts ("openstaande schuld ... conservatoir beslag ... betaal via iDeal"), German, Italian.
      L('nl', '\\b(?:gerechtsdeurwaarder|deurwaarders?|beslag ?procedure|conservatoi?r beslag|beslaglegging|inbeslagname|beslagname|inslagname)\\b|\\bopenstaande (?:schuld|vordering)\\b[^!?\\n]{0,160}\\b(?:betaal|voldoen|voldoe|herinneringen|betaling)\\b'),
      L('de', '\\b(?:gerichtsvollzieher|zwangsvollstreckung|pfändung|haftbefehl|rechtliche schritte)\\b'),
      L('it', '\\b(?:mandato di arresto|azion[ei] legal[ei]|procedimento penale|denuncia penale)\\b'),
    ],
  }),
  m({
    id: 'msg.remote-access',
    severity: 'high',
    weight: 60,
    // 0.1.29: safety advice is not the scam ("we never ask customers to...", "fraudsters may ask you to...").
    notAfter: ADVICE_GUARD,
    title: 'Asks you to install a remote-control app',
    detail: 'The message asks you to install AnyDesk, TeamViewer or a similar app. That lets the sender control your phone or computer and your banking apps.',
    tags: ['remote-access'],
    patterns: [
      L('en', '\\b(?:install|download|open|use)\\b[^.!?]{0,30}\\b(?:anydesk|any desk|teamviewer|team viewer|quicksupport|quick ?assist|rustdesk|ultraviewer|airdroid|screenconnect|supremo)\\b'),
      L('en', '\\b(?:anydesk|teamviewer|rustdesk|quicksupport)\\b[^.!?]{0,30}\\b(?:code|id|number|address)\\b'),
      L('en', '\\bshare (?:your )?screen\\b[^.!?]{0,40}\\b(?:bank|refund|account|support|verify)\\b'),
      L('es', '\\b(?:instal\\w+|descarg\\w+)\\b[^.!?]{0,30}\\b(?:anydesk|teamviewer|quicksupport|rustdesk|ultraviewer|airdroid)\\b'),
      L('pt', '\\b(?:instal\\w+|baix\\w+)\\b[^.!?]{0,30}\\b(?:anydesk|teamviewer|quicksupport|rustdesk|ultraviewer|airdroid)\\b'),
      L('fr', '\\b(?:install\\w+|télécharg\\w+)\\b[^.!?]{0,30}\\b(?:anydesk|teamviewer|quicksupport|rustdesk|ultraviewer|airdroid)\\b'),
      L('id', '\\b(?:instal\\w*|unduh|pasang|download)\\b[^.!?]{0,30}\\b(?:anydesk|teamviewer|quicksupport|rustdesk|ultraviewer|airdroid)\\b'),
      L('hi', '\\b(?:anydesk|teamviewer|quicksupport|rustdesk|ultraviewer|airdroid)\\b[^.!?।۔]{0,30}(?:install kar|download kar|इंस्टॉल|डाउनलोड|انسٹال|ڈاؤن ?لوڈ)'),
      L('ar', '(?:ثبّ?ت|حمّ?ل|نزّ?ل)[^.!?]{0,30}(?:anydesk|teamviewer|quicksupport|rustdesk|ultraviewer|airdroid)'),
    ],
  }),
  m({
    id: 'msg.credential-request',
    severity: 'medium',
    weight: 35,
    title: 'Asks for your password, PIN or card details',
    detail: 'The message asks you to confirm or send a password, PIN, card number or bank details.',
    tags: ['credential-request'],
    // 0.1.16: not after a negation, so a bank's own warning ("we will never ask you to send your card number") is not flagged.
    notAfter: /(?:\bdo not|\bdon'?t|\bnever|\bnobody|\bno one|\bnot to|\bwill not|\bwon'?t|\bnunca|\bjamás|\bjamais|\bne\b|\bnão|\bjangan|\btidak akan|لا |لن |أبدا|کبھی|कभी)[^.!?]{0,30}$/i,
    patterns: [
      L('en', '\\b(?:confirm|verify|update|enter|provide|send|reply with|re-?enter|validate)\\b[^.!?]{0,20}\\byour (?:password|passcode|pin|card (?:number|details)|bank (?:details|account details)|login(?: details)?|cvv|cvc|security (?:code|question)|credentials|account (?:details|information)|online banking details|seed phrase|recovery phrase)\\b'),
      L('es', '\\b(?:confirme|verifique|actualice|ingrese)\\b[^.!?]{0,20}\\bsu (?:contraseña|clave|pin|tarjeta|datos bancarios)\\b'),
      // 0.1.13: "Aviso de expiración de credenciales Office365 ... desbloquear su contraseña".
      L('es', '\\bexpiraci[oó]n de (?:sus |las |tus )?credenciales\\b|\\bdesbloquear (?:su|tu) contrase[nñ]a\\b'),
      L('pt', '\\b(?:confirme|verifique|atualize|informe)\\b[^.!?]{0,20}\\b(?:sua|seus) (?:senha|dados bancários|cartão|token)\\b'),
      L('fr', '\\b(?:confirmez|vérifiez|mettez à jour)\\b[^.!?]{0,20}\\bvotre (?:mot de passe|code|carte|identifiant)\\b'),
      L('id', '\\b(?:konfirmasi|verifikasi|masukkan|perbarui)\\b[^.!?]{0,20}\\b(?:kata sandi|pin|data kartu|rekening)\\b'),
      L('ur', '(?:پاس ورڈ|پن کوڈ|کارڈ نمبر|اے ٹی ایم پن)(?:(?! نہ | مت | نہیں )[^.!?۔]){0,24}(?:بھیج|بتا|درج کر)'),
      L('ar', '(?:أدخل|ادخل|أكد|حدّ?ث)[^.!?]{0,20}(?:كلمة المرور|بيانات البطاقة|الرقم السري)'),
    ],
  }),
  // 0.1.16: "send your ATM card number and PIN to this number" was caught only in
  // Urdu (through "پن کوڈ"); in the other seven languages it stayed low. Card number
  // and PIN or CVV asked for together is the bank-impersonation script itself.
  m({
    id: 'msg.card-pin-request',
    severity: 'high',
    weight: 65,
    title: 'Asks for your card number together with its PIN or security code',
    detail: 'The message asks you to send your card number and its PIN, CVV or security code. With both, anyone can empty your account. No bank asks for them by message or on a call.',
    tags: ['credential-request'],
    notAfter: /(?:\bdo not|\bdon'?t|\bnever|\bnobody|\bno one|\bnot to|\bwill not|\bwon'?t|\bnunca|\bjamás|\bjamais|\bne\b|\bnão|\bjangan|\btidak akan|لا |لن |أبدا|أبدًا|کبھی|कभी|\bkabhi)[^.!?]{0,30}$/i,
    patterns: [
      L('en', '\\b(?:send|share|give|text|reply with|provide|forward|confirm|verify|update|tell)\\b[^.!?]{0,30}\\bcard (?:number|no\\b|details)[^.!?]{0,25}\\b(?:pin|cvv2?|cvc|security code)\\b'),
      L('en', '\\b(?:send|share|give|text|reply with|provide|forward|tell)\\b[^.!?]{0,30}\\b(?:pin|cvv2?|cvc)\\b[^.!?]{0,25}\\bcard (?:number|no\\b|details)'),
      L('en', '\\b(?:send|share|give|text|reply with|provide|forward|tell)\\b[^.!?]{0,20}\\b(?:atm|debit card|credit card|card) pin\\b'),
      L('es', '\\b(?:env[ií]e|env[ií]a|env[ií]ame|env[ií]enos|mande|manda|comparta|comparte|proporcione|confirme|indique|d[ée]nos|facilite)\\b[^.!?]{0,30}\\b(?:n[úu]mero|datos) de (?:su |tu |la )?tarjeta\\b[^.!?]{0,30}\\b(?:pin|nip|cvv|cvc|clave|c[óo]digo de seguridad)\\b'),
      L('fr', '\\b(?:envoyez|envoie|communiquez|transmettez|donnez|confirmez|indiquez|renvoyez)\\b(?:(?!\\bjamais\\b|\\bpas\\b)[^.!?]){0,40}\\b(?:num[ée]ro|coordonn[ée]es) de (?:votre |ta |la )?carte\\b[^.!?]{0,35}\\b(?:code pin|pin|code confidentiel|code secret|cryptogramme|cvv)\\b'),
      L('pt', '\\b(?:envie|envia|mande|manda|me passe|me passa|informe|confirme|passe|repasse|compartilhe)\\b[^.!?]{0,30}\\b(?:n[úu]mero|dados) d[oa] (?:seu |sua |teu |tua )?cart[ãa]o\\b[^.!?]{0,30}\\b(?:senha|pin|cvv|c[óo]digo de seguran[çc]a)\\b'),
      L('ar', '(?:أرسل|ارسل|ابعث|زودنا|زوّدنا|شارك|أعطنا|اعطنا)[^.!?؟]{0,40}رقم (?:ال)?بطاق(?:[ةه]|ت)[^.!?؟]{0,40}(?:الرقم السري|الرمز السري|رمز pin|رقم pin|كلمة السر|cvv)'),
      L('hi', '(?:कार्ड नंबर|कार्ड नम्बर|कार्ड का नंबर|कार्ड की (?:जानकारी|डिटेल))(?:(?!\\sन\\s|\\sमत\\s|कभी)[^।.!?]){0,30}(?:पिन|pin|सीवीवी|cvv)(?:(?!\\sन\\s|\\sमत\\s|कभी)[^।.!?]){0,30}(?:भेजें|भेजिए|भेजिये|भेज दें|भेज दो|भेजो|बताएं|बताएँ|बताइए|बता दें|बता दो|शेयर करें)'),
      L('hi', '\\bcard (?:number|no)\\b[^.!?]{0,30}\\b(?:pin|cvv)\\b(?:(?!\\bmat\\b|\\bna\\b|\\bnahi\\b)[^.!?]){0,30}\\b(?:bhejo|bhej do|bhejiye|bhejein|batao|bata do|bataiye|batayein|share karo)\\b'),
      L('ur', '(?:کارڈ نمبر|کارڈ کا نمبر)(?:(?! نہ | مت | نہیں )[^.!?۔]){0,30}(?:پن|pin|سی وی وی)(?:(?! نہ | مت | نہیں )[^.!?۔]){0,30}(?:بھیج|بتا|شیئر کر)'),
      L('id', '\\b(?:kirim(?:kan)?|berikan|bagikan|sebutkan|informasikan|konfirmasi|beritahu(?:kan)?)\\b[^.!?]{0,30}\\bnomor kartu\\b[^.!?]{0,30}\\b(?:pin|cvv|kode keamanan)\\b'),
    ],
    advice: ['advice.msg.never-share-codes'],
  }),
  // 0.1.24: NFC relay (NFCGate, SuperCard X, RatOn, WindRelay; Kaspersky 2026-01-13, Malwarebytes /
  // Group-IB 2026-08-13). A fake bank caller or message has the victim install an app, hold the bank
  // card against the phone and type the PIN, or make the app the default payment app; the card is
  // then used at a cash machine far away. Wallet apps really do ask for a card tap when a card is
  // added, so the phrase alone is only low; msg.combo.nfc-relay makes it high.
  m({
    id: 'msg.nfc-card-tap',
    severity: 'low',
    weight: 20,
    title: 'Asks you to hold your bank card against your phone',
    detail: 'The message asks you to tap or hold your bank card against your phone, or to make an app your default payment app. Criminals use this to copy the card into their own phone and take cash out. Only do this in your bank\'s or wallet\'s own app that you opened yourself.',
    tags: ['nfc-tap'],
    notAfter: /(?:\bdo not|\bdon'?t|\bnever|\bnunca|\bjamais|\bnão|\bjangan|\bnicht|\bmai\b)[^.!?]{0,30}$/i,
    patterns: [
      L('en', '\\b(?:tap|hold|place|put|touch|scan|bring|press)\\b[^.!?]{0,20}\\b(?:bank |debit |credit |atm |payment )?card\\b[^.!?]{0,25}\\b(?:on|against|to|near|behind|at)\\b[^.!?]{0,15}\\b(?:the )?(?:back of )?(?:your |the |this )?(?:phone|mobile|smartphone|handset|device)\\b'),
      L('en', '\\b(?:set|make|choose|select)\\b[^.!?]{0,30}\\bas (?:your |the )?default (?:payment|tap[- ]to[- ]pay|contactless|nfc|wallet) app\\b'),
      L('es', '\\b(?:acerque|acerca|acercar|coloque|coloca|pase|pasa|apoye|apoya)\\b[^.!?]{0,20}\\b(?:su |tu |la )?tarjeta\\b[^.!?]{0,30}\\b(?:al|a su|a tu|en el|detr[áa]s del) (?:tel[ée]fono|m[óo]vil|celular|smartphone)\\b'),
      L('fr', '\\b(?:approchez|approche|posez|pose|placez|place|collez|passez)\\b[^.!?]{0,20}\\b(?:votre |ta |la )?carte\\b[^.!?]{0,30}\\b(?:de|du|contre|sur|derri[èe]re) (?:votre |ton |le )?(?:t[ée]l[ée]phone|smartphone|portable|mobile)\\b'),
      L('pt', '\\b(?:aproxime|aproxima|encoste|encosta|coloque|coloca|passe|passa)\\b[^.!?]{0,20}\\b(?:o |seu |sua |teu )?cart[ãa]o\\b[^.!?]{0,30}\\b(?:do|no|ao|atr[áa]s do) (?:seu |teu )?(?:celular|telem[óo]vel|telefone|smartphone)\\b'),
      L('de', '\\b(?:halten sie|halte|legen sie|lege)\\b[^.!?]{0,20}\\b(?:ihre |deine |die )?(?:bank|debit|kredit|giro|ec)?karte\\b[^.!?]{0,30}\\b(?:an|auf|hinter) (?:ihr |dein |das )?(?:handy|smartphone|telefon|mobiltelefon)\\b'),
      L('it', '\\b(?:avvicina|avvicinate|avvicini|appoggia|appoggiate|appoggi)\\b[^.!?]{0,20}\\b(?:la |tua |sua )?carta\\b[^.!?]{0,30}\\b(?:al|sul|dietro (?:al|il)) (?:tuo |suo )?(?:telefono|cellulare|smartphone)\\b'),
      L('nl', '\\b(?:houd|leg|tik)\\b[^.!?]{0,20}\\b(?:uw |je |de )?(?:bank|betaal|debit)?pas\\b[^.!?]{0,30}\\b(?:tegen|op|achter) (?:uw |je |de )?(?:telefoon|smartphone|mobiel)\\b'),
      L('id', '\\b(?:tempelkan|tempel|dekatkan|tap)\\b[^.!?]{0,20}\\bkartu\\b[^.!?]{0,30}\\b(?:ke|pada|di belakang) (?:hp|ponsel|handphone|smartphone)\\b'),
    ],
    advice: ['advice.msg.never-share-codes'],
  }),
  // Typing the card PIN into an app is normal in a banking app you opened yourself, so this is silent;
  // it only counts next to a card tap (msg.combo.nfc-relay).
  m({
    id: 'msg.pin-in-app',
    severity: 'safe',
    weight: 0,
    silent: true,
    title: 'Asks you to type your PIN into an app',
    detail: 'The message asks you to type your card PIN into an app.',
    tags: ['pin-entry'],
    patterns: [
      L('en', '\\b(?:enter|type|input|key in|confirm)\\b[^.!?]{0,15}\\b(?:your |the )?(?:card |atm )?pin\\b[^.!?]{0,20}\\b(?:in|into|on|using)\\b[^.!?]{0,10}\\b(?:the |this |our |that )?app(?:lication)?\\b'),
      L('es', '\\b(?:introduzca|introduce|ingrese|ingresa|escriba|escribe|teclee|marque)\\b[^.!?]{0,15}\\b(?:su |tu |el )?(?:pin|nip|clave)\\b[^.!?]{0,20}\\ben (?:la )?(?:aplicaci[óo]n|app)\\b'),
      L('fr', '\\b(?:saisissez|saisis|tapez|tape|entrez|entre|composez)\\b[^.!?]{0,15}\\b(?:votre |ton |le )?(?:code(?: pin| confidentiel| secret)?|pin)\\b[^.!?]{0,20}\\bdans l[’\']?(?:application|appli|app)\\b'),
      L('pt', '\\b(?:digite|digita|insira|insere|coloque|coloca)\\b[^.!?]{0,15}\\b(?:a |sua |o )?(?:senha|pin)\\b[^.!?]{0,20}\\b(?:no|na) (?:aplicativo|app|aplica[çc][ãa]o)\\b'),
      L('de', '\\b(?:geben sie|gib)\\b[^.!?]{0,15}\\b(?:ihre |deine |die )?pin\\b[^.!?]{0,20}\\bin (?:der|die|unserer) app\\b'),
      L('it', '\\b(?:inserisci|inserite|inserisca|digita|digiti)\\b[^.!?]{0,15}\\b(?:il |tuo |suo )?pin\\b[^.!?]{0,20}\\bnell[’\']?(?:app|applicazione)\\b'),
      L('nl', '\\b(?:voer|vul|typ)\\b[^.!?]{0,15}\\b(?:uw |je |de )?pin(?:code)?\\b[^.!?]{0,20}\\b(?:in|op) (?:de|onze|deze) app\\b'),
      L('id', '\\b(?:masukkan|ketik|input)\\b[^.!?]{0,15}\\bpin\\b[^.!?]{0,20}\\b(?:di|ke|pada) (?:aplikasi|app)\\b'),
    ],
  }),
  m({
    id: 'msg.move-to-chat',
    severity: 'low',
    weight: 15,
    title: 'Moves the conversation to WhatsApp or Telegram',
    detail: 'The message asks you to continue on WhatsApp, Telegram or another chat app, where scammers are harder to trace.',
    tags: ['move-to-chat'],
    patterns: [
      L('en', '\\b(?:contact|message|text|add|reach|chat with|talk to) (?:me|us|our (?:agent|manager|team|hr|recruiter))\\b[^.!?]{0,30}\\b(?:on|via|through|at|using) (?:whatsapp|telegram|signal|wechat|line)\\b'),
      L('en', '\\b(?:wa\\.me|t\\.me)\\/'),
      L('en', '\\bjoin\\b[^.!?]{0,30}\\b(?:whatsapp|telegram|signal|line) (?:group|channel|community)\\b'),
      L('en', '\\bjoin\\b[^.!?]{0,30}\\bon (?:whatsapp|telegram)\\b'),
      // 0.1.28 (code audit): "write to me on WhatsApp / Telegram" in Spanish, Portuguese, French and Indonesian.
      L('es', '\\b(?:escríbeme|escríbanos|contáctame|contáctanos|agrégame|añádeme|háblame)\\b[^.!?\\n]{0,30}\\b(?:whatsapp|telegram|wsp|wasap)\\b'),
      L('pt', '\\b(?:me chama|chame|adicione|contate|fale comigo|fale conosco)\\b[^.!?\\n]{0,30}\\b(?:whatsapp|zap|telegram)\\b'),
      L('fr', '\\b(?:contactez|ajoutez|écrivez)[- ](?:moi|nous)\\b[^.!?\\n]{0,30}\\b(?:whatsapp|telegram)\\b'),
      L('id', '\\b(?:hubungi|tambahkan|add)\\b[^.!?\\n]{0,25}\\b(?:wa|whatsapp|telegram)\\b'),
    ],
  }),
  // 0.1.6: the scripts behind the largest reported losses (investment and task scams,
  // bank and police impersonation, malicious Android apps sent by chat).
  m({
    id: 'msg.withdrawal-fee',
    severity: 'high',
    weight: 60,
    title: 'Asks you to pay before you can take your money out',
    detail: 'The message says you must first pay a tax, fee or deposit to withdraw or unlock your money. Fake trading sites and task scams show big "profits" and then keep asking for such payments; the money never comes.',
    tags: ['advance-fee'],
    patterns: [
      L('en', '\\b(?:pay|deposit|recharge|top[- ]?up)\\b[^.!?]{0,60}\\b(?:to|before you can|in order to|so (?:that )?you can|and you can|then you can) (?:withdraw|cash out|(?:unlock|unfreeze|release|receive) (?:your |the )?(?:funds|money|profits?|earnings|winnings|commission|balance|account|withdrawal))\\b'),
      L('en', '\\b(?:withdraw(?:al|als|ing)?|cash[- ]?out|payout)\\b[^.!?]{0,50}\\b(?:requires?|need(?:s|ed)?|must|have to|only after|until you|unless you)\\b[^.!?]{0,40}\\b(?:pay|deposit|recharge|top[- ]?up|tax|margin)\\b'),
      L('en', '\\b(?:unlock|unfreeze|release) your (?:funds|profits?|earnings|winnings|commission|withdrawal)\\b'),
      L('en', '\\b(?:unfreezing|release|clearance|anti[- ]money[- ]laundering|aml) (?:tax|fee|deposit|charge)\\b'),
      // 0.1.21: "can return your lost funds for a small processing fee" (fund-recovery scams). Only next to a
      // recover / return / release verb, because "a small processing fee" alone is ordinary.
      L('en', '\\b(?:recover\\w*|return|refund|release|retrieve|get back)\\b[^.!?\\n]{0,60}\\bfor (?:a|an|the) (?:small |one[- ]time |minimal |nominal |low )?(?:processing|handling|service|admin(?:istrative)?|recovery|release|clearance|legal|filing) (?:fee|charge|cost)\\b'),
      L('es', '\\b(?:pagar?|pague|paga|deposit\\w+|recarg\\w+)\\b[^.!?]{0,60}\\bpara (?:poder )?(?:retirar|desbloquear|liberar)\\b'),
      L('pt', '\\b(?:pagar?|pague|paga|deposit\\w+|recarreg\\w+)\\b[^.!?]{0,60}\\bpara (?:poder )?(?:sacar|retirar|desbloquear|liberar)\\b'),
      L('es', '\\bpara (?:poder )?(?:retirar|desbloquear|liberar)\\b[^.!?]{0,40}\\b(?:necesitas?|debes?|tienes? que|hay que)\\b[^.!?]{0,20}\\b(?:pagar|depositar|recargar)\\b'),
      L('pt', '\\bpara (?:poder )?(?:sacar|retirar|desbloquear|liberar)\\b[^.!?]{0,40}\\b(?:precisa|deve|tem que|é preciso|é necessário)\\b[^.!?]{0,20}\\b(?:pagar|depositar|recarregar)\\b'),
      L('fr', '\\b(?:payer|payez|dépos\\w+|recharg\\w+)\\b[^.!?]{0,60}\\bpour (?:pouvoir )?(?:retirer|débloquer|libérer)\\b'),
      L('id', '\\b(?:bayar|membayar|deposit|setor|top ?up|isi saldo)\\b[^.!?]{0,60}\\b(?:untuk|agar|supaya)(?: bisa| dapat)? (?:menarik|tarik|withdraw|wd|mencairkan|pencairan)\\b'),
      L('hi', '\\b(?:withdraw|withdrawal|paise nikalne|paisa nikalne|raqam nikalne)\\b[^.!?]{0,40}\\b(?:ke liye|ke liye pehle|se pehle|se pahle)\\b[^.!?]{0,40}\\b(?:tax|fee|fees|deposit|recharge)\\b'),
      L('hi', '(?:निकालने|निकासी|विड्रॉ)[^.!?।]{0,40}(?:के लिए|से पहले)[^.!?।]{0,40}(?:टैक्स|फीस|शुल्क|जमा|रिचार्ज)'),
      L('ur', '(?:نکالنے|نکلوانے|ودڈرا|وڈرا)[^.!?۔]{0,40}(?:کے لی[ےئ]|سے پہلے)[^.!?۔]{0,40}(?:ٹیکس|فیس|ڈپازٹ|جمع|ریچارج)'),
      L('ar', '(?:ادفع|دفع|إيداع|ايداع)[^.!?]{0,50}(?:لسحب|للسحب|لتتمكن من السحب|لفك (?:ال)?تجميد)'),
      L('ar', '(?:لسحب|للسحب)[^.!?]{0,50}(?:يجب|عليك)[^.!?]{0,30}(?:دفع|إيداع|ايداع|رسوم|ضريبة)'),
    ],
    advice: ['advice.msg.dont-click'],
  }),
  // 0.1.18 (FBI IC3 PSA on fund-recovery scams, 2024-2025): offers to get back money lost to an earlier scam.
  m({
    id: 'msg.recovery-scam',
    severity: 'low',
    weight: 25,
    title: 'Offers to get back money you lost',
    detail: 'The message offers to recover money you lost to a scam or an investment. Real police and regulators do not charge for this, and "recovery agents" who contact you first are usually the same scammers again.',
    tags: ['recovery'],
    patterns: [
      L('en', '\\b(?:recover|retrieve|get back|reclaim|trace|return|refund|release)\\b[^.!?\\n]{0,30}\\b(?:your )?(?:lost|stolen|scammed|missing) (?:funds|money|crypto\\w*|bitcoin|assets|investments?|deposits?)\\b'),
      // 0.1.21 (FTC warnings on fake "fraud recovery" agents, Nov 2026): "the FTC Fraud Recovery Unit".
      L('en', '\\b(?:fraud|scam|victim) (?:recovery|restitution|compensation|refund) (?:unit|team|department|division|office|program(?:me)?|service|desk|center|centre)\\b'),
      L('en', '\\bfunds? recovery (?:service|team|agency|department|specialists?|experts?|company|unit)\\b|\\b(?:asset|crypto(?:currency)?|bitcoin) recovery (?:service|team|agency|experts?|specialists?|company)\\b'),
      L('en', '\\b(?:ic3|fbi|ftc|interpol|europol|sec)\\b[^.!?\\n]{0,60}\\b(?:recover(?:ed|y)? (?:of )?your|refund (?:of )?your|compensat\\w+|restitution)\\b'),
      // 0.1.19: other languages; money words plus "lost / stolen / scammed" so that ordinary refunds do not count
      L('es', '\\brecuper\\w*[^.!?\\n]{0,40}\\b(?:dinero|fondos|inversi[oó]n|inversiones|cripto\\w*|bitcoins?|activos|ahorros)\\b[^.!?\\n]{0,25}\\b(?:perdid|robad|estafad)[oa]s?\\b|\\brecuperaci[oó]n de (?:fondos|activos|cripto\\w*|bitcoins?)\\b'),
      L('pt', '\\brecuper\\w*[^.!?\\n]{0,40}\\b(?:dinheiro|fundos|investimentos?|cripto\\w*|bitcoins?|ativos|economias|valor|valores)\\b[^.!?\\n]{0,25}\\b(?:(?:perdid|roubad|furtad)[oa]s?|(?:do|no|em) golpe)\\b|\\brecupera[cç][aã]o de (?:fundos|ativos|cripto\\w*|bitcoins?)\\b'),
      L('fr', '\\br[ée]cup[ée]r\\w*[^.!?\\n]{0,40}\\b(?:argent|fonds|investissements?|crypto\\w*|bitcoins?|actifs)\\b[^.!?\\n]{0,25}(?:perdu|volé|escroqué|arnaqué)|\\br[ée]cup[ée]ration (?:de |des )(?:fonds|crypto\\w*|bitcoins?|actifs)\\b'),
      L('de', '\\b(?:verlorene[ns]?|gestohlene[ns]?|veruntreute[ns]?) (?:geld|gelder|krypto\\w*|bitcoins?|investitionen|vermögen|ersparnisse)[^.!?\\n]{0,50}(?:zurück|wiederbeschaff|wiederherstell)|\\b(?:geld|gelder|krypto\\w*|bitcoins?|investitionen)\\b[^.!?\\n]{0,30}\\b(?:zurückholen|zurückbekommen|zurückerhalten|zurückzuholen|zurückzubekommen)|\\b(?:geld|fonds|krypto|bitcoin)-?(?:rückgewinnung|wiederherstellung|rückholung)'),
      L('nl', '\\b(?:verloren|gestolen)e? (?:geld|fondsen|crypto\\w*|bitcoins?|investering\\w*|vermogen)\\b[^.!?\\n]{0,50}\\bterug\\w*|\\bterug\\w*\\b[^.!?\\n]{0,40}\\b(?:verloren|gestolen)e? (?:geld|fondsen|crypto\\w*|bitcoins?|investering\\w*)\\b|\\b(?:fondsen|crypto|geld)(?:herstel| ?terugvordering)\\b'),
      L('it', '\\brecuper\\w*[^.!?\\n]{0,40}\\b(?:denaro|soldi|fondi|investiment[oi]|cripto\\w*|bitcoins?|risparmi)\\b[^.!?\\n]{0,25}\\b(?:pers[io]|rubat[io]|truffat[io])\\b|\\brecupero (?:di |dei |del )?(?:fondi|cripto\\w*|bitcoins?)\\b'),
      L('id', '\\b(?:mengembalikan|memulihkan|pemulihan|menarik kembali|mendapatkan kembali)\\b[^.!?\\n]{0,40}\\b(?:dana|uang|investasi|kripto|bitcoin|aset)\\b[^.!?\\n]{0,25}\\b(?:hilang|dicuri|ditipu|tertipu|penipuan)\\b'),
      L('hi', '\\b(?:fraud|scam|thagi|dhokha)\\w*\\b[^.!?\\n]{0,50}\\b(?:paise|paisa|rakam|amount|funds?)\\b[^.!?\\n]{0,30}\\b(?:wapas|vapas|recover)\\w*|(?:ठगी|धोखाधड़ी|फ्रॉड|स्कैम)[^.!?।\\n]{0,50}(?:पैसे|रकम|राशि)[^.!?।\\n]{0,30}वापस'),
      L('ar', '(?:استرداد|استرجاع|إسترداد)[^.!?\\n]{0,40}(?:أموالك|اموالك|الأموال|المال|أموال)[^.!?\\n]{0,30}(?:المفقودة|المسروقة|المنهوبة|الضائعة|احتيال|النصب)'),
      L('ur', '(?:فراڈ|دھوکہ|دھوکے|اسکیم)[^.!?۔\\n]{0,50}(?:رقم|پیسے)[^.!?۔\\n]{0,30}واپس'),
    ],
    advice: ['advice.msg.caution'],
  }),
  m({
    id: 'msg.task-scam',
    severity: 'medium',
    weight: 35,
    title: 'Paid "tasks" that need your own money',
    detail: 'The message talks about paid tasks or orders with commission, or about adding your own money to continue. Task scams pay small amounts first and then ask for larger and larger deposits.',
    tags: ['job-scam', 'task-scam'],
    patterns: [
      L('en', '\\b(?:prepaid|pre-paid|merchant|combination|welfare) (?:tasks?|orders?)\\b'),
      L('en', '\\b(?:complete|finish)(?:ing)? (?:\\d+ |the |your |all |each )?(?:tasks?|orders?)\\b[^.!?]{0,40}\\b(?:commission|withdraw\\w*|rebate)\\b'),
      L('en', '\\b(?:optimi[sz]\\w+|boost\\w*|rat(?:e|ing)|review\\w*)\\b[^.!?]{0,20}\\b(?:apps?|products?|hotels?|data|movies|listings)\\b[^.!?]{0,40}\\b(?:commission|per (?:task|order))\\b'),
      L('en', '\\brecharge\\b[^.!?]{0,40}\\b(?:to continue|next (?:task|level|order)|vip ?\\d|vip level)\\b'),
      L('es', '\\b(?:tareas?|pedidos?) (?:prepagad[oa]s?|de prepago)\\b'),
      L('pt', '\\b(?:tarefas?|pedidos?) pré-?pag[oa]s?\\b'),
      L('id', '\\b(?:tugas|misi) (?:prabayar|deposit|berbayar)\\b'),
      L('id', '\\b(?:like|follow|subscribe)\\b[^.!?]{0,30}\\b(?:komisi|dibayar)\\b'),
      L('hi', '\\b(?:task|order) (?:complete|pura|poora) kar\\w*\\b[^.!?]{0,40}\\b(?:commission|paise|kamai|kamao)\\b'),
    ],
  }),
  m({
    id: 'msg.safe-account',
    severity: 'high',
    weight: 65,
    title: 'Tells you to move your money to a "safe account"',
    detail: 'The message tells you to move your money to a "safe", "secure" or "holding" account. No bank, police force or government office ever asks for this; the account belongs to the scammer.',
    tags: ['safe-account'],
    notAfter: /(?:\bnever|\bwill not|\bwon'?t|\bdo not|\bdon'?t|\b(?:fraudsters|scammers|criminals|impostors)\b[^.!?]{0,25}\b(?:may|might|will|often|can|could|try to)|\bnunca|\bjamais|\bjangan|\bkabhi nahi)[^.!?]{0,80}$/i,
    patterns: [
      L('en', '\\b(?:move|transfer|send|put|shift)\\b[^.!?]{0,40}\\b(?:money|funds|savings|balance|deposits?)\\b[^.!?]{0,30}\\b(?:to|into) (?:a|an|our|the|your new|this) (?:safe|secure|protected|holding|temporary|government|rbi|verification|supervision) account\\b'),
      // 0.1.34: a bare "safe account" ("opened a safe account for the kids' savings") needs a money move or a fraud,
      // police or risk word in the same sentence.
      L('en', '\\b(?:move|moving|transfer|send|put|shift|wire)\\b[^.!?]{0,60}\\bsafe account\\b|\\bsafe account\\b[^.!?]{0,80}\\b(?:transfer|move|wire|police|fraud|compromised|hacked|investigat\\w*|officer|protect|at risk)\\b|\\b(?:transfer|move|wire|police|fraud|compromised|hacked|investigat\\w*|officer|protect|at risk)\\b[^.!?]{0,80}\\bsafe account\\b'),
      L('es', '\\btransf\\w+\\b[^.!?]{0,40}\\ba una cuenta (?:segura|protegida)\\b'),
      L('pt', '\\btransf\\w+\\b[^.!?]{0,40}\\bpara uma conta (?:segura|protegida)\\b'),
      L('fr', '\\b(?:transf\\w+|vir\\w+)\\b[^.!?]{0,40}\\bvers un compte (?:sécurisé|de sécurité|protégé)\\b'),
      L('id', '\\b(?:pindahkan|transfer|kirim)\\b[^.!?]{0,40}\\bke rekening (?:aman|penampungan|sementara)\\b'),
      L('hi', '\\b(?:safe|secure|rbi) account (?:me|mein|par)\\b[^.!?]{0,30}\\b(?:transfer|bhej|daal)'),
      L('hi', 'सुरक्षित (?:खाते|अकाउंट)[^.!?।]{0,30}(?:ट्रांसफर|भेज)'),
      L('ur', 'محفوظ اکاؤنٹ[^.!?۔]{0,30}(?:منتقل|ٹرانسفر|بھیج)'),
      L('ar', '(?:حوّ?ل|انقل|تحويل)[^.!?]{0,40}(?:حساب آمن|الحساب الآمن)'),
    ],
    advice: ['advice.msg.call-back'],
  }),
  m({
    id: 'msg.secrecy',
    severity: 'low',
    weight: 15,
    title: 'Tells you to keep it secret or stay on the call',
    detail: 'The message tells you not to tell anyone, or to stay on a call. Scammers isolate people so that nobody can warn them.',
    tags: ['secrecy'],
    notAfter: /(?:\b(?:code|otp|pin|password|passcode|kode|código|codigo|senha)\b|کوڈ|پاس ورڈ|او ٹی پی|ओटीपी|कोड|पिन|الرمز|كلمة المرور)[^.!?۔।]{0,24}$/i,
    patterns: [
      L('en', '\\b(?:do not|don\'?t|never|must not|cannot|can\'?t) (?:tell|inform|discuss (?:this |it )?with|mention (?:this |it )?to|talk to) (?:anyone|anybody|your (?:family|wife|husband|parents|children|son|daughter|friends|bank|relatives)|the bank|bank staff)\\b'),
      L('en', '\\bkeep (?:this|it|our conversation|the matter|this matter|everything) (?:strictly |completely )?(?:confidential|secret|private|between us)\\b'),
      L('en', '\\b(?:stay|remain) on the (?:video )?(?:call|line)\\b'),
      L('en', '\\b(?:do not|don\'?t) (?:hang up|disconnect|end the call|switch off (?:the|your) camera)\\b'),
      L('es', '\\bno (?:se )?(?:lo )?(?:digas|diga|cuentes|cuente|comentes|comente) a nadie\\b'),
      L('pt', '\\bnão (?:conte|fale|diga|comente)(?: nada| isso)? (?:para|a|com) ninguém\\b'),
      L('fr', '\\bn(?:e |\')en parle[zs]? à personne\\b'),
      L('id', '\\bjangan (?:beri ?tahu|kasih tahu|bilang|cerita)\\w*(?: ke| kepada)? (?:siapa ?pun|siapa-siapa|keluarga|orang lain)\\b'),
      L('hi', '\\bkisi ?ko (?:bhi )?(?:mat|na|nahi) bata\\w*\\b'),
      L('hi', 'किसी को (?:भी )?(?:मत|न|नहीं) बता'),
      L('ur', 'کسی کو (?:بھی )?(?:مت|نہ|نہیں) بتا'),
      L('ar', 'لا (?:تخبر|تقل ل|تقول ل)(?:ي)? ?(?:أحد|احد)'),
    ],
  }),
  m({
    id: 'msg.bank-coaching',
    severity: 'high',
    weight: 65,
    // 0.1.29: safety advice is not the scam ("we never ask customers to...", "fraudsters may ask you to...").
    notAfter: ADVICE_GUARD,
    title: 'Tells you what to say to your bank',
    detail: 'The message tells you what to answer if your bank asks about a payment, or tells you not to trust the bank. Bank staff ask those questions to stop fraud; only a scammer wants you to lie to them.',
    tags: ['secrecy', 'bank-coaching'],
    patterns: [
      L('en', '\\bif (?:the|your) (?:bank|cashier|teller|bank staff|bank manager|bank employee)\\b[^.!?]{0,30}\\b(?:asks?|calls?|questions?|warns?|wants to know)\\b[^.!?]{0,50}\\b(?:say|tell|answer|reply)\\b'),
      L('en', '\\b(?:tell|say to) (?:the|your) (?:bank|cashier|teller|bank staff|bank manager)\\b[^.!?]{0,20}\\b(?:it(?:\'s| is)|that it(?:\'s| is)|this is|the money is|you are|you\'re)\\b'),
      L('en', '\\b(?:do not|don\'?t) (?:tell|trust|believe|listen to) (?:the|your) bank\\b'),
      L('en', '\\bbank (?:staff|employees?|officials?) (?:are|is|may be|might be) (?:involved|under investigation|part of)\\b'),
      L('es', '\\bsi (?:el|tu|su) banco (?:te |le )?pregunta\\b[^.!?]{0,40}\\b(?:di|diga|dile|dígale|responda|responde)\\b'),
      L('pt', '\\bse o (?:seu )?banco perguntar\\b[^.!?]{0,40}\\b(?:diga|fale|responda)\\b'),
      L('fr', '\\bsi (?:la|votre|ta) banque (?:vous |te )?(?:demande|pose)\\b[^.!?]{0,40}\\b(?:dites|dis|répondez|réponds)\\b'),
      L('id', '\\b(?:kalau|jika|bila) (?:pihak |petugas )?bank (?:ber)?tanya\\b[^.!?]{0,40}\\b(?:bilang|jawab|katakan)\\b'),
      L('hi', '\\bbank (?:wale |waale |staff |manager )?(?:puche|puchhe|pooche|poochhe)\\w*\\b[^.!?]{0,30}\\b(?:bol|keh|bata)'),
    ],
    advice: ['advice.msg.call-back'],
  }),
  m({
    id: 'msg.apk-install',
    severity: 'medium',
    weight: 45,
    title: 'Sends an Android app file to install',
    detail: 'The message contains an Android app file (.apk) or asks you to allow apps from unknown sources. Apps sent by message, such as a "wedding invitation" or "traffic fine", read your text messages and empty bank accounts.',
    tags: ['apk'],
    patterns: [
      L('*', '[\\w)\\]][.](?:apk|xapk|apks)(?![\\w.])'),
      L('en', '\\b(?:allow|enable|turn on|permit)\\b[^.!?]{0,30}\\b(?:unknown (?:sources|apps)|install unknown apps|installation from unknown)\\b'),
      L('en', '\\b(?:disable|turn off|pause|switch off) (?:google )?play protect\\b'),
    ],
  }),
  m({
    id: 'msg.lure-document',
    severity: 'safe',
    weight: 0,
    silent: true,
    title: 'Mentions an invitation, fine or receipt',
    detail: 'The message mentions an invitation, a traffic fine or a parcel photo.',
    tags: ['lure-doc'],
    patterns: [
      L('en', '\\b(?:wedding|marriage) (?:invitation|card|invite)\\b'),
      L('en', '\\be-?challan\\b'),
      L('en', '\\btraffic (?:fine|challan|violation|ticket)\\b'),
      L('id', '\\bundangan (?:pernikahan|digital|nikah|resepsi)\\b'),
      L('id', '\\b(?:surat tilang|tilang elektronik)\\b'),
      L('id', '\\b(?:foto|cek|lihat) (?:paket|resi)\\b'),
      L('hi', '\\bshaadi (?:ka )?(?:card|invitation)\\b'),
      L('hi', 'शादी का (?:कार्ड|निमंत्रण)'),
      L('ur', 'شادی کا (?:کارڈ|دعوت نامہ)'),
      // 0.1.23 (I4C "boss scam" advisory, Aug 2026): "Statement of Account.zip", "RBI.zip", "MCA.zip".
      L('en', '\\bstatement of accounts?\\b|\\b(?:rbi|mca|gst|epfo|income[- ]tax)[ _-]?(?:notice|circular|order|letter)?[.](?:zip|rar|7z)\\b'),
    ],
  }),
  // 0.1.23: signals for the 0.1.23 combinations below. Silent: each is common in honest messages on its own.
  m({
    id: 'msg.archive-attachment',
    severity: 'safe',
    weight: 0,
    silent: true,
    title: 'Mentions a compressed or program file',
    detail: 'The message names a .zip, .rar, .7z, disk image or Windows program or script file.',
    tags: ['archive'],
    // ".js" is left out on purpose ("next.js", "node.js").
    patterns: [L('*', '[\\w)\\]][.](?:zip|rar|7z|iso|img|exe|msi|scr|lnk|vbs|vbe|bat|cmd|hta|wsf)(?![\\w.])')],
  }),
  m({
    id: 'msg.app-download',
    severity: 'safe',
    weight: 0,
    silent: true,
    title: 'Asks you to download or update an app',
    detail: 'The message asks you to download, install or update an app.',
    tags: ['app-download'],
    patterns: [
      L('en', '\\b(?:download|install|update|reinstall|upgrade)\\b[^.!?\\n]{0,30}\\bapp(?:lication)?\\b'),
      L('it', '\\b(?:scarica|scaricare|installa|installare|aggiorna|aggiornare)\\b[^.!?\\n]{0,30}\\b(?:l[\'’ ]?app|applicazione)\\b'),
      L('pt', '\\b(?:baix[ea]|baixar|instal[ea]|instalar|atualiz[ea]|atualizar)\\b[^.!?\\n]{0,30}\\b(?:aplicativo|app)\\b'),
      L('es', '\\b(?:descarg[ae]|descargar|instal[ae]|instalar|actualic[ae]|actualiz[ae]|actualizar)\\b[^.!?\\n]{0,30}\\b(?:aplicaci[oó]n|app)\\b'),
      L('de', '\\b(?:lade|laden|installier\\w*|aktualisier\\w*)\\b[^.!?\\n]{0,30}\\bapp\\b'),
      L('nl', '\\b(?:download|downloaden|installeer|installeren|update|updaten)\\b[^.!?\\n]{0,30}\\bapp\\b'),
      L('id', '\\b(?:unduh|download|instal|install|perbarui|update)\\b[^.!?\\n]{0,30}\\baplikasi\\b'),
    ],
  }),
  m({
    id: 'msg.gov-agency',
    severity: 'safe',
    weight: 0,
    silent: true,
    title: 'Names a benefits or tax agency',
    detail: 'The message names a government benefits, pension or tax agency.',
    tags: ['gov-agency'],
    patterns: [L('*', '\\b(?:inps|inss|uwv|svb|belastingdienst|digid|toeslagen|hmrc|dwp|universal credit|social security administration|medicare|agenzia delle entrate|app io|gov\\.br|epfo|centrelink|mygov|receita federal|agencia tributaria|aeat|servicio de administraci[oó]n tributaria|dgfip|impots\\.gouv|parivahan|nadra|absher|zatca|salik|ditjen pajak|bpjs)\\b|أبشر|الزكاة والضريبة')],
  }),
  m({
    id: 'msg.cent-verification',
    severity: 'safe',
    weight: 0,
    silent: true,
    title: 'Asks for a one-cent payment to verify',
    detail: 'The message asks you to pay one cent to verify an account.',
    tags: ['cent-check'],
    patterns: [
      L('en', '\\b(?:pay|transfer|send|payment of)\\b[^.!?\\n]{0,20}(?:[€$£]\\s?0[.,]01\\b|\\b(?:one|1) cent\\b|\\b0[.,]01 ?(?:eur|euro|usd|gbp)\\b)'),
      L('nl', '\\b(?:betaal|betaalt|betalen|maak|overmaken|overboeken)\\b[^.!?\\n]{0,30}(?:€\\s?0[.,]01\\b|\\b(?:één|een|1) cent\\b)|(?:€\\s?0[.,]01|\\b(?:één|1) cent)\\b[^.!?\\n]{0,30}\\b(?:verifi\\w+|controle|bevestig\\w*)\\b'),
      L('de', '(?:€\\s?0[.,]01|\\b(?:1|einen|ein) cent)\\b[^.!?\\n]{0,30}\\b(?:überweis\\w*|zahl\\w*|verifizier\\w*|bestätig\\w*)'),
      L('fr', '(?:0[.,]01 ?€|€\\s?0[.,]01|\\b(?:1|un) centime)\\b[^.!?\\n]{0,30}\\b(?:pay\\w*|vir\\w*|vérifi\\w*|confirm\\w*)'),
    ],
  }),
  m({
    id: 'msg.parcel-reship',
    severity: 'safe',
    weight: 0,
    silent: true,
    title: 'Asks you to receive parcels at home for a job',
    detail: 'The message asks you to receive, repack or forward parcels at home.',
    tags: ['reship'],
    patterns: [
      L('en', '\\b(?:receive|accept|repackage|repack|reship|forward|inspect)\\w*\\b[^.!?\\n]{0,40}\\b(?:parcels?|packages?)\\b[^.!?\\n]{0,40}\\b(?:at|from) (?:your )?home\\b|\\bsomeone (?:at home )?(?:to|who can) receive (?:the )?(?:parcels?|packages?)\\b|\\b(?:paid|earn|\\$\\s?\\d+) per (?:package|parcel)\\b'),
    ],
  }),
  // 0.1.7: stages of the long investment con ("pig butchering"). Each is weak alone; a pasted
  // chat that shows a stranger, investment talk and a money step together is the script.
  m({
    id: 'msg.stranger-opener',
    severity: 'low',
    weight: 10,
    title: 'A stranger who wrote "by mistake" and stayed',
    detail: 'The chat starts with a wrong number or an unknown contact who keeps talking. Many long scams begin this way.',
    tags: ['stranger'],
    patterns: [
      L('en', '\\b(?:sorry|oh|oops)\\b[^.!?]{0,30}\\b(?:wrong number|wrong person|wrong contact)\\b'),
      L('en', '\\bi (?:think i|must have|may have|might have)\\b[^.!?]{0,20}\\b(?:the wrong number|saved the wrong|typed the wrong|a wrong number)\\b'),
      L('en', '\\b(?:got|found|have) your (?:number|contact|profile)\\b[^.!?]{0,30}\\b(?:from|in|on) (?:my|a|the) (?:contacts?|address book|friend|assistant|group|list)\\b'),
      L('en', '\\b(?:it must be|maybe it is|this is|it is|it\'s) (?:fate|destiny)\\b'),
      L('es', '\\b(?:perdón|disculpa|lo siento)\\b[^.!?]{0,30}\\bnúmero equivocado\\b'),
      L('pt', '\\b(?:desculpe?|perdão)\\b[^.!?]{0,30}\\bnúmero errado\\b'),
      L('id', '\\b(?:maaf|sori)\\b[^.!?]{0,30}\\bsalah (?:nomor|sambung|kirim)\\b'),
    ],
  }),
  // 0.1.17: the first text of a "wrong number" scam ("Hi, is this Anna?", "Are we still
  // on for dinner tonight?"), as described in FTC and FBI warnings about pig-butchering
  // openers. The public datasets have almost none, and a lower-cased "is this anna?" looks
  // like "is this ok?", so this is silent: it only feeds the investment-scam combination
  // (which also needs investment talk and a money step), never a warning on its own.
  m({
    id: 'msg.wrong-number-opener',
    severity: 'safe',
    weight: 0,
    silent: true,
    title: 'Opens like a text sent to the wrong number',
    detail: 'The message starts by asking for someone by name or about plans you never made.',
    tags: ['stranger'],
    patterns: [
      L('en', '(?:^|\\n)\\W{0,3}(?:(?:hi|hello|hey|good (?:morning|afternoon|evening)|excuse me)[ ,!.]{1,3})?(?:is this|are you|is that)\\s+(?:(?:mr|mrs|ms|miss|dr)\\.?\\s)?(?!(?:ok|okay|true|sure|home|free|there|real|right|serious|done|ready|coming|alright|available|awake|busy|back|fine|here|mine|yours|it|correct|possible|legit|safe|new|open|working|on|in|up|out|still|me|you|him|her|them|us|that|this|all|so|for|really|going|sick|well|good)\\s?\\?)[a-z]{2,15}\\s?\\?'),
      L('en', '\\bare we still (?:on|meeting|good|set) for (?:dinner|lunch|breakfast|golf|tennis|coffee|drinks|the meeting|tomorrow|tonight|today|the weekend|saturday|sunday|friday)\\b'),
    ],
  }),
  m({
    id: 'msg.invest-talk',
    severity: 'low',
    weight: 15,
    title: 'Talks about a trading platform or inside tips',
    detail: 'The chat talks about a trading platform, inside information from a relative or teacher, or profits the other person says they made.',
    tags: ['invest-talk'],
    patterns: [
      L('en', '\\bmy (?:uncle|aunt|teacher|mentor|cousin|brother|friend|boss)\\b[^.!?]{0,50}\\b(?:analyst|insider|trading|invest\\w*|crypto|fund manager|exchange|wall street|goldman|morgan)\\b'),
      L('en', '\\b(?:insider|internal|inside) (?:information|news|tips?|data|channel)\\b'),
      L('en', '\\b(?:short[- ]term|second|seconds?) (?:contracts?|options|trading)\\b'),
      L('en', '\\b(?:liquidity|defi|cloud) (?:mining|pool|staking)\\b'),
      L('en', '\\bi (?:made|earned|profited|won)\\b[^.!?]{0,20}[$€£₹]? ?\\d[\\d,.]{2,}[^.!?]{0,30}\\b(?:today|yesterday|this (?:week|month|morning)|last night|in (?:one|two|a few|\\d+) (?:minutes|hours|days))\\b'),
      L('en', '\\b(?:trading|investment|crypto|forex|exchange|gold) (?:platform|app|website|site|account)\\b'),
      L('en', '\\b(?:platform|exchange)(?:\'s)? customer (?:service|support)\\b'),
      L('es', '\\b(?:plataforma|aplicación|app) de (?:inversión|inversiones|trading|criptomonedas)\\b'),
      L('pt', '\\b(?:plataforma|aplicativo|app) de (?:investimentos?|trading|criptomoedas)\\b'),
      L('id', '\\b(?:platform|aplikasi) (?:investasi|trading|kripto)\\b'),
    ],
  }),
  m({
    id: 'msg.small-start',
    severity: 'low',
    weight: 15,
    title: 'Invites you to try with a small amount',
    detail: 'The chat suggests starting with a small sum, or offers to guide you step by step. A first small "win" that you can withdraw is how these scams earn trust before asking for more.',
    tags: ['small-start'],
    patterns: [
      L('en', '\\b(?:start|try|begin|test)\\b[^.!?]{0,25}\\b(?:with )?(?:a |just a |only a )?(?:small|little|tiny|minimum) (?:amount|sum|deposit|investment)\\b'),
      L('en', '\\b(?:start|try|begin)\\b[^.!?]{0,15}\\bwith (?:just |only )?[$€£₹]? ?\\d{2,4}\\b'),
      L('en', '\\byou can withdraw (?:it |your (?:money|profit|funds) )?(?:at )?any ?time\\b'),
      L('en', '\\bi(?:\'ll| will| can) (?:teach|guide|show|help) you\\b[^.!?]{0,30}\\b(?:step by step|how to (?:trade|invest|earn|make)|to (?:trade|invest|register|open an account))\\b'),
      L('es', '\\b(?:empieza|empezar|prueba|probar)\\b[^.!?]{0,25}\\b(?:una )?(?:pequeña cantidad|poco dinero)\\b'),
      L('pt', '\\b(?:comece|começar|teste|testar)\\b[^.!?]{0,25}\\b(?:um )?(?:valor pequeno|pouco dinheiro|pequena quantia)\\b'),
      L('id', '\\b(?:mulai|coba)\\b[^.!?]{0,25}\\b(?:modal|nominal|jumlah) kecil\\b'),
    ],
  }),
  m({
    id: 'msg.deposit-pressure',
    severity: 'medium',
    weight: 30,
    title: 'Pushes you to put in more money',
    detail: 'The chat pushes you to add more money, to borrow, or to use savings or a credit card to invest. Nobody who cares about you tells you to borrow in order to invest.',
    tags: ['deposit-pressure'],
    patterns: [
      L('en', '\\b(?:borrow|take (?:out )?a loan|get a loan|use your (?:savings|credit card|retirement|pension)|sell your (?:car|house|gold|jewel\\w*)|ask your (?:family|parents|friends) for money)\\b[^.!?]{0,60}\\b(?:invest|deposit|add funds|top ?up|trade|recharge|join|participate)\\w*\\b'),
      L('en', '\\bthe more you (?:invest|deposit|put in|recharge)\\b[^.!?]{0,20}\\bthe more\\b'),
      L('en', '\\b(?:add|deposit|invest|put in|recharge) (?:more|another|at least|a larger)\\b[^.!?]{0,40}\\b(?:before|or you will (?:lose|miss)|to (?:qualify|reach|upgrade|keep)|otherwise)\\b'),
      L('es', '\\b(?:pide un préstamo|pedir prestado|usa tus ahorros)\\b[^.!?]{0,60}\\b(?:invertir|depositar)\\b'),
      L('pt', '\\b(?:faça um empréstimo|pegue emprestado|use suas economias)\\b[^.!?]{0,60}\\b(?:investir|depositar)\\b'),
      L('id', '\\b(?:pinjam|pinjaman|pakai tabungan)\\b[^.!?]{0,60}\\b(?:investasi|deposit|setor)\\b'),
    ],
  }),
  m({ id: 'msg.hidden-chars', severity: 'medium', weight: 35, title: 'Hidden characters in the message', detail: 'The message contains {count} invisible characters, a trick to slip scam words past filters.', tags: ['evasion'] }),
  m({ id: 'msg.mixed-script', severity: 'medium', weight: 35, title: 'Look-alike letters from another alphabet', detail: 'The word "{word}" mixes letters from different alphabets so it looks normal but fools spam filters.', tags: ['evasion'] }),
  m({ id: 'msg.sender-mismatch', severity: 'high', weight: 60, title: 'Claims to be {brand} but comes from {domain}', detail: 'The message talks about {brand}, but the sender\'s address is at {domain}, which is not one of {brand}\'s domains.', tags: ['sender'], advice: ['advice.msg.dont-click'] }),
  m({ id: 'msg.sender-freemail', severity: 'medium', weight: 35, title: 'Company message from a free email account', detail: 'The message talks about {brand} but was sent from a free {domain} address. Companies do not send official notices from free mail accounts.', tags: ['sender'] }),
  // 0.1.9: the words and the link judged together. A plain "your parcel is coming: <link>" has no scam wording at all;
  // what gives it away is that it speaks as a known company and links somewhere else.
  m({ id: 'msg.brand-link-mismatch', severity: 'medium', weight: 35, title: 'Says it is {brand}, but the link goes to {domain}', detail: 'The message presents itself as {brand}, but its link goes to {domain}, which is not one of the {brand} sites this app knows. Do not use the link: open the {brand} app or type the address yourself.', tags: ['brand-mismatch'], advice: ['advice.msg.dont-click'] }),
  m({ id: 'msg.link', severity: 'safe', weight: 0, silent: true, title: 'Contains a link', detail: 'The message contains a link.', tags: ['link'] }),
  m({ id: 'msg.link-flood', severity: 'medium', weight: 40, title: 'Too many links to check', detail: 'The message holds more than {count} links. SafetyCatch checked the first {count}; the rest were not looked at, and a pile of harmless links is a way to hide a bad one.', tags: ['evasion'] }),
  m({ id: 'msg.link-unofficial', severity: 'safe', weight: 0, silent: true, title: 'Link to an unrecognised site', detail: 'The message links to a site that is not a known company domain.', tags: ['link-unofficial'] }),
  // 0.1.25 (code-relay research, Dec 2026): what a security code the company sent really does (analyzers/code.ts).
  // Lighthouse toll and parcel kits, WhatsApp "GhostPairing" and fake Apple support all end with the victim typing a
  // genuine code into the criminal's page; the code's real purpose is printed in the company's own message. Codes that
  // hand over a card, a chat account or a phone number are medium even when the message is genuine: the question is
  // not "is this message real" but "are you the one doing this". The other purposes are shown without a warning.
  m({ id: 'msg.code.wallet', severity: 'medium', weight: 40, title: 'This code adds a card to a phone wallet', detail: 'The message carries a code that adds a bank card to Apple Pay, Google Wallet or another phone wallet. Use it only if you are adding this card yourself right now. If you were paying a toll, a parcel fee or a fine, or someone asked you for it, do not type or share it: the person who has it can pay with your card from their phone.', tags: ['code-msg', 'code-wallet'], advice: ['advice.msg.code-purpose', 'advice.msg.call-official'] }),
  m({ id: 'msg.code.device-link', severity: 'medium', weight: 40, title: 'This code links another device to your account', detail: 'The message carries a code that connects another phone, computer or browser to your account, for example as a WhatsApp or Telegram linked device. Use it only if you are linking your own device right now. If a web page asked for it to show you a photo, a vote or a video, stop: the device belongs to someone else and would read your messages.', tags: ['code-msg', 'code-link'], advice: ['advice.msg.code-purpose', 'advice.msg.code-linked-devices'], refs: ['https://www.gendigital.com/blog/insights/research/ghostpairing-whatsapp-attack'] }),
  m({ id: 'msg.code.sim-change', severity: 'medium', weight: 40, title: 'This code moves your phone number to a new SIM', detail: 'The message carries a code that moves your phone number to a new SIM or eSIM, or to another network. Use it only if you are changing your SIM yourself. Whoever gets your number also gets the codes your bank sends to it.', tags: ['code-msg', 'code-sim'], advice: ['advice.msg.code-purpose', 'advice.msg.call-official'] }),
  m({ id: 'msg.code.payment', severity: 'safe', weight: 0, title: 'This code approves a payment', detail: 'The message carries a code that approves a payment from your card or account. Use it only for a payment you are making yourself right now, and check the amount and the shop. Nobody who calls or texts you needs it.', tags: ['code-msg', 'code-payment'], advice: ['advice.msg.code-purpose'] }),
  m({ id: 'msg.code.reset', severity: 'safe', weight: 0, title: 'This code resets a password', detail: 'The message carries a code that resets the password of an account. If you did not ask for it, someone may be trying to get into the account: do not share the code, and change the password yourself in the app.', tags: ['code-msg', 'code-reset'], advice: ['advice.msg.code-purpose'] }),
  m({ id: 'msg.code.register', severity: 'safe', weight: 0, title: 'This code sets up a chat app with your number', detail: 'The message carries a code that sets up an app such as WhatsApp or Signal with your phone number on a phone. If you are not setting the app up yourself, someone is trying to take over your account with your number: never share the code.', tags: ['code-msg', 'code-register'], advice: ['advice.msg.code-purpose'] }),
  m({ id: 'msg.code.sign-in', severity: 'safe', weight: 0, title: 'This code signs in to an account', detail: 'The message carries a code that signs in to an account. Use it only on the company\'s own app or website when you are signing in yourself. Nobody who calls or texts you needs it.', tags: ['code-msg', 'code-sign-in'], advice: ['advice.msg.code-purpose'] }),
  m({ id: 'msg.code.generic', severity: 'safe', weight: 0, title: 'Security code message', detail: 'The message carries a security code but does not say what it is for. Use it only for something you started yourself, on the company\'s own app or website. Nobody who calls or texts you needs it.', tags: ['code-msg'], advice: ['advice.msg.code-purpose'] }),

  // combinations
  m({ id: 'msg.combo.fee-link', severity: 'high', weight: 70, title: 'Classic scam text: fee or prize plus a link', detail: 'The message combines a parcel, toll, tax or prize story with a link to a site that is not the real company. This is how mass "smishing" campaigns steal card details.', tags: ['combo'], when: [['delivery', 'toll', 'gov-fine', 'tax-refund', 'prize'], ['link-unofficial']], advice: ['advice.msg.dont-click'], refs: SMISHING_REFS }),
  m({
    id: 'msg.callback-number',
    severity: 'safe',
    weight: 0,
    silent: true,
    title: 'Asks you to call a phone number',
    detail: 'The message asks you to call or message a phone number it gives.',
    tags: ['callback'],
    patterns: [
      L('en', '\\b(?:call|ring|dial|phone|contact|whatsapp)\\b[^.!?\\n]{0,40}?\\+?\\d(?:[\\d -]|\\.(?=\\d)){6,18}\\d'),
      // 0.1.8: other languages; in Urdu and Hindi the number comes first ("0300... par call karein").
      L('es', '\\b(?:llam[ae]|ll[aá]manos|ll[aá]menos|comun[ií]quese|contacte)\\b[^.!?\\n]{0,40}?\\+?\\d(?:[\\d -]|\\.(?=\\d)){6,18}\\d'),
      L('fr', '\\b(?:appelez|contactez|rappelez)\\b[^.!?\\n]{0,40}?\\+?\\d(?:[\\d -]|\\.(?=\\d)){6,18}\\d'),
      L('pt', '\\b(?:ligue|contate|chame)\\b[^.!?\\n]{0,40}?\\+?\\d(?:[\\d -]|\\.(?=\\d)){6,18}\\d'),
      L('id', '\\b(?:hub|hubungi|telp|tlp|call)\\b[.:]?[^.!?\\n]{0,30}?\\+?\\d(?:[\\d -]|\\.(?=\\d)){6,18}\\d'),
      L('ur', '\\+?\\d(?:[\\d -]|\\.(?=\\d)){6,18}\\d ?[^.!?\\n]{0,25}\\b(?:call|cl|rabta|rabita)\\b|\\b(?:call|cl|rabta|rabita)\\b[^.!?\\n]{0,30}?\\+?\\d(?:[\\d -]|\\.(?=\\d)){6,18}\\d'),
      L('ur', '\\d(?:[\\d -]|\\.(?=\\d)){6,18}\\d ?پر ?(?:کال|رابطہ)'),
      L('hi', '(?:कॉल|संपर्क)[^.!?।\\n]{0,30}?\\+?\\d(?:[\\d -]|\\.(?=\\d)){6,18}\\d|\\d(?:[\\d -]|\\.(?=\\d)){6,18}\\d ?पर ?(?:कॉल|संपर्क)'),
      L('ar', '(?:اتصل|تواصل|الاتصال)[^.!?\\n]{0,30}?\\+?\\d(?:[\\d -]|\\.(?=\\d)){6,18}\\d'),
      L('nl', '\\b(?:bel|bellen|belt u)\\b[^.!?\\n]{0,40}?\\+?\\d(?:[\\d -]|\\.(?=\\d)){6,18}\\d'),
      L('de', '\\b(?:rufen sie|ruf|anrufen|kontaktieren sie)\\b[^.!?\\n]{0,40}?\\+?\\d(?:[\\d -]|\\.(?=\\d)){6,18}\\d'),
      L('it', '\\b(?:chiama|chiami|chiamare|contatta\\w*)\\b[^.!?\\n]{0,40}?\\+?\\d(?:[\\d -]|\\.(?=\\d)){6,18}\\d'),
      L('pt', '\\b(?:ligue|liga|ligar|me liga)\\b[^.!?\\n]{0,40}?\\+?\\d(?:[\\d -]|\\.(?=\\d)){6,18}\\d'),
      // 0.1.27: numbers may be written with dots (888.555.0199).
      // 0.1.18: "(888) 555-0199" and a support label in front of the number ("Billing department: ...").
      L('en', '\\b(?:call|ring|dial|phone|contact)\\b[^.!?\\n]{0,40}?\\+?\\(\\d{2,4}\\)[\\d -]{6,12}\\d'),
      L('en', '\\b(?:helpline|hotline|billing (?:department|team|support)|support (?:line|team|number|desk)|customer (?:care|services?|support)|toll[- ]free|assistance)\\b[^.!?\\n]{0,30}?\\+?\\(?\\d[\\d ()-]{6,18}\\d'),
    ],
  }),
  // 0.1.18 (research review): fake renewal and invoice texts that want a phone call ("Your Norton subscription was
  // auto-renewed, amount 599.98. If you wish to cancel, call ..."). Silent; only the combination is shown.
  m({
    id: 'msg.charge-notice',
    severity: 'safe',
    weight: 0,
    silent: true,
    title: 'Says you were charged',
    detail: 'The message says a payment, order or renewal was charged to you.',
    tags: ['charge'],
    patterns: [
      L('en', '\\b(?:has been|have been|was|is|will be) (?:successfully |automatically )?(?:charged|debited|deducted|billed|auto[- ]?renewed|renewed)\\b'),
      L('en', '\\bsubscription\\b[^.!?\\n]{0,40}\\b(?:auto[- ]?renew\\w*|renewed|charged)\\b'),
      L('en', '\\b(?:order|purchase|invoice|transaction|payment) (?:of|for) [$€£₹]\\s?\\d'),
      // 0.1.23: "a duplicate charge will auto-approve", "pending charge of $8,250", "a charge of $499".
      L('en', '\\b(?:pending|duplicate|double) (?:charge|payment|transaction|debit)\\b|\\ba charge of [$€£₹]\\s?\\d|\\bwill (?:be )?auto[- ]?(?:approved?|processed?|debited)\\b'),
      // 0.1.30 (Barracuda and Talos on callback phishing): "an auto-debit of $349.99", "a recurring payment was set up".
      L('en', '\\bauto[- ]?(?:debit|pay|payment|renewal) of [$€£₹] ?\\d|\\b(?:recurring|automatic) (?:payment|debit|charge|transfer)\\b(?:[^.!?\\n]|\\.\\d){0,40}\\b(?:was|has been|have been) (?:set up|authori[sz]ed|activated|approved|processed|initiated)\\b'),
      // 0.1.19: the same in the app's other languages (machine-written, need native review)
      L('es', '\\b(?:se (?:le |te )?ha(?:n)? (?:cobrado|cargado|debitado|renovado)|(?:ha|han) sido (?:cobrad|cargad|debitad|renovad)[oa]s?|(?:compra|pedido|factura|transacci[oó]n) (?:de|por) (?:[$€]\\s?)?\\d|suscripci[oó]n\\b[^.!?\\n]{0,40}\\b(?:renovad[oa]|cobrad[oa]))'),
      L('pt', '\\b(?:(?:foi|foram|ser[aá]) (?:cobrad|debitad|renovad|descontad)[oa]s?|(?:compra|pedido|fatura|transa[cç][aã]o) (?:de|no valor de) (?:r\\$\\s?)?\\d|assinatura\\b[^.!?\\n]{0,40}\\b(?:renovada|cobrada))'),
      L('fr', '\\b(?:(?:a|ont) été|sera) (?:débité|prélevé|facturé|renouvelé|encaissé)|\\b(?:commande|achat|paiement|facture|transaction) (?:de|d\'un montant de) (?:€\\s?)?\\d|\\babonnement\\b[^.!?\\n]{0,40}(?:renouvel|prélev|factur)'),
      L('de', '\\b(?:wurde|wurden|wird) (?:erfolgreich |automatisch )?(?:abgebucht|belastet|berechnet|verlängert|eingezogen)|\\babonnement\\b[^.!?\\n]{0,40}\\b(?:verlängert|abgebucht)|\\b(?:bestellung|kauf|zahlung|rechnung|abbuchung) (?:über|von|in höhe von) (?:€\\s?)?\\d'),
      L('nl', '\\b(?:is|zijn|wordt|werd) (?:succesvol |automatisch )?(?:afgeschreven|verlengd|gefactureerd|in rekening gebracht)\\b|\\babonnement\\b[^.!?\\n]{0,40}\\b(?:verlengd|afgeschreven)\\b|\\b(?:bestelling|aankoop|betaling|factuur|afschrijving) van (?:€\\s?)?\\d'),
      L('it', '(?:è stat[oa]|sono stat[ie]|verrà) (?:addebitat|rinnovat|prelevat)[oaie]|\\babbonamento\\b[^.!?\\n]{0,40}\\b(?:rinnovat|addebitat)[oaie]|\\b(?:ordine|acquisto|pagamento|fattura|addebito) (?:di|da) (?:€\\s?)?\\d'),
      L('id', '\\b(?:(?:telah|sudah|berhasil) (?:di ?)?(?:debet|debit|potong|tagih|perpanjang|bebankan)\\w*|langganan\\b[^.!?\\n]{0,40}\\b(?:diperpanjang|ditagih|terpotong)|(?:pembelian|pesanan|tagihan|transaksi) (?:sebesar|senilai) (?:rp\\.?\\s?)?\\d)'),
      L('hi', '(?:काटे गए|कट गए|कट गया|डेबिट (?:किए|किया|हुए|हो गए|हो गया)|चार्ज (?:किया|किए) गए|रिन्यू (?:हो|किया|कर))'),
      L('ar', '(?:تم (?:خصم|سحب|تجديد|تحصيل)|تم الخصم|خصم مبلغ)'),
      L('ur', '(?:کٹ گئے|کاٹ لیے|کٹوتی|چارج کر دی[ےا]|ڈیبٹ (?:ہو|کر)|تجدید (?:ہو|کر))'),
    ],
  }),
  m({
    id: 'msg.cancel-dispute',
    severity: 'safe',
    weight: 0,
    silent: true,
    title: 'Offers to cancel or refund a charge',
    detail: 'The message invites you to cancel, dispute or get a refund for a charge.',
    tags: ['dispute'],
    patterns: [
      L('en', '\\b(?:to cancel|wish to cancel|want to cancel|like to cancel|cancel (?:this|the|your) (?:order|subscription|payment|transaction|renewal|charge)|to dispute|for (?:a )?(?:refund|cancellation)|(?:did not|didn\'?t) (?:make|authori[sz]e|place|order|purchase) (?:this|the|it))\\b'),
      // 0.1.19: other languages. "If you do not recognise it" is left out on purpose: genuine card alerts say it.
      L('es', '\\b(?:para (?:cancelar|anular)|si (?:desea|quiere|deseas|quieres) (?:cancelar|anular)|para (?:solicitar )?(?:un |el |su )?reembolso|para (?:la )?cancelaci[oó]n)'),
      L('pt', '\\b(?:para cancelar|caso (?:queira|deseje) cancelar|se (?:quiser|desejar) cancelar|para (?:solicitar )?(?:o |um |seu )?reembolso|para (?:o )?estorno)\\b'),
      L('fr', '\\b(?:pour (?:annuler|résilier|contester)|si vous (?:souhaitez|voulez) (?:annuler|résilier)|pour (?:obtenir )?(?:un |le |votre )?rembours)'),
      L('de', '\\b(?:stornieren|stornierung|kündigen|widerrufen|rückerstattung|erstattung)'),
      L('nl', '\\b(?:annuleren|annulering|opzeggen|terugbetaling|restitutie|terugstorting)\\b'),
      L('it', '\\b(?:per annullare|se (?:desidera|vuole|vuoi) annullare|per (?:ottenere )?(?:un |il )?rimborso|per (?:la )?disdetta|disdire)\\b'),
      L('id', '\\b(?:untuk (?:membatalkan|pembatalan|refund|pengembalian dana)|jika (?:ingin|anda ingin) (?:membatalkan|refund)|batalkan (?:langganan|pesanan|transaksi))\\b'),
      L('hi', '\\b(?:cancel kar(?:ne|wane) ke liye|refund (?:ke liye|paane ke liye|lene ke liye))\\b|(?:रद्द करने के लिए|कैंसिल करने के लिए|रिफंड (?:के लिए|पाने के लिए))'),
      L('ar', '(?:لإلغاء|لالغاء|للإلغاء|لاسترداد|لاسترجاع المبلغ)'),
      L('ur', '(?:منسوخ کرنے کے لی[ےئ]|کینسل کرنے کے لی[ےئ]|ریفنڈ (?:کے لی[ےئ]|لینے))'),
    ],
  }),
  // 0.1.18: "Your iCloud storage is full, your photos will be deleted" (FTC and Malwarebytes, 2025).
  m({
    id: 'msg.storage-full',
    severity: 'safe',
    weight: 0,
    silent: true,
    title: 'Says your storage is full',
    detail: 'The message says your cloud or phone storage is full.',
    tags: ['storage-full'],
    patterns: [
      L('en', '\\b(?:storage|cloud|icloud|space|drive)\\b[^.!?\\n]{0,15}\\b(?:is |are |has )?(?:full|exceeded|almost full|run out|limit (?:reached|exceeded))\\b'),
      L('es', '\\b(?:almacenamiento|icloud|espacio|nube)\\b[^.!?\\n]{0,25}\\b(?:est[aá] llen[oa]|llen[oa]|agotado|superado|excedido|casi llen[oa])\\b'),
      L('pt', '\\b(?:armazenamento|icloud|espa[cç]o|nuvem)\\b[^.!?\\n]{0,25}\\b(?:est[aá] chei[oa]|chei[oa]|esgotad[oa]|excedid[oa]|lotad[oa])\\b'),
      L('fr', '\\b(?:stockage|icloud|espace)\\b[^.!?\\n]{0,25}(?:\\best plein|\\bplein|saturé|dépassé|\\bpresque plein|\\binsuffisant)'),
      L('de', '\\b(?:speicher\\w*|icloud)\\b[^.!?\\n]{0,25}(?:\\bist voll|\\bvoll\\b|überschritten|\\bfast voll|erschöpft|\\baufgebraucht)'),
      L('nl', '\\b(?:opslag\\w*|icloud)\\b[^.!?\\n]{0,25}\\b(?:is vol|vol|overschreden|bijna vol)\\b'),
      L('it', '\\b(?:spazio|archiviazione|memoria|icloud)\\b[^.!?\\n]{0,25}(?:è pien[oa]|\\bpien[oa]\\b|\\besaurit[oa]\\b|\\bsuperat[oa]\\b)'),
      L('id', '\\b(?:penyimpanan|icloud)\\b[^.!?\\n]{0,25}\\b(?:penuh|hampir penuh|habis|melebihi batas)\\b'),
      L('hi', '\\b(?:storage|icloud)\\b[^.!?\\n]{0,25}\\b(?:full ho gaya|full ho gayi|bhar gaya|bhar gayi|full hai)\\b|(?:स्टोरेज|आईक्लाउड)[^.!?।\\n]{0,25}(?:भर गया|भर गई|फुल)'),
      L('ar', '(?:مساحة التخزين|التخزين|آي ?كلاود|icloud)[^.!?\\n]{0,25}(?:ممتلئة|ممتلئ|امتلأت|نفدت)'),
      L('ur', '(?:اسٹوریج|سٹوریج|آئی ?کلاؤڈ)[^.!?۔\\n]{0,25}(?:بھر گئ[یا]|بھر گیا|فل ہو)'),
    ],
  }),
  m({
    id: 'msg.deletion-threat',
    severity: 'safe',
    weight: 0,
    silent: true,
    title: 'Threatens to delete your files',
    detail: 'The message says your photos, files or data will be deleted.',
    tags: ['deletion-threat'],
    patterns: [
      L('en', '\\b(?:photos?|videos?|files?|data|pictures|memories|contacts|documents)\\b[^.!?\\n]{0,60}\\b(?:will|would|are going to|may|is going to) be (?:permanently )?(?:deleted|removed|erased|lost|wiped)\\b'),
      L('es', '\\b(?:fotos?|v[ií]deos|archivos|datos|documentos|contactos|recuerdos)\\b[^.!?\\n]{0,60}(?:\\bser[aá]n (?:eliminad|borrad|perdid)[oa]s|\\bse (?:eliminar|borrar|perder)[aá]n)'),
      L('pt', '\\b(?:fotos?|v[ií]deos|arquivos|ficheiros|dados|documentos|contatos|contactos)\\b[^.!?\\n]{0,60}(?:\\bser[aã]o (?:apagad|exclu[ií]d|perdid|eliminad)[oa]s|\\bv[aã]o ser (?:apagad|exclu[ií]d|perdid)[oa]s)'),
      L('fr', '\\b(?:photos?|vidéos|fichiers|données|documents|contacts|souvenirs)\\b[^.!?\\n]{0,60}\\b(?:seront|vont être) (?:définitivement )?(?:supprimé|effacé|perdu)e?s'),
      L('de', '\\b(?:fotos|bilder|videos|dateien|daten|dokumente|kontakte)\\b[^.!?\\n]{0,60}\\b(?:werden|wird)\\b[^.!?\\n]{0,30}(?:gelöscht|entfernt)'),
      L('nl', '\\b(?:foto\'?s|video\'?s|bestanden|gegevens|documenten|contacten)\\b[^.!?\\n]{0,60}\\b(?:worden|wordt)\\b[^.!?\\n]{0,30}\\b(?:verwijderd|gewist)\\b'),
      L('it', '\\b(?:foto|video|file|dati|documenti|contatti|ricordi)\\b[^.!?\\n]{0,60}\\b(?:saranno|verranno) (?:definitivamente )?(?:eliminat|cancellat|pers)[ie]\\b'),
      L('id', '\\b(?:foto|video|file|data|dokumen|kontak)\\b[^.!?\\n]{0,60}\\bakan (?:di ?hapus|terhapus|hilang)\\b'),
      L('hi', '\\b(?:photos?|videos?|files?|data)\\b[^.!?\\n]{0,60}\\b(?:delete|dilit) (?:ho jayenge|ho jaenge|ho jayega|ho jaega)\\b|(?:फोटो|फ़ोटो|वीडियो|फाइल|डेटा)[^.!?।\\n]{0,60}(?:डिलीट हो जाएंगे|डिलीट हो जाएँगे|हटा दिए जाएंगे|मिट जाएंगे)'),
      L('ar', '(?:سيتم (?:حذف|مسح)|ستحذف|ستُحذف|ستفقد)[^.!?\\n]{0,30}(?:الصور|صورك|الفيديو|ملفاتك|الملفات|بياناتك)|(?:صورك|ملفاتك|بياناتك)[^.!?\\n]{0,40}(?:سيتم حذفها|ستحذف|ستُحذف)'),
      L('ur', '(?:تصاویر|فوٹوز|ویڈیوز|فائلیں|ڈیٹا)[^.!?۔\\n]{0,60}(?:ڈیلیٹ (?:ہو|کر دی) جائیں گی|ڈیلیٹ ہو جائے گا|مٹا دی جائیں گی)'),
    ],
  }),
  // 0.1.18: sextortion e-mails and texts ("I recorded you through your camera ... I will send the video to all your
  // contacts ... pay in Bitcoin"). FBI IC3 PSA, 2025. Silent parts; the combination is shown.
  m({
    id: 'msg.kompromat',
    severity: 'safe',
    weight: 0,
    silent: true,
    title: 'Claims to have compromising material or access',
    detail: 'The message claims to have recorded you or to control your device or account.',
    tags: ['kompromat'],
    patterns: [
      L('en', '\\b(?:recorded|filmed|captured|video of you|footage of you|webcam|camera)\\b[^\\n]{0,200}\\b(?:porn\\w*|adult (?:sites?|content|videos?)|masturbat\\w*|intimate|naked|nude|explicit)\\b'),
      L('en', '\\b(?:i|we)\\b[^.!?\\n]{0,15}\\b(?:hacked|infected|gained (?:full |remote )?access to|have (?:full |remote )?access to|took control of|taken control of)\\b[^.!?\\n]{0,30}\\byour (?:device|computer|phone|camera|webcam|e-?mail|accounts?)\\b'),
      // 0.1.19: other languages (mass sextortion e-mails exist in all of them)
      L('es', '(?:\\bgrab[eé]|\\bhe grabado|\\bte grab[eé]|\\bvideo tuyo|c[aá]mara|\\bwebcam)[^\\n]{0,200}(?:\\bporno|sitios? (?:para|de) adultos|contenido (?:para )?adulto|\\bmasturb|\\bdesnud[oa]|[ií]ntim[oa])'),
      L('es', '(?:\\bhe hackeado|\\bhacke[eé]|\\btengo acceso (?:total |completo |remoto )?a|\\bhe infectado|\\b(?:he )?tom(?:ado|[eé]) (?:el )?control de)[^.!?\\n]{0,30}\\b(?:tu|su|tus|sus) (?:dispositivo|ordenador|computadora|tel[eé]fono|c[aá]mara|correo|cuentas?)'),
      L('pt', '(?:\\bgravei|\\bfilmei|\\bv[ií]deo (?:seu|teu)|c[aâ]mera|\\bwebcam)[^\\n]{0,200}(?:\\bporn|sites? (?:para|de) adultos|conte[uú]do adulto|\\bmasturb|\\bpelad[oa]|\\bnud[ea]s|[ií]ntim[oa])'),
      L('pt', '(?:\\bhackeei|\\binvadi|\\btenho acesso (?:total |completo |remoto )?(?:a|ao)|\\binfectei|\\bassumi o control[eo] d)[^.!?\\n]{0,30}\\b(?:seu|sua|seus|suas|teu|tua) (?:dispositivo|computador|celular|telem[oó]vel|c[aâ]mera|e-?mail|contas?)'),
      L('fr', '(?:\\bj[\'’]ai enregistré|\\bje (?:t|vous)[\'’]ai filmé|vidéo de (?:vous|toi)|caméra|\\bwebcam)[^\\n]{0,200}(?:\\bporno|sites? (?:pour adultes|x)\\b|contenu (?:pour adultes|x)\\b|\\bmasturb|\\bnue?s?\\b|\\bintime)'),
      L('fr', '\\bj[\'’]ai (?:piraté|hacké|infecté|(?:un )?accès (?:total |complet |à distance )?à|pris le contrôle d)[^.!?\\n]{0,30}\\b(?:votre|ton|ta|vos|tes) (?:appareil|ordinateur|téléphone|caméra|e-?mail|messagerie|comptes?)'),
      L('de', '(?:aufgenommen|gefilmt|\\bvideo von (?:dir|ihnen)|\\bkamera|\\bwebcam)[^\\n]{0,200}(?:\\bporn|erwachsenen(?:seiten|inhalte|videos)|\\bmasturb|\\bnackt|\\bintim)'),
      L('de', '\\b(?:ich|wir) (?:habe|haben)\\b[^.!?\\n]{0,40}\\b(?:gerät|computer|handy|kamera|e-?mail|konto|konten)[^.!?\\n]{0,20}\\b(?:gehackt|infiziert|übernommen)|\\b(?:ich|wir) (?:habe|haben) (?:vollen |kompletten )?(?:zugriff auf|kontrolle über) (?:ihr|dein)'),
      L('nl', '(?:opgenomen|gefilmd|\\bvideo van (?:je|jou|u)\\b|\\bcamera|\\bwebcam)[^\\n]{0,200}(?:\\bporno|volwassenen(?:sites|inhoud|video)|\\bmasturb|\\bnaakt|\\bintiem)'),
      L('nl', '\\b(?:ik|wij|we) (?:heb|hebben)\\b[^.!?\\n]{0,40}\\b(?:apparaat|computer|telefoon|camera|e-?mail|account)[^.!?\\n]{0,20}\\b(?:gehackt|geïnfecteerd|overgenomen)|\\b(?:ik|wij|we) (?:heb|hebben) (?:volledige )?(?:toegang tot|controle over) (?:je|jouw|uw)\\b'),
      L('it', '(?:\\bregistrato|\\bfilmato|\\bvideo di te|videocamera|telecamera|\\bwebcam)[^\\n]{0,200}(?:\\bporno|siti per adulti|contenuti per adulti|\\bmasturb|\\bnud[oa]\\b|\\bintim[oa]\\b)'),
      L('it', '\\bho (?:hackerato|violato|infettato|(?:pieno |completo )?accesso a|preso il controllo d)[^.!?\\n]{0,30}\\b(?:tuo|tua|tuoi|suo|sua|vostro) (?:dispositivo|computer|telefono|cellulare|videocamera|e-?mail|account)'),
      L('id', '\\b(?:merekam|rekaman|video (?:anda|kamu)|kamera|webcam)\\b[^\\n]{0,200}\\b(?:porno\\w*|situs dewasa|konten dewasa|masturbasi|telanjang|bugil)\\b'),
      L('id', '\\b(?:saya|kami|aku)\\b[^.!?\\n]{0,15}\\b(?:meretas|telah meretas|menginfeksi|memiliki akses (?:penuh )?ke|mengambil alih)\\b[^.!?\\n]{0,30}\\b(?:perangkat|komputer|ponsel|hp|kamera|email|akun)\\b'),
      L('hi', '\\b(?:record|recording|video)\\b[^\\n]{0,200}\\b(?:porn\\w*|adult (?:site|video)s?|nanga|nangi|masturbat\\w*)\\b|(?:रिकॉर्ड|वीडियो|कैमरा)[^\\n]{0,200}(?:पोर्न|अश्लील|नग्न|न्यूड)'),
      L('ar', '(?:سجلت|صورتك|فيديو لك|الكاميرا|كاميرا)[^\\n]{0,200}(?:إباحي|اباحي|للبالغين|عاري|عارية|العادة السرية|فاضح)'),
      L('ar', '(?:اخترقت|قمت باختراق|لدي (?:وصول|سيطرة) (?:كاملة? )?(?:إلى|على)|سيطرت على)[^.!?\\n]{0,30}(?:جهازك|حاسوبك|هاتفك|كاميرتك|بريدك|حسابك|حساباتك)'),
      L('ur', '(?:ریکارڈ|ویڈیو|کیمرہ|کیمرے)[^\\n]{0,200}(?:فحش|ننگ[یاے]|برہنہ|پورن)'),
      L('ur', '(?:آپ کے|تمہارے|تیرے) (?:فون|کمپیوٹر|ڈیوائس|کیمرے|اکاؤنٹ|ای ?میل)[^.!?۔\\n]{0,30}(?:ہیک کر لیا|ہیک کر لی[ےا]|ہیک کیا|تک رسائی)'),
    ],
  }),
  m({
    id: 'msg.spread-threat',
    severity: 'safe',
    weight: 0,
    silent: true,
    title: 'Threatens to send something to your contacts',
    detail: 'The message threatens to send a video or pictures to your contacts, friends or family.',
    tags: ['spread-threat'],
    patterns: [
      L('en', '\\b(?:send|share|forward|distribute|release|leak|upload|post)\\w*\\b[^\\n]{0,80}\\b(?:all )?(?:of )?(?:your )?(?:contacts|friends|family|colleagues|relatives|followers|everyone you know)\\b'),
      L('es', '\\b(?:enviar|mandar|compartir|publicar|difundir|reenviar)\\w*[^\\n]{0,80}\\b(?:tus|sus|a todos) (?:contactos|amigos|familiares|colegas|seguidores)\\b'),
      L('pt', '\\b(?:enviar|mandar|compartilhar|partilhar|publicar|divulgar|espalhar|vazar)\\w*[^\\n]{0,80}\\b(?:seus|teus|todos os seus|todos os teus) (?:contatos|contactos|amigos|familiares|colegas|seguidores)\\b'),
      L('fr', '\\b(?:envoy|enverr|partag|publi|diffus|transmet)\\w*[^\\n]{0,80}\\b(?:tous )?(?:vos|tes) (?:contacts|amis|proches|collègues|abonnés|famille)'),
      L('de', '(?:\\b(?:senden|schicken|teilen|verbreiten|weiterleiten|versenden|verschicken)|veröffentlich)\\w*[^\\n]{0,80}\\b(?:alle[n]? )?(?:ihre[n]?|deine[n]?) (?:kontakte[n]?|freunde[n]?|familie|kollegen|verwandte[n]?)\\b|\\b(?:alle[n]? )?(?:ihre[n]?|deine[n]?) (?:kontakte[n]?|freunde[n]?|familie|kollegen|verwandte[n]?)\\b[^\\n]{0,40}(?:\\b(?:senden|schicken|teilen|verbreiten|weiterleiten|versenden|verschicken)|veröffentlich)'),
      L('nl', '\\b(?:stuur|sturen|verstuur|versturen|deel|delen|verspreid|verspreiden|publiceer|publiceren)\\b[^\\n]{0,80}\\b(?:al )?(?:je|jouw|uw) (?:contacten|vrienden|familie|collega\'s|volgers)\\b'),
      L('it', '\\b(?:invi|mand|condivid|pubblic|diffond|inoltr)\\w*[^\\n]{0,80}\\b(?:a )?(?:tutti )?(?:i )?(?:tuoi|suoi) (?:contatti|amici|familiari|colleghi|follower)\\b'),
      L('id', '\\b(?:kirim|kirimkan|sebar|sebarkan|bagikan|unggah)\\b[^\\n]{0,80}\\b(?:semua )?(?:kontak|teman|keluarga|rekan)\\b'),
      L('hi', '\\b(?:contacts?|dosto[n]?|family|ghar walo[n]?|rishtedaro[n]?)\\b[^\\n]{0,40}\\b(?:bhej|send|share|viral)\\w*|\\bviral kar\\w*|(?:कॉन्टैक्ट|दोस्तों|परिवार|घरवालों|रिश्तेदारों)[^\\n]{0,40}(?:भेज|वायरल|शेयर)|वायरल कर'),
      L('ar', '(?:سأرسل|سأنشر|سأشارك|إرسال|نشر)[^\\n]{0,80}(?:جهات اتصالك|أصدقائك|عائلتك|أقاربك|زملائك|متابعيك)'),
      L('ur', '(?:کانٹیکٹس|دوستوں|گھر والوں|رشتہ داروں|خاندان)[^\\n]{0,40}(?:بھیج|وائرل|شیئر)|وائرل کر'),
    ],
  }),
  // 0.1.18 (research review, Dec 2026)
  m({ id: 'msg.combo.charge-callback', severity: 'high', weight: 62, title: 'Fake charge with a number to call', detail: 'The message says you were charged for an order or a renewal and tells you to call a number to cancel it or get a refund. The person who answers asks for your card details or to install a "refund" app. Check your account in your bank or shop app yourself.', tags: ['combo'], when: [['charge'], ['callback'], ['dispute', 'account-threat', 'urgency']], advice: ['advice.msg.call-official'] }),
  m({ id: 'msg.combo.storage-scare', severity: 'medium', weight: 45, title: '"Your storage is full" scare', detail: 'The message says your cloud storage is full and that your photos or files will be deleted unless you act through it. Apple, Google and phone companies show this in your phone\'s settings, not in a text with a link.', tags: ['combo'], when: [['storage-full'], ['deletion-threat', 'link-cta', 'link-unofficial', 'urgency']], advice: ['advice.msg.dont-click'] }),
  m({ id: 'msg.combo.sextortion', severity: 'high', weight: 70, title: 'Blackmail: "I have a video of you"', detail: 'The message claims to have a compromising video of you or control of your device, and threatens to send it to your contacts or demands payment. This is a mass e-mail sent to millions; there is usually no video. Do not pay and do not reply.', tags: ['combo'], when: [['kompromat'], ['spread-threat', 'crypto-payment', 'gift-card', 'wire']], advice: ['advice.msg.caution'] }),
  m({ id: 'msg.combo.recovery-fee', severity: 'high', weight: 60, title: 'Offer to get lost money back, for a fee', detail: 'Someone offers to recover money you lost to a scam and asks for a fee, crypto, your bank details or to move to a chat app. "Recovery" services that contact you first are a second scam aimed at earlier victims.', tags: ['combo'], when: [['recovery'], ['advance-fee', 'crypto-payment', 'wire', 'gift-card', 'credential-request', 'money-request', 'move-to-chat', 'callback']], advice: ['advice.msg.caution'] }),
  m({ id: 'msg.combo.threat-callback', severity: 'high', weight: 60, title: 'Account scare plus a number to call', detail: 'The message says your account or card has a problem and asks you to call a number it gives. Scammers answer these calls and ask for your card details or codes.', tags: ['combo'], when: [['account-threat', 'credential-request'], ['callback']], advice: ['advice.msg.call-official'] }),
  m({ id: 'msg.combo.threat-cta', severity: 'medium', weight: 52, title: 'Account scare that sends you to a link', detail: 'The message says your account, card or payment has a problem and tells you to fix it through a link ("verify immediately", "click the link below"). Banks and shops ask you to open their app or website yourself. Do not use the link, even if the address looks right.', tags: ['combo'], when: [['account-threat'], ['link-cta']], advice: ['advice.msg.dont-click'] }),
  // 0.1.22: fake FTC / FCC / police agents who leave a number ("your phone number has been linked to fraudulent
  // activity ... call us back at ..."). 0.1.21 left these at medium: no combination joined a threat with a number to call.
  m({ id: 'msg.combo.authority-callback', severity: 'high', weight: 60, title: 'Police or government threat plus a number to call', detail: 'The message says the police, a court or a government agency is after you, or that your number or ID is linked to a crime, and asks you to call a number it gives. Real agencies do not threaten you by text. The person who answers asks for money, gift cards or your ID details. Look up the agency\'s number yourself.', tags: ['combo'], when: [['authority'], ['callback']], advice: ['advice.msg.call-official'] }),
  m({ id: 'msg.combo.nfc-relay', severity: 'high', weight: 65, title: 'Card tap on your phone, with an app, a PIN or a call', detail: 'The message asks you to hold your bank card against your phone together with installing an app, typing your PIN, calling a number or a warning about your account. This is the "NFC relay" trick: your card is copied into the criminal\'s phone and used at a cash machine. Banks never ask for this. Do not tap the card; call your bank on the number printed on the card.', tags: ['combo'], when: [['nfc-tap'], ['apk', 'pin-entry', 'credential-request', 'callback', 'bank-coaching', 'account-threat', 'authority']], advice: ['advice.msg.never-share-codes', 'advice.msg.call-official'] }),
  // 0.1.23 (fake INPS / app IO updates that install the Mirax banking trojan, CERT-AGID Nov 2026): "download / update
  // the app" with a link to a site that is not the agency's, in a message about a fine, tax, benefit or account problem.
  m({ id: 'msg.combo.app-download-lure', severity: 'high', weight: 65, title: 'Asks you to install an app from a link', detail: 'The message asks you to download or update an app from a link that is not an app store, together with a story about a fine, a tax refund, a benefit or a problem with your account. Fake "official apps" from such links read your text messages and empty bank accounts. Install apps only from Google Play or the App Store.', tags: ['combo'], when: [['app-download'], ['link-unofficial'], ['gov-fine', 'tax-refund', 'gov-agency', 'authority', 'account-threat', 'delivery', 'toll']], advice: ['advice.msg.dont-click'] }),
  // 0.1.23 (I4C "boss scam", Aug 2026): a zip or program file named like an official notice.
  m({ id: 'msg.combo.archive-lure', severity: 'high', weight: 65, title: 'Program or zip file sent as an official notice', detail: 'The message sends a compressed or program file together with an official-looking story (a bank or tax notice, a statement of account, a fine or an account problem). Files like these install programs that take over WhatsApp or the computer. Do not open it; ask the sender on a number you already know.', tags: ['combo'], when: [['archive'], ['lure-doc', 'authority', 'account-threat', 'gov-fine', 'tax-refund', 'gov-agency']], advice: ['advice.msg.dont-click'] }),
  // 0.1.23 (Dutch "pay one cent to verify" texts followed by a fake bank call, Nov 2026).
  m({ id: 'msg.combo.cent-verification', severity: 'medium', weight: 40, title: 'Asks you to pay one cent to "verify"', detail: 'The message asks you to pay one cent to verify your details. The payment page records your bank login or card, and a fake bank employee often calls soon after. Real companies do not ask for this by message.', tags: ['combo'], when: [['cent-check'], ['link-unofficial', 'account-threat']], advice: ['advice.msg.dont-click'] }),
  // 0.1.23 (Malwarebytes, Nov 2026): "remote assistant" jobs that ship stolen goods through your home.
  m({ id: 'msg.combo.parcel-reship-job', severity: 'medium', weight: 40, title: 'Job receiving parcels at home', detail: 'The message offers a job receiving and forwarding parcels at your home. These "reshipping" jobs move goods bought with stolen cards, and the person who does it can be investigated, and is usually never paid.', tags: ['combo'], when: [['reship'], ['job-role', 'recruiter', 'job-scam', 'daily-pay', 'job-reply']], advice: ['advice.msg.caution'] }),
  m({ id: 'msg.combo.prize-callback', severity: 'high', weight: 60, title: 'Prize or grant plus a number to call', detail: 'The message says you won a prize or were approved for money and asks you to call a number it gives. The person who answers asks for a "fee" or your card and ID details. Real prize draws and aid programmes do not work by text from a private number.', tags: ['combo'], when: [['prize'], ['callback']], advice: ['advice.msg.caution'] }),
  m({ id: 'msg.combo.threat-link', severity: 'high', weight: 65, title: 'Account scare plus a link', detail: 'The message says your account has a problem and gives you a link to fix it. Real companies tell you to open their app or website yourself.', tags: ['combo'], when: [['account-threat', 'credential-request', 'authority'], ['link-unofficial']], advice: ['advice.msg.dont-click'] }),
  m({ id: 'msg.combo.family-impersonation', severity: 'high', weight: 70, title: '"Hi Mum, new number" scam', detail: 'Someone claims to be a family member with a new number and asks for help or money. Call your relative on their old number before doing anything.', tags: ['combo'], when: [['new-number'], ['family-greeting', 'money-request']], advice: ['advice.msg.call-back'] }),
  m({ id: 'msg.combo.family-emergency', severity: 'high', weight: 70, title: 'Emergency story plus a request for money', detail: 'The sender says they had an accident or were arrested and need money or bail fast. This is the "family emergency" scam, and voices and writing styles can be faked. Hang up or stop replying, then call the person on the number you already have. A family code word that only you know settles it quickly.', tags: ['combo'], when: [['emergency'], ['bail', 'money-request', 'wire', 'gift-card', 'crypto-payment']], advice: ['advice.msg.call-back'], refs: ['https://www.ic3.gov/PSA/2025/PSA250515'] }),
  m({ id: 'msg.combo.payment-pressure', severity: 'high', weight: 65, title: 'Pressure to pay in a way that cannot be undone', detail: 'The message combines threats or urgency with a request for gift cards, crypto or a money transfer.', tags: ['combo'], when: [['urgency', 'authority', 'account-threat'], ['gift-card', 'crypto-payment', 'wire', 'money-request']], advice: ['advice.msg.no-gift-cards'] }),
  m({ id: 'msg.combo.apk-lure', severity: 'high', weight: 70, title: 'App file sent with a story to make you open it', detail: 'The message sends an Android app file together with an invitation, fine, parcel, prize or warning. Real invitations and notices are never app files. Do not install it.', tags: ['combo'], when: [['apk'], ['lure-doc', 'delivery', 'authority', 'account-threat', 'prize', 'toll', 'gov-fine', 'tax-refund', 'urgency']], advice: ['advice.msg.dont-click'] }),
  m({ id: 'msg.combo.secrecy-payment', severity: 'high', weight: 65, title: 'Secrecy plus a request for money or codes', detail: 'The message asks for money, a transfer or a code and also tells you to keep it secret or stay on the call. Honest requests do not need secrecy; talk to someone you trust first.', tags: ['combo'], when: [['secrecy'], ['authority', 'wire', 'money-request', 'crypto-payment', 'gift-card', 'safe-account', 'advance-fee', 'otp-request']], advice: ['advice.msg.call-back'] }),
  m({ id: 'msg.combo.long-con', severity: 'high', weight: 70, title: 'This chat follows the script of an investment scam', detail: 'A new contact, talk of a trading platform or inside tips, and a step that involves your money appear together. This is how "pig butchering" scams run, often over weeks: the profits on the screen are invented and the money cannot be taken out.', tags: ['combo'], when: [['stranger', 'move-to-chat'], ['investment-scam', 'invest-talk'], ['small-start', 'deposit-pressure', 'advance-fee', 'crypto-payment']], advice: ['advice.msg.long-con', 'advice.msg.call-back'] }),
  // 0.1.15
  m({ id: 'msg.combo.fraud-alert-reply', severity: 'medium', weight: 45, title: 'Fraud alert that asks for a reply, then promises a phone call', detail: 'The message asks you to reply YES or NO about a payment and says an agent will call you. Real banks send texts like the first half. In the fake version your reply shows that the number is in use, and the caller who follows poses as the bank and asks you to move money or read out a code. Do not wait for the call. Phone the number printed on your card yourself.', tags: ['combo'], when: [['yes-no-reply'], ['agent-call']], advice: ['advice.msg.call-official'], refs: ['https://www.ftc.gov/news-events/data-visualizations/data-spotlight/2025/04/top-text-scams-2024'] }),
  m({ id: 'msg.combo.fine-qr', severity: 'high', weight: 62, title: 'Fine or toll notice that asks you to scan a QR code', detail: 'The message says you owe a traffic fine, a parking ticket or a toll and tells you to scan a QR code to pay. The code opens a payment page that takes your card details, and a code hides the address a link would show. Courts and motor-vehicle offices do not collect fines through a QR code in a message. Look up the office yourself.', tags: ['combo'], when: [['gov-fine', 'toll', 'gov-threat'], ['qr-cta']], advice: ['advice.msg.dont-click'], refs: ['https://consumer.ftc.gov/consumer-alerts/2026/04/text-about-traffic-violation-probably-scam'] }),
  m({ id: 'msg.combo.call-forward-lure', severity: 'high', weight: 68, title: 'A story plus a code that forwards your calls', detail: 'The message gives a reason (a parcel, a blocked SIM or account, a prize) and asks you to dial a code followed by a phone number. Dialling it forwards your calls to the sender, who then receives the calls that read out your bank and chat-app codes. Do not dial it. If you already did, dial ##002# to switch call forwarding off (this works on most networks) and tell your bank.', tags: ['combo'], when: [['ussd-forward'], ['delivery', 'account-threat', 'prize', 'urgency', 'authority', 'gov-agency']], advice: ['advice.msg.caution'] }),
  m({ id: 'msg.combo.phone-excuse-money', severity: 'high', weight: 66, title: 'Broken-phone story plus a request for money', detail: 'The sender says their phone is broken, lost or borrowed, which is also the excuse for why you cannot call them, and asks for money. This is how the "Hi Mum" scam and taken-over chat accounts ask for money. Call the person on the number you already have, or ask something only they would know, before you send anything.', tags: ['combo'], when: [['phone-excuse'], ['money-request', 'wire', 'gift-card', 'crypto-payment', 'pay-redirect']], advice: ['advice.msg.call-back'] }),
  m({ id: 'msg.combo.gov-fine-threat', severity: 'medium', weight: 45, title: 'Traffic fine with a threat to your licence', detail: 'The message says you owe a traffic fine and threatens your licence, registration or credit score, or rushes you. This is the script of the fake DMV and toll texts sent by the million. Look up the motor-vehicle office yourself.', tags: ['combo'], when: [['gov-fine'], ['gov-threat', 'urgency']], advice: ['advice.msg.dont-click'] }),
  m({ id: 'msg.combo.reactivate-lure', severity: 'high', weight: 70, title: 'Scam text that asks you to reply to unlock its link', detail: 'The message combines a parcel, toll, fine or account story with a request to reply so that its link starts working. Honest companies never ask this. Do not reply and do not open the link.', tags: ['combo'], when: [['reactivate'], ['delivery', 'toll', 'gov-fine', 'gov-threat', 'account-threat', 'urgency', 'prize', 'tax-refund']], advice: ['advice.msg.dont-click'] }),
  m({ id: 'msg.combo.recruiter-pay', severity: 'medium', weight: 45, title: 'Recruiter message promising pay per day', detail: 'Someone you do not know says they found your profile and promises a daily pay figure. Task and "part-time job" scams open exactly like this, then ask you to pay to unlock earnings.', tags: ['combo'], when: [['recruiter', 'job-role'], ['daily-pay', 'move-to-chat', 'job-reply']], advice: ['advice.msg.caution'] }),
  m({ id: 'msg.combo.interview-run-code', severity: 'medium', weight: 50, title: 'Job interview that asks you to run code', detail: 'A recruiter or "hiring team" asks you to download, install or start a code project as part of an interview. Fake interviews of this kind install password- and crypto-stealing malware the moment the project is installed or started. If the job is real, open the code only in a throwaway virtual machine or online sandbox, never on your everyday computer.', tags: ['combo'], when: [['recruiter', 'job-role', 'dev-interview'], ['run-project']], advice: ['advice.msg.caution'], refs: ['https://www.microsoft.com/en-us/security/blog/2026/03/11/contagious-interview-malware-delivered-through-fake-developer-job-interviews/'] }),
  m({ id: 'msg.combo.job-investment', severity: 'high', weight: 60, title: 'Job or investment offer that moves you elsewhere', detail: 'An easy-money job or investment offer that sends you to a chat app, an unknown site or asks for crypto. These "pig butchering" and task scams cost victims billions.', tags: ['combo'], when: [['job-scam', 'investment-scam'], ['move-to-chat', 'link-unofficial', 'crypto-payment']], advice: ['advice.msg.dont-click'] }),
];
