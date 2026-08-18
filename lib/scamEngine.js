const KNOWN_SCAM_DOMAINS = new Set([
  'bit.ly', 'tinyurl.com', 'is.gd', 'cutt.ly', 't.co', 'ow.ly', 'shorturl.at',
  'rebrand.ly', 'tiny.cc', 'short.io', 's.id', 'goo.gl', 'soo.gd', 'yep.it',
  'rb.gy', 'shorturl.pro', 'v.gd', 'chilp.it'
]);

const SUSPICIOUS_TLDS = ['top', 'xyz', 'icu', 'tk', 'ml', 'ga', 'cf', 'click', 'gq', 'loan', 'work', 'date', 'gdn', 'info', 'buzz'];

const SUSPICIOUS_WORDS = [
  'verify', 'verification', 'secure', 'account', 'login', 'signin', 'update',
  'confirm', 'bank', 'refund', 'lottery', 'prize', 'winner', 'cnic', 'billing',
  'suspend', 'unlock', 'rewards', 'cashback', 'airtime'
];

const KNOWN_SCAM_PREFIXES = ['90', '092', '4474', '4479'];

const GENERIC_TITLES = {
  low: { en: 'No Known Threats Detected', ur: 'کوئی معلوم خطرہ نہیں ملا' },
  suspicious: { en: 'Possible Scam Activity Detected', ur: 'ممکنہ فراڈ سرگرمی پائی گئی' },
  high: { en: 'High Risk of Scam', ur: 'فراڈ کا زیادہ خطرہ' },
  critical: { en: 'Critical Scam Alert', ur: 'انتہائی خطرناک فراڈ انتباہ' }
};

const PHONE_TITLES = {
  high: { en: 'Possible Phone Scam', ur: 'ممکنہ فون فراڈ' },
  critical: { en: 'Confirmed Scam Number', ur: 'تصدیق شدہ فراڈ نمبر' }
};

const URL_TITLES = {
  low: { en: 'Safe Website', ur: 'محفوظ ویب سائٹ' },
  suspicious: { en: 'Suspicious Website', ur: 'مشکوک ویب سائٹ' },
  high: { en: 'Likely Phishing Website', ur: 'ممکنہ فشنگ ویب سائٹ' },
  critical: { en: 'Dangerous Phishing Website', ur: 'خطرناک فشنگ ویب سائٹ' }
};

const PHRASES = [
  { regex: /\botp\b|one[- ]?time[- ]?password|پن کوڈ|ایک بار/i, weight: 35, severity: 'critical', title_en: 'Requests OTP / PIN', title_ur: 'OTP / پن کوڈ مانگتا ہے', desc_en: 'Legitimate banks never ask for your One-Time Password via SMS or a link.', desc_ur: 'جائز بینک کبھی بھی ایس ایم ایس یا لنک کے ذریعے آپ کا ون ٹائم پاس ورڈ نہیں مانگتے۔' },
  { regex: /blocked|suspended|locked|deactivat|terminat|suspension/i, weight: 25, severity: 'high', title_en: 'Threatens Account Block', title_ur: 'اکاؤنٹ بلاک ہونے کی دھمکی', desc_en: 'Scammers claim your account is blocked to pressure you into acting fast.', desc_ur: 'فراڈ کرنے والے کہتے ہیں کہ آپ کا اکاؤنٹ بلاک ہو گیا ہے تاکہ آپ جلدی کارروائی کریں۔' },
  { regex: /urgent|immediately|within \d+ (hour|minute|day)|act now|right away|فوری|جلدی/i, weight: 20, severity: 'high', title_en: 'Creates Urgency', title_ur: 'جلد بازی کا دباؤ', desc_en: 'Scammers panic you into acting quickly without thinking.', desc_ur: 'فراڈ کرنے والے آپ کو سوچے بغیر جلدی عمل کرنے پر مجبور کرتے ہیں۔' },
  { regex: /click (here|this|below|the link)|tap (here|this)|لنک پر کلک/i, weight: 15, severity: 'suspicious', title_en: 'Suspicious Link', title_ur: 'مشکوک لنک', desc_en: 'Links in unsolicited messages often lead to phishing pages.', desc_ur: 'غیر مانگے گئے پیغامات میں موجود لنک اکثر فشنگ صفحات پر لے جاتے ہیں۔' },
  { regex: /lottery|prize|winner|won\b|jackpot|انعام|لاٹری/i, weight: 30, severity: 'high', title_en: 'Lottery / Prize Claim', title_ur: 'لاٹری / انعام کا دعویٰ', desc_en: 'Real lotteries never ask for fees or advance payments to release winnings.', desc_ur: 'حقیقی لاٹریاں کبھی انعام دینے کے لیے فیسیں یا پیشگی ادائیگی نہیں مانگتیں۔' },
  { regex: /work from home|earn (money|cash)|part ?time|freelanc|نوکری|کمائی|روزگار/i, weight: 25, severity: 'high', title_en: 'Fake Job / Earnings', title_ur: 'جعلی نوکری / کمائی', desc_en: 'Fake job offers often ask for registration fees or personal documents.', desc_ur: 'جعلی نوکری کے دعوے اکثر رجسٹریشن فیس یا ذاتی دستاویزات مانگتے ہیں۔' },
  { regex: /bank|بنک|بینک|banking/i, weight: 15, severity: 'suspicious', title_en: 'Bank Impersonation', title_ur: 'بینک کی نقالی', desc_en: 'Messages pretending to be from your bank are a common phishing tactic.', desc_ur: 'بینک کی طرف سے بھیجے گئے جعلی پیغامات ایک عام فشنگ حربہ ہیں۔' },
  { regex: /cnic|national id|شناختی کارڈ/i, weight: 25, severity: 'high', title_en: 'Requests Personal ID', title_ur: 'ذاتی شناختی کارڈ مانگتا ہے', desc_en: 'Never share your CNIC number with unknown callers or senders.', desc_ur: 'نامعلوم کالرز یا بھیجنے والوں کو اپنا شناختی کارڈ نمبر کبھی نہ دیں۔' },
  { regex: /refund|cashback|rebate|رفنڈ/i, weight: 20, severity: 'suspicious', title_en: 'Fake Refund Offer', title_ur: 'جعلی رفنڈ پیشکش', desc_en: 'Fake refunds are used to steal your card or account details.', desc_ur: 'جعلی رفنڈ سے آپ کے کارڈ یا اکاؤنٹ کی تفصیلات چوری کی جاتی ہیں۔' },
  { regex: /send (me )?(the )?(money|cash)|transfer (money|amount)|اداگی|رقم بھیج|فنڈ/i, weight: 30, severity: 'critical', title_en: 'Demands Money Transfer', title_ur: 'رقم بھیجنے کا مطالبہ', desc_en: 'Requests to urgently transfer money to an unknown account are a major red flag.', desc_ur: 'نامعلوم اکاؤنٹ میں فوری رقم بھیجنے کی درخواست ایک بڑا خطرہ ہے۔' },
  { regex: /verify|verification|تصدیق/i, weight: 20, severity: 'high', title_en: 'Asks to Verify Details', title_ur: 'تفصیلات کی تصدیق مانگتا ہے', desc_en: 'Official institutions rarely ask you to verify details via text or email.', desc_ur: 'سرکاری ادارے شاذ و نادر ہی متن یا ای میل کے ذریعے تفصیلات کی تصدیق مانگتے ہیں۔' },
  { regex: /deposit|advance fee|processing fee|registration fee|delivery fee|customs|فیس/i, weight: 25, severity: 'high', title_en: 'Asks for Advance Fee', title_ur: 'پیشگی فیس مانگتا ہے', desc_en: 'Asking you to pay a fee before receiving a service or prize is a classic scam.', desc_ur: 'خدمت یا انعام ملنے سے پہلے فیس مانگنا ایک معروف فراڈ ہے۔' },
  { regex: /courrier|parcel|courier|پارسل|ڈیلیوری/i, weight: 20, severity: 'suspicious', title_en: 'Parcel / Courier Scam', title_ur: 'پارسل / کوریئر فراڈ', desc_en: 'Fake parcel delivery messages ask for extra payments or personal data.', desc_ur: 'جعلی پارسل پیغامات اضافی ادائیگی یا ذاتی معلومات مانگتے ہیں۔' }
];

function normalizePhone(input) {
  let p = String(input || '').replace(/[^\d]/g, '');
  if (p.startsWith('92') && p.length > 10) p = p.slice(2);
  if (p.startsWith('0')) p = p.slice(1);
  return p;
}

function extractDomain(url) {
  try {
    let u = String(url || '').trim();
    if (!/^[a-z]+:\/\//i.test(u)) u = 'http://' + u;
    return new URL(u).hostname.toLowerCase().replace(/^www\./, '');
  } catch (e) {
    return String(url || '').toLowerCase().trim().split('/')[0].replace(/^www\./, '');
  }
}

function levelFor(score) {
  if (score >= 80) return 'critical';
  if (score >= 60) return 'high';
  if (score >= 30) return 'suspicious';
  return 'low';
}

function topReason(reasons, level, type) {
  const order = { critical: 4, high: 3, suspicious: 2, low: 1 };
  let best = null;
  let bestRank = 0;
  reasons.forEach((r) => {
    const rank = order[r.severity] || 0;
    if (rank > bestRank) {
      bestRank = rank;
      best = r;
    }
  });
  if (best) return { en: best.title_en, ur: best.title_ur };
  if (type === 'phone' && PHONE_TITLES[level]) return PHONE_TITLES[level];
  if (type === 'url' && URL_TITLES[level]) return URL_TITLES[level];
  return GENERIC_TITLES[level];
}

function checkPhone(value, reports) {
  const num = normalizePhone(value);
  if (!num) return { invalid: true };

  const matches = (reports || []).filter((r) => normalizePhone(r.number) === num);
  const known = KNOWN_SCAM_PREFIXES.some((p) => num.startsWith(p));

  let score = 0;
  const reasons = [];

  if (matches.length > 0) {
    score = Math.max(score, 60 + Math.min(30, matches.length * 10));
    const worst = matches.reduce((a, b) => (a.category === 'bank' ? a : b), matches[0]);
    reasons.push({
      severity: 'critical',
      title_en: 'Reported by Community',
      title_ur: 'کمیونٹی کی جانب سے رپورٹ شدہ',
      desc_en: 'This number has been reported ' + matches.length + ' time(s) to our database.',
      desc_ur: 'یہ نمبر ہمارے ڈیٹا بیس میں ' + matches.length + ' مرتبہ رپورٹ ہو چکا ہے۔'
    });
  }

  if (known) {
    score = Math.max(score, 55);
    reasons.push({
      severity: 'high',
      title_en: 'Known High-Risk Prefix',
      title_ur: 'معروف زیادہ خطرہ پریفکس',
      desc_en: 'This number prefix is frequently used in reported scams.',
      desc_ur: 'یہ نمبر پریفکس اکثر رپورٹ شدہ فراڈ میں استعمال ہوتا ہے۔'
    });
  }

  if (reasons.length === 0) {
    score = /^3\d{9}$/.test(num) ? 5 : 10;
    reasons.push({
      severity: 'low',
      title_en: 'No Reports Found',
      title_ur: 'کوئی رپورٹ نہیں ملی',
      desc_en: 'No community reports match this number yet. Stay cautious with unknown callers.',
      desc_ur: 'اس نمبر کے خلاف ابھی کوئی کمیونٹی رپورٹ نہیں۔ نامعلوم کالرز سے محتاط رہیں۔'
    });
  }

  score = Math.min(score, 100);
  const level = levelFor(score);
  const title = topReason(reasons, level, 'phone');
  return {
    type: 'phone',
    score,
    level,
    title_en: title.en,
    title_ur: title.ur,
    reasons,
    content: String(value || '')
  };
}

function checkMessage(text) {
  if (!text || !String(text).trim()) return { invalid: true };
  text = String(text).trim();

  let score = 0;
  const reasons = [];

  PHRASES.forEach((p) => {
    if (p.regex.test(text)) {
      score += p.weight;
      reasons.push({
        severity: p.severity,
        title_en: p.title_en,
        title_ur: p.title_ur,
        desc_en: p.desc_en,
        desc_ur: p.desc_ur
      });
    }
  });

  if (/https?:\/\/|www\.|bit\.ly|tinyurl/i.test(text) && reasons.length > 0) score += 5;
  if (/[A-Z]{6,}/.test(text)) score += 5;
  if (text.split(/\s+/).length < 30) score += 5;

  score = Math.min(score, 100);
  const level = levelFor(score);
  const title = topReason(reasons, level, 'message');
  return {
    type: 'message',
    score,
    level,
    title_en: title.en,
    title_ur: title.ur,
    reasons,
    content: text
  };
}

function checkUrl(value, reports) {
  const raw = String(value || '').trim();
  if (!raw) return { invalid: true };

  const domain = extractDomain(raw);
  let score = 0;
  const reasons = [];

  if (/^(\d{1,3}\.){3}\d{1,3}$/.test(domain)) {
    score += 30;
    reasons.push({
      severity: 'high',
      title_en: 'IP Address Instead of Domain',
      title_ur: 'ڈومین کی بجائے IP ایڈریس',
      desc_en: 'Legitimate websites use domain names; raw IP links are a classic phishing sign.',
      desc_ur: 'جائز ویب سائٹیں ڈومین استعمال کرتی ہیں؛ خام IP لنک فشنگ کی علامت ہے۔'
    });
  }

  if (KNOWN_SCAM_DOMAINS.has(domain)) {
    score += 45;
    reasons.push({
      severity: 'high',
      title_en: 'URL Shortener',
      title_ur: 'URL شارٹنر',
      desc_en: 'Shortened links hide their real destination and are widely abused by scammers.',
      desc_ur: 'شارٹ لنکس اصل پتہ چھپاتے ہیں اور فراڈ کرنے والے انہیں بڑے پیمانے پر استعمال کرتے ہیں۔'
    });
  }

  const tld = domain.split('.').pop();
  if (SUSPICIOUS_TLDS.includes(tld)) {
    score += 25;
    reasons.push({
      severity: 'suspicious',
      title_en: 'Unusual Domain Ending',
      title_ur: 'غیر معمولی ڈومین ایکسٹینشن',
      desc_en: 'The domain ending .' + tld + ' is rarely used by legitimate Pakistani businesses.',
      desc_ur: '.' + tld + ' ایکسٹینشن جائز پاکستانی کاروبار شاذ و نادر ہی استعمال کرتے ہیں۔'
    });
  }

  const host = domain.replace(/^www\./, '');
  const found = SUSPICIOUS_WORDS.filter((w) => host.includes(w));
  if (found.length > 0) {
    score += found.length * 15;
    reasons.push({
      severity: 'high',
      title_en: 'Scam Keywords in Domain',
      title_ur: 'ڈومین میں فراڈ کے الفاظ',
      desc_en: 'The link contains words commonly used in phishing URLs: ' + found.join(', ') + '.',
      desc_ur: 'لنک میں فشنگ یو آر ایل میں عام استعمال ہونے والے الفاظ ہیں: ' + found.join('، ') + '۔'
    });
  }

  if ((host.match(/-/g) || []).length >= 2) {
    score += 15;
    reasons.push({
      severity: 'suspicious',
      title_en: 'Multiple Hyphens',
      title_ur: 'متعدد ہائفنز',
      desc_en: 'Domains with many hyphens are often used to impersonate real brands.',
      desc_ur: 'بہت سے ہائفنز والے ڈومین اکثر جائز برانڈز کی نقالی کے لیے استعمال ہوتے ہیں۔'
    });
  }

  const matches = (reports || []).filter((r) => extractDomain(r.number) === domain);
  if (matches.length > 0) {
    score += 40;
    reasons.push({
      severity: 'critical',
      title_en: 'Reported by Community',
      title_ur: 'کمیونٹی کی جانب سے رپورٹ شدہ',
      desc_en: 'This website has been reported ' + matches.length + ' time(s) to our database.',
      desc_ur: 'یہ ویب سائٹ ہمارے ڈیٹا بیس میں ' + matches.length + ' مرتبہ رپورٹ ہو چکی ہے۔'
    });
  }

  score = Math.min(score, 100);
  if (!score) score = 5;
  if (reasons.length === 0) {
    reasons.push({
      severity: 'low',
      title_en: 'No Known Threats',
      title_ur: 'کوئی معلوم خطرہ نہیں',
      desc_en: 'This link does not match known scam patterns, but always verify before sharing data.',
      desc_ur: 'یہ لنک معروف فراڈ کے نمونوں سے مماثل نہیں، لیکن معلومات شیئر کرنے سے پہلے ہمیشہ تصدیق کریں۔'
    });
  }

  const level = levelFor(score);
  const title = topReason(reasons, level, 'url');
  return {
    type: 'url',
    score,
    level,
    title_en: title.en,
    title_ur: title.ur,
    reasons,
    content: raw
  };
}

function checkScreenshot(file) {
  return {
    type: 'screenshot',
    score: 50,
    level: 'suspicious',
    title_en: 'Screenshot Under Review',
    title_ur: 'اسکرین شاٹ زیرِ جائزہ',
    reasons: [
      {
        severity: 'suspicious',
        title_en: 'Manual Review Queued',
        title_ur: 'دستی جائزہ قطار میں',
        desc_en: 'Your screenshot was received and queued for human review. For instant results, scan the message text directly.',
        desc_ur: 'آپ کا اسکرین شاٹ موصول ہو گیا ہے اور دستی جائزے کے لیے قطار میں رکھا گیا ہے۔ فوری نتائج کے لیے براہِ راست پیغام کا متن اسکین کریں۔'
      }
    ],
    content: file ? file.originalname : 'Screenshot'
  };
}

const ACTIONS = {
  critical: [
    { en: 'Do not share your OTP or click any links.', ur: 'اپنا او ٹی پی شیئر نہ کریں اور نہ ہی کسی لنک پر کلک کریں۔' },
    { en: 'Contact your bank directly using their official app or website.', ur: 'اپنے بینک سے ان کی آفیشل ایپ یا ویب سائٹ کے ذریعے براہِ راست رابطہ کریں۔' },
    { en: 'Block the sender and report the number.', ur: 'بھیجنے والے کو بلاک کریں اور نمبر کی اطلاع دیں۔' }
  ],
  high: [
    { en: 'Do not share any personal or financial information.', ur: 'کوئی ذاتی یا مالی معلومات شیئر نہ کریں۔' },
    { en: 'Contact the organization through its official channel only.', ur: 'ادارے سے صرف اس کے سرکاری ذریعے سے رابطہ کریں۔' },
    { en: 'Block the sender and report this scam.', ur: 'بھیجنے والے کو بلاک کریں اور اس فراڈ کی اطلاع دیں۔' }
  ],
  suspicious: [
    { en: 'Do not share any personal or financial information.', ur: 'کوئی ذاتی یا مالی معلومات شیئر نہ کریں۔' },
    { en: 'Verify the identity through an official channel.', ur: 'سرکاری ذریعے سے شناخت کی تصدیق کریں۔' },
    { en: 'Report this if you have any doubts.', ur: 'کسی بھی شک کی صورت میں اس کی اطلاع دیں۔' }
  ],
  low: [
    { en: 'No major red flags detected.', ur: 'کوئی بڑا خطرہ نہیں ملا۔' },
    { en: 'Still stay cautious with unknown contacts.', ur: 'پھر بھی نامعلوم رابطوں سے محتاط رہیں۔' },
    { en: 'Report anything that seems unusual.', ur: 'کوئی غیر معمولی بات ہو تو اس کی اطلاع دیں۔' }
  ]
};

function actionsFor(level) {
  return ACTIONS[level] || ACTIONS.suspicious;
}

const COMMON_SCAMS = [
  { icon: 'account_balance', name_en: 'Bank Fraud', name_ur: 'بینک فراڈ' },
  { icon: 'password', name_en: 'OTP Theft', name_ur: 'او ٹی پی چوری' },
  { icon: 'work', name_en: 'Fake Jobs', name_ur: 'جعلی نوکریاں' },
  { icon: 'card_giftcard', name_en: 'Lottery Scam', name_ur: 'لاٹری اسکیم' },
  { icon: 'local_shipping', name_en: 'Parcel / Courier', name_ur: 'پارسل / کوریئر' },
  { icon: 'payments', name_en: 'Fake Refunds', name_ur: 'جعلی رفنڈ' }
];

module.exports = {
  checkPhone,
  checkMessage,
  checkUrl,
  checkScreenshot,
  actionsFor,
  COMMON_SCAMS,
  normalizePhone,
  extractDomain
};
