const express = require('express');
const multer = require('multer');
const path = require('path');
const fs = require('fs');

const db = require('./lib/db');
const engine = require('./lib/scamEngine');

const app = express();
const PORT = process.env.PORT || 3000;

app.use(express.json({ limit: '10mb' }));
app.use(express.urlencoded({ extended: true }));

app.use(express.static(path.join(__dirname, 'public')));
app.use('/locales', express.static(path.join(__dirname, 'locales')));

const uploadDir = path.join(__dirname, 'public', 'uploads');
if (!fs.existsSync(uploadDir)) fs.mkdirSync(uploadDir, { recursive: true });

const storage = multer.diskStorage({
  destination: (req, file, cb) => cb(null, uploadDir),
  filename: (req, file, cb) => cb(null, Date.now() + '-' + file.originalname.replace(/[^\w.\-]/g, '_'))
});
const upload = multer({
  storage,
  limits: { fileSize: 5 * 1024 * 1024 }
});

app.get('/', (req, res) => res.redirect('/home.html'));

app.post('/api/auth/signup', (req, res) => {
  const { fullName, email, password } = req.body || {};
  if (!fullName || !email || !password) {
    return res.status(400).json({ error: 'fullName, email and password are required' });
  }
  if (!/^\S+@\S+\.\S+$/.test(email)) {
    return res.status(400).json({ error: 'Invalid email address' });
  }
  if (String(password).length < 8) {
    return res.status(400).json({ error: 'Password must be at least 8 characters' });
  }
  const users = db.getUsers();
  if (users.some((u) => u.email.toLowerCase() === String(email).toLowerCase())) {
    return res.status(409).json({ error: 'An account with this email already exists' });
  }
  const user = db.addUser({
    fullName: String(fullName).trim(),
    email: String(email).trim(),
    password: db.hashPassword(password)
  });
  res.status(201).json({ success: true, user: db.safeUser(user) });
});

app.post('/api/auth/login', (req, res) => {
  const { email, password } = req.body || {};
  if (!email || !password) {
    return res.status(400).json({ error: 'email and password are required' });
  }
  const user = db.getUsers().find((u) => u.email.toLowerCase() === String(email).toLowerCase());
  if (!user || !db.verifyPassword(password, user.password)) {
    return res.status(401).json({ error: 'Invalid email or password' });
  }
  res.json({ success: true, user: db.safeUser(user) });
});

app.get('/api/auth/me', (req, res) => {
  const id = (req.query.id || '').trim();
  if (!id) {
    return res.status(400).json({ error: 'id is required' });
  }
  const user = db.getUsers().find((u) => u.id === id);
  if (!user) {
    return res.status(404).json({ error: 'User not found' });
  }
  res.json({ success: true, user: db.safeUser(user) });
});

app.post('/api/check', (req, res) => {
  const { type, value } = req.body || {};
  let result;
  if (type === 'phone') {
    result = engine.checkPhone(value, db.getReports());
  } else if (type === 'message') {
    result = engine.checkMessage(value);
  } else if (type === 'url') {
    result = engine.checkUrl(value, db.getReports());
  } else {
    return res.status(400).json({ error: 'Invalid check type' });
  }
  if (result.invalid) {
    return res.status(400).json({ error: 'Please provide a valid input' });
  }
  result.actions = engine.actionsFor(result.level);
  res.json({ success: true, ...result });
});

app.post('/api/check/screenshot', upload.single('file'), (req, res) => {
  const result = engine.checkScreenshot(req.file);
  result.actions = engine.actionsFor(result.level);
  result.imageUrl = req.file ? '/uploads/' + req.file.filename : null;
  res.json({ success: true, ...result });
});

app.post('/api/reports', upload.single('evidence'), (req, res) => {
  const { number, category, description, info, reportedBy } = req.body || {};
  if (!number || !String(number).trim()) {
    return res.status(400).json({ error: 'number is required' });
  }
  const report = db.addReport({
    number: String(number).trim(),
    category: category || 'other',
    description: description || '',
    info: Array.isArray(info) ? info : info ? [info] : [],
    evidence: req.file ? '/uploads/' + req.file.filename : null,
    reportedBy: String(reportedBy || '').trim() || null,
    status: 'pending'
  });
  res.status(201).json({ success: true, id: report.id });
});

app.get('/api/reports', (req, res) => {
  const limit = parseInt(req.query.limit, 10) || 50;
  const list = db.getReports()
    .slice(0, limit)
    .map((r) => ({ id: r.id, number: r.number, category: r.category, description: r.description, info: r.info, status: r.status, reportedBy: r.reportedBy || null, createdAt: r.createdAt }));
  res.json({ success: true, count: list.length, reports: list });
});

app.get('/api/stats', (req, res) => {
  const reports = db.getReports();
  const today = new Date().toISOString().slice(0, 10);
  const reportsToday = reports.filter((r) => (r.createdAt || '').slice(0, 10) === today).length;
  const categories = {};
  reports.forEach((r) => {
    categories[r.category] = (categories[r.category] || 0) + 1;
  });
  const topCategory = Object.entries(categories).sort((a, b) => b[1] - a[1])[0];
  res.json({
    success: true,
    stats: {
      reportsToday,
      totalReports: reports.length,
      totalUsers: db.getUsers().length,
      topCategory: topCategory ? topCategory[0] : 'other',
      categories
    }
  });
});

app.get('/api/scams', (req, res) => {
  res.json({ success: true, scams: engine.COMMON_SCAMS });
});

app.listen(PORT, () => {
  console.log('ScamShield PK server running on http://localhost:' + PORT);
});
