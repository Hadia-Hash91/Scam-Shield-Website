const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const DATA_FILE = path.join(__dirname, '..', 'data', 'db.json');

let cache = null;

function seed() {
  const now = Date.now();
  const day = 24 * 60 * 60 * 1000;
  const iso = (offset) => new Date(now - offset).toISOString();

  return {
    users: [],
    reports: [
      { id: 'r1', number: '03001234567', category: 'bank', description: 'Calls claiming my bank account is blocked and asking for OTP.', info: ['otp'], evidence: null, status: 'pending', createdAt: iso(1 * 60 * 60 * 1000) },
      { id: 'r2', number: '03112345678', category: 'lottery', description: 'SMS says I won a prize and must pay a processing fee to claim it.', info: ['money'], evidence: null, status: 'pending', createdAt: iso(2 * 60 * 60 * 1000) },
      { id: 'r3', number: '03223456789', category: 'job', description: 'WhatsApp job offer asking for registration fee and CNIC copy.', info: ['cnic', 'money'], evidence: null, status: 'pending', createdAt: iso(3 * 60 * 60 * 1000) },
      { id: 'r4', number: '03334567890', category: 'courier', description: 'Parcel delivery scam, asking to pay customs charges on WhatsApp.', info: ['money'], evidence: null, status: 'pending', createdAt: iso(5 * 60 * 60 * 1000) },
      { id: 'r5', number: '03445678901', category: 'other', description: 'Unknown number asking for bank details for a "refund".', info: ['bank'], evidence: null, status: 'pending', createdAt: iso(day) },
      { id: 'r6', number: 'www.pay-verify.top', category: 'bank', description: 'Fake bank login page asking for credentials.', info: ['otp', 'bank'], evidence: null, status: 'pending', createdAt: iso(day * 2) },
      { id: 'r7', number: '03335555555', category: 'lottery', description: 'Claimed I won an international lottery I never entered.', info: ['otp'], evidence: null, status: 'pending', createdAt: iso(day * 3) }
    ]
  };
}

function read() {
  if (cache) return cache;
  if (!fs.existsSync(DATA_FILE)) {
    cache = seed();
    write(cache);
  } else {
    cache = JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'));
  }
  return cache;
}

function write(data) {
  cache = data;
  fs.mkdirSync(path.dirname(DATA_FILE), { recursive: true });
  fs.writeFileSync(DATA_FILE, JSON.stringify(data, null, 2));
}

function save() {
  write(cache || read());
}

function genId() {
  return crypto.randomBytes(8).toString('hex');
}

function getUsers() {
  return read().users;
}

function getReports() {
  return read().reports;
}

function addUser(user) {
  const users = getUsers();
  user.id = user.id || genId();
  user.createdAt = user.createdAt || new Date().toISOString();
  users.push(user);
  save();
  return user;
}

function addReport(report) {
  const reports = getReports();
  report.id = report.id || genId();
  report.createdAt = report.createdAt || new Date().toISOString();
  reports.unshift(report);
  save();
  return report;
}

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(String(password), salt, 64).toString('hex');
  return salt + ':' + hash;
}

function verifyPassword(password, stored) {
  try {
    const [salt, hash] = String(stored).split(':');
    const test = crypto.scryptSync(String(password), salt, 64).toString('hex');
    return crypto.timingSafeEqual(Buffer.from(hash, 'hex'), Buffer.from(test, 'hex'));
  } catch (e) {
    return false;
  }
}

function safeUser(user) {
  return { id: user.id, fullName: user.fullName, email: user.email, createdAt: user.createdAt };
}

module.exports = { read, write, save, genId, getUsers, getReports, addUser, addReport, hashPassword, verifyPassword, safeUser };
