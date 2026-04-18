const express = require('express');
const sqlite3 = require('sqlite3').verbose();
const bcrypt = require('bcryptjs');
const cors = require('cors');
const path = require('path');

const app = express();
const PORT = 3000;

// Middleware
app.use(cors());
app.use(express.json());
app.use(express.static('public')); // لخدمة ملف HTML

// -----------------------------------
// 1. إعداد قاعدة بيانات SQLite
// -----------------------------------
const db = new sqlite3.Database('./database.sqlite', (err) => {
  if (err) console.error('❌ خطأ في قاعدة البيانات:', err.message);
  else console.log('✅ متصل بقاعدة بيانات SQLite');
});

// إنشاء جدول المستخدمين
db.run(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    first_name TEXT NOT NULL,
    last_name TEXT NOT NULL,
    email TEXT UNIQUE NOT NULL,
    password TEXT NOT NULL,
    phone TEXT NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  )
`);

// -----------------------------------
// 2. API Routes (تسجيل الدخول وإنشاء حساب)
// -----------------------------------

// تسجيل مستخدم جديد (Signup)
app.post('/api/signup', async (req, res) => {
  const { firstName, lastName, email, password, phone } = req.body;

  // التحقق من الحقول المطلوبة
  if (!firstName || !lastName || !email || !password || !phone) {
    return res.status(400).json({ success: false, message: 'جميع الحقول مطلوبة' });
  }

  // تشفير كلمة المرور
  const hashedPassword = await bcrypt.hash(password, 10);

  // حفظ في قاعدة البيانات
  db.run(
    `INSERT INTO users (first_name, last_name, email, password, phone) VALUES (?, ?, ?, ?, ?)`,
    [firstName, lastName, email, hashedPassword, phone],
    function (err) {
      if (err) {
        if (err.message.includes('UNIQUE constraint failed')) {
          return res.status(400).json({ success: false, message: 'البريد الإلكتروني موجود بالفعل' });
        }
        return res.status(500).json({ success: false, message: 'خطأ في الخادم' });
      }
      res.status(201).json({ success: true, message: 'تم إنشاء الحساب بنجاح', userId: this.lastID });
    }
  );
});

// تسجيل الدخول (Login)
app.post('/api/login', (req, res) => {
  const { email, password } = req.body;

  if (!email || !password) {
    return res.status(400).json({ success: false, message: 'البريد الإلكتروني وكلمة المرور مطلوبة' });
  }

  db.get(`SELECT * FROM users WHERE email = ?`, [email], async (err, user) => {
    if (err) return res.status(500).json({ success: false, message: 'خطأ في الخادم' });
    if (!user) return res.status(401).json({ success: false, message: 'البريد الإلكتروني أو كلمة المرور غير صحيحة' });

    // مقارنة كلمة المرور
    const isMatch = await bcrypt.compare(password, user.password);
    if (!isMatch) return res.status(401).json({ success: false, message: 'البريد الإلكتروني أو كلمة المرور غير صحيحة' });

    // إرجاع بيانات المستخدم (بدون كلمة المرور)
    res.json({
      success: true,
      message: 'تم تسجيل الدخول بنجاح',
      user: {
        id: user.id,
        fullName: `${user.first_name} ${user.last_name}`,
        email: user.email
      }
    });
  });
});

// -----------------------------------
// 3. تشغيل السيرفر
// -----------------------------------
app.listen(PORT, () => {
  console.log(`🚀 السيرفر يعمل على: http://localhost:${PORT}`);
});