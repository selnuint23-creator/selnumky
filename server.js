const express = require('express');
const cors = require('cors');
const multer = require('multer');
const bcrypt = require('bcryptjs');
const fs = require('fs');
const path = require('path');
const { v4: uuidv4 } = require('uuid');

const app = express();
const PORT = process.env.PORT || 3000;

// ====== ADMIN CREDENTIALS ======
const ADMIN_EMAIL = "marianneshenrie@gmail.com";
const ADMIN_PASSWORD = "Deno@2026";
const ADMIN_TOKEN = "selnu-admin-secret-token-2026";
// ===============================

app.use(cors({ origin: true }));
app.use(express.json());
app.use('/uploads', express.static(path.join(__dirname, 'uploads')));

const dataDir = path.join(__dirname, 'data');
const uploadsDir = path.join(__dirname, 'uploads');
if (!fs.existsSync(dataDir)) fs.mkdirSync(dataDir);
if (!fs.existsSync(uploadsDir)) fs.mkdirSync(uploadsDir);

const USERS_FILE = path.join(dataDir, 'users.json');
const LOGINS_FILE = path.join(dataDir, 'logins.json');
const UPLOADS_FILE = path.join(dataDir, 'uploads.json');
const VERIFICATIONS_FILE = path.join(dataDir, 'verifications.json');

function readJSON(file) {
  try {
    if (!fs.existsSync(file)) return [];
    return JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch {
    return [];
  }
}

function writeJSON(file, data) {
  fs.writeFileSync(file, JSON.stringify(data, null, 2));
}

const storage = multer.diskStorage({
  destination: (req, file, cb) => cb(null, uploadsDir),
  filename: (req, file, cb) => {
    const ext = path.extname(file.originalname);
    cb(null, `\( {uuidv4()} \){ext}`);
  }
});

const upload = multer({
  storage,
  limits: { fileSize: 50 * 1024 * 1024 }, // 50MB for videos
  fileFilter: (req, file, cb) => {
    if (file.mimetype.startsWith('image/') || file.mimetype.startsWith('video/')) {
      cb(null, true);
    } else {
      cb(new Error('Only images and videos allowed'));
    }
  }
});

function requireAdmin(req, res, next) {
  const authHeader = req.headers.authorization;
  if (!authHeader || authHeader !== `Bearer ${ADMIN_TOKEN}`) {
    return res.status(401).json({ message: 'Unauthorized. Please login as admin.' });
  }
  next();
}

// ========== ROUTES ==========

app.post('/api/apply', async (req, res) => {
  try {
    const { fullName, age, email, password, phone, contentType, about } = req.body;

    if (!fullName || !age || !email || !password || !phone) {
      return res.status(400).json({ message: 'Missing required fields' });
    }
    if (Number(age) < 18) {
      return res.status(400).json({ message: 'You must be 18 or older' });
    }

    const users = readJSON(USERS_FILE);
    if (users.find(u => u.email.toLowerCase() === email.toLowerCase())) {
      return res.status(400).json({ message: 'Email already registered' });
    }

    const hashed = await bcrypt.hash(password, 10);
    const newUser = {
      id: uuidv4(),
      fullName,
      age: Number(age),
      email: email.toLowerCase(),
      password: hashed,
      phone,
      contentType: contentType || '',
      about: about || '',
      createdAt: new Date().toISOString()
    };

    users.push(newUser);
    writeJSON(USERS_FILE, users);

    res.json({ message: 'Application submitted successfully! Please sign in and complete verification.' });
  } catch (err) {
    console.error(err);
    res.status(500).json({ message: 'Server error' });
  }
});

app.post('/api/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    const users = readJSON(USERS_FILE);
    const user = users.find(u => u.email === (email || '').toLowerCase());

    if (!user || !(await bcrypt.compare(password, user.password))) {
      return res.status(401).json({ message: 'Invalid email or password' });
    }

    const logins = readJSON(LOGINS_FILE);
    logins.unshift({
      email: user.email,
      time: new Date().toISOString(),
      ip: req.headers['x-forwarded-for'] || req.socket.remoteAddress || '-'
    });
    writeJSON(LOGINS_FILE, logins.slice(0, 500));

    res.json({
      message: 'Login successful',
      user: {
        id: user.id,
        name: user.fullName,
        email: user.email
      }
    });
  } catch (err) {
    console.error(err);
    res.status(500).json({ message: 'Server error' });
  }
});

// Upload photo
app.post('/api/upload', upload.single('photo'), (req, res) => {
  try {
    if (!req.file) return res.status(400).json({ message: 'No file uploaded' });

    const email = req.body.email || 'unknown';
    const uploads = readJSON(UPLOADS_FILE);

    const record = {
      id: uuidv4(),
      email,
      filename: req.file.filename,
      url: `\( {req.protocol}:// \){req.get('host')}/uploads/${req.file.filename}`,
      time: new Date().toISOString()
    };

    uploads.unshift(record);
    writeJSON(UPLOADS_FILE, uploads);

    res.json({ message: 'Picture uploaded successfully!', url: record.url });
  } catch (err) {
    console.error(err);
    res.status(500).json({ message: 'Upload failed' });
  }
});

// Verification (Interview + Video)
app.post('/api/verify', upload.single('video'), (req, res) => {
  try {
    if (!req.file) return res.status(400).json({ message: 'Verification video is required' });

    const { email, experience, comfort, reason } = req.body;

    const verifications = readJSON(VERIFICATIONS_FILE);

    const record = {
      id: uuidv4(),
      email: email || 'unknown',
      experience: experience || '',
      comfort: comfort || '',
      reason: reason || '',
      videoFilename: req.file.filename,
      videoUrl: `\( {req.protocol}:// \){req.get('host')}/uploads/${req.file.filename}`,
      time: new Date().toISOString()
    };

    verifications.unshift(record);
    writeJSON(VERIFICATIONS_FILE, verifications);

    res.json({ message: 'Verification submitted successfully! We will review it soon.' });
  } catch (err) {
    console.error(err);
    res.status(500).json({ message: 'Verification failed' });
  }
});

// ========== ADMIN ROUTES ==========

app.post('/api/admin/login', (req, res) => {
  const { email, password } = req.body;
  if (email === ADMIN_EMAIL && password === ADMIN_PASSWORD) {
    return res.json({ message: 'Admin login successful', token: ADMIN_TOKEN });
  }
  res.status(401).json({ message: 'Invalid admin email or password' });
});

app.get('/api/admin/logins', requireAdmin, (req, res) => {
  res.json(readJSON(LOGINS_FILE));
});

app.get('/api/admin/users', requireAdmin, (req, res) => {
  const users = readJSON(USERS_FILE).map(u => {
    const { password, ...safe } = u;
    return safe;
  });
  res.json(users);
});

app.get('/api/admin/uploads', requireAdmin, (req, res) => {
  res.json(readJSON(UPLOADS_FILE));
});

app.get('/api/admin/verifications', requireAdmin, (req, res) => {
  res.json(readJSON(VERIFICATIONS_FILE));
});

app.get('/', (req, res) => {
  res.json({ status: 'Selnu backend is running' });
});

app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
});
