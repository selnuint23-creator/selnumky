const express = require('express');
const cors = require('cors');
const multer = require('multer');
const bcrypt = require('bcryptjs');
const fs = require('fs');
const path = require('path');
const { v4: uuidv4 } = require('uuid');

const app = express();
const PORT = process.env.PORT || 3000;

const ADMIN_EMAIL = "marianneshenrie@gmail.com";
const ADMIN_PASSWORD = "Deno@2026";
const ADMIN_TOKEN = "selnu-admin-secret-token-2026";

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
const PRIVATE_MSG_FILE = path.join(dataDir, 'private_messages.json');

function readJSON(file) {
  try {
    if (!fs.existsSync(file)) return [];
    return JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch { return []; }
}
function writeJSON(file, data) {
  fs.writeFileSync(file, JSON.stringify(data, null, 2));
}

const storage = multer.diskStorage({
  destination: (req, file, cb) => cb(null, uploadsDir),
  filename: (req, file, cb) => cb(null, `\( {uuidv4()} \){path.extname(file.originalname)}`)
});
const upload = multer({
  storage,
  limits: { fileSize: 40 * 1024 * 1024 },
  fileFilter: (req, file, cb) => {
    if (file.mimetype.startsWith('image/') || file.mimetype.startsWith('video/')) cb(null, true);
    else cb(new Error('Only images/videos'));
  }
});

function requireAdmin(req, res, next) {
  const auth = req.headers.authorization;
  if (!auth || auth !== `Bearer ${ADMIN_TOKEN}`) {
    return res.status(401).json({ message: 'Unauthorized' });
  }
  next();
}

// ========== ROUTES ==========

app.post('/api/apply', async (req, res) => {
  try {
    const { fullName, age, email, password, phone, contentType } = req.body;
    if (!fullName || !age || !email || !password || !phone) {
      return res.status(400).json({ message: 'Missing fields' });
    }
    if (Number(age) < 18) return res.status(400).json({ message: 'Must be 18+' });

    const users = readJSON(USERS_FILE);
    if (users.find(u => u.email.toLowerCase() === email.toLowerCase())) {
      return res.status(400).json({ message: 'Email already exists' });
    }

    const hashed = await bcrypt.hash(password, 10);
    users.push({
      id: uuidv4(),
      fullName,
      name: fullName,
      age: Number(age),
      email: email.toLowerCase(),
      password: hashed,
      phone,
      contentType: contentType || '',
      createdAt: new Date().toISOString()
    });
    writeJSON(USERS_FILE, users);
    res.json({ message: 'Application submitted! Please sign in.' });
  } catch (err) {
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
      ip: req.headers['x-forwarded-for'] || req.socket.remoteAddress
    });
    writeJSON(LOGINS_FILE, logins.slice(0, 300));

    res.json({
      message: 'Login successful',
      user: { id: user.id, name: user.fullName || user.name, email: user.email }
    });
  } catch (err) {
    res.status(500).json({ message: 'Server error' });
  }
});

// Get all users (for chat list)
app.get('/api/users', (req, res) => {
  const users = readJSON(USERS_FILE).map(u => ({
    id: u.id,
    name: u.fullName || u.name,
    email: u.email
  }));
  res.json(users);
});

// Private messages
app.get('/api/private-messages', (req, res) => {
  const { user1, user2 } = req.query;
  if (!user1 || !user2) return res.json([]);

  const all = readJSON(PRIVATE_MSG_FILE);
  const filtered = all.filter(m =>
    (m.fromId === user1 && m.toId === user2) ||
    (m.fromId === user2 && m.toId === user1)
  );
  res.json(filtered);
});

app.post('/api/private-messages', upload.single('media'), (req, res) => {
  try {
    const { fromId, fromName, toId, text } = req.body;
    if (!fromId || !toId) return res.status(400).json({ message: 'Missing users' });

    const messages = readJSON(PRIVATE_MSG_FILE);
    const msg = {
      id: uuidv4(),
      fromId,
      fromName,
      toId,
      text: text || '',
      time: new Date().toISOString()
    };

    if (req.file) {
      msg.mediaUrl = `\( {req.protocol}:// \){req.get('host')}/uploads/${req.file.filename}`;
      msg.mediaType = req.file.mimetype;
    }

    messages.push(msg);
    writeJSON(PRIVATE_MSG_FILE, messages.slice(-500));
    res.json({ message: 'Sent' });
  } catch (err) {
    res.status(500).json({ message: 'Failed' });
  }
});

// Old upload (still works)
app.post('/api/upload', upload.single('photo'), (req, res) => {
  try {
    if (!req.file) return res.status(400).json({ message: 'No file' });
    const email = req.body.email || 'unknown';
    const uploads = readJSON(UPLOADS_FILE);
    const record = {
      id: uuidv4(),
      email,
      url: `\( {req.protocol}:// \){req.get('host')}/uploads/${req.file.filename}`,
      time: new Date().toISOString()
    };
    uploads.unshift(record);
    writeJSON(UPLOADS_FILE, uploads);
    res.json({ message: 'Uploaded', url: record.url });
  } catch {
    res.status(500).json({ message: 'Upload failed' });
  }
});

// Admin
app.post('/api/admin/login', (req, res) => {
  const { email, password } = req.body;
  if (email === ADMIN_EMAIL && password === ADMIN_PASSWORD) {
    return res.json({ token: ADMIN_TOKEN });
  }
  res.status(401).json({ message: 'Wrong credentials' });
});

app.get('/api/admin/logins', requireAdmin, (req, res) => res.json(readJSON(LOGINS_FILE)));
app.get('/api/admin/users', requireAdmin, (req, res) => {
  res.json(readJSON(USERS_FILE).map(({ password, ...u }) => u));
});
app.get('/api/admin/uploads', requireAdmin, (req, res) => res.json(readJSON(UPLOADS_FILE)));

app.get('/', (req, res) => res.json({ status: 'Selnu backend running' }));

app.listen(PORT, () => console.log('Server running on', PORT));
