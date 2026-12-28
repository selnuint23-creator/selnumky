const express = require('express');
const cors = require('cors');
const multer = require('multer');
const bcrypt = require('bcryptjs');
const fs = require('fs');
const path = require('path');
const { v4: uuidv4 } = require('uuid');

const app = express();
const PORT = process.env.PORT || 3000;

// ====== ADMIN ======
const ADMIN_EMAIL = "marianneshenrie@gmail.com";
const ADMIN_PASSWORD = "Deno@2026";
const ADMIN_TOKEN = "selnu-admin-secret-token-2026";

// Middleware
app.use(cors({ origin: true, credentials: true }));
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use('/uploads', express.static(path.join(__dirname, 'uploads')));

// Create folders
const dataDir = path.join(__dirname, 'data');
const uploadsDir = path.join(__dirname, 'uploads');

if (!fs.existsSync(dataDir)) fs.mkdirSync(dataDir, { recursive: true });
if (!fs.existsSync(uploadsDir)) fs.mkdirSync(uploadsDir, { recursive: true });

const USERS_FILE = path.join(dataDir, 'users.json');
const LOGINS_FILE = path.join(dataDir, 'logins.json');
const UPLOADS_FILE = path.join(dataDir, 'uploads.json');
const PRIVATE_MSG_FILE = path.join(dataDir, 'private_messages.json');

// Helpers
function readJSON(file) {
  try {
    if (!fs.existsSync(file)) {
      fs.writeFileSync(file, '[]');
      return [];
    }
    const content = fs.readFileSync(file, 'utf8');
    return JSON.parse(content || '[]');
  } catch (err) {
    console.error('Error reading', file, err.message);
    return [];
  }
}

function writeJSON(file, data) {
  try {
    fs.writeFileSync(file, JSON.stringify(data, null, 2));
  } catch (err) {
    console.error('Error writing', file, err.message);
  }
}

// Multer
const storage = multer.diskStorage({
  destination: (req, file, cb) => cb(null, uploadsDir),
  filename: (req, file, cb) => {
    const ext = path.extname(file.originalname) || '.jpg';
    cb(null, `\( {uuidv4()} \){ext}`);
  }
});

const upload = multer({
  storage,
  limits: { fileSize: 50 * 1024 * 1024 },
  fileFilter: (req, file, cb) => {
    if (file.mimetype.startsWith('image/') || file.mimetype.startsWith('video/')) {
      cb(null, true);
    } else {
      cb(new Error('Only images and videos allowed'));
    }
  }
});

function requireAdmin(req, res, next) {
  const auth = req.headers.authorization;
  if (!auth || auth !== `Bearer ${ADMIN_TOKEN}`) {
    return res.status(401).json({ message: 'Unauthorized' });
  }
  next();
}

// ====================== ROUTES ======================

// Health check
app.get('/', (req, res) => {
  res.json({ 
    status: 'Selnu backend is running',
    time: new Date().toISOString()
  });
});

// APPLY / REGISTER
app.post('/api/apply', async (req, res) => {
  try {
    console.log('Apply request body:', req.body);

    const { fullName, name, age, email, password, phone, contentType, about } = req.body;

    const userName = fullName || name;

    if (!userName || !email || !password) {
      return res.status(400).json({ message: 'Name, email and password are required' });
    }

    if (age && Number(age) < 18) {
      return res.status(400).json({ message: 'You must be 18 or older' });
    }

    const users = readJSON(USERS_FILE);

    const emailLower = email.toLowerCase().trim();
    if (users.find(u => u.email === emailLower)) {
      return res.status(400).json({ message: 'Email already registered' });
    }

    const hashed = await bcrypt.hash(password, 10);

    const newUser = {
      id: uuidv4(),
      fullName: userName,
      name: userName,
      age: age ? Number(age) : null,
      email: emailLower,
      password: hashed,
      phone: phone || '',
      contentType: contentType || '',
      about: about || '',
      createdAt: new Date().toISOString()
    };

    users.push(newUser);
    writeJSON(USERS_FILE, users);

    console.log('New user created:', emailLower);

    res.json({ 
      message: 'Application submitted successfully! You can now sign in.',
      success: true
    });

  } catch (err) {
    console.error('Apply error:', err);
    res.status(500).json({ message: 'Server error during registration' });
  }
});

// LOGIN - FIXED VERSION
app.post('/api/login', async (req, res) => {
  try {
    console.log('Login attempt:', req.body);

    const { email, password } = req.body;

    if (!email || !password) {
      return res.status(400).json({ message: 'Email and password are required' });
    }

    const users = readJSON(USERS_FILE);
    console.log('Total users in database:', users.length);

    const emailLower = email.toLowerCase().trim();
    const user = users.find(u => u.email === emailLower);

    if (!user) {
      console.log('User not found:', emailLower);
      return res.status(401).json({ message: 'Invalid email or password' });
    }

    const isMatch = await bcrypt.compare(password, user.password);

    if (!isMatch) {
      console.log('Wrong password for:', emailLower);
      return res.status(401).json({ message: 'Invalid email or password' });
    }

    // Log the login
    const logins = readJSON(LOGINS_FILE);
    logins.unshift({
      email: user.email,
      time: new Date().toISOString(),
      ip: req.headers['x-forwarded-for'] || req.socket.remoteAddress || 'unknown'
    });
    writeJSON(LOGINS_FILE, logins.slice(0, 300));

    console.log('Login successful:', user.email);

    res.json({
      message: 'Login successful',
      success: true,
      user: {
        id: user.id,
        name: user.fullName || user.name,
        email: user.email
      }
    });

  } catch (err) {
    console.error('Login error:', err);
    res.status(500).json({ message: 'Server error during login' });
  }
});

// Get all users (for chat)
app.get('/api/users', (req, res) => {
  try {
    const users = readJSON(USERS_FILE).map(u => ({
      id: u.id,
      name: u.fullName || u.name || 'User',
      email: u.email
    }));
    res.json(users);
  } catch (err) {
    res.status(500).json([]);
  }
});

// Private Messages
app.get('/api/private-messages', (req, res) => {
  try {
    const { user1, user2 } = req.query;
    if (!user1 || !user2) return res.json([]);

    const all = readJSON(PRIVATE_MSG_FILE);
    const filtered = all.filter(m =>
      (m.fromId === user1 && m.toId === user2) ||
      (m.fromId === user2 && m.toId === user1)
    );
    res.json(filtered);
  } catch (err) {
    res.json([]);
  }
});

app.post('/api/private-messages', upload.single('media'), (req, res) => {
  try {
    const { fromId, fromName, toId, text } = req.body;

    if (!fromId || !toId) {
      return res.status(400).json({ message: 'Missing user information' });
    }

    const messages = readJSON(PRIVATE_MSG_FILE);

    const msg = {
      id: uuidv4(),
      fromId,
      fromName: fromName || 'User',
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

    res.json({ message: 'Message sent', success: true });
  } catch (err) {
    console.error('Send message error:', err);
    res.status(500).json({ message: 'Failed to send message' });
  }
});

// Upload (old endpoint still works)
app.post('/api/upload', upload.single('photo'), (req, res) => {
  try {
    if (!req.file) return res.status(400).json({ message: 'No file uploaded' });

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

    res.json({ message: 'Uploaded successfully', url: record.url });
  } catch (err) {
    res.status(500).json({ message: 'Upload failed' });
  }
});

// ========== ADMIN ==========
app.post('/api/admin/login', (req, res) => {
  const { email, password } = req.body;
  if (email === ADMIN_EMAIL && password === ADMIN_PASSWORD) {
    return res.json({ message: 'Admin login successful', token: ADMIN_TOKEN });
  }
  res.status(401).json({ message: 'Invalid admin credentials' });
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

// Start server
app.listen(PORT, () => {
  console.log(`Selnu backend running on port ${PORT}`);
});
