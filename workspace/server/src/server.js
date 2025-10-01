require('dotenv').config();
const express = require('express');
const path = require('path');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { db, init } = require('./db');

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'dev_secret_change_me';

init();

app.use(cors());
app.use(express.json());

function generateToken(user) {
  return jwt.sign({ userId: user.id, email: user.email }, JWT_SECRET, { expiresIn: '7d' });
}

function authMiddleware(req, res, next) {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : null;
  if (!token) {
    return res.status(401).json({ error: 'Missing token' });
  }
  try {
    const payload = jwt.verify(token, JWT_SECRET);
    req.userId = payload.userId;
    next();
  } catch (e) {
    return res.status(401).json({ error: 'Invalid token' });
  }
}

// Auth routes
app.post('/api/auth/register', (req, res) => {
  const { email, password } = req.body || {};
  if (!email || !password || password.length < 6) {
    return res.status(400).json({ error: 'Email and 6+ char password required' });
  }
  const passwordHash = bcrypt.hashSync(password, 10);
  const stmt = db.prepare('INSERT INTO users(email, password_hash) VALUES(?, ?)');
  stmt.run(String(email).toLowerCase(), passwordHash, function(err) {
    if (err) {
      if (err && err.message && err.message.includes('UNIQUE')) {
        return res.status(409).json({ error: 'Email already in use' });
      }
      return res.status(500).json({ error: 'Failed to create user' });
    }
    const user = { id: this.lastID, email: String(email).toLowerCase() };
    const token = generateToken(user);
    return res.json({ token, user });
  });
});

app.post('/api/auth/login', (req, res) => {
  const { email, password } = req.body || {};
  if (!email || !password) {
    return res.status(400).json({ error: 'Email and password required' });
  }
  db.get(
    'SELECT id, email, password_hash FROM users WHERE email = ?',
    [String(email).toLowerCase()],
    (err, row) => {
      if (err) {
        return res.status(500).json({ error: 'Database error' });
      }
      if (!row) {
        return res.status(401).json({ error: 'Invalid credentials' });
      }
      const isValid = bcrypt.compareSync(String(password), row.password_hash);
      if (!isValid) {
        return res.status(401).json({ error: 'Invalid credentials' });
      }
      const user = { id: row.id, email: row.email };
      const token = generateToken(user);
      return res.json({ token, user });
    }
  );
});

// Tasks routes
app.get('/api/tasks', authMiddleware, (req, res) => {
  db.all(
    'SELECT id, title, completed, created_at, updated_at FROM tasks WHERE user_id = ? ORDER BY id DESC',
    [req.userId],
    (err, rows) => {
      if (err) {
        return res.status(500).json({ error: 'Database error' });
      }
      const tasks = (rows || []).map(r => ({
        id: r.id,
        title: r.title,
        completed: !!r.completed,
        createdAt: r.created_at,
        updatedAt: r.updated_at
      }));
      res.json(tasks);
    }
  );
});

app.post('/api/tasks', authMiddleware, (req, res) => {
  const { title, completed } = req.body || {};
  if (!title || typeof title !== 'string' || !title.trim()) {
    return res.status(400).json({ error: 'Title is required' });
  }
  const completedInt = completed ? 1 : 0;
  const stmt = db.prepare('INSERT INTO tasks(user_id, title, completed) VALUES(?, ?, ?)');
  stmt.run(req.userId, title.trim(), completedInt, function(err) {
    if (err) {
      return res.status(500).json({ error: 'Failed to create task' });
    }
    db.get('SELECT id, title, completed, created_at, updated_at FROM tasks WHERE id = ?', [this.lastID], (err2, row) => {
      if (err2) {
        return res.status(500).json({ error: 'Database error' });
      }
      return res.status(201).json({
        id: row.id,
        title: row.title,
        completed: !!row.completed,
        createdAt: row.created_at,
        updatedAt: row.updated_at
      });
    });
  });
});

app.put('/api/tasks/:id', authMiddleware, (req, res) => {
  const taskId = Number(req.params.id);
  if (!Number.isInteger(taskId)) {
    return res.status(400).json({ error: 'Invalid task id' });
  }
  const { title, completed } = req.body || {};
  db.get('SELECT id FROM tasks WHERE id = ? AND user_id = ?', [taskId, req.userId], (err, row) => {
    if (err) {
      return res.status(500).json({ error: 'Database error' });
    }
    if (!row) {
      return res.status(404).json({ error: 'Task not found' });
    }
    const fields = [];
    const values = [];
    if (typeof title === 'string' && title.trim()) {
      fields.push('title = ?');
      values.push(title.trim());
    }
    if (typeof completed === 'boolean') {
      fields.push('completed = ?');
      values.push(completed ? 1 : 0);
    }
    if (fields.length === 0) {
      return res.status(400).json({ error: 'No valid fields to update' });
    }
    fields.push("updated_at = datetime('now')");
    const sql = `UPDATE tasks SET ${fields.join(', ')} WHERE id = ?`;
    values.push(taskId);
    db.run(sql, values, function(updateErr) {
      if (updateErr) {
        return res.status(500).json({ error: 'Failed to update task' });
      }
      db.get('SELECT id, title, completed, created_at, updated_at FROM tasks WHERE id = ?', [taskId], (err2, updated) => {
        if (err2) {
          return res.status(500).json({ error: 'Database error' });
        }
        return res.json({
          id: updated.id,
          title: updated.title,
          completed: !!updated.completed,
          createdAt: updated.created_at,
          updatedAt: updated.updated_at
        });
      });
    });
  });
});

app.delete('/api/tasks/:id', authMiddleware, (req, res) => {
  const taskId = Number(req.params.id);
  if (!Number.isInteger(taskId)) {
    return res.status(400).json({ error: 'Invalid task id' });
  }
  db.run('DELETE FROM tasks WHERE id = ? AND user_id = ?', [taskId, req.userId], function(err) {
    if (err) {
      return res.status(500).json({ error: 'Failed to delete task' });
    }
    if (this.changes === 0) {
      return res.status(404).json({ error: 'Task not found' });
    }
    return res.status(204).send();
  });
});

// Serve static frontend
const clientDir = path.join(__dirname, '../../client');
app.use(express.static(clientDir));
app.get('*', (req, res, next) => {
  if (req.path.startsWith('/api/')) {
    return next();
  }
  res.sendFile(path.join(clientDir, 'index.html'));
});

app.listen(PORT, () => {
  console.log(`Server running at http://localhost:${PORT}`);
});