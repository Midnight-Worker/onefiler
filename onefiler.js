const express = require('express');
const mysql = require('mysql2/promise');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const cors = require('cors');

const app = express();

app.use(cors());
app.use(express.json());

const JWT_SECRET = 'lokales_test_geheimnis';

const db = mysql.createPool({
    host: 'localhost',
    user: 'root',
    password: '',
    database: 'new'
});

app.post('/register', async (req, res) => {
    const name = req.body.name;
    const email = req.body.email;
    const password = req.body.password;

    const passwordHash = await bcrypt.hash(password, 12);

    const [result] = await db.query(
        'INSERT INTO users (name, email, password) VALUES (?, ?, ?)',
        [name, email, passwordHash]
    );

    res.json({
        message: 'User registriert',
        user: {
            id: result.insertId,
            name: name,
            email: email
        }
    });
});

app.post('/login', async (req, res) => {
    const email = req.body.email;
    const password = req.body.password;

    const [users] = await db.query(
        'SELECT * FROM users WHERE email = ?',
        [email]
    );

    const user = users[0];

    if (!user) {
        return res.status(401).json({
            message: 'Login fehlgeschlagen'
        });
    }

    const passwordIsValid = await bcrypt.compare(password, user.password);

    if (!passwordIsValid) {
        return res.status(401).json({
            message: 'Login fehlgeschlagen'
        });
    }

    const token = jwt.sign(
        {
            id: user.id,
            email: user.email
        },
        JWT_SECRET,
        {
            expiresIn: '1h'
        }
    );

    res.json({
        message: 'Login erfolgreich',
        token: token,
        user: {
            id: user.id,
            name: user.name,
            email: user.email
        }
    });
});

function requireAuth(req, res, next) {
    const authHeader = req.headers.authorization;

    if (!authHeader) {
        return res.status(401).json({
            message: 'Kein Token vorhanden'
        });
    }

    const token = authHeader.split(' ')[1];

    if (!token) {
        return res.status(401).json({
            message: 'Token fehlt'
        });
    }

    try {
        const decoded = jwt.verify(token, JWT_SECRET);

        req.user = decoded;

        next();
    } catch (error) {
        return res.status(401).json({
            message: 'Token ungültig oder abgelaufen'
        });
    }
}

app.get('/users', requireAuth, async (req, res) => {
    const [users] = await db.query(
        'SELECT id, name, email FROM users'
    );

    res.json(users);
});

app.get('/me', requireAuth, (req, res) => {
    res.json({
        message: 'Du bist eingeloggt',
        user: req.user
    });
});

app.listen(3000, () => {
    console.log('Server läuft auf http://localhost:3000');
});