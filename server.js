const express = require('express');
const sqlite3 = require('sqlite3').verbose();
const bcrypt = require('bcrypt');
const path = require('path');

const app = express();
const port = 3000;

// 1. Connexion à la base de données SQLite
const db = new sqlite3.Database('./database.db', (err) => {
    if (err) {
        console.error("Erreur lors de l'ouverture de la base de données :", err.message);
    } else {
        console.log('Connecté à la base de données SQLite.');
    }
});

// 2. Création de la table utilisateurs
db.run(`CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE,
    password TEXT
)`);

// 3. Middlewares
// Permet de lire les données envoyées par les formulaires (POST)
app.use(express.urlencoded({ extended: true }));
// Sert tous les fichiers (HTML, CSS, JS) directement depuis la racine du projet
app.use(express.static(__dirname));

// 4. Routes de navigation
// Redirige la racine (/) vers login.html pour éviter l'erreur "Cannot GET /"
app.get('/', (req, res) => {
    res.sendFile(path.join(__dirname, 'login.html'));
});

// 5. Logique d'Inscription
app.post('/register', async (req, res) => {
    const { username, password, confirmPassword } = req.body;

    // Vérification simple des mots de passe
    if (password !== confirmPassword) {
        return res.status(400).send("Erreur : Les mots de passe ne correspondent pas. <a href='/registrer.html'>Réessayer</a>");
    }

    try {
        // Hachage du mot de passe (sécurité)
        const hashedPassword = await bcrypt.hash(password, 10);

        // Insertion dans la base de données
        const sql = `INSERT INTO users (username, password) VALUES (?, ?)`;
        db.run(sql, [username, hashedPassword], (err) => {
            if (err) {
                if (err.message.includes('UNIQUE')) {
                    return res.status(400).send("Erreur : Ce nom d'utilisateur est déjà pris. <a href='/registrer.html'>Réessayer</a>");
                }
                return res.status(500).send("Erreur lors de l'inscription.");
            }
            // Succès : Redirection vers la page de login
            res.redirect('/login.html');
        });
    } catch (e) {
        res.status(500).send("Erreur serveur interne.");
    }
});

// 6. Logique de Connexion
app.post('/login', (req, res) => {
    const { username, password } = req.body;

    const sql = `SELECT * FROM users WHERE username = ?`;
    db.get(sql, [username], async (err, user) => {
        if (err) {
            return res.status(500).send("Erreur lors de la recherche de l'utilisateur.");
        }
        
        if (!user) {
            return res.status(401).send("Identifiant inconnu. <a href='/login.html'>Réessayer</a>");
        }

        // Comparaison du mot de passe saisi avec le hachage en base
        const isMatch = await bcrypt.compare(password, user.password);
        if (isMatch) {
            // Ici, vous redirigez vers votre page d'accueil après succès
            res.redirect('/home.html'); 
        } else {
            res.status(401).send("Mot de passe incorrect. <a href='/login.html'>Réessayer</a>");
        }
    });
});

// 7. Lancement du serveur
app.listen(port, () => {
    console.log(`=================================================`);
    console.log(`Serveur démarré sur : http://localhost:${port}`);
    console.log(`Fichiers servis depuis : ${__dirname}`);
    console.log(`=================================================`);
});