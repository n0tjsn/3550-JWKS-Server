const sqlite = require("sqlite3").verbose(); // SQLite database for storing

//Create and/or open database for private keys based on provided table schema
const db = new sqlite.Database("totally_not_my_privateKeys.db");
const dbQuery = `
  CREATE TABLE IF NOT EXISTS keys(
    kid INTEGER PRIMARY KEY AUTOINCREMENT,
    key BLOB NOT NULL,
    exp INTEGER NOT NULL
)`;

// const userDB = new sqlite.Database("users.db");
const usersQuery = `
    CREATE TABLE IF NOT EXISTS users(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT NOT NULL UNIQUE,
        password_hash TEXT NOT NULL,
        email TEXT UNIQUE,
        date_registered TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        last_login TIMESTAMP      
)`;

// const authDB = new sqlite.Database("auth_logs.db");
const authQuery = `
    CREATE TABLE IF NOT EXISTS auth_logs(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        request_ip TEXT NOT NULL,
        request_timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        user_id INTEGER,  
        FOREIGN KEY(user_id) REFERENCES users(id)
)`;

db.exec(dbQuery);
db.exec(usersQuery);
db.exec(authQuery);

module.exports = { db };
