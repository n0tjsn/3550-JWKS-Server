const sqlite = require("sqlite3").verbose(); // SQLite database for storing

const userdb = new sqlite.Database("user_info.db");
const usersQuery = `
    CREATE TABLE IF NOT EXISTS users(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT NOT NULL UNIQUE,
        password_hash TEXT NOT NULL,
        email TEXT UNIQUE,
        date_registered TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        last_login TIMESTAMP      
)`;
userdb.exec(usersQuery);

module.exports = { userdb };
