// Import Node.js modules
const express = require("express"); // Framework for HTTP server
const app = express();
const jwt = require("jsonwebtoken"); // Generates JWTs
const sqlite = require("sqlite3").verbose(); // SQLite database for storing
const argon = require("argon2");
const crypto = require("crypto"); // Public key generation
const {
  validKey,
  expiredKey,
  anotherKey,
  allKeys,
  aesEncrypt,
  aesDecrypt,
} = require("./keys"); // Imports keys and key encryption functions
const { db } = require("./tables.js"); // Imports table schema and declarations
app.use(express.json());
app.set("trust proxy", true);

// Prepare SQL query to safely insert data into database without potential for SQL intection
const insertQuery = db.prepare("INSERT INTO keys (key, exp) VALUES (?, ?)");

// Write all private keys and expiry to database. The kid is incremented automatically from 1
allKeys.forEach((k) => {
  insertQuery.run(aesEncrypt(k.privateKey), k.exp, (err) => {
    if (err)
      return res.status(500).send("ERROR: Failed to insert key to database");
  });
});

// Prepare SQL query to safely register user accounts by adding username, email, and hashed password into database
const registerQuery = db.prepare(
  "INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)",
);

// Register endpoint: create new users using details from request body
app.post("/register", async (req, res) => {
  try {
    // Read username and email from request body
    const { username, email } = req.body;

    // Ensures request body contains a username and email
    if (!username || !email)
      return res.status(400).send("ERROR: Must provide username and email");

    const plainPassword = crypto.randomUUID(); // Generate random UUID password
    const hashedPassword = await argon.hash(plainPassword); // Hash the password with Argon2

    // Write user information to database
    registerQuery.run(username, email, hashedPassword, (err) => {
      if (err) {
        return res.status(500).send("ERROR: Failed to add user to database");
      }
      res.status(201).send({ password: plainPassword }); // Return plain password in JSON format
    });
  } catch (error) {
    res.status(500).send("ERROR: Failed to register user");
  }
});

// Ensures that only GET requests are allowed for /jwks
app.all("/.well-known/jwks.json", (req, res, next) => {
  if (req.method !== "GET") {
    return res.status(405).send("Method Not Allowed");
  }
  next();
});

// JWKS endpoint: returns non-expired RSA keys from database
app.get("/.well-known/jwks.json", (req, res) => {
  const now = Math.floor(Date.now() / 1000); // Timestamp for the current time to compare with exp
  const getQuery = db.prepare("SELECT * FROM keys WHERE exp > ?"); // Prepare query to safely read all keys where exp is greater than the current time (i.e not expired yet)

  try {
    // Runs the query based on the current time
    getQuery.all([now], (err, rows) => {
      if (err) {
        return res.status(500).send("ERROR: Failed to issue key set");
      }
      try {
        // Creates new public key from the returned private key and adds it to valid
        const validKeys = rows.map((row) => ({
          ...crypto.createPublicKey(aesDecrypt(row.key)).export({
            format: "jwk",
          }),
          use: "sig",
          alg: "RS256",
          kid: String(row.kid),
        }));
        // Respond with JSON containing valid JWKs
        res.json({ keys: validKeys });
      } catch (error) {
        res.status(500).send("ERROR: Failed to issue key set");
      }
    });
  } catch (error) {
    // Catches error and returns JSON containing error message
    res.status(500).send("ERROR: Failed to issue key set");
  }
});

// Ensures that only POST requests are allowed for /auth
app.all("/auth", (req, res, next) => {
  if (req.method !== "POST") {
    return res.status(405).send("Method Not Allowed");
  }
  next();
});

// Prepare SQL query to insert user IP address and ID into database. User ID is found by searching for the given username in users and returning that users ID
const logQuery = db.prepare(
  `INSERT INTO auth_logs (request_ip, user_id) VALUES (?, (SELECT id FROM users WHERE username = ?))`,
);

// Authentication endpoint: issues JWTs from database
app.post("/auth", (req, res) => {
  try {
    const queryExpired = req.query.expired !== undefined; // Checks for existence of "expired" in query to determine if client requested expired token with expired key
    const now = Math.floor(Date.now() / 1000); // Timestamp for the current time to compare with exp
    const ip = req.ip; // IP address of the client making the request
    const username = req.body?.username; // Username from initial POST request.

    // Writes IP address and user ID to database
    logQuery.run(ip, username, (err) => {
      if (err)
        return res.status(500).send("ERROR: Failed to authenticate user");
    });

    const postQuery = queryExpired // Prepare query to read data from database based on when the requested query expired:
      ? "SELECT * FROM keys WHERE exp <= ? LIMIT 1" // If the query is expired, read one expired key.
      : "SELECT * FROM keys WHERE exp > ? LIMIT 1"; // Else (unexpired), read one valid key

    // Runs the query based on the current timestamp (now)
    db.get(postQuery, [now], (err, row) => {
      if (err || !row)
        return res.status(500).send("ERROR: Failed to issue token");

      // Generates signed JWT with algorithm, key, and expiration timestamp
      try {
        const token = jwt.sign({ sub: "Lorem Ipsum" }, aesDecrypt(row.key), {
          algorithm: "RS256",
          keyid: String(row.kid),
          expiresIn: row.exp - now,
        });
        res.json({ token });
      } catch (error) {
        res.status(500).send("ERROR: Failed to issue token");
      }
    });
  } catch (error) {
    res.status(500).send("ERROR: Failed to issue token");
  }
});

// Exports API
module.exports = {
  app,
  validKey,
  expiredKey,
  anotherKey,
  db,
  aesDecrypt,
  aesEncrypt,
};
