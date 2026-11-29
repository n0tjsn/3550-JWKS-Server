require("dotenv").config({ path: require("path").join(__dirname, ".env") });
const crypto = require("crypto"); // JWK and keyID
// Generates RSA key pairs
function generateKey(expiration) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("rsa", {
    modulusLength: 2048, // key size
    publicKeyEncoding: {
      type: "spki", //public key encoding scheme
      format: "pem", // formats key as Base64 string
    },
    privateKeyEncoding: {
      type: "pkcs1", // private key encoding scheme
      format: "pem",
    },
  });

  // Key ID for identifying RSA keys
  const kid = crypto.randomUUID();

  // Creates JWK fron public key
  const jwk = crypto.createPublicKey(publicKey).export({
    format: "jwk",
  });
  jwk.use = "sig"; // signature
  jwk.alg = "RS256"; // signing algorithm
  jwk.kid = kid; // key ID

  return {
    // returns key with various attributes
    kid: kid,
    publicKey: publicKey,
    privateKey: privateKey,
    jwk: jwk,
    exp: expiration,
  };
}

// Hashes secret NOT_MY_KEY to ensure secret key is long enough (32 bytes)
const secretkey = crypto
  .createHash("sha256")
  .update(process.env.NOT_MY_KEY)
  .digest();

// Encrypts private key
function aesEncrypt(text) {
  const iv = crypto.randomBytes(16); // Generates unique initialization vectors
  const cipher = crypto.createCipheriv("aes-256-cbc", secretkey, iv); // Encrypts key using algorithm, secret key, and initializatin vector
  return Buffer.concat([iv, cipher.update(text, "utf8"), cipher.final()]); // Returns IV and encrypted key as blob
}

// Decrypts private key
function aesDecrypt(blob) {
  // Decrypts key using algorithm, secret key, and IV (the first 16 characters of the blob)
  const decipher = crypto.createDecipheriv(
    "aes-256-cbc",
    secretkey,
    blob.subarray(0, 16),
  );
  // Returns decrypted key from blob back to a string
  return Buffer.concat([
    decipher.update(blob.subarray(16)),
    decipher.final(),
  ]).toString("utf8");
}

// Timestamp in seconds
const now = Math.floor(Date.now() / 1000);
const offsetHour = 3600;

// Generate three keys, one valid and two invalid, and stores them in an array of keys.
const validKey = generateKey(now + offsetHour);
const expiredKey = generateKey(now - offsetHour);
const anotherKey = generateKey(now + offsetHour * 2);
const allKeys = [validKey, expiredKey, anotherKey];

// Exports keys and key arrays
module.exports = {
  validKey,
  expiredKey,
  anotherKey,
  allKeys,
  aesEncrypt,
  aesDecrypt,
};
