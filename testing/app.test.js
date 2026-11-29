const request = require("supertest");
const jwt = require("jsonwebtoken");
const fs = require("fs");
const argon = require("argon2");
const {
  app,
  validKey,
  expiredKey,
  db,
  aesDecrypt,
  aesEncrypt,
} = require("../app.js");

describe("SQLite Database", () => {
  test("SQLite database is created", async () => {
    expect(fs.existsSync("totally_not_my_privateKeys.db")).toBe(true);
  });

  test("keys table is not empty on start", async () => {
    const row = await new Promise((resolve, reject) => {
      db.get("SELECT 1 FROM keys LIMIT 1", (err, result) => {
        if (err) reject(err);
        else resolve(result);
      });
    });
    expect(row).not.toBeUndefined();
  });

  test("user table is empty on start", async () => {
    const row = await new Promise((resolve, reject) => {
      db.get("SELECT 1 FROM users LIMIT 1", (err, result) => {
        if (err) reject(err);
        else resolve(result);
      });
    });
    expect(row).toBeUndefined();
  });

  test("auth_log table is empty on start", async () => {
    const row = await new Promise((resolve, reject) => {
      db.get("SELECT 1 FROM auth_logs LIMIT 1", (err, result) => {
        if (err) reject(err);
        else resolve(result);
      });
    });
    expect(row).toBeUndefined();
  });
});

describe("JWKS endpoint", () => {
  test("GET returns status code 200 when response successfully sends", async () => {
    const res = await request(app).get("/.well-known/jwks.json"); // sends GET request
    expect(res.status).toBe(200); // expects response to return 200 OK code
  });

  test("GET returns status code 500 when response fails to send ", async () => {
    const mockJSON = jest
      .spyOn(app.response, "json")
      .mockImplementationOnce(() => {
        throw new Error("Simulated response failure");
      });

    const res = await request(app).get("/.well-known/jwks.json"); // sends GET request
    expect(res.status).toBe(500); // expects response to return 500 error code

    // restore res.json to original function
    mockJSON.mockRestore();
  });

  test("GET returns JWKS array", async () => {
    const res = await request(app).get("/.well-known/jwks.json");
    expect(Array.isArray(res.body.keys)).toBe(true); // expects response (JWKS) to be an array
  });

  test("JWKS only contains unexpired keys", async () => {
    const now = Math.floor(Date.now() / 1000);
    const rows = await new Promise((resolve, reject) => {
      db.all("SELECT kid FROM keys WHERE exp > ?", [now], (err, r) =>
        err ? reject(err) : resolve(r),
      );
    });

    const res = await request(app).get("/.well-known/jwks.json");
    const publishedKids = res.body.keys.map((key) => key.kid);

    expect(publishedKids.sort()).toEqual(rows.map((r) => String(r.kid)).sort());
  });

  test("GET returns status code 405 when other methods are used", async () => {
    const res = await request(app).post("/.well-known/jwks.json");
    expect(res.status).toBe(405);
  });
});

describe("AUTH endpoint", () => {
  test("POST returns status code 200 with successful signing", async () => {
    const res = await request(app).post("/auth"); // sends POST request
    expect(res.status).toBe(200);
  });

  test("POST returns error code 500 with failed signing", async () => {
    // simulates an error to throw by replacing jwt.sign with a mock function
    const mockSign = jest.spyOn(jwt, "sign").mockImplementation(() => {
      throw new Error("Simulated signing failure");
    });

    const res = await request(app).post("/auth");
    expect(res.status).toBe(500);

    // restores jwt.sign to original funciton
    mockSign.mockRestore();
  });

  test("POST issues JWT with valid JWKS key when given valid '/auth query", async () => {
    const authRes = await request(app).post("/auth");
    const decoded = jwt.decode(authRes.body.token, { complete: true }); // decodes JWT returned from POST request

    const jwksRes = await request(app).get("/.well-known/jwks.json");
    const jwksKids = jwksRes.body.keys.map((key) => key.kid);

    expect(jwksKids).toContain(decoded.header.kid); // expects jwksKids to contain key ID from decoded JWT
  });

  test("POST issues expired or valid JWT based on given query", async () => {
    const expiredRes = await request(app).post("/auth?expired");
    const expired = jwt.decode(expiredRes.body.token, { complete: true });

    const validRes = await request(app).post("/auth");
    const valid = jwt.decode(validRes.body.token, { complete: true });

    const now = Math.floor(Date.now() / 1000); // gets current timestamp

    expect(expired.payload.exp).toBeLessThan(now); //expects JWT to be expired
    expect(valid.payload.exp).toBeGreaterThan(now); //expects JWT to be expired
  });

  test("Encryption and Decryption functions work properly", async () => {
    const password = "coolpassword2763";
    expect(aesDecrypt(aesEncrypt(password))).toBe(password);
  });

  test("POST returns status code 405 when other methods are used", async () => {
    const validRes = await request(app).get("/auth");
    const expiredRes = await request(app).get("/auth?expired");

    expect(validRes.status).toBe(405);
    expect(expiredRes.status).toBe(405);
  });
});
describe("REGISTER endpoint", () => {
  test("Passwords are properly hashed with Argon2", async () => {
    const user = "lorem";
    const email = "loremipsum@mail.com";
    const res = await request(app).post("/register").send({
      username: user,
      email: email,
    });
    expect(res.status).toBe(201);
    const plainPassword = res.body.password;

    const row = await new Promise((resolve, reject) => {
      db.get(
        "SELECT password_hash FROM users WHERE username = ?",
        [user],
        (err, r) => (err ? reject(err) : resolve(r)),
      );
    });

    expect(row.password_hash).not.toBe(plainPassword); // plain text is not stored
    expect(row.password_hash).toMatch(/^\$argon2/); // Argon2 hashes start with $argon2
  });

  test("POST returns status code 400 if missing username or email", async () => {
    const res1 = await request(app).post("/register").send({
      username: "lorem",
      email: "",
    });
    const res2 = await request(app).post("/register").send({
      username: "",
      email: "loremipsum@mail.com",
    });
    const res3 = await request(app).post("/register").send({
      username: "",
      email: "",
    });

    expect(res1.status).toBe(400);
    expect(res2.status).toBe(400);
    expect(res3.status).toBe(400);
  });
});
