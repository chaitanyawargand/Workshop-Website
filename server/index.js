import express from "express";
import bcrypt from "bcrypt";
import jwt from "jsonwebtoken";
import cors from "cors";
import dotenv from "dotenv";
import { pool } from "./db.js";
import { authenticate, authorizeRole, logs, log } from "./middleware.js";

dotenv.config();

const app = express();
app.use(cors());
app.use(express.json());

const refreshTokens = new Set(); // better than array

// ========================
// SIGNUP
// ========================
app.post("/signup", async (req, res) => {
  try {
    let { email, password, role } = req.body;

    if (!email || !password || !role) {
      return res.status(400).json({ error: "All fields required" });
    }

    email = email.trim();
    password = password.trim();

    log(`Signup attempt for ${email}`);

    // check duplicate user
    const existing = await pool.query(
      "SELECT * FROM users WHERE email=$1",
      [email]
    );

    if (existing.rows.length > 0) {
      return res.status(400).json({ error: "User already exists" });
    }

    const hashedPassword = await bcrypt.hash(password, 10);
    log("Password hashed");

    await pool.query(
      "INSERT INTO users(email,password,role) VALUES($1,$2,$3)",
      [email, hashedPassword, role]
    );

    log("User stored in database");

    res.json({ message: "Signup successful", hashedPassword });

  } catch (err) {
    console.error("Signup Error:", err);
    res.status(500).json({ error: "Signup failed" });
  }
});


// ========================
// LOGIN
// ========================
app.post("/login", async (req, res) => {
  try {
    let { email, password } = req.body;

    if (!email || !password) {
      return res.status(400).json({ error: "Email and password required" });
    }

    email = email.trim();
    password = password.trim();

    log(`Login attempt for ${email}`);

    const user = await pool.query(
      "SELECT * FROM users WHERE email=$1",
      [email]
    );

    if (user.rows.length === 0) {
      return res.status(400).json({ error: "User not found" });
    }

    const storedHash = user.rows[0].password;

    const valid = await bcrypt.compare(password, storedHash);

    if (!valid) {
      log("Password mismatch");
      return res.status(400).json({ error: "Wrong password" });
    }

    const accessToken = jwt.sign(
      { id: user.rows[0].id, role: user.rows[0].role },
      process.env.ACCESS_SECRET,
      { expiresIn: "1m" }
    );

    const refreshToken = jwt.sign(
      { id: user.rows[0].id },
      process.env.REFRESH_SECRET,
      { expiresIn: "9000s" }
    );

    refreshTokens.add(refreshToken);

    log("Access & Refresh Tokens generated");

    res.json({ accessToken, refreshToken });

  } catch (err) {
    console.error("Login Error:", err);
    res.status(500).json({ error: "Login failed" });
  }
});


// ========================
// REFRESH TOKEN
// ========================
app.post("/refresh", async (req, res) => {
  try {
    const { token } = req.body;

    if (!token) {
      return res.status(401).json({ error: "Refresh token required" });
    }

    if (!refreshTokens.has(token)) {
      return res.status(403).json({ error: "Invalid refresh token" });
    }

    const decoded = jwt.verify(token, process.env.REFRESH_SECRET);

    // fetch role again from DB (important for workshop explanation)
    const user = await pool.query(
      "SELECT role FROM users WHERE id=$1",
      [decoded.id]
    );

    if (user.rows.length === 0) {
      return res.status(403).json({ error: "User not found" });
    }

    const newAccessToken = jwt.sign(
      { id: decoded.id, role: user.rows[0].role },
      process.env.ACCESS_SECRET,
      { expiresIn: "1m" }
    );

    log("New Access Token generated from Refresh Token");

    res.json({ accessToken: newAccessToken });

  } catch (err) {
    console.error("Refresh Error:", err);
    res.status(403).json({ error: "Expired or invalid refresh token" });
  }
});


// ========================
// PROTECTED ROUTES
// ========================
app.get("/profile", authenticate, async (req, res) => {
  try {
    const user = await pool.query(
      "SELECT id, email, role, created_at FROM users WHERE id=$1",
      [req.user.id]
    );

    if (user.rows.length === 0) {
      return res.status(404).json({ error: "User not found" });
    }

    res.json({
      email: user.rows[0].email,
      role: user.rows[0].role,
      createdAt: user.rows[0].created_at
    });

  } catch (err) {
    console.error("Profile Error:", err);
    res.status(500).json({ error: "Failed to fetch profile" });
  }
});
app.get(
  "/admin",
  authenticate,
  authorizeRole("admin"),
  (req, res) => {
    res.json({ message: "Welcome Admin!" });
  }
);


// ========================
// DEBUG ROUTES (For Workshop)
// ========================
app.get("/users", async (req, res) => {
  const result = await pool.query(
    "SELECT id,email,role,password,created_at FROM users"
  );
  res.json(result.rows);
});

app.get("/logs", (req, res) => {
  res.json(logs);
});


// ========================
app.listen(5000, () => {
  console.log("Server running on port 5000");
});