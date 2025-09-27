import { Router } from "express";
import { pool } from "../db";
import bcrypt from "bcrypt";
import jwt from "jsonwebtoken";

const router = Router();

router.post("/register", async (req, res) => {
  const { email, password } = req.body;

  // 3. Check for missing fields.
  if (!email || !password) {
    return res.status(400).json({error: "Email or password fields missing"})
  }

  // 1. Check if email is valid. We cannot accept strings in non-email format.
  if (typeof email !== "string" || !email.match(/^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/)) {
    return res.status(400).json({error: "Email field is not a valid email"})
  }

  const hashed = await bcrypt.hash(password, 10);

  try {
    await pool.query(
      "INSERT INTO users (email, password) VALUES ($1, $2)",
      [email, hashed]
    );
    res.status(201).json({ message: "User registered" });
  } catch (err) {
    // 2. Bug: We are returing "User already exists" when there is any type of error. We should narrow the error down and return that accordingly.
    if (err && typeof err === "object" && 'detail' in err && typeof err.detail === "string" && err.detail.match(/Key.*already exists/)) {
      res.status(400).json({ error: "User already exists" });
    } else {
	    res.status(500).json({ error: "Something went wrong" });
    }
  }
});

router.post("/login", async (req, res) => {
  const { email, password } = req.body;

  // 3. Check for missing fields.
  if (!email || !password) {
    return res.status(400).json({error: "email or password fields missing"})
  }
  const result = await pool.query("SELECT * FROM users WHERE email = $1", [
    email,
  ]);
  const user = result.rows[0];

  if (!user) return res.status(401).json({ error: "Invalid credentials" });

  const isValid = bcrypt.compare(password, user.password); 
  if (!isValid) return res.status(401).json({ error: "Invalid credentials" });

  const token = jwt.sign({ id: user.id }, process.env.JWT_SECERT!, {
    expiresIn: "1h",
  });

  res.json({ token });
});

export default router;
