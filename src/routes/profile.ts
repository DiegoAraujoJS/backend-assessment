import { Router } from "express";
import { pool } from "../db";
import { authMiddleware } from "../middleware/authMiddleware";

const router = Router();

router.get("/profile", authMiddleware, async (req, res) => {
  try {
    const userId = (req as any).user.id;
    // 5. The SELECT query is filtering through the wrong field, user_id, when it's actually id.
    const result = await pool.query("SELECT * FROM users WHERE id = $1", [ 
      userId,
    ]);
    res.json(result.rows[0]);
  } catch (err) {
    res.status(500).json({ error: "Something went wrong" });
  }
});

export default router;
