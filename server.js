const express = require("express");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const jwt = require("jsonwebtoken");
const { Pool } = require("pg");
const path = require("path");

const app = express();
app.set("trust proxy", 1);
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "30kb" }));

const requiredEnv = ["DATABASE_URL", "ADMIN_EMAIL", "ADMIN_PASSWORD", "JWT_SECRET"];
const missingEnv = requiredEnv.filter((key) => !process.env[key]);
if (missingEnv.length) {
  console.error("Missing required environment variables:", missingEnv.join(", "));
}

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_URL && !process.env.DATABASE_URL.includes("localhost")
    ? { rejectUnauthorized: false }
    : false,
  max: 5,
  idleTimeoutMillis: 30000,
  connectionTimeoutMillis: 10000
});

const menu = {
  1: { name: "Golden Samosas", price: 25 },
  2: { name: "Spring Rolls", price: 25 },
  3: { name: "Chicken Wings", price: 35 },
  4: { name: "Sobolo", price: 15 },
  5: { name: "Fresh Juice", price: 18 },
  6: { name: "Snack Box", price: 55 },
  7: { name: "Samosa & Sobolo", price: 35 },
  8: { name: "Party Platter", price: 95 }
};
const statuses = ["Pending", "Accepted", "Preparing", "Ready", "Completed", "Cancelled"];

const orderLimiter = rateLimit({ windowMs: 10 * 60 * 1000, limit: 20, standardHeaders: true, legacyHeaders: false });
const loginLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 8, standardHeaders: true, legacyHeaders: false });

function makeOrderNumber() {
  return "SOC-" + Date.now().toString(36).toUpperCase() + "-" + Math.random().toString(36).slice(2, 6).toUpperCase();
}
function adminAuth(req, res, next) {
  const token = (req.headers.authorization || "").replace(/^Bearer\s+/i, "");
  if (!token) return res.status(401).json({ error: "Please sign in again." });
  try {
    req.admin = jwt.verify(token, process.env.JWT_SECRET);
    next();
  } catch {
    return res.status(401).json({ error: "Your session has expired. Please sign in again." });
  }
}

app.get("/api/health", async (_req, res) => {
  try {
    await pool.query("SELECT 1");
    res.json({ ok: true, database: "connected" });
  } catch (error) {
    console.error("Health check failed:", error.message);
    res.status(503).json({ ok: false, database: "unavailable" });
  }
});

app.post("/api/orders", orderLimiter, async (req, res) => {
  try {
    const body = req.body || {};
    const name = String(body.customer_name || "").trim();
    const phone = String(body.phone || "").trim();
    const method = body.fulfillment_method;
    const payment = String(body.payment_method || "");
    const requestedTime = String(body.requested_time || "As soon as possible");
    const scheduledTime = body.scheduled_time ? String(body.scheduled_time) : null;
    const location = body.delivery_location ? String(body.delivery_location).trim() : null;
    const room = body.room_number ? String(body.room_number).trim() : null;
    const notes = body.notes ? String(body.notes).trim().slice(0, 1000) : null;
    const rawItems = Array.isArray(body.items) ? body.items : [];

    if (name.length < 2 || name.length > 100) return res.status(400).json({ error: "Enter your full name." });
    if (phone.length < 7 || phone.length > 25) return res.status(400).json({ error: "Enter a valid phone number." });
    if (!["Delivery", "Pickup"].includes(method)) return res.status(400).json({ error: "Choose delivery or pickup." });
    if (method === "Delivery" && (!location || !room)) return res.status(400).json({ error: "Enter your UPSA location and room number." });
    if (!["Mobile Money", "Cash on delivery", "Cash on pickup"].includes(payment)) return res.status(400).json({ error: "Choose a payment preference." });
    if (requestedTime === "Schedule for later" && !/^([01]\d|2[0-3]):[0-5]\d$/.test(scheduledTime || "")) return res.status(400).json({ error: "Choose a valid scheduled time." });
    if (!rawItems.length || rawItems.length > 8) return res.status(400).json({ error: "Your basket is empty or invalid." });

    const cleanItems = [];
    let total = 0;
    for (const item of rawItems) {
      const id = Number(item.id);
      const quantity = Number(item.quantity);
      const product = menu[id];
      if (!product || !Number.isInteger(quantity) || quantity < 1 || quantity > 30) {
        return res.status(400).json({ error: "One or more basket items are invalid." });
      }
      cleanItems.push({ item: product.name, quantity, unit_price: product.price, line_total: product.price * quantity });
      total += product.price * quantity;
    }

    const orderNumber = makeOrderNumber();
    const result = await pool.query(
      `INSERT INTO orders
       (order_number, customer_name, phone, fulfillment_method, delivery_location, room_number,
        payment_method, requested_time, scheduled_time, notes, subtotal, items)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
       RETURNING order_number`,
      [orderNumber, name, phone, method, method === "Delivery" ? location : null,
       method === "Delivery" ? room : null, payment, requestedTime, scheduledTime, notes,
       total, JSON.stringify(cleanItems)]
    );
    res.status(201).json({ ok: true, order_number: result.rows[0].order_number, subtotal: total });
  } catch (error) {
    console.error("Order submission failed:", error.message);
    res.status(500).json({ error: "We could not submit your order right now. Please try again." });
  }
});


const trackingLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 12, standardHeaders: true, legacyHeaders: false });

app.get("/api/orders/track", trackingLimiter, async (req, res) => {
  const orderNumber = String(req.query.order_number || "").trim().toUpperCase();
  const phone = String(req.query.phone || "").replace(/\\D/g, "");
  if (!/^SOC-[A-Z0-9]+-[A-Z0-9]{4}$/.test(orderNumber) || phone.length < 7 || phone.length > 15) return res.status(400).json({ error: "Enter a valid order reference and phone number." });
  try {
    const result = await pool.query("SELECT order_number, status, created_at, updated_at FROM orders WHERE UPPER(order_number) = $1 AND regexp_replace(phone, '[^0-9]', '', 'g') = $2 LIMIT 1", [orderNumber, phone]);
    if (!result.rowCount) return res.status(404).json({ error: "We could not find that order. Check your reference and phone number." });
    res.set("Cache-Control", "no-store");
    res.json({ ok: true, order: result.rows[0] });
  } catch (error) {
    console.error("Order tracking failed:", error.message);
    res.status(500).json({ error: "We could not check your order right now. Please try again." });
  }
});

app.post("/api/admin/login", loginLimiter, (req, res) => {
  const email = String(req.body?.email || "").trim().toLowerCase();
  const password = String(req.body?.password || "");
  if (!process.env.ADMIN_EMAIL || !process.env.ADMIN_PASSWORD || !process.env.JWT_SECRET) {
    return res.status(503).json({ error: "Admin access has not been configured on the server." });
  }
  if (email !== process.env.ADMIN_EMAIL.trim().toLowerCase() || password !== process.env.ADMIN_PASSWORD) {
    return res.status(401).json({ error: "Incorrect email or password." });
  }
  const token = jwt.sign({ email, role: "admin" }, process.env.JWT_SECRET, { expiresIn: "8h" });
  res.json({ token, email });
});

app.get("/api/admin/orders", adminAuth, async (_req, res) => {
  try {
    const result = await pool.query("SELECT * FROM orders ORDER BY created_at DESC LIMIT 300");
    res.json({ orders: result.rows });
  } catch (error) {
    console.error("Loading orders failed:", error.message);
    res.status(500).json({ error: "Could not load orders." });
  }
});

app.patch("/api/admin/orders/:id/status", adminAuth, async (req, res) => {
  const status = String(req.body?.status || "");
  const id = Number(req.params.id);
  if (!Number.isSafeInteger(id) || id < 1 || !statuses.includes(status)) {
    return res.status(400).json({ error: "Invalid order or status." });
  }
  try {
    const result = await pool.query(
      "UPDATE orders SET status = $1, updated_at = NOW() WHERE id = $2 RETURNING id, status",
      [status, id]
    );
    if (!result.rowCount) return res.status(404).json({ error: "Order not found." });
    res.json({ ok: true, order: result.rows[0] });
  } catch (error) {
    console.error("Updating order failed:", error.message);
    res.status(500).json({ error: "Could not update order status." });
  }
});

app.use(express.static(path.join(__dirname)));
app.get("*", (_req, res) => res.sendFile(path.join(__dirname, "index.html")));

const port = process.env.PORT || 3000;
app.listen(port, () => console.log("Snack O'Clock server listening on port " + port));
