const express = require("express");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const jwt = require("jsonwebtoken");
const { Pool } = require("pg");
const path = require("path");

const app = express();
app.set("trust proxy", 1);
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "7mb" }));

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

// Product names and prices are stored in menu_products and managed by the admin.
const statuses = ["Pending", "Accepted", "Preparing", "Ready", "Completed", "Cancelled"];

const orderLimiter = rateLimit({ windowMs: 10 * 60 * 1000, limit: 20, standardHeaders: true, legacyHeaders: false });
const loginLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 8, standardHeaders: true, legacyHeaders: false });

function makeOrderNumber() {
  return "SOC-" + Date.now().toString(36).toUpperCase() + "-" + Math.random().toString(36).slice(2, 6).toUpperCase();
}
function customerAuth(req, res, next) {
  const token = (req.headers.authorization || "").replace(/^Bearer\s+/i, "");
  if (!token) return res.status(401).json({ error: "Please sign in to view your account." });
  try {
    const payload = jwt.verify(token, process.env.JWT_SECRET);
    if (payload.role !== "customer" || !payload.customerId) throw new Error("Invalid customer token");
    req.customer = payload;
    next();
  } catch {
    return res.status(401).json({ error: "Your session has expired. Please sign in again." });
  }
}
function normalizePhone(value) {
  let digits = String(value || "").replace(/\D/g, "");
  if (digits.startsWith("233")) digits = "0" + digits.slice(3);
  return digits;
}
function customerToken(customer) {
  return jwt.sign({ customerId: customer.id, role: "customer" }, process.env.JWT_SECRET, { expiresIn: "30d" });
}
function adminAuth(req, res, next) {
  const token = (req.headers.authorization || "").replace(/^Bearer\s+/i, "");
  if (!token) return res.status(401).json({ error: "Please sign in again." });
  try {
    req.admin = jwt.verify(token, process.env.JWT_SECRET);
    if (req.admin.role !== "admin") throw new Error("Admin access required");
    next();
  } catch {
    return res.status(401).json({ error: "Your admin session has expired. Please sign in again." });
  }
}
function staffAuth(req, res, next) {
  const token = (req.headers.authorization || "").replace(/^Bearer\s+/i, "");
  if (!token) return res.status(401).json({ error: "Please sign in again." });
  try {
    const payload = jwt.verify(token, process.env.JWT_SECRET);
    if (payload.role !== "staff" || !payload.staffId) throw new Error("Staff access required");
    req.staff = payload;
    next();
  } catch {
    return res.status(401).json({ error: "Your staff session has expired. Please sign in again." });
  }
}
async function recordStaffActivity(actorRole, action, actorLabel, staffId = null, details = {}) {
  try {
    await pool.query("INSERT INTO staff_activity (actor_role,actor_label,staff_id,action,details) VALUES ($1,$2,$3,$4,$5::jsonb)", [actorRole,actorLabel,staffId,action,JSON.stringify(details||{})]);
  } catch (error) { console.error("Recording staff activity failed:",error.message); }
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


const customerRegisterLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 5, standardHeaders: true, legacyHeaders: false });
const customerLoginLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 8, standardHeaders: true, legacyHeaders: false });

const customerOtpSendLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 4, standardHeaders: true, legacyHeaders: false });
const customerOtpVerifyLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 8, standardHeaders: true, legacyHeaders: false });

function phoneForHubtel(value) {
  const local = normalizePhone(value);
  return local.startsWith("0") ? "233" + local.slice(1) : local;
}
async function requestHubtelOtp(action, payload) {
  const clientId = process.env.HUBTEL_SMS_CLIENT_ID;
  const clientSecret = process.env.HUBTEL_SMS_CLIENT_SECRET;
  const senderId = process.env.HUBTEL_OTP_SENDER_ID;
  if (!clientId || !clientSecret || !senderId) throw new Error("Phone verification is not configured yet. Please try again later.");
  const response = await fetch("https://api-otp.hubtel.com/otp/" + action, {
    method: "POST",
    headers: {
      Authorization: "Basic " + Buffer.from(clientId + ":" + clientSecret).toString("base64"),
      "Content-Type": "application/json"
    },
    body: JSON.stringify(payload)
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    const message = data.message || data.error || "Hubtel could not send or verify the code.";
    throw new Error(String(message).slice(0, 180));
  }
  return data;
}

app.post("/api/customers/otp/send", customerOtpSendLimiter, async (req, res) => {
  const phone = normalizePhone(req.body?.phone);
  if (!/^0\\d{9}$/.test(phone)) return res.status(400).json({ error: "Enter a valid Ghana phone number, for example 024 123 4567." });
  try {
    const sent = await requestHubtelOtp("send", {
      senderId: process.env.HUBTEL_OTP_SENDER_ID,
      phoneNumber: phoneForHubtel(phone),
      countryCode: "GH"
    });
    const data = sent.data || sent;
    const requestId = String(data.requestId || data.request_id || "");
    const prefix = String(data.prefix || "");
    if (!requestId || !prefix) throw new Error("Hubtel did not return a valid verification request.");
    await pool.query(
      "INSERT INTO customer_otp_sessions(request_id,phone,prefix,expires_at) VALUES($1,$2,$3,NOW()+INTERVAL '10 minutes') ON CONFLICT(request_id) DO UPDATE SET phone=EXCLUDED.phone,prefix=EXCLUDED.prefix,verified_at=NULL,expires_at=EXCLUDED.expires_at,created_at=NOW()",
      [requestId, phone, prefix]
    );
    res.set("Cache-Control", "no-store");
    res.json({ ok: true, request_id: requestId, prefix, phone_hint: phone.slice(0, 3) + "••••" + phone.slice(-2) });
  } catch (error) {
    console.error("Customer OTP send failed:", error.message);
    res.status(503).json({ error: error.message || "We could not send your code. Please try again." });
  }
});

app.post("/api/customers/otp/verify", customerOtpVerifyLimiter, async (req, res) => {
  const requestId = String(req.body?.request_id || "").trim();
  const code = String(req.body?.code || "").replace(/\\D/g, "");
  if (!requestId || requestId.length > 100 || !/^\\d{4,8}$/.test(code)) return res.status(400).json({ error: "Enter the verification code sent to your phone." });
  try {
    const session = await pool.query(
      "SELECT request_id,phone,prefix FROM customer_otp_sessions WHERE request_id=$1 AND verified_at IS NULL AND expires_at>NOW()",
      [requestId]
    );
    if (!session.rowCount) return res.status(400).json({ error: "This code has expired. Please request a new one." });
    await requestHubtelOtp("verify", { requestId, prefix: session.rows[0].prefix, code });
    await pool.query("UPDATE customer_otp_sessions SET verified_at=NOW() WHERE request_id=$1 AND verified_at IS NULL", [requestId]);
    const customerResult = await pool.query(
      "SELECT id,full_name,phone,delivery_location,room_number FROM customers WHERE phone=$1 LIMIT 1",
      [session.rows[0].phone]
    );
    res.set("Cache-Control", "no-store");
    if (customerResult.rowCount) {
      return res.json({ ok: true, existing: true, token: customerToken(customerResult.rows[0]), customer: customerResult.rows[0] });
    }
    const signupToken = jwt.sign(
      { role: "phone_signup", phone: session.rows[0].phone, requestId },
      process.env.JWT_SECRET,
      { expiresIn: "10m" }
    );
    return res.json({ ok: true, existing: false, signup_token: signupToken, phone: session.rows[0].phone });
  } catch (error) {
    console.error("Customer OTP verification failed:", error.message);
    res.status(400).json({ error: error.message || "That code could not be verified. Check it and try again." });
  }
});

app.post("/api/customers/otp/register", customerOtpVerifyLimiter, async (req, res) => {
  const name = String(req.body?.full_name || "").trim();
  const signupToken = String(req.body?.signup_token || "");
  if (name.length < 2 || name.length > 100) return res.status(400).json({ error: "Enter your full name." });
  try {
    const signup = jwt.verify(signupToken, process.env.JWT_SECRET);
    if (signup.role !== "phone_signup" || !signup.phone || !signup.requestId) throw new Error("Please verify your phone number again.");
    const verified = await pool.query(
      "SELECT request_id FROM customer_otp_sessions WHERE request_id=$1 AND phone=$2 AND verified_at IS NOT NULL AND expires_at>NOW()",
      [signup.requestId, signup.phone]
    );
    if (!verified.rowCount) return res.status(400).json({ error: "Your phone verification has expired. Please request a new code." });
    const created = await pool.query(
      "INSERT INTO customers(full_name,phone,password_hash) VALUES($1,$2,NULL) RETURNING id,full_name,phone,delivery_location,room_number",
      [name, signup.phone]
    );
    await pool.query("DELETE FROM customer_otp_sessions WHERE request_id=$1", [signup.requestId]);
    res.set("Cache-Control", "no-store");
    return res.status(201).json({ ok: true, token: customerToken(created.rows[0]), customer: created.rows[0] });
  } catch (error) {
    if (error.code === "23505") return res.status(409).json({ error: "An account with this phone number already exists. Please sign in with a new code." });
    if (error.name === "TokenExpiredError" || error.name === "JsonWebTokenError") return res.status(400).json({ error: "Your phone verification has expired. Please request a new code." });
    console.error("Customer OTP registration failed:", error.message);
    res.status(500).json({ error: "We could not create your account right now. Please try again." });
  }
});


app.post("/api/customers/register", customerRegisterLimiter, async (req, res) => {
  const name = String(req.body?.full_name || "").trim();
  const phone = normalizePhone(req.body?.phone);
  const password = String(req.body?.password || "");
  if (name.length < 2 || name.length > 100) return res.status(400).json({ error: "Enter your full name." });
  if (phone.length < 9 || phone.length > 15) return res.status(400).json({ error: "Enter a valid phone number." });
  if (password.length < 8 || password.length > 72) return res.status(400).json({ error: "Your password must be at least 8 characters." });
  try {
    const passwordHash = await require("bcryptjs").hash(password, 12);
    const result = await pool.query(
      "INSERT INTO customers (full_name, phone, password_hash) VALUES ($1,$2,$3) RETURNING id, full_name, phone, delivery_location, room_number",
      [name, phone, passwordHash]
    );
    const customer = result.rows[0];
    res.status(201).json({ ok: true, token: customerToken(customer), customer });
  } catch (error) {
    if (error.code === "23505") return res.status(409).json({ error: "An account with this phone number already exists. Please sign in." });
    console.error("Customer registration failed:", error.message);
    res.status(500).json({ error: "We could not create your account right now. Please try again." });
  }
});

app.post("/api/customers/login", customerLoginLimiter, async (req, res) => {
  const phone = normalizePhone(req.body?.phone);
  const password = String(req.body?.password || "");
  if (phone.length < 9 || phone.length > 15 || !password) return res.status(400).json({ error: "Enter your phone number and password." });
  try {
    const result = await pool.query("SELECT id, full_name, phone, password_hash, delivery_location, room_number FROM customers WHERE phone = $1 LIMIT 1", [phone]);
    if (!result.rowCount || !(await require("bcryptjs").compare(password, result.rows[0].password_hash))) {
      return res.status(401).json({ error: "Incorrect phone number or password." });
    }
    const customer = result.rows[0];
    delete customer.password_hash;
    res.set("Cache-Control", "no-store");
    res.json({ ok: true, token: customerToken(customer), customer });
  } catch (error) {
    console.error("Customer login failed:", error.message);
    res.status(500).json({ error: "We could not sign you in right now. Please try again." });
  }
});

app.get("/api/customers/me", customerAuth, async (req, res) => {
  try {
    const result = await pool.query(
      "SELECT id, full_name, phone, delivery_location, room_number, created_at FROM customers WHERE id = $1",
      [req.customer.customerId]
    );
    if (!result.rowCount) return res.status(404).json({ error: "Customer account not found." });
    res.set("Cache-Control", "no-store");
    res.json({ customer: result.rows[0] });
  } catch (error) {
    console.error("Customer profile failed:", error.message);
    res.status(500).json({ error: "Could not load your profile." });
  }
});

app.patch("/api/customers/me", customerAuth, async (req, res) => {
  const name = String(req.body?.full_name || "").trim();
  const location = String(req.body?.delivery_location || "").trim().slice(0, 160);
  const room = String(req.body?.room_number || "").trim().slice(0, 80);
  if (name.length < 2 || name.length > 100) return res.status(400).json({ error: "Enter your full name." });
  try {
    const result = await pool.query(
      "UPDATE customers SET full_name=$1, delivery_location=$2, room_number=$3, updated_at=NOW() WHERE id=$4 RETURNING id, full_name, phone, delivery_location, room_number",
      [name, location || null, room || null, req.customer.customerId]
    );
    if (!result.rowCount) return res.status(404).json({ error: "Customer account not found." });
    res.json({ ok: true, customer: result.rows[0] });
  } catch (error) {
    console.error("Customer profile update failed:", error.message);
    res.status(500).json({ error: "Could not save your details." });
  }
});

app.get("/api/customers/orders", customerAuth, async (req, res) => {
  try {
    const result = await pool.query(
      "SELECT id, order_number, fulfillment_method, delivery_location, room_number, payment_method, subtotal, items, status, created_at, updated_at FROM orders WHERE customer_id=$1 ORDER BY created_at DESC LIMIT 100",
      [req.customer.customerId]
    );
    res.set("Cache-Control", "no-store");
    res.json({ orders: result.rows });
  } catch (error) {
    console.error("Customer orders failed:", error.message);
    res.status(500).json({ error: "Could not load your orders." });
  }
});


app.get("/api/menu", async (_req,res) => {
  try {
    const r=await pool.query("SELECT id,name,category,description,price,unit_label,tag,CASE WHEN image_data IS NOT NULL THEN '/api/menu-images/'||id ELSE image_url END AS image_url,CASE WHEN track_inventory AND stock_quantity<=0 THEN FALSE ELSE TRUE END AS available FROM menu_products WHERE active=TRUE ORDER BY sort_order,id");
    res.set("Cache-Control","no-store");res.json({products:r.rows});
  } catch(error) { console.error("Menu load failed:",error.message);res.status(500).json({error:"Could not load the menu."}); }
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
    const authHeader = req.headers.authorization || "";
    if (!/^Bearer\s+/i.test(authHeader)) return res.status(401).json({ error: "Please sign in or create an account before placing an order." });
    let customerId;
    try {
      const customerPayload = jwt.verify(authHeader.replace(/^Bearer\s+/i, ""), process.env.JWT_SECRET);
      if (customerPayload.role !== "customer" || !customerPayload.customerId) throw new Error("Invalid customer token");
      customerId = customerPayload.customerId;
    } catch {
      return res.status(401).json({ error: "Your account session has expired. Please sign in again." });
    }

    if (name.length < 2 || name.length > 100) return res.status(400).json({ error: "Enter your full name." });
    if (phone.length < 7 || phone.length > 25) return res.status(400).json({ error: "Enter a valid phone number." });
    if (!["Delivery", "Pickup"].includes(method)) return res.status(400).json({ error: "Choose delivery or pickup." });
    if (method === "Delivery" && (!location || !room)) return res.status(400).json({ error: "Enter your UPSA location and room number." });
    if (!["Mobile Money", "Cash on delivery", "Cash on pickup"].includes(payment)) return res.status(400).json({ error: "Choose a payment preference." });
    if (requestedTime === "Schedule for later" && !/^([01]\d|2[0-3]):[0-5]\d$/.test(scheduledTime || "")) return res.status(400).json({ error: "Choose a valid scheduled time." });
    if (!rawItems.length || rawItems.length > 30) return res.status(400).json({ error: "Your basket is empty or contains too many different products." });

    const ids=[...new Set(rawItems.map(item=>Number(item.id)))];
    if(ids.length!==rawItems.length)return res.status(400).json({error:"Your basket contains duplicate products."});
    const client=await pool.connect();
    try{
      await client.query("BEGIN");
      const products=await client.query("SELECT id,name,price,active,track_inventory,stock_quantity FROM menu_products WHERE id=ANY($1::bigint[]) FOR UPDATE",[ids]);
      const byId=new Map(products.rows.map(p=>[Number(p.id),p]));
      const cleanItems=[];let total=0;
      for(const item of rawItems){
        const id=Number(item.id),quantity=Number(item.quantity),product=byId.get(id);
        if(!product||!product.active||!Number.isInteger(quantity)||quantity<1||quantity>30){await client.query("ROLLBACK");return res.status(400).json({error:"One or more items are unavailable or invalid."});}
        if(product.track_inventory&&Number(product.stock_quantity)<quantity){await client.query("ROLLBACK");return res.status(409).json({error:product.name+" is out of stock or does not have enough stock."});}
        const price=Number(product.price);cleanItems.push({product_id:id,item:product.name,quantity,unit_price:price,line_total:price*quantity});total+=price*quantity;
        if(product.track_inventory)await client.query("UPDATE menu_products SET stock_quantity=stock_quantity-$1,updated_at=NOW() WHERE id=$2",[quantity,id]);
      }
      const orderNumber=makeOrderNumber();
      const result=await client.query("INSERT INTO orders (order_number,customer_name,phone,fulfillment_method,delivery_location,room_number,payment_method,requested_time,scheduled_time,notes,subtotal,items,customer_id) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13) RETURNING order_number",[orderNumber,name,phone,method,method==="Delivery"?location:null,method==="Delivery"?room:null,payment,requestedTime,scheduledTime,notes,total,JSON.stringify(cleanItems),customerId]);
      await client.query("COMMIT");
      res.status(201).json({ok:true,order_number:result.rows[0].order_number,subtotal:total});
    }catch(error){await client.query("ROLLBACK");throw error;}finally{client.release();}
  } catch (error) {
    console.error("Order submission failed:", error.message);
    res.status(500).json({ error: "We could not submit your order right now. Please try again." });
  }
});


const trackingLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 30, standardHeaders: true, legacyHeaders: false });

app.get("/api/orders/track", trackingLimiter, async (req, res) => {
  const orderNumber = String(req.query.order_number || "").trim().toUpperCase();
  const phone = String(req.query.phone || "").replace(/\D/g, "");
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

app.post("/api/admin/login", loginLimiter, async (req, res) => {
  const email = String(req.body?.email || "").trim().toLowerCase();
  const password = String(req.body?.password || "");
  if (!process.env.ADMIN_EMAIL || !process.env.ADMIN_PASSWORD || !process.env.JWT_SECRET) {
    return res.status(503).json({ error: "Admin access has not been configured on the server." });
  }
  if (email !== process.env.ADMIN_EMAIL.trim().toLowerCase() || password !== process.env.ADMIN_PASSWORD) {
    return res.status(401).json({ error: "Incorrect email or password." });
  }
  const token = jwt.sign({ email, role: "admin" }, process.env.JWT_SECRET, { expiresIn: "8h" });
  await recordStaffActivity("admin","admin_login",email,null,{email});
  res.set("Cache-Control","no-store");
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
  if (!Number.isSafeInteger(id) || id < 1 || !statuses.includes(status)) return res.status(400).json({ error: "Invalid order or status." });
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const previous = await client.query("SELECT id,status FROM orders WHERE id=$1 FOR UPDATE", [id]);
    if (!previous.rowCount) { await client.query("ROLLBACK"); return res.status(404).json({ error: "Order not found." }); }
    const oldStatus = previous.rows[0].status;
    const updated = await client.query("UPDATE orders SET status=$1,updated_at=NOW() WHERE id=$2 RETURNING id,status", [status,id]);
    if (oldStatus !== status) await client.query("INSERT INTO order_activity (order_id,actor_role,action,old_status,new_status) VALUES ($1,'admin','status_changed',$2,$3)", [id,oldStatus,status]);
    if(oldStatus!=="Cancelled"&&status==="Cancelled"){
      const orderItems=await client.query("SELECT items FROM orders WHERE id=$1",[id]);
      for(const item of (orderItems.rows[0]?.items||[])){
        if(item.product_id)await client.query("UPDATE menu_products SET stock_quantity=stock_quantity+$1,updated_at=NOW() WHERE id=$2 AND track_inventory=TRUE",[Number(item.quantity)||0,Number(item.product_id)]);
      }
    }
    await client.query("COMMIT");
    res.json({ ok: true, order: updated.rows[0] });
  } catch (error) {
    await client.query("ROLLBACK");
    console.error("Updating order failed:", error.message);
    res.status(500).json({ error: "Could not update order status." });
  } finally { client.release(); }
});


const staffLoginLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 8, standardHeaders: true, legacyHeaders: false });

app.post("/api/staff/login", staffLoginLimiter, async (req, res) => {
  const email = String(req.body?.email || "").trim().toLowerCase();
  const password = String(req.body?.password || "");
  if (!email || !password) return res.status(400).json({ error: "Enter your work email and password." });
  try {
    const result = await pool.query("SELECT id, full_name, email, password_hash FROM staff_users WHERE LOWER(email)=$1 AND active=TRUE LIMIT 1", [email]);
    if (!result.rowCount || !(await require("bcryptjs").compare(password, result.rows[0].password_hash))) return res.status(401).json({ error: "Incorrect email or password, or your account is inactive." });
    const staff = result.rows[0];
    const token = jwt.sign({ staffId: staff.id, role: "staff", name: staff.full_name, email: staff.email }, process.env.JWT_SECRET, { expiresIn: "8h" });
    await recordStaffActivity("staff","staff_login",staff.full_name,staff.id,{email:staff.email});
    res.set("Cache-Control", "no-store");
    res.json({ ok: true, token, staff: { id: staff.id, full_name: staff.full_name, email: staff.email } });
  } catch (error) {
    console.error("Staff login failed:", error.message);
    res.status(500).json({ error: "Could not sign you in right now." });
  }
});

app.get("/api/staff/me", staffAuth, async (req, res) => {
  const result = await pool.query("SELECT id, full_name, email FROM staff_users WHERE id=$1 AND active=TRUE", [req.staff.staffId]);
  if (!result.rowCount) return res.status(401).json({ error: "This staff account is no longer active." });
  res.json({ staff: result.rows[0] });
});

app.get("/api/staff/orders", staffAuth, async (_req, res) => {
  try {
    const result = await pool.query("SELECT * FROM orders ORDER BY created_at DESC LIMIT 300");
    res.set("Cache-Control", "no-store");
    res.json({ orders: result.rows });
  } catch (error) {
    console.error("Loading staff orders failed:", error.message);
    res.status(500).json({ error: "Could not load orders." });
  }
});

app.patch("/api/staff/orders/:id/status", staffAuth, async (req, res) => {
  const status = String(req.body?.status || "");
  const id = Number(req.params.id);
  if (!Number.isSafeInteger(id) || id < 1 || !statuses.includes(status)) return res.status(400).json({ error: "Invalid order or status." });
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const previous = await client.query("SELECT id,status FROM orders WHERE id=$1 FOR UPDATE", [id]);
    if (!previous.rowCount) { await client.query("ROLLBACK"); return res.status(404).json({ error: "Order not found." }); }
    const oldStatus = previous.rows[0].status;
    const updated = await client.query("UPDATE orders SET status=$1,updated_at=NOW() WHERE id=$2 RETURNING id,status", [status,id]);
    if (oldStatus !== status) await client.query("INSERT INTO order_activity (order_id,staff_id,actor_role,action,old_status,new_status) VALUES ($1,$2,'staff','status_changed',$3,$4)", [id,req.staff.staffId,oldStatus,status]);
    if(oldStatus!=="Cancelled"&&status==="Cancelled"){
      const orderItems=await client.query("SELECT items FROM orders WHERE id=$1",[id]);
      for(const item of (orderItems.rows[0]?.items||[])){
        if(item.product_id)await client.query("UPDATE menu_products SET stock_quantity=stock_quantity+$1,updated_at=NOW() WHERE id=$2 AND track_inventory=TRUE",[Number(item.quantity)||0,Number(item.product_id)]);
      }
    }
    await client.query("COMMIT");
    res.json({ ok: true, order: updated.rows[0] });
  } catch (error) {
    await client.query("ROLLBACK");
    console.error("Staff order update failed:", error.message);
    res.status(500).json({ error: "Could not update order status." });
  } finally { client.release(); }
});

app.get("/api/admin/staff", adminAuth, async (_req, res) => {
  try {
    const result = await pool.query("SELECT id,full_name,email,active,created_at FROM staff_users ORDER BY full_name");
    res.json({ staff: result.rows });
  } catch (error) { res.status(500).json({ error: "Could not load staff accounts." }); }
});

app.post("/api/admin/staff", adminAuth, async (req, res) => {
  const name = String(req.body?.full_name || "").trim();
  const email = String(req.body?.email || "").trim().toLowerCase();
  const password = String(req.body?.password || "");
  if (name.length < 2 || name.length > 100) return res.status(400).json({ error: "Enter the employee's full name." });
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 160) return res.status(400).json({ error: "Enter a valid work email." });
  if (password.length < 10 || password.length > 72) return res.status(400).json({ error: "Use a temporary password with at least 10 characters." });
  try {
    const hash = await require("bcryptjs").hash(password, 12);
    const result = await pool.query("INSERT INTO staff_users (full_name,email,password_hash) VALUES ($1,$2,$3) RETURNING id,full_name,email,active,created_at", [name,email,hash]);
    await recordStaffActivity("admin","staff_created",req.admin.email||"Administrator",null,{staff_id:result.rows[0].id,staff_name:name,email});
    res.status(201).json({ ok: true, staff: result.rows[0] });
  } catch (error) {
    if (error.code === "23505") return res.status(409).json({ error: "That email already has a staff account." });
    console.error("Creating staff failed:", error.message);
    res.status(500).json({ error: "Could not create the staff account." });
  }
});

app.patch("/api/admin/staff/:id/active", adminAuth, async (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isSafeInteger(id) || id < 1 || typeof req.body?.active !== "boolean") return res.status(400).json({ error: "Invalid staff account update." });
  try {
    const result = await pool.query("UPDATE staff_users SET active=$1 WHERE id=$2 RETURNING id,full_name,email,active", [req.body.active,id]);
    if (!result.rowCount) return res.status(404).json({ error: "Staff account not found." });
    await recordStaffActivity("admin",req.body.active?"staff_activated":"staff_deactivated",req.admin.email||"Administrator",null,{staff_id:id,staff_name:result.rows[0].full_name,email:result.rows[0].email});
    res.json({ ok: true, staff: result.rows[0] });
  } catch (error) { res.status(500).json({ error: "Could not update the staff account." }); }
});


app.get("/api/menu-images/:id",async(req,res)=>{
  const id=Number(req.params.id);
  if(!Number.isSafeInteger(id)||id<1)return res.sendStatus(404);
  try{
    const r=await pool.query("SELECT image_data,image_mime,image_url FROM menu_products WHERE id=$1",[id]);
    if(!r.rowCount)return res.sendStatus(404);
    if(!r.rows[0].image_data){if(r.rows[0].image_url&&/^https:\/\//i.test(r.rows[0].image_url))return res.redirect(r.rows[0].image_url);return res.sendStatus(404);}
    res.set("Content-Type",r.rows[0].image_mime||"image/jpeg");
    res.set("Cache-Control","public, max-age=86400");
    res.send(r.rows[0].image_data);
  }catch(error){console.error("Product image load failed:",error.message);res.sendStatus(500);}
});
app.get("/api/admin/products",adminAuth,async(_req,res)=>{
  try{const r=await pool.query("SELECT id,name,category,description,price,unit_label,tag,CASE WHEN image_data IS NOT NULL THEN '/api/menu-images/'||id ELSE image_url END AS image_url,active,track_inventory,stock_quantity,low_stock_threshold,sort_order,created_at,updated_at FROM menu_products ORDER BY sort_order,id");res.json({products:r.rows});}
  catch(error){res.status(500).json({error:"Could not load products."});}
});
function readProductPhoto(body){
  const encoded=String(body.image_data||"");
  const mime=String(body.image_mime||"");
  if(!encoded)return {buffer:null,mime:null,error:null};
  if(!["image/jpeg","image/png","image/webp"].includes(mime))return {error:"Choose a JPG, PNG or WebP photo."};
  if(!/^[A-Za-z0-9+/]+={0,2}$/.test(encoded))return {error:"The selected photo could not be read. Please choose it again."};
  const buffer=Buffer.from(encoded,"base64");
  if(!buffer.length||buffer.length>5*1024*1024)return {error:"Photo must be 5 MB or smaller."};
  return {buffer,mime,error:null};
}
app.post("/api/admin/products",adminAuth,async(req,res)=>{
  const b=req.body||{},photo=readProductPhoto(b),name=String(b.name||"").trim(),category=String(b.category||""),description=String(b.description||""),unit=String(b.unit_label||""),tag=String(b.tag||""),price=Number(b.price),track=b.track_inventory===true,stock=Number(b.stock_quantity),low=Number(b.low_stock_threshold??5);
  if(photo.error)return res.status(400).json({error:photo.error});
  if(name.length<2||name.length>100||!["Small chops","Drinks","Combos"].includes(category)||!Number.isFinite(price)||price<=0||price>100000||description.length>500||unit.length>40||tag.length>40||!photo.buffer||(track&&(!Number.isInteger(stock)||stock<0||stock>100000||!Number.isInteger(low)||low<0||low>100000)))return res.status(400).json({error:"Enter the product details and upload a product photo (maximum 5 MB)."});
  try{
    const r=await pool.query("INSERT INTO menu_products(name,category,description,price,unit_label,tag,image_url,image_data,image_mime,track_inventory,stock_quantity,low_stock_threshold) VALUES($1,$2,$3,$4,$5,$6,'',$7,$8,$9,$10,$11) RETURNING id,name,category,description,price,unit_label,tag,active,track_inventory,stock_quantity,low_stock_threshold",[name,category,description,price,unit,tag,photo.buffer,photo.mime,track,track?stock:null,low]);
    const p=r.rows[0];p.image_url="/api/menu-images/"+p.id;
    await recordStaffActivity("admin","product_created",req.admin.email||"Administrator",null,{product_id:p.id,name});
    res.status(201).json({product:p});
  }catch(error){console.error("Product create failed:",error.message);res.status(500).json({error:"Could not create product."});}
});
app.patch("/api/admin/products/:id",adminAuth,async(req,res)=>{
  const id=Number(req.params.id),b=req.body||{},photo=readProductPhoto(b),name=String(b.name||"").trim(),category=String(b.category||""),description=String(b.description||""),unit=String(b.unit_label||""),tag=String(b.tag||""),price=Number(b.price),track=b.track_inventory===true,stock=Number(b.stock_quantity),low=Number(b.low_stock_threshold??5);
  if(photo.error)return res.status(400).json({error:photo.error});
  if(!Number.isSafeInteger(id)||id<1||name.length<2||name.length>100||!["Small chops","Drinks","Combos"].includes(category)||!Number.isFinite(price)||price<=0||price>100000||description.length>500||unit.length>40||tag.length>40||(track&&(!Number.isInteger(stock)||stock<0||stock>100000||!Number.isInteger(low)||low<0||low>100000)))return res.status(400).json({error:"Check the product details, price and stock values."});
  try{
    const r=await pool.query("UPDATE menu_products SET name=$1,category=$2,description=$3,price=$4,unit_label=$5,tag=$6,image_url=CASE WHEN $7::bytea IS NOT NULL THEN '' ELSE image_url END,image_data=COALESCE($7::bytea,image_data),image_mime=COALESCE($8,image_mime),active=$9,track_inventory=$10,stock_quantity=$11,low_stock_threshold=$12,updated_at=NOW() WHERE id=$13 RETURNING id,name,category,description,price,unit_label,tag,active,track_inventory,stock_quantity,low_stock_threshold,image_data IS NOT NULL AS has_photo,image_url",[name,category,description,price,unit,tag,photo.buffer,photo.mime,b.active!==false,track,track?stock:null,low,id]);
    if(!r.rowCount)return res.status(404).json({error:"Product not found."});
    const p=r.rows[0];if(p.has_photo)p.image_url="/api/menu-images/"+p.id;delete p.has_photo;
    await recordStaffActivity("admin","product_updated",req.admin.email||"Administrator",null,{product_id:id,name,active:p.active,stock_quantity:p.stock_quantity});
    res.json({product:p});
  }catch(error){console.error("Product update failed:",error.message);res.status(500).json({error:"Could not update product."});}
});

app.get("/api/admin/overview", adminAuth, async (_req, res) => {
  try {
    const summary = await pool.query("SELECT COUNT(*)::int AS total_orders, COUNT(*) FILTER (WHERE status='Pending')::int AS pending, COUNT(*) FILTER (WHERE status='Completed')::int AS completed, COUNT(*) FILTER (WHERE status='Cancelled')::int AS cancelled, COALESCE(SUM(subtotal) FILTER (WHERE status='Completed'),0)::numeric(12,2) AS today_sales FROM orders WHERE created_at::date=CURRENT_DATE");
    const daily = await pool.query("SELECT created_at::date AS day,COUNT(*)::int AS orders,COUNT(*) FILTER (WHERE status='Completed')::int AS completed,COUNT(*) FILTER (WHERE status='Cancelled')::int AS cancelled,COALESCE(SUM(subtotal) FILTER (WHERE status='Completed'),0)::numeric(12,2) AS sales FROM orders WHERE created_at >= CURRENT_DATE - INTERVAL '6 days' GROUP BY created_at::date ORDER BY day DESC");
    const staff = await pool.query("SELECT s.id,s.full_name,s.email,s.active,COUNT(DISTINCT a.order_id) FILTER (WHERE a.new_status='Completed')::int AS completed_orders,COUNT(DISTINCT a.order_id) FILTER (WHERE a.new_status='Cancelled')::int AS cancelled_orders,COUNT(a.id)::int AS actions FROM staff_users s LEFT JOIN order_activity a ON a.staff_id=s.id AND a.created_at::date=CURRENT_DATE GROUP BY s.id ORDER BY completed_orders DESC,s.full_name");
    const activity = await pool.query(`
      SELECT * FROM (
        SELECT a.id,a.order_id,o.order_number::text AS order_number,COALESCE(s.full_name,'Administrator')::text AS staff_name,a.actor_role,a.action,a.old_status::text AS old_status,a.new_status::text AS new_status,a.created_at,NULL::jsonb AS details
        FROM order_activity a LEFT JOIN orders o ON o.id=a.order_id LEFT JOIN staff_users s ON s.id=a.staff_id
        UNION ALL
        SELECT sa.id,NULL::bigint AS order_id,NULL::text AS order_number,sa.actor_label::text AS staff_name,sa.actor_role,sa.action,NULL::text AS old_status,NULL::text AS new_status,sa.created_at,sa.details
        FROM staff_activity sa
      ) combined_activity ORDER BY created_at DESC LIMIT 100
    `);
    const pendingOrders = await pool.query("SELECT id,order_number,customer_name,phone,items,fulfillment_method,delivery_location,room_number,payment_method,requested_time,scheduled_time,subtotal,created_at FROM orders WHERE status='Pending' ORDER BY created_at ASC LIMIT 50");
    res.set("Cache-Control", "no-store");
    res.json({ summary: summary.rows[0], daily: daily.rows, staff: staff.rows, activity: activity.rows, pending_orders: pendingOrders.rows });
  } catch (error) {
    console.error("Admin overview failed:", error.message);
    res.status(500).json({ error: "Could not load the business overview." });
  }
});

app.get("/api/admin/orders", adminAuth, async (_req, res) => {
  try {
    const result = await pool.query("SELECT o.*, (SELECT s.full_name FROM order_activity a JOIN staff_users s ON s.id=a.staff_id WHERE a.order_id=o.id AND a.new_status=o.status ORDER BY a.created_at DESC LIMIT 1) AS last_handled_by FROM orders o ORDER BY o.created_at DESC LIMIT 500");
    res.json({ orders: result.rows });
  } catch (error) {
    console.error("Loading orders failed:", error.message);
    res.status(500).json({ error: "Could not load orders." });
  }
});

app.patch("/api/admin/orders/:id/status", adminAuth, async (req, res) => {
  const status = String(req.body?.status || "");
  const id = Number(req.params.id);
  if (!Number.isSafeInteger(id) || id < 1 || !statuses.includes(status)) return res.status(400).json({ error: "Invalid order or status." });
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const previous = await client.query("SELECT id,status FROM orders WHERE id=$1 FOR UPDATE", [id]);
    if (!previous.rowCount) { await client.query("ROLLBACK"); return res.status(404).json({ error: "Order not found." }); }
    const oldStatus = previous.rows[0].status;
    const updated = await client.query("UPDATE orders SET status=$1,updated_at=NOW() WHERE id=$2 RETURNING id,status", [status,id]);
    if (oldStatus !== status) await client.query("INSERT INTO order_activity (order_id,actor_role,action,old_status,new_status) VALUES ($1,'admin','status_changed',$2,$3)", [id,oldStatus,status]);
    await client.query("COMMIT");
    res.json({ ok: true, order: updated.rows[0] });
  } catch (error) {
    await client.query("ROLLBACK");
    console.error("Admin order update failed:", error.message);
    res.status(500).json({ error: "Could not update order status." });
  } finally { client.release(); }
});

app.get("/", (_req, res) => res.sendFile(path.join(__dirname, "account.html")));
app.get("/index.html", (_req, res) => res.sendFile(path.join(__dirname, "account.html")));
app.use(express.static(path.join(__dirname), { index: false }));
app.get("*", (_req, res) => res.sendFile(path.join(__dirname, "index.html")));

async function ensureCustomerSchema() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS staff_users (
      id BIGSERIAL PRIMARY KEY,
      full_name VARCHAR(100) NOT NULL,
      email VARCHAR(160) NOT NULL UNIQUE,
      password_hash TEXT NOT NULL,
      active BOOLEAN NOT NULL DEFAULT TRUE,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS order_activity (
      id BIGSERIAL PRIMARY KEY,
      order_id BIGINT NOT NULL REFERENCES orders(id) ON DELETE CASCADE,
      staff_id BIGINT REFERENCES staff_users(id) ON DELETE SET NULL,
      actor_role VARCHAR(20) NOT NULL CHECK (actor_role IN ('staff','admin','system')),
      action VARCHAR(40) NOT NULL,
      old_status VARCHAR(20),
      new_status VARCHAR(20),
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS order_activity_created_idx ON order_activity(created_at DESC);
    CREATE INDEX IF NOT EXISTS order_activity_staff_idx ON order_activity(staff_id,created_at DESC);
    CREATE TABLE IF NOT EXISTS staff_activity (
      id BIGSERIAL PRIMARY KEY,
      actor_role VARCHAR(20) NOT NULL CHECK (actor_role IN ('staff','admin','system')),
      actor_label VARCHAR(160) NOT NULL,
      staff_id BIGINT REFERENCES staff_users(id) ON DELETE SET NULL,
      action VARCHAR(50) NOT NULL,
      details JSONB NOT NULL DEFAULT '{}'::jsonb,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS staff_activity_created_idx ON staff_activity(created_at DESC);
    CREATE INDEX IF NOT EXISTS staff_activity_staff_idx ON staff_activity(staff_id,created_at DESC);

    CREATE TABLE IF NOT EXISTS menu_products (
      id BIGSERIAL PRIMARY KEY,
      name VARCHAR(100) NOT NULL,
      category VARCHAR(30) NOT NULL CHECK(category IN ('Small chops','Drinks','Combos')),
      description VARCHAR(500) NOT NULL DEFAULT '',
      price NUMERIC(10,2) NOT NULL CHECK(price>0),
      unit_label VARCHAR(40) NOT NULL DEFAULT '',
      tag VARCHAR(40) NOT NULL DEFAULT '',
      image_url TEXT NOT NULL,
      image_data BYTEA,
      image_mime VARCHAR(50),
      active BOOLEAN NOT NULL DEFAULT TRUE,
      track_inventory BOOLEAN NOT NULL DEFAULT FALSE,
      stock_quantity INTEGER,
      low_stock_threshold INTEGER NOT NULL DEFAULT 5,
      sort_order INTEGER NOT NULL DEFAULT 0,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    ALTER TABLE menu_products ADD COLUMN IF NOT EXISTS image_data BYTEA;
    ALTER TABLE menu_products ADD COLUMN IF NOT EXISTS image_mime VARCHAR(50);
    INSERT INTO menu_products(id,name,category,description,price,unit_label,tag,image_url,sort_order) VALUES
    (1,'Golden Samosas','Small chops','Crispy pastry parcels with a tasty savoury filling.',25,'4 pieces','Fan favourite','https://images.unsplash.com/photo-1601050690117-94f5f6fa8bd7?auto=format&fit=crop&w=700&q=80',1),
    (2,'Spring Rolls','Small chops','Golden, crunchy rolls packed with flavour.',25,'4 pieces','Crispy','https://images.unsplash.com/photo-1544025162-d76694265947?auto=format&fit=crop&w=700&q=80',2),
    (3,'Chicken Wings','Small chops','Juicy wings with a delicious savoury finish.',35,'4 pieces','','https://images.unsplash.com/photo-1527477396000-e27163b481c2?auto=format&fit=crop&w=700&q=80',3),
    (4,'Sobolo','Drinks','A chilled, refreshing Ghanaian hibiscus drink.',15,'Bottle','Refreshing','https://images.unsplash.com/photo-1544145945-f90425340c7e?auto=format&fit=crop&w=700&q=80',4),
    (5,'Fresh Juice','Drinks','A fruity drink to go with your favourite bites.',18,'Bottle','','https://images.unsplash.com/photo-1600271886742-f049cd451bba?auto=format&fit=crop&w=700&q=80',5),
    (6,'Snack Box','Combos','A little mix of crunchy bites for your snack break.',55,'1 box','Great combo','https://images.unsplash.com/photo-1565299624946-b28f40a0ae38?auto=format&fit=crop&w=700&q=80',6),
    (7,'Samosa & Sobolo','Combos','A crunchy bite paired with a chilled drink.',35,'Combo','Quick pick','https://images.unsplash.com/photo-1601050690597-df0568f70950?auto=format&fit=crop&w=700&q=80',7),
    (8,'Party Platter','Combos','A shareable selection for your small gathering.',95,'1 platter','For sharing','https://images.unsplash.com/photo-1547592180-85f173990554?auto=format&fit=crop&w=700&q=80',8)
    ON CONFLICT(id) DO NOTHING;
    SELECT setval(pg_get_serial_sequence('menu_products','id'),GREATEST((SELECT COALESCE(MAX(id),1) FROM menu_products),1));
    CREATE TABLE IF NOT EXISTS customers (
      id BIGSERIAL PRIMARY KEY,
      full_name VARCHAR(100) NOT NULL,
      phone VARCHAR(25) NOT NULL UNIQUE,
      password_hash TEXT NOT NULL,
      delivery_location VARCHAR(160),
      room_number VARCHAR(80),
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    ALTER TABLE customers ALTER COLUMN password_hash DROP NOT NULL;
    CREATE TABLE IF NOT EXISTS customer_otp_sessions (
      request_id VARCHAR(100) PRIMARY KEY,
      phone VARCHAR(25) NOT NULL,
      prefix VARCHAR(12) NOT NULL,
      verified_at TIMESTAMPTZ,
      expires_at TIMESTAMPTZ NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS customer_otp_phone_idx ON customer_otp_sessions(phone,created_at DESC);
    ALTER TABLE orders ADD COLUMN IF NOT EXISTS customer_id BIGINT REFERENCES customers(id) ON DELETE SET NULL;
    CREATE INDEX IF NOT EXISTS orders_customer_id_idx ON orders(customer_id, created_at DESC);
  `);
}
const port = process.env.PORT || 3000;
ensureCustomerSchema()
  .then(() => app.listen(port, () => console.log("Snack O'Clock server listening on port " + port)))
  .catch((error) => {
    console.error("Database setup failed:", error.message);
    process.exit(1);
  });
