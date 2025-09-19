import express from "express";
import path from "path";
import { fileURLToPath } from "url";
import crypto from "crypto";
import bodyParser from "body-parser";
import jwt from "jsonwebtoken";
import { v4 as uuid } from "uuid";

import { initDB, db } from "./src/sqlite.js";
import { sqlPool, findCandidates, approveRenewal, createCustomerAndApprove } from "./src/azure.js";

const app = express();
const PORT = process.env.PORT || 8080;

const WC_WEBHOOK_SECRET = process.env.WC_WEBHOOK_SECRET || "";
const JWT_SECRET = process.env.JWT_SECRET || "dev";
const ADMIN_EMAILS = (process.env.ADMIN_EMAILS || "")
  .split(",").map(s => s.trim().toLowerCase()).filter(Boolean);
const DISABLE_WC_SIGNATURE = String(process.env.DISABLE_WC_SIGNATURE || "false").toLowerCase() === "true";

// --- static / root ---
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const publicDir = path.join(__dirname, "www");
app.use(express.static(publicDir));
app.get("/", (_req, res) => res.sendFile(path.join(publicDir, "index.html")));

// --- health ---
app.get("/health", (_req, res) => {
  res.json({ ok: true, sqlite_path: process.env.SQLITE_PATH, has_sql: !!process.env.AZURE_SQL_CONN });
});

// --- Woo webhook uses RAW body (define BEFORE json parser) ---
const rawJson = bodyParser.raw({ type: "application/json" });
app.post("/webhooks/woocommerce", rawJson, (req, res) => {
  try {
    const raw = req.body; // Buffer
    const sig = req.headers["x-wc-webhook-signature"] || "";
    if (!DISABLE_WC_SIGNATURE) {
      const expected = crypto.createHmac("sha256", WC_WEBHOOK_SECRET).update(raw).digest("base64");
      if (sig !== expected) return res.status(401).send("Bad signature");
    }

    const order = JSON.parse(raw.toString("utf8") || "{}");
    const items = Array.isArray(order.line_items) ? order.line_items : [];
    if (!items.length) return res.json({ ok: true, msg: "No line items" });

    const now = new Date();
    const when = order.date_created_gmt ? new Date(order.date_created_gmt) : now;

    const insert = db.prepare(\`
      INSERT INTO AutoMember_Staging
        (StagingId, OrderId, OrderCreatedAt, CustomerFirstName, CustomerLastName, Email, Phone,
         MembershipProductId, MembershipProductName, TermMonths, PricePaid, Status, CreatedAt, UpdatedAt)
      VALUES
        (@StagingId, @OrderId, @OrderCreatedAt, @First, @Last, @Email, @Phone,
         @ProdId, @ProdName, @TermMonths, @PricePaid, Pending, @Now, @Now)
    \`);

    const termOf = (li) => {
      const m = (li.meta_data || []).find(x => x?.key === "term_months");
      return Number(m?.value || 12);
    };

    const rows = items.map(li => ({
      StagingId: uuid(),
      OrderId: order.id,
      OrderCreatedAt: when.toISOString(),
      First: order.billing?.first_name || "",
      Last:  order.billing?.last_name  || "",
      Email: order.billing?.email || null,
      Phone: order.billing?.phone || null,
      ProdId: li.product_id,
      ProdName: li.name || "",
      TermMonths: termOf(li),
      PricePaid: Number(li.total || 0),
      Now: now.toISOString()
    }));

    const tx = db.transaction((rs) => rs.forEach(r => insert.run(r)));
    tx(rows);

    res.json({ ok: true, staged: rows.length });
  } catch (e) {
    console.error("Webhook error", e);
    res.status(500).send("Server error");
  }
});

// --- json parser for the rest ---
app.use(bodyParser.json());

// --- auth ---
app.post("/api/login", (req, res) => {
  const { email } = req.body || {};
  if (!email) return res.status(400).json({ error: "Email required" });
  if (!ADMIN_EMAILS.includes(String(email).toLowerCase())) return res.status(403).json({ error: "Not allowed" });
  const token = jwt.sign({ email }, JWT_SECRET, { expiresIn: "8h" });
  res.json({ token });
});

function requireAuth(req, res, next) {
  const h = req.headers.authorization || "";
  const token = h.startsWith("Bearer ") ? h.slice(7) : null;
  if (!token) return res.status(401).json({ error: "No token" });
  try { req.user = jwt.verify(token, JWT_SECRET); next(); }
  catch { return res.status(401).json({ error: "Invalid token" }); }
}

// --- admin APIs ---
app.get("/api/staging", requireAuth, (req, res) => {
  const status = req.query.status || "Pending";
  const rows = db.prepare(\`
    SELECT StagingId, OrderId, CustomerFirstName, CustomerLastName, Email, Phone,
           MembershipProductName, TermMonths, PricePaid, CreatedAt
    FROM AutoMember_Staging
    WHERE Status = ?
    ORDER BY datetime(CreatedAt) DESC
    LIMIT 200
  \`).all(status);
  res.json(rows);
});

app.get("/api/staging/:id", requireAuth, async (req, res) => {
  const row = db.prepare("SELECT * FROM AutoMember_Staging WHERE StagingId = ?").get(req.params.id);
  if (!row) return res.status(404).json({ error: "Not found" });
  const candidates = await findCandidates({
    FirstName: row.CustomerFirstName, LastName: row.CustomerLastName,
    Email: row.Email, Phone: row.Phone, DOB: row.DOB || null
  });
  res.json({ staging: row, candidates });
});

app.post("/api/staging/:id/approve", requireAuth, async (req, res) => {
  const { chosenCustomerID, providedCardNo, createNew } = req.body || {};
  const staging = db.prepare("SELECT * FROM AutoMember_Staging WHERE StagingId = ? AND Status = Pending").get(req.params.id);
  if (!staging) return res.status(400).json({ error: "Not pending or not found" });
  try {
    let out;
    if (createNew) {
      out = await createCustomerAndApprove({
        first: staging.CustomerFirstName,
        last:  staging.CustomerLastName,
        email: staging.Email,
        phone: staging.Phone,
        dob:   staging.DOB || null,
        providedCardNo
      });
    } else {
      if (!chosenCustomerID) return res.status(400).json({ error: "chosenCustomerID required (or set createNew:true)" });
      out = await approveRenewal({ customerID: Number(chosenCustomerID), providedCardNo });
    }
    const now = new Date().toISOString();
    db.prepare("UPDATE AutoMember_Staging SET Status=Approved, UpdatedAt=? WHERE StagingId=?").run(now, staging.StagingId);
    db.prepare("INSERT INTO AutoMember_Audit (StagingId, Action, Actor, DiffJson, CreatedAt) VALUES (?,?,?,?,?)")
      .run(staging.StagingId, createNew ? "Upserted" : "Renewed", req.user.email, JSON.stringify(out), now);
    res.json({ ok: true, ...out });
  } catch (e) {
    db.prepare("INSERT INTO AutoMember_Audit (StagingId, Action, Actor, DiffJson, CreatedAt) VALUES (?,?,?,?,?)")
      .run(staging.StagingId, "Error", req.user.email, JSON.stringify({ error: String(e.message || e) }), new Date().toISOString());
    res.status(500).json({ error: String(e.message || e) });
  }
});

app.post("/api/staging/:id/reject", requireAuth, (req, res) => {
  const staging = db.prepare("SELECT * FROM AutoMember_Staging WHERE StagingId = ? AND Status = Pending").get(req.params.id);
  if (!staging) return res.status(400).json({ error: "Not pending or not found" });
  const now = new Date().toISOString();
  db.prepare("UPDATE AutoMember_Staging SET Status=Rejected, UpdatedAt=? WHERE StagingId=?").run(now, staging.StagingId);
  db.prepare("INSERT INTO AutoMember_Audit (StagingId, Action, Actor, DiffJson, CreatedAt) VALUES (?,?,?,?,?)")
    .run(staging.StagingId, "Rejected", req.user?.email || "staff", JSON.stringify({ reason: "" }), now);
  res.json({ ok: true });
});

// --- start ---
await initDB();
try { await sqlPool(); } catch {}
app.listen(PORT, () => console.log("AutoMember listening on :" + PORT));
