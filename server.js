const express = require("express");
const crypto = require("crypto");
const admin = require("firebase-admin");

const BUTTON_ID = "pl_U8KIJ3XKs5hvER";
const TITLE_ID = "loveriya";

admin.initializeApp({
  credential: admin.credential.cert(JSON.parse(process.env.FIREBASE_SERVICE_ACCOUNT)),
  databaseURL: "https://rmusicandmovies-903e0-default-rtdb.firebaseio.com",
});

const app = express();

// Health check (also useful to wake the free Render server up).
app.get("/", (req, res) => res.send("R Music & Movies webhook is running"));

// Razorpay needs the raw body to check its signature.
app.post("/razorpay-webhook", express.raw({ type: "*/*" }), async (req, res) => {
  const sig = req.get("x-razorpay-signature") || "";
  const expected = crypto
    .createHmac("sha256", process.env.RAZORPAY_WEBHOOK_SECRET)
    .update(req.body)
    .digest("hex");
  if (sig.length !== expected.length || !crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected))) {
    return res.status(400).send("bad signature");
  }

  let event;
  try { event = JSON.parse(req.body.toString("utf8")); } catch (e) { return res.status(400).send("bad json"); }
  if (event.event !== "payment.captured") return res.send("ignored");

  const p = event.payload.payment.entity;
  const fromButton = p.notes && p.notes.payment_button_id;
  if (fromButton && fromButton !== BUTTON_ID) return res.send("other button");

  const email = String(p.email || "").toLowerCase();
  const db = admin.database();
  try {
    const user = await admin.auth().getUserByEmail(email);
    await db.ref(`users/${user.uid}/preorders/${TITLE_ID}`).set({
      paymentId: p.id, amount: p.amount, currency: p.currency, paidAt: Date.now(),
    });
  } catch (e) {
    if (e.code !== "auth/user-not-found") return res.status(500).send("error"); // Razorpay will retry
    await db.ref(`unmatchedPayments/${p.id}`).set({ email, amount: p.amount, at: Date.now() });
  }
  res.send("ok");
});

app.listen(process.env.PORT || 3000);
