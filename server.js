import express from "express";
import cookieParser from "cookie-parser";
import { OAuth2Client } from "google-auth-library";
import { initializeApp, cert } from "firebase-admin/app";
import { getFirestore, FieldValue } from "firebase-admin/firestore";

const app = express();
app.use(express.json());
app.use(cookieParser());

// Firestore connection, using the key stored in Render
const serviceAccount = JSON.parse(process.env.FIREBASE_SERVICE_ACCOUNT);
initializeApp({ credential: cert(serviceAccount) });
const db = getFirestore("jarvis");

const client = new OAuth2Client(
  process.env.GOOGLE_CLIENT_ID,
  process.env.GOOGLE_CLIENT_SECRET,
  process.env.GOOGLE_REDIRECT_URI
);

// Checks the sign-in cookie and sets req.userId to the logged-in user's Google ID.
async function requireUser(req, res, next) {
  try {
    const token = req.cookies.session;
    if (!token) return res.status(401).json({ error: "Not signed in" });

    const ticket = await client.verifyIdToken({
      idToken: token,
      audience: process.env.GOOGLE_CLIENT_ID,
    });
    req.userId = ticket.getPayload().sub;
    next();
  } catch {
    res.status(401).json({ error: "Session invalid" });
  }
}

// Step 1: send the user to Google's sign-in page.
app.get("/auth/login", (req, res) => {
  const url = client.generateAuthUrl({
    access_type: "online",
    scope: ["openid", "email", "profile"],
    prompt: "select_account",
  });
  res.redirect(url);
});

// Step 2: Google sends the user back here with a code.
app.get("/auth/callback", async (req, res) => {
  try {
    const { tokens } = await client.getToken(req.query.code);
    res.cookie("session", tokens.id_token, {
      httpOnly: true,
      secure: true,
      sameSite: "lax",
      maxAge: 60 * 60 * 1000,
    });
    res.redirect("/");
  } catch {
    res.status(400).send("Sign-in failed. Please try again.");
  }
});

app.get("/api/me", requireUser, (req, res) => {
  res.json({ userId: req.userId });
});

app.post("/auth/logout", (req, res) => {
  res.clearCookie("session");
  res.json({ ok: true });
});

// Save a note under the logged-in user only.
app.post("/api/notes", requireUser, async (req, res) => {
  const text = req.body?.text;
  if (!text || typeof text !== "string") {
    return res.status(400).json({ error: "Note text is required" });
  }
  const ref = await db
    .collection("users")
    .doc(req.userId)
    .collection("notes")
    .add({ text, createdAt: FieldValue.serverTimestamp() });
  res.json({ id: ref.id });
});

// List the logged-in user's notes, newest first.
app.get("/api/notes", requireUser, async (req, res) => {
  const snapshot = await db
    .collection("users")
    .doc(req.userId)
    .collection("notes")
    .orderBy("createdAt", "desc")
    .limit(50)
    .get();
  res.json(snapshot.docs.map((d) => ({ id: d.id, ...d.data() })));
});

app.get("/", (req, res) => {
  res.send("Jarvis backend is running.");
});

const port = process.env.PORT || 3000;
app.listen(port, () => console.log(`Listening on ${port}`));
