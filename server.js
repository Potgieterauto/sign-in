import express from "express";
import cookieParser from "cookie-parser";
import { OAuth2Client } from "google-auth-library";

const app = express();
app.use(express.json());
app.use(cookieParser());

const client = new OAuth2Client(
  process.env.GOOGLE_CLIENT_ID,
  process.env.GOOGLE_CLIENT_SECRET,
  process.env.GOOGLE_REDIRECT_URI
);

// Checks the sign-in cookie and returns the logged-in user's Google ID.
// Every feature route should call this before touching any data.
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

// Who am I? The React app calls this to check the sign-in.
app.get("/api/me", requireUser, (req, res) => {
  res.json({ userId: req.userId });
});

app.post("/auth/logout", (req, res) => {
  res.clearCookie("session");
  res.json({ ok: true });
});

app.get("/", (req, res) => {
  res.send("Jarvis backend is running.");
});

const port = process.env.PORT || 3000;
app.listen(port, () => console.log(`Listening on ${port}`));
