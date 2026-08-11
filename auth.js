const USERS_KEY = "auth_demo_users";
const SESSION_KEY = "auth_demo_session";

function normalize(text) {
  return String(text || "").trim().toLowerCase();
}

function isValidEmail(email) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(String(email || "").trim());
}

function passwordIsStrong(password) {
  return typeof password === "string" && password.length >= 8 && /\d/.test(password);
}

function getTextEncoder() {
  if (typeof TextEncoder !== "undefined") {
    return new TextEncoder();
  }
  throw new Error("Your browser does not support TextEncoder.");
}

async function hashPassword(password, salt) {
  const encoder = getTextEncoder();
  const data = encoder.encode(salt + password);
  const digest = await crypto.subtle.digest("SHA-256", data);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function uuidv4() {
  return "xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx".replace(/[xy]/g, (c) => {
    const r = (Math.random() * 16) | 0;
    const v = c === "x" ? r : (r & 0x3) | 0x8;
    return v.toString(16);
  });
}

function randomUUID() {
  return typeof crypto?.randomUUID === "function" ? crypto.randomUUID() : uuidv4();
}

function randomSalt() {
  if (typeof crypto?.getRandomValues === "function") {
    const arr = new Uint8Array(16);
    crypto.getRandomValues(arr);
    return Array.from(arr)
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("");
  }

  return Array.from({ length: 16 }, () => Math.floor(Math.random() * 256))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function getUsers() {
  const raw = localStorage.getItem(USERS_KEY);
  return raw ? JSON.parse(raw) : [];
}

function saveUsers(users) {
  localStorage.setItem(USERS_KEY, JSON.stringify(users));
}

function findUserByEmail(email) {
  const normalizedEmail = normalize(email);
  return getUsers().find((u) => normalize(u.email) === normalizedEmail);
}

function findUserByUsername(username) {
  const normalizedUsername = normalize(username);
  return getUsers().find(
    (u) =>
      normalize(u.username) === normalizedUsername ||
      normalize(u.name) === normalizedUsername
  );
}

function findUserByLogin(identifier) {
  const normalizedIdentifier = normalize(identifier);
  return (
    findUserByUsername(normalizedIdentifier) ||
    findUserByEmail(normalizedIdentifier)
  );
}

async function registerUser({ username, email, password }) {
  const normalizedUsername = normalize(username);
  const normalizedEmail = normalize(email);

  if (!normalizedUsername) {
    throw new Error("Username is required.");
  }
  if (!isValidEmail(normalizedEmail)) {
    throw new Error("A valid email is required.");
  }
  if (!passwordIsStrong(password)) {
    throw new Error("Password must be at least 8 characters and include at least one number.");
  }

  if (findUserByUsername(normalizedUsername)) {
    throw new Error("An account with that username already exists.");
  }
  if (findUserByEmail(normalizedEmail)) {
    throw new Error("An account with that email already exists.");
  }

  const salt = randomSalt();
  const passwordHash = await hashPassword(password, salt);

  const users = getUsers();
  users.push({
    id: randomUUID(),
    username: normalizedUsername,
    name: normalizedUsername,
    email: normalizedEmail,
    salt,
    passwordHash,
    createdAt: new Date().toISOString(),
  });

  saveUsers(users);
}

async function loginUser({ identifier, password }) {
  if (!normalize(identifier) || !password) {
    throw new Error("Invalid username/email or password.");
  }

  const user = findUserByLogin(identifier);
  if (!user) {
    throw new Error("Invalid username/email or password.");
  }

  const attemptHash = await hashPassword(password, user.salt);
  if (attemptHash !== user.passwordHash) {
    throw new Error("Invalid username/email or password.");
  }

  const session = {
    token: randomUUID(),
    userId: user.id,
    username: user.username || user.name,
    name: user.name || user.username,
    email: user.email,
    createdAt: new Date().toISOString(),
  };

  const sessionString = JSON.stringify(session);
  try {
    sessionStorage.setItem(SESSION_KEY, sessionString);
  } catch (e) {
    console.error("sessionStorage set failed:", e);
  }

  try {
    localStorage.setItem(SESSION_KEY, sessionString);
    console.log("saved", SESSION_KEY, localStorage.getItem(SESSION_KEY));
  } catch (e) {
    console.error("localStorage set failed:", e);
  }
  return session;
}

function getSession() {
  const raw = sessionStorage.getItem(SESSION_KEY) || localStorage.getItem(SESSION_KEY);
  return raw ? JSON.parse(raw) : null;
}

function logout() {
  sessionStorage.removeItem(SESSION_KEY);
  localStorage.removeItem(SESSION_KEY);
  window.location.href = "index.html";
}

function requireAuth() {
  const session = getSession();

  if (!session) {
    window.location.href = "index.html";
    return null;
  }

  return session;
}