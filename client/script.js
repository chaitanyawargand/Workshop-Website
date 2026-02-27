// ================= GLOBAL STATE =================
let accessToken = "";
let refreshToken = "";
let countdownInterval = null;

// ================= DOM REFERENCES =================
const signupEmail = document.getElementById("signupEmail");
const signupPassword = document.getElementById("signupPassword");
const signupRole = document.getElementById("signupRole");

const loginEmail = document.getElementById("loginEmail");
const loginPassword = document.getElementById("loginPassword");

const accessTokenBox = document.getElementById("accessTokenBox");
const refreshTokenBox = document.getElementById("refreshTokenBox");

const hashOutput = document.getElementById("hashOutput");
const responseBox = document.getElementById("responseBox");
const usersTable = document.getElementById("usersTable");
const logsBox = document.getElementById("logsBox");

const statusBadge = document.getElementById("statusBadge");
const timerEl = document.getElementById("timer");

const jwtHeaderBox = document.getElementById("jwtHeader");
const jwtPayloadBox = document.getElementById("jwtPayload");
const jwtSignatureBox = document.getElementById("jwtSignature");

const accessFlow = document.getElementById("accessFlow");
const refreshFlow = document.getElementById("refreshFlow");

// ================= SAFE JSON HELPER =================
async function safeJson(res) {
  const text = await res.text();
  try {
    return JSON.parse(text);
  } catch {
    return { error: text };
  }
}

// ================= JWT DECODER =================
function decodeJWTParts(token) {
  if (!token) return null;

  const parts = token.split(".");
  if (parts.length !== 3) return null;

  try {
    const header = JSON.parse(atob(parts[0]));
    const payload = JSON.parse(atob(parts[1]));
    const signature = parts[2];

    return { header, payload, signature };
  } catch {
    return null;
  }
}

function updateJWTUI(token) {
  const decoded = decodeJWTParts(token);

  if (!decoded) {
    jwtHeaderBox.textContent = "Invalid";
    jwtPayloadBox.textContent = "Invalid";
    jwtSignatureBox.textContent = "Invalid";
    return;
  }

  jwtHeaderBox.textContent = JSON.stringify(decoded.header, null, 2);
  jwtPayloadBox.textContent = JSON.stringify(decoded.payload, null, 2);
  jwtSignatureBox.textContent = decoded.signature;
}

// ================= SIGNUP =================
async function signup() {
  const email = signupEmail.value.trim();
  const password = signupPassword.value.trim();
  const role = signupRole.value;

  if (!email || !password) {
    alert("Please enter both email and password.");
    return;
  }

  try {
    const res = await fetch("http://localhost:5000/signup", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email, password, role })
    });

    const data = await safeJson(res);

    if (!res.ok) {
      alert(data.error || "Signup failed");
      return;
    }

    hashOutput.textContent = "Hashed Password:\n" + data.hashedPassword;
    loadUsers();
    loadLogs();
  } catch (err) {
    alert("Signup Error: " + err.message);
  }
}

// ================= LOGIN =================
async function login() {
  const email = loginEmail.value.trim();
  const password = loginPassword.value.trim();

  if (!email || !password) {
    alert("Please enter both email and password.");
    return;
  }

  try {
    const res = await fetch("http://localhost:5000/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email, password })
    });

    const data = await safeJson(res);

    if (!res.ok) {
      alert(data.error || "Login Failed");
      return;
    }

    accessToken = data.accessToken;
    refreshToken = data.refreshToken;

    accessTokenBox.value = accessToken;
    refreshTokenBox.value = refreshToken;

    updateJWTUI(accessToken);
    startCountdown();

    accessFlow.classList.add("active");
    refreshFlow.classList.add("active");

    loadLogs();
  } catch (err) {
    alert("Login Error: " + err.message);
  }
}

// ================= COUNTDOWN =================
function startCountdown() {
  if (countdownInterval) clearInterval(countdownInterval);

  const decoded = decodeJWTParts(accessToken);
  if (!decoded?.payload?.exp) return;

  statusBadge.className = "badge online";
  statusBadge.textContent = "Logged In";

  countdownInterval = setInterval(() => {
    const remaining = decoded.payload.exp - Math.floor(Date.now() / 1000);

    timerEl.textContent = `Token expires in: ${remaining}s`;

    if (remaining <= 0) {
      clearInterval(countdownInterval);
      logoutUI();
    }
  }, 1000);
}

function logoutUI() {
  accessToken = "";
  accessTokenBox.value = "";
  timerEl.textContent = "";
  statusBadge.className = "badge offline";
  statusBadge.textContent = "Not Logged In";
  jwtHeaderBox.textContent = "Expired";
  jwtPayloadBox.textContent = "Expired";
  jwtSignatureBox.textContent = "Expired";
  accessFlow.classList.remove("active");
}

// ================= REFRESH =================
async function refreshAccess() {
  if (!refreshToken) {
    alert("No refresh token available.");
    return;
  }

  try {
    const res = await fetch("http://localhost:5000/refresh", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token: refreshToken })
    });

    const data = await safeJson(res);

    if (!res.ok) {
      alert(data.error || "Refresh Failed");
      return;
    }

    accessToken = data.accessToken;
    accessTokenBox.value = accessToken;

    updateJWTUI(accessToken);
    startCountdown();
    loadLogs();
  } catch (err) {
    alert("Refresh Error: " + err.message);
  }
}

// ================= PROFILE =================
async function getProfile() {
  if (!accessToken) {
    alert("Please login first.");
    return;
  }

  try {
    const res = await fetch("http://localhost:5000/profile", {
      headers: { Authorization: "Bearer " + accessToken }
    });

    const data = await safeJson(res);

    if (!res.ok) {
      responseBox.innerHTML = `<div class="error">${data.error}</div>`;
      return;
    }
const role = data.role || "user";
const joined = data.createdAt
  ? new Date(data.createdAt).toLocaleDateString()
  : "N/A";

responseBox.innerHTML = `
  <div class="profile-card-clean">
    <h2>Profile</h2>

    <div class="profile-row">
      <span class="label">Email</span>
      <span class="value">${data.email || "N/A"}</span>
    </div>

    <div class="profile-row">
      <span class="label">Role</span>
      <span class="value">${role}</span>
    </div>

    <div class="profile-row">
      <span class="label">Joined</span>
      <span class="value">${joined}</span>
    </div>
  </div>
`;
    loadLogs();
  } catch (err) {
    alert("Profile Error: " + err.message);
  }
}
// ================= ADMIN ROUTE =================
async function getAdmin() {
  if (!accessToken) {
    alert("Please login first.");
    return;
  }

  try {
    const res = await fetch("http://localhost:5000/admin", {
      headers: { Authorization: "Bearer " + accessToken }
    });

    const data = await safeJson(res);

    if (!res.ok) {
      responseBox.innerHTML = `
        <div class="error">
          ${data.error || "Access Denied"}
        </div>
      `;
      return;
    }

    responseBox.innerHTML = `
      <div class="profile-card">
        <h3>Admin Access Granted</h3>
        <p>${data.message || "You have admin privileges."}</p>
      </div>
    `;

    loadLogs();
  } catch (err) {
    alert("Admin Error: " + err.message);
  }
}

// ================= USERS =================
async function loadUsers() {
  try {
    const res = await fetch("http://localhost:5000/users");
    const data = await safeJson(res);
    usersTable.textContent = JSON.stringify(data, null, 2);
  } catch {
    usersTable.textContent = "Error loading users";
  }
}

// ================= LOGS =================
async function loadLogs() {
  try {
    const res = await fetch("http://localhost:5000/logs");
    const data = await safeJson(res);
    logsBox.textContent = data.join("\n");
  } catch {
    logsBox.textContent = "Error loading logs";
  }
}

loadUsers();
