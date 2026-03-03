import jwt from "jsonwebtoken";

// Store logs per user
export const logs = {}; // { userId: [messages] }

export const log = (message, userId = null) => {
  if (userId) {
    if (!logs[userId]) logs[userId] = [];
    logs[userId].push(message);
  } else {
    // global log (optional)
    if (!logs["global"]) logs["global"] = [];
    logs["global"].push(message);
  }
};

export const authenticate = (req, res, next) => {
  const token = req.headers.authorization?.split(" ")[1];

  if (!token) {
    log("No token provided");
    return res.status(401).json({ error: "No token" });
  }

  try {
    log("Verifying Access Token");
    const decoded = jwt.verify(token, process.env.ACCESS_SECRET);
    req.user = decoded;
    log("Token valid", decoded.id);
    next();
  } catch (err) {
    log("Token invalid or expired");
    return res.status(403).json({ error: "Invalid or expired token" });
  }
};

export const authorizeRole = (role) => {
  return (req, res, next) => {
    log("Checking role authorization", req.user?.id);
    if (req.user.role !== role) {
      return res.status(403).json({ error: "Access denied" });
    }
    next();
  };
};