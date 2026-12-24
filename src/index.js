const MAX_ACCOUNT_ID = 9999999;
const SESSION_DAYS = 30;

const PBKDF2_ITERATIONS = 10000;
const PASSWORD_HASH_LENGTH = 256;

const MAX_PROFILE_IMAGE_SIZE = 5 * 1024 * 1024;

const ALLOWED_PROFILE_TYPES = {
  "image/jpeg": "jpg",
  "image/png": "png",
  "image/webp": "webp",
  "image/gif": "gif"
};

const MAX_LOGIN_ATTEMPTS = 5;
const LOGIN_LOCK_MINUTES = 5;

// ============================================================
// MAIN WORKER
// ============================================================

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    try {
      if (url.pathname === "/api/signup") {
        return await signup(request, env);
      }

      if (url.pathname === "/api/login") {
        return await login(request, env);
      }

      if (url.pathname === "/api/logout") {
        return await logout(request, env);
      }

      if (url.pathname === "/api/me") {
        return await getCurrentUser(request, env);
      }

      if (url.pathname === "/api/register-fcm-token") {
        return await registerFcmToken(request, env);
      }

      if (url.pathname === "/api/admin/send-notification") {
        return await adminSendNotification(request, env);
      }

      if (url.pathname === "/api/send-push") {
        return await sendPushNotification(request, env);
      }

      if (url.pathname === "/api/chat/send") {
        return await sendChatMessage(request, env);
      }

      if (url.pathname === "/api/chat/messages") {
        return await getChatMessages(request, env);
      }

      if (url.pathname === "/api/admin/chat/messages") {
        return await getAdminChatMessages(request, env);
      }

      if (url.pathname === "/api/admin/chat/send") {
        return await sendAdminChatMessage(request, env);
      }

      if (url.pathname === "/api/profile-picture") {
        if (request.method === "POST") {
          return await uploadProfilePicture(request, env);
        }

        if (request.method === "GET") {
          return await getProfilePicture(request, env);
        }

        if (request.method === "DELETE") {
          return await deleteProfilePicture(request, env);
        }

        return json(
          {
            success: false,
            message: "Method not allowed."
          },
          405
        );
      }

      return env.ASSETS.fetch(request);
    } catch (error) {
      console.error("WORKER ERROR:", error);

      return json(
        {
          success: false,
          message: "Server error."
        },
        500
      );
    }
  }
};

// ============================================================
// CHAT
// ============================================================

async function sendChatMessage(request, env) {
  if (request.method !== "POST") {
    return json(
      {
        success: false,
        message: "Method not allowed."
      },
      405
    );
  }

  if (!env.ACCOUNTS_DB) {
    return json(
      {
        success: false,
        message: "Accounts database is not connected."
      },
      500
    );
  }

  const auth = await authenticateUser(request, env);

  if (!auth) {
    return json(
      {
        success: false,
        message: "Login required."
      },
      401
    );
  }

  const body = await readJSON(request);

  if (!body || typeof body.message !== "string") {
    return json(
      {
        success: false,
        message: "Message is required."
      },
      400
    );
  }

  const message = body.message.trim();

  if (!message) {
    return json(
      {
        success: false,
        message: "Message is required."
      },
      400
    );
  }

  if (message.length > 4000) {
    return json(
      {
        success: false,
        message: "Message is too long."
      },
      400
    );
  }

  try {
    await env.ACCOUNTS_DB
      .prepare(
        `INSERT INTO chat_messages
         (sender_id, receiver_id, message, sent_at, is_read)
         VALUES (?, ?, ?, ?, ?)`
      )
      .bind(auth.accountId, "admin", message, Date.now(), 0)
      .run();

    return json({
      success: true,
      message: "Message sent successfully."
    });
  } catch (error) {
    console.error("SEND CHAT MESSAGE ERROR:", error);

    return json(
      {
        success: false,
        message: "Unable to send message."
      },
      500
    );
  }
}

async function getChatMessages(request, env) {
  if (request.method !== "GET") {
    return json(
      {
        success: false,
        message: "Method not allowed."
      },
      405
    );
  }

  if (!env.ACCOUNTS_DB) {
    return json(
      {
        success: false,
        message: "Accounts database is not connected."
      },
      500
    );
  }

  const auth = await authenticateUser(request, env);

  if (!auth) {
    return json(
      {
        success: false,
        message: "Login required."
      },
      401
    );
  }

  const url = new URL(request.url);
  const limitRaw = Number(url.searchParams.get("limit") || 50);
  const limit = Number.isInteger(limitRaw)
    ? Math.min(Math.max(limitRaw, 1), 200)
    : 50;

  const senderKey = String(auth.accountId);

  try {

    console.log("CHAT USER KEY:", senderKey);
    const result = await env.ACCOUNTS_DB
      .prepare(
        `
        SELECT 
            id,
            sender_id,
            receiver_id,
            message,
            sent_at,
            is_read
        FROM chat_messages
        WHERE 
            sender_id = ?
            OR receiver_id = ?
        ORDER BY sent_at ASC
        LIMIT ?
        `
      )
      .bind(senderKey, senderKey, limit)
      .all();

    return json({
      success: true,
      messages: (result?.results || []).reverse()
    });
  } catch (error) {
    console.error("GET CHAT MESSAGES ERROR:", error);

    return json(
      {
        success: false,
        message: "Unable to load messages."
      },
      500
    );
  }
}

async function getAdminChatMessages(request, env) {
  if (request.method !== "GET") {
    return json(
      {
        success: false,
        message: "Method not allowed."
      },
      405
    );
  }

  if (!env.ACCOUNTS_DB) {
    return json(
      {
        success: false,
        message: "Accounts database is not connected."
      },
      500
    );
  }

  const auth = await authenticateUser(request, env);

  if (!auth) {
    return json(
      {
        success: false,
        message: "Login required."
      },
      401
    );
  }

  if (!isAdminUser(request, env, auth.accountId)) {
    return json(
      {
        success: false,
        message: "Admin permission required."
      },
      403
    );
  }

  const url = new URL(request.url);
  const userIdParam = url.searchParams.get("userId");
  const limitRaw = Number(url.searchParams.get("limit") || 100);
  const limit = Number.isInteger(limitRaw)
    ? Math.min(Math.max(limitRaw, 1), 500)
    : 100;

  try {
    let result;

    if (userIdParam && /^\d+$/.test(userIdParam.trim())) {
      const userId = String(Number(userIdParam.trim()));
      result = await env.ACCOUNTS_DB
        .prepare(
          `SELECT 
              chat_messages.id,
              chat_messages.sender_id,
              chat_messages.receiver_id,
              chat_messages.message,
              chat_messages.sent_at,
              chat_messages.is_read,
              users.first_name,
              users.middle_name,
              users.last_name,
              users.profile_picture
           FROM chat_messages
           LEFT JOIN users
             ON chat_messages.sender_id = users.account_id
           WHERE chat_messages.sender_id = ? OR chat_messages.receiver_id = ?
           ORDER BY chat_messages.sent_at ASC
           LIMIT ?`
        )
        .bind(userId, userId, limit)
        .all();
    } else {
      result = await env.ACCOUNTS_DB
        .prepare(
          `SELECT 
              chat_messages.id,
              chat_messages.sender_id,
              chat_messages.receiver_id,
              chat_messages.message,
              chat_messages.sent_at,
              chat_messages.is_read,
              users.first_name,
              users.middle_name,
              users.last_name,
              users.profile_picture
           FROM chat_messages
           LEFT JOIN users
             ON chat_messages.sender_id = users.account_id
           ORDER BY chat_messages.sent_at ASC
           LIMIT ?`
        )
        .bind(limit)
        .all();
    }

    return json({
      success: true,
      messages: result?.results || []
    });
  } catch (error) {
    console.error("GET ADMIN CHAT MESSAGES ERROR:", error);

    return json(
      {
        success: false,
        message: "Unable to load admin chat messages."
      },
      500
    );
  }
}

async function sendAdminChatMessage(request, env) {
  if (request.method !== "POST") {
    return json(
      {
        success: false,
        message: "Method not allowed."
      },
      405
    );
  }

  if (!env.ACCOUNTS_DB) {
    return json(
      {
        success: false,
        message: "Accounts database is not connected."
      },
      500
    );
  }

  const auth = await authenticateUser(request, env);

  if (!auth) {
    return json(
      {
        success: false,
        message: "Login required."
      },
      401
    );
  }

  if (!isAdminUser(request, env, auth.accountId)) {
    return json(
      {
        success: false,
        message: "Admin only."
      },
      403
    );
  }

  const body = await readJSON(request);

  if (!body) {
    return json(
      {
        success: false,
        message: "Invalid request."
      },
      400
    );
  }

  const receiver_id = String(body.receiver_id || "").trim();
  const message = String(body.message || "").trim();

  if (!receiver_id || !message) {
    return json(
      {
        success: false,
        message: "Receiver and message required."
      },
      400
    );
  }

  if (message.length > 4000) {
    return json(
      {
        success: false,
        message: "Message is too long."
      },
      400
    );
  }

  try {
    await env.ACCOUNTS_DB
      .prepare(
        `INSERT INTO chat_messages
        (
          sender_id,
          receiver_id,
          message,
          sent_at,
          is_read
        )
        VALUES
        (
          ?,
          ?,
          ?,
          ?,
          ?
        )`
      )
     .bind(
    "admin",
    receiver_id,
    message,
    Date.now(),
    0
)
      .run();

    return json({
      success: true,
      message: "Reply sent."
    });
  } catch (error) {
    console.error("SEND ADMIN CHAT MESSAGE ERROR:", error);

    return json(
      {
        success: false,
        message: "Unable to send reply."
      },
      500
    );
  }
}

// ============================================================
// ADMIN SEND NOTIFICATION
// ============================================================

async function adminSendNotification(request, env) {
  return await sendPushNotification(request, env);
}

// ============================================================
// FIREBASE CLOUD MESSAGING (FCM HTTP v1)
// ============================================================

async function registerFcmToken(request, env) {
  if (request.method !== "POST") {
    return json(
      {
        success: false,
        message: "Method not allowed."
      },
      405
    );
  }

  if (!env.ACCOUNTS_DB) {
    return json(
      {
        success: false,
        message: "Accounts database is not connected."
      },
      500
    );
  }

  const auth = await authenticateUser(request, env);

  if (!auth) {
    return json(
      {
        success: false,
        message: "You must be logged in."
      },
      401
    );
  }

  const body = await readJSON(request);

  if (!body || typeof body.token !== "string") {
    return json(
      {
        success: false,
        message: "FCM token is required."
      },
      400
    );
  }

  const fcmToken = body.token.trim();
  const platform =
    typeof body.platform === "string" && body.platform.trim()
      ? body.platform.trim().slice(0, 32)
      : "web";

  if (!fcmToken || fcmToken.length > 4096) {
    return json(
      {
        success: false,
        message: "Invalid FCM token."
      },
      400
    );
  }

  try {
    await env.ACCOUNTS_DB
      .prepare(
        `INSERT INTO fcm_tokens (account_id, token, created_at)
         VALUES (?, ?, CURRENT_TIMESTAMP)
         ON CONFLICT(token) DO UPDATE SET
           account_id = excluded.account_id`
      )
      .bind(auth.accountId, fcmToken)
      .run();

    await logAudit(
      env,
      auth.accountId,
      "FCM_TOKEN_REGISTERED",
      `Platform: ${platform}`
    );

    return json({
      success: true,
      message: "FCM token registered successfully."
    });
  } catch (error) {
    console.error("FCM TOKEN REGISTER ERROR:", error);

    return json(
      {
        success: false,
        message: "Unable to register FCM token."
      },
      500
    );
  }
}

function isAdminUser(request, env, accountId) {
  const adminHeaderKey = request.headers.get("X-Admin-Key");
  if (
    env.ADMIN_API_KEY &&
    typeof adminHeaderKey === "string" &&
    adminHeaderKey.length > 0 &&
    adminHeaderKey === env.ADMIN_API_KEY
  ) {
    return true;
  }

  if (!env.ADMIN_ACCOUNT_IDS) {
    return false;
  }

  const allowedIds = String(env.ADMIN_ACCOUNT_IDS)
    .split(",")
    .map((id) => Number(id.trim()))
    .filter((num) => Number.isInteger(num) && num >= 1 && num <= MAX_ACCOUNT_ID);

  return allowedIds.includes(Number(accountId));
}

async function sendPushNotification(request, env) {
  if (request.method !== "POST") {
    return json(
      {
        success: false,
        message: "Method not allowed."
      },
      405
    );
  }

  if (!env.ACCOUNTS_DB) {
    return json(
      {
        success: false,
        message: "Accounts database is not connected."
      },
      500
    );
  }

  const auth = await authenticateUser(request, env);

  if (!auth) {
    return json(
      {
        success: false,
        message: "Mudane si'aad fariin udirtid soo gal account-kaaga admin-ka ah."
      },
      401
    );
  }

  const body = await readJSON(request);

  if (!body || typeof body.title !== "string" || typeof body.body !== "string") {
    return json(
      {
        success: false,
        message: "Title and body are required."
      },
      400
    );
  }

  const title = body.title.trim();
  const messageBody = body.body.trim();
  const broadcast = body.broadcast === true;
  const dataPayload =
    body.data && typeof body.data === "object" && !Array.isArray(body.data)
      ? stringifyDataValues(body.data)
      : {};

  if (!title || !messageBody) {
    return json(
      {
        success: false,
        message: "Title and body cannot be empty."
      },
      400
    );
  }

  const isAdmin = isAdminUser(request, env, auth.accountId);

  let targetAccountId = auth.accountId;

  if (body.targetAccountId !== undefined && body.targetAccountId !== null) {
    const parsedTarget = Number(String(body.targetAccountId).trim());
    if (
      !Number.isInteger(parsedTarget) ||
      parsedTarget < 1 ||
      parsedTarget > MAX_ACCOUNT_ID
    ) {
      return json(
        {
          success: false,
          message: "Invalid targetAccountId."
        },
        400
      );
    }

    if (parsedTarget !== auth.accountId && !isAdmin) {
      return json(
        {
          success: false,
          message: "Admin permission required to send push to another account."
        },
        403
      );
    }

    targetAccountId = parsedTarget;
  }

  if (broadcast && !isAdmin) {
    return json(
      {
        success: false,
        message: "Admin permission required to broadcast push to all Haleel App users."
      },
      403
    );
  }

  let rows;

  try {
    if (broadcast) {
      const result = await env.ACCOUNTS_DB
        .prepare("SELECT DISTINCT token FROM fcm_tokens")
        .all();
      rows = result?.results || [];
    } else {
      const result = await env.ACCOUNTS_DB
        .prepare("SELECT token FROM fcm_tokens WHERE account_id = ?")
        .bind(targetAccountId)
        .all();
      rows = result?.results || [];
    }
  } catch (error) {
    console.error("FCM TOKENS LOOKUP ERROR:", error);

    return json(
      {
        success: false,
        message: "Unable to read FCM tokens."
      },
      500
    );
  }

  if (rows.length === 0) {
    return json(
      {
        success: false,
        message: broadcast
          ? "No registered FCM tokens found for Haleel App users."
          : "No registered FCM tokens found for this account."
      },
      404
    );
  }

  let accessToken;
  let projectId;

  try {
    const serviceAccount = getFirebaseServiceAccount(env);
    projectId = serviceAccount.project_id;
    accessToken = await getGoogleAccessToken(serviceAccount);
  } catch (error) {
    console.error("FIREBASE AUTH ERROR:", error);

    return json(
      {
        success: false,
        message: "Firebase configuration error."
      },
      500
    );
  }

  let sentCount = 0;
  let failedCount = 0;

  for (const row of rows) {
    const token = row.token;
    const outcome = await dispatchFcmV1Message({
      projectId,
      accessToken,
      token,
      title,
      body: messageBody,
      data: dataPayload
    });

    if (outcome.ok) {
      sentCount++;
    } else {
      failedCount++;

      if (outcome.shouldDeleteToken) {
        try {
          await env.ACCOUNTS_DB
            .prepare("DELETE FROM fcm_tokens WHERE token = ?")
            .bind(token)
            .run();
        } catch (deleteError) {
          console.error("STALE FCM TOKEN DELETE ERROR:", deleteError);
        }
      }
    }
  }

  await logAudit(
    env,
    auth.accountId,
    broadcast ? "BROADCAST_PUSH_SENT" : "PUSH_SENT",
    `Title: "${title}", Sent: ${sentCount}, Failed: ${failedCount}, Target: ${
      broadcast ? "ALL_USERS" : targetAccountId
    }`
  );

  return json({
    success: sentCount > 0,
    broadcast,
    sentCount,
    failedCount,
    message:
      sentCount > 0
        ? broadcast
          ? "Broadcast push notification sent to Haleel App users."
          : "Push notification processed."
        : "Failed to deliver push notification."
  });
}

function getFirebaseServiceAccount(env) {
  if (!env.FIREBASE_SERVICE_ACCOUNT_JSON) {
    throw new Error("Missing FIREBASE_SERVICE_ACCOUNT_JSON secret.");
  }

  const parsed =
    typeof env.FIREBASE_SERVICE_ACCOUNT_JSON === "string"
      ? JSON.parse(env.FIREBASE_SERVICE_ACCOUNT_JSON)
      : env.FIREBASE_SERVICE_ACCOUNT_JSON;

  if (!parsed.client_email || !parsed.private_key || !parsed.project_id) {
    throw new Error("Invalid Firebase service account credentials.");
  }

  return parsed;
}

async function getGoogleAccessToken(serviceAccount) {
  const now = Math.floor(Date.now() / 1000);
  const header = {
    alg: "RS256",
    typ: "JWT"
  };
  const payload = {
    iss: serviceAccount.client_email,
    scope: "https://www.googleapis.com/auth/firebase.messaging",
    aud: "https://oauth2.googleapis.com/token",
    iat: now,
    exp: now + 3600
  };

  const encodedHeader = bytesToBase64Url(
    new TextEncoder().encode(JSON.stringify(header))
  );
  const encodedPayload = bytesToBase64Url(
    new TextEncoder().encode(JSON.stringify(payload))
  );

  const signingInput = `${encodedHeader}.${encodedPayload}`;
  const privateKey = await importRsaPrivateKey(serviceAccount.private_key);

  const signatureBuffer = await crypto.subtle.sign(
    {
      name: "RSASSA-PKCS1-v1_5"
    },
    privateKey,
    new TextEncoder().encode(signingInput)
  );

  const jwt = `${signingInput}.${bytesToBase64Url(new Uint8Array(signatureBuffer))}`;

  const tokenResponse = await fetch("https://oauth2.googleapis.com/token", {
    method: "POST",
    headers: {
      "Content-Type": "application/x-www-form-urlencoded"
    },
    body: new URLSearchParams({
      grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
      assertion: jwt
    })
  });

  if (!tokenResponse.ok) {
    const errText = await tokenResponse.text();
    throw new Error(`OAuth token error: ${errText}`);
  }

  const tokenJson = await tokenResponse.json();
  if (!tokenJson.access_token) {
    throw new Error("No access_token returned from Google OAuth.");
  }

  return tokenJson.access_token;
}

async function importRsaPrivateKey(pem) {
  const normalizedPem = pem
    .replace(/\\n/g, "\n")
    .replace(/-----BEGIN PRIVATE KEY-----/g, "")
    .replace(/-----END PRIVATE KEY-----/g, "")
    .replace(/\s+/g, "");

  const binaryString = atob(normalizedPem);
  const bytes = new Uint8Array(binaryString.length);
  for (let i = 0; i < binaryString.length; i++) {
    bytes[i] = binaryString.charCodeAt(i);
  }

  return await crypto.subtle.importKey(
    "pkcs8",
    bytes.buffer,
    {
      name: "RSASSA-PKCS1-v1_5",
      hash: "SHA-256"
    },
    false,
    ["sign"]
  );
}

async function dispatchFcmV1Message({
  projectId,
  accessToken,
  token,
  title,
  body,
  data
}) {
  const endpoint = `https://fcm.googleapis.com/v1/projects/${projectId}/messages:send`;

  const messagePayload = {
    message: {
      token,
      notification: {
        title,
        body
      },
      ...(Object.keys(data).length > 0 ? { data } : {})
    }
  };

  const response = await fetch(endpoint, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${accessToken}`,
      "Content-Type": "application/json; charset=UTF-8"
    },
    body: JSON.stringify(messagePayload)
  });

  if (response.ok) {
    return { ok: true, shouldDeleteToken: false };
  }

  let errorData = null;
  try {
    errorData = await response.json();
  } catch {
    // ignore json parse error
  }

  console.error("FCM SEND ERROR:", response.status, errorData);

  const errorCode =
    errorData?.error?.details?.[0]?.errorCode ||
    errorData?.error?.status ||
    "";

  const shouldDeleteToken =
    errorCode === "UNREGISTERED" ||
    errorCode === "INVALID_ARGUMENT" ||
    response.status === 404;

  return { ok: false, shouldDeleteToken };
}

function stringifyDataValues(obj) {
  const result = {};
  for (const [key, val] of Object.entries(obj)) {
    if (val !== undefined && val !== null) {
      result[String(key)] = typeof val === "string" ? val : JSON.stringify(val);
    }
  }
  return result;
}

// ============================================================
// SIGN UP
// ============================================================

async function signup(request, env) {
  if (request.method !== "POST") {
    return json(
      {
        success: false,
        message: "Method not allowed."
      },
      405
    );
  }

  if (!env.ACCOUNTS_DB) {
    return json(
      {
        success: false,
        message: "Accounts database is not connected."
      },
      500
    );
  }

  const body = await readJSON(request);

  if (!body) {
    return json(
      {
        success: false,
        message: "Invalid request."
      },
      400
    );
  }

  if (
    typeof body.firstName !== "string" ||
    typeof body.middleName !== "string" ||
    typeof body.lastName !== "string" ||
    typeof body.phoneNumber !== "string" ||
    typeof body.password !== "string"
  ) {
    return json(
      {
        success: false,
        message:
          "First name, middle name, last name, phone number and password are required."
      },
      400
    );
  }

  const firstName = body.firstName.trim();
  const middleName = body.middleName.trim();
  const lastName = body.lastName.trim();
  const phoneNumber = body.phoneNumber.trim();
  const password = body.password;

  if (!firstName || !middleName || !lastName) {
    return json(
      {
        success: false,
        message: "First name, middle name and last name are required."
      },
      400
    );
  }

  if (firstName.length > 100 || middleName.length > 100 || lastName.length > 100) {
    return json(
      {
        success: false,
        message: "Name is too long."
      },
      400
    );
  }

  if (!phoneNumber || phoneNumber.length > 30 || !/^[0-9+\-\s()]+$/.test(phoneNumber)) {
    return json(
      {
        success: false,
        message: "Invalid phone number."
      },
      400
    );
  }

  if (password.length < 8 || password.length > 128) {
    return json(
      {
        success: false,
        message: "Password must be between 8 and 128 characters."
      },
      400
    );
  }

  const strongPassword =
    /^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[!@#$%^&*()_\-+=\[\]{};:'",.<>/?\\|`~]).{8,128}$/;

  if (!strongPassword.test(password)) {
    return json(
      {
        success: false,
        message:
          "Password must contain at least one uppercase letter, one lowercase letter, one number, and one special character."
      },
      400
    );
  }

  let signupProfilePicture = null;

  if (
    body.profilePicture !== undefined &&
    body.profilePicture !== null &&
    body.profilePicture !== ""
  ) {
    if (typeof body.profilePicture !== "string") {
      return json(
        {
          success: false,
          message: "Invalid profile picture."
        },
        400
      );
    }

    try {
      signupProfilePicture = await prepareSignupProfilePicture(body.profilePicture);
    } catch (error) {
      console.error("SIGNUP PROFILE PICTURE ERROR:", error);
      return json(
        {
          success: false,
          message: error.message || "Invalid profile picture."
        },
        400
      );
    }
  }

  let existingPhone;
  try {
    existingPhone = await env.ACCOUNTS_DB
      .prepare("SELECT account_id FROM users WHERE phone_number = ? LIMIT 1")
      .bind(phoneNumber)
      .first();
  } catch (error) {
    console.error("PHONE CHECK ERROR:", error);
    return json(
      {
        success: false,
        message: "Unable to check phone number."
      },
      500
    );
  }

  if (existingPhone) {
    return json(
      {
        success: false,
        message: "This phone number is already registered."
      },
      409
    );
  }

  let passwordHash;
  try {
    passwordHash = await hashPassword(password);
  } catch (error) {
    console.error("PASSWORD HASH ERROR:", error);
    return json(
      {
        success: false,
        message: "Unable to secure password."
      },
      500
    );
  }

  let accountId = null;
  let profilePictureKey = null;

  // Retry loop to reduce race conditions on account_sequence
  for (let attempt = 0; attempt < 5; attempt++) {
    let sequence;
    try {
      sequence = await env.ACCOUNTS_DB
        .prepare("SELECT next_id FROM account_sequence WHERE id = 1 LIMIT 1")
        .first();
    } catch (error) {
      console.error("ACCOUNT SEQUENCE READ ERROR:", error);
      return json(
        {
          success: false,
          message: "Unable to read account sequence."
        },
        500
      );
    }

    if (!sequence) {
      return json(
        {
          success: false,
          message: "Account sequence is not configured."
        },
        500
      );
    }

    const candidateId = Number(sequence.next_id);
    if (!Number.isInteger(candidateId) || candidateId < 1 || candidateId > MAX_ACCOUNT_ID) {
      return json(
        {
          success: false,
          message: "No more account IDs are available."
        },
        409
      );
    }

    const seqUpdate = await env.ACCOUNTS_DB
      .prepare(
        "UPDATE account_sequence SET next_id = next_id + 1 WHERE id = 1 AND next_id = ?"
      )
      .bind(candidateId)
      .run();

    if (!seqUpdate?.meta?.changes) {
      continue;
    }

    accountId = candidateId;
    break;
  }

  if (!accountId) {
    return json(
      {
        success: false,
        message: "Could not reserve an account ID. Please try again."
      },
      409
    );
  }

  if (signupProfilePicture) {
    if (!env.PROFILE_BUCKET) {
      return json(
        {
          success: false,
          message: "Profile picture storage is not connected."
        },
        500
      );
    }

    const formattedAccountId = String(accountId).padStart(7, "0");
    const objectKey =
      "profile-pictures/" +
      formattedAccountId +
      "/" +
      crypto.randomUUID() +
      "." +
      signupProfilePicture.extension;

    try {
      await env.PROFILE_BUCKET.put(objectKey, signupProfilePicture.bytes, {
        httpMetadata: {
          contentType: signupProfilePicture.contentType,
          cacheControl: "private, max-age=3600"
        }
      });
      profilePictureKey = objectKey;
    } catch (error) {
      console.error("SIGNUP R2 PROFILE UPLOAD ERROR:", error);
      return json(
        {
          success: false,
          message: "Unable to save profile picture."
        },
        500
      );
    }
  }

  let session;
  try {
    session = await buildSession(accountId);
  } catch (error) {
    console.error("SESSION BUILD ERROR:", error);
    return json(
      {
        success: false,
        message: "Unable to create session."
      },
      500
    );
  }

  try {
    await env.ACCOUNTS_DB
      .prepare(
        "INSERT INTO users (account_id, password_hash, first_name, middle_name, last_name, phone_number, profile_picture, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)"
      )
      .bind(
        accountId,
        passwordHash,
        firstName,
        middleName,
        lastName,
        phoneNumber,
        profilePictureKey
      )
      .run();

    await env.ACCOUNTS_DB
      .prepare("INSERT INTO sessions (account_id, token_hash, expires_at) VALUES (?, ?, ?)")
      .bind(accountId, session.tokenHash, session.expiresAt)
      .run();
  } catch (error) {
    console.error("SIGNUP DATABASE ERROR:", error);

    if (profilePictureKey && env.PROFILE_BUCKET) {
      try {
        await env.PROFILE_BUCKET.delete(profilePictureKey);
      } catch (deleteError) {
        console.error("SIGNUP R2 ROLLBACK ERROR:", deleteError);
      }
    }

    return json(
      {
        success: false,
        message: "Unable to create account."
      },
      500
    );
  }

  const formattedAccountId = String(accountId).padStart(7, "0");

  return new Response(
    JSON.stringify({
      success: true,
      accountId: formattedAccountId,
      firstName,
      middleName,
      lastName,
      phoneNumber,
      profilePicture: profilePictureKey,
      message: "Account created successfully."
    }),
    {
      status: 201,
      headers: {
        "Content-Type": "application/json; charset=UTF-8",
        "Cache-Control": "no-store",
        "Set-Cookie": session.cookie
      }
    }
  );
}

// ============================================================
// PREPARE SIGNUP PROFILE PICTURE
// ============================================================

async function prepareSignupProfilePicture(value) {
  const match = value.match(
    /^data:(image\/(?:jpeg|png|webp|gif));base64,([\s\S]+)$/
  );

  if (!match) {
    throw new Error("Profile picture must be a valid JPG, PNG, WEBP or GIF image.");
  }

  const contentType = match[1].toLowerCase();
  const extension = ALLOWED_PROFILE_TYPES[contentType];

  if (!extension) {
    throw new Error("Only JPG, PNG, WEBP and GIF images are allowed.");
  }

  const base64Data = match[2].replace(/\s/g, "");
  if (!base64Data) {
    throw new Error("The selected image is empty.");
  }

  const estimatedSize = Math.floor((base64Data.length * 3) / 4);
  if (estimatedSize > MAX_PROFILE_IMAGE_SIZE) {
    throw new Error("Profile picture must be 5 MB or smaller.");
  }

  let binary;
  try {
    binary = atob(base64Data);
  } catch {
    throw new Error("Invalid profile picture data.");
  }

  if (!binary.length || binary.length > MAX_PROFILE_IMAGE_SIZE) {
    throw new Error("Profile picture size is invalid.");
  }

  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }

  return { bytes, contentType, extension };
}

// ============================================================
// LOGIN
// ============================================================

async function login(request, env) {
  if (request.method !== "POST") {
    return json(
      {
        success: false,
        message: "Method not allowed."
      },
      405
    );
  }

  if (!env.ACCOUNTS_DB) {
    return json(
      {
        success: false,
        message: "Accounts database is not connected."
      },
      500
    );
  }

  const body = await readJSON(request);

  if (!body) {
    return json(
      {
        success: false,
        message: "Invalid request."
      },
      400
    );
  }

  const accountId = String(body.accountId || "").trim();
  const password = typeof body.password === "string" ? body.password : "";

  if (!/^\d{7}$/.test(accountId)) {
    return invalidLogin();
  }

  if (!password) {
    return invalidLogin();
  }

  const numericAccountId = Number(accountId);

  if (
    !Number.isInteger(numericAccountId) ||
    numericAccountId < 1 ||
    numericAccountId > MAX_ACCOUNT_ID
  ) {
    return invalidLogin();
  }

  let user;

  try {
    user = await env.ACCOUNTS_DB
      .prepare(
        "SELECT account_id, password_hash, first_name, middle_name, last_name, phone_number, profile_picture FROM users WHERE account_id = ? LIMIT 1"
      )
      .bind(numericAccountId)
      .first();
  } catch (error) {
    console.error("LOGIN DATABASE ERROR:", error);

    return json(
      {
        success: false,
        message: "Unable to access account database."
      },
      500
    );
  }

  if (!user) {
    return invalidLogin();
  }

  const loginAttempt = await getLoginAttempts(env, Number(user.account_id));

  if (
    loginAttempt &&
    loginAttempt.locked_until &&
    new Date(loginAttempt.locked_until) > new Date()
  ) {
    return json(
      {
        success: false,
        message: "Too many failed login attempts. Please try again in 5 minutes."
      },
      429
    );
  }

  if (typeof user.password_hash !== "string" || !user.password_hash) {
    return invalidLogin();
  }

  let passwordCorrect;

  try {
    passwordCorrect = await verifyPassword(password, user.password_hash);
  } catch (error) {
    console.error("PASSWORD VERIFY ERROR:", error);

    return invalidLogin();
  }

  if (!passwordCorrect) {
    const result = await recordFailedLogin(env, Number(user.account_id));

    await logAudit(
      env,
      Number(user.account_id),
      "LOGIN_FAILED",
      "Incorrect password"
    );

    if (result.lockedUntil) {
      await logAudit(
        env,
        Number(user.account_id),
        "ACCOUNT_LOCKED",
        "Account locked after too many failed login attempts"
      );

      return json(
        {
          success: false,
          message:
            "Too many failed login attempts. Your account has been locked for 5 minutes."
        },
        429
      );
    }

    return invalidLogin();
  }

  await clearLoginAttempts(env, Number(user.account_id));

  let session;

  try {
    session = await buildSession(Number(user.account_id));
  } catch (error) {
    console.error("LOGIN SESSION BUILD ERROR:", error);

    return json(
      {
        success: false,
        message: "Unable to create login session."
      },
      500
    );
  }

  try {
    await env.ACCOUNTS_DB
      .prepare(
        "INSERT INTO sessions (account_id, token_hash, expires_at) VALUES (?, ?, ?)"
      )
      .bind(Number(user.account_id), session.tokenHash, session.expiresAt)
      .run();
  } catch (error) {
    console.error("LOGIN SESSION ERROR:", error);

    return json(
      {
        success: false,
        message: "Unable to create login session."
      },
      500
    );
  }

  return new Response(
    JSON.stringify({
      success: true,
      accountId: String(user.account_id).padStart(7, "0"),
      firstName: user.first_name || "",
      middleName: user.middle_name || "",
      lastName: user.last_name || "",
      phoneNumber: user.phone_number || "",
      profilePicture: user.profile_picture || null,
      message: "Login successful."
    }),
    {
      status: 200,
      headers: {
        "Content-Type": "application/json; charset=UTF-8",
        "Cache-Control": "no-store",
        "Set-Cookie": session.cookie
      }
    }
  );
}

// ============================================================
// INVALID LOGIN
// ============================================================

function invalidLogin() {
  return json(
    {
      success: false,
      message: "Invalid ID or password."
    },
    401
  );
}

// ============================================================
// CURRENT USER
// ============================================================

async function getCurrentUser(request, env) {
  if (request.method !== "GET") {
    return json(
      {
        success: false,
        message: "Method not allowed."
      },
      405
    );
  }

  if (!env.ACCOUNTS_DB) {
    return json(
      {
        success: false,
        loggedIn: false
      },
      500
    );
  }

  const token = getCookie(request, "haleel_session");

  if (!token) {
    return json(
      {
        success: false,
        loggedIn: false
      },
      401
    );
  }

  let tokenHash;

  try {
    tokenHash = await sha256(token);
  } catch (error) {
    console.error("TOKEN HASH ERROR:", error);

    return json(
      {
        success: false,
        loggedIn: false
      },
      500
    );
  }

  let session;

  try {
    session = await env.ACCOUNTS_DB
      .prepare(
        "SELECT account_id, expires_at FROM sessions WHERE token_hash = ? AND expires_at > ? LIMIT 1"
      )
      .bind(tokenHash, new Date().toISOString())
      .first();
  } catch (error) {
    console.error("SESSION LOOKUP ERROR:", error);

    return json(
      {
        success: false,
        loggedIn: false
      },
      500
    );
  }

  if (!session) {
    return new Response(
      JSON.stringify({
        success: false,
        loggedIn: false
      }),
      {
        status: 401,
        headers: {
          "Content-Type": "application/json; charset=UTF-8",
          "Cache-Control": "no-store",
          "Set-Cookie": clearSessionCookie()
        }
      }
    );
  }

  let user;

  try {
    user = await env.ACCOUNTS_DB
      .prepare(
        "SELECT first_name, middle_name, last_name, phone_number, profile_picture, created_at FROM users WHERE account_id = ? LIMIT 1"
      )
      .bind(Number(session.account_id))
      .first();
  } catch (error) {
    console.error("CURRENT USER DATABASE ERROR:", error);

    return json(
      {
        success: false,
        loggedIn: false
      },
      500
    );
  }

  if (!user) {
    return new Response(
      JSON.stringify({
        success: false,
        loggedIn: false
      }),
      {
        status: 401,
        headers: {
          "Content-Type": "application/json; charset=UTF-8",
          "Cache-Control": "no-store",
          "Set-Cookie": clearSessionCookie()
        }
      }
    );
  }

  return json({
    success: true,
    loggedIn: true,
    accountId: String(session.account_id).padStart(7, "0"),
    firstName: user.first_name || "",
    middleName: user.middle_name || "",
    lastName: user.last_name || "",
    phoneNumber: user.phone_number || "",
    created_at: user.created_at || null,
    profilePicture: user.profile_picture || null
  });
}

// ============================================================
// LOGOUT
// ============================================================

async function logout(request, env) {
  if (request.method !== "POST") {
    return json(
      {
        success: false,
        message: "Method not allowed."
      },
      405
    );
  }

  const token = getCookie(request, "haleel_session");

  if (token && env.ACCOUNTS_DB) {
    try {
      const tokenHash = await sha256(token);

      await env.ACCOUNTS_DB
        .prepare("DELETE FROM sessions WHERE token_hash = ?")
        .bind(tokenHash)
        .run();
    } catch (error) {
      console.error("LOGOUT DATABASE ERROR:", error);
    }
  }

  return new Response(
    JSON.stringify({
      success: true,
      message: "Logged out successfully."
    }),
    {
      status: 200,
      headers: {
        "Content-Type": "application/json; charset=UTF-8",
        "Cache-Control": "no-store",
        "Set-Cookie": clearSessionCookie()
      }
    }
  );
}

// ============================================================
// AUTHENTICATE USER
// ============================================================

async function authenticateUser(request, env) {
  if (!env.ACCOUNTS_DB) {
    return null;
  }

  const token = getCookie(request, "haleel_session");

  if (!token) {
    return null;
  }

  let tokenHash;

  try {
    tokenHash = await sha256(token);
  } catch {
    return null;
  }

  try {
    const session = await env.ACCOUNTS_DB
      .prepare(
        "SELECT account_id, expires_at FROM sessions WHERE token_hash = ? AND expires_at > ? LIMIT 1"
      )
      .bind(tokenHash, new Date().toISOString())
      .first();

    if (!session) {
      return null;
    }

    return {
      accountId: Number(session.account_id),
      tokenHash
    };
  } catch (error) {
    console.error("AUTHENTICATION ERROR:", error);

    return null;
  }
}

// ============================================================
// UPLOAD PROFILE PICTURE
// ============================================================

async function uploadProfilePicture(request, env) {
  if (request.method !== "POST") {
    return json(
      {
        success: false,
        message: "Method not allowed."
      },
      405
    );
  }

  if (!env.ACCOUNTS_DB) {
    return json(
      {
        success: false,
        message: "Accounts database is not connected."
      },
      500
    );
  }

  if (!env.PROFILE_BUCKET) {
    return json(
      {
        success: false,
        message: "Profile picture storage is not connected."
      },
      500
    );
  }

  const auth = await authenticateUser(request, env);

  if (!auth) {
    return json(
      {
        success: false,
        message: "You must be logged in."
      },
      401
    );
  }

  let formData;

  try {
    formData = await request.formData();
  } catch (error) {
    console.error("PROFILE FORM ERROR:", error);

    return json(
      {
        success: false,
        message: "Invalid upload request."
      },
      400
    );
  }

  const file =
    formData.get("profilePicture") ||
    formData.get("profile_picture") ||
    formData.get("file");

  if (!(file instanceof File)) {
    return json(
      {
        success: false,
        message: "Profile picture file is required."
      },
      400
    );
  }

  if (!file.size) {
    return json(
      {
        success: false,
        message: "The selected image is empty."
      },
      400
    );
  }

  if (file.size > MAX_PROFILE_IMAGE_SIZE) {
    return json(
      {
        success: false,
        message: "Profile picture must be 5 MB or smaller."
      },
      413
    );
  }

  const contentType = String(file.type || "").toLowerCase();
  const extension = ALLOWED_PROFILE_TYPES[contentType];

  if (!extension) {
    return json(
      {
        success: false,
        message: "Only JPG, PNG, WEBP and GIF images are allowed."
      },
      415
    );
  }

  const accountId = String(auth.accountId).padStart(7, "0");
  const uniqueId = crypto.randomUUID();
  const objectKey = "profile-pictures/" + accountId + "/" + uniqueId + "." + extension;

  let oldProfilePicture = null;

  try {
    const oldUser = await env.ACCOUNTS_DB
      .prepare("SELECT profile_picture FROM users WHERE account_id = ? LIMIT 1")
      .bind(auth.accountId)
      .first();

    if (oldUser) {
      oldProfilePicture = oldUser.profile_picture || null;
    }
  } catch (error) {
    console.error("OLD PROFILE LOOKUP ERROR:", error);

    return json(
      {
        success: false,
        message: "Unable to read current profile picture."
      },
      500
    );
  }

  try {
    await env.PROFILE_BUCKET.put(objectKey, file.stream(), {
      httpMetadata: {
        contentType,
        cacheControl: "private, max-age=3600"
      }
    });
  } catch (error) {
    console.error("R2 PROFILE UPLOAD ERROR:", error);

    return json(
      {
        success: false,
        message: "Unable to save profile picture."
      },
      500
    );
  }

  try {
    await env.ACCOUNTS_DB
      .prepare("UPDATE users SET profile_picture = ? WHERE account_id = ?")
      .bind(objectKey, auth.accountId)
      .run();
  } catch (error) {
    console.error("PROFILE DATABASE UPDATE ERROR:", error);

    try {
      await env.PROFILE_BUCKET.delete(objectKey);
    } catch (deleteError) {
      console.error("ROLLBACK R2 DELETE ERROR:", deleteError);
    }

    return json(
      {
        success: false,
        message: "Unable to save profile picture information."
      },
      500
    );
  }

  if (oldProfilePicture && oldProfilePicture !== objectKey) {
    try {
      await env.PROFILE_BUCKET.delete(oldProfilePicture);
    } catch (error) {
      console.error("OLD PROFILE DELETE ERROR:", error);
    }
  }

  return json({
    success: true,
    profilePicture: objectKey,
    message: "Profile picture updated successfully."
  });
}

// ============================================================
// GET PROFILE PICTURE
// ============================================================

async function getProfilePicture(request, env) {
  if (request.method !== "GET") {
    return json(
      {
        success: false,
        message: "Method not allowed."
      },
      405
    );
  }

  if (!env.ACCOUNTS_DB || !env.PROFILE_BUCKET) {
    return json(
      {
        success: false,
        message: "Profile picture service is not connected."
      },
      500
    );
  }

  const auth = await authenticateUser(request, env);

  if (!auth) {
    return json(
      {
        success: false,
        message: "You must be logged in."
      },
      401
    );
  }

  let user;

  try {
    user = await env.ACCOUNTS_DB
      .prepare("SELECT profile_picture FROM users WHERE account_id = ? LIMIT 1")
      .bind(auth.accountId)
      .first();
  } catch (error) {
    console.error("PROFILE LOOKUP ERROR:", error);

    return json(
      {
        success: false,
        message: "Unable to read profile picture."
      },
      500
    );
  }

  if (!user || !user.profile_picture) {
    return json(
      {
        success: false,
        message: "No profile picture found."
      },
      404
    );
  }

  let object;

  try {
    object = await env.PROFILE_BUCKET.get(user.profile_picture);
  } catch (error) {
    console.error("R2 PROFILE GET ERROR:", error);

    return json(
      {
        success: false,
        message: "Unable to load profile picture."
      },
      500
    );
  }

  if (!object) {
    return json(
      {
        success: false,
        message: "Profile picture file was not found."
      },
      404
    );
  }

  const headers = new Headers();
  object.writeHttpMetadata(headers);
  headers.set("ETag", object.httpEtag);
  headers.set("Cache-Control", "private, max-age=3600");

  return new Response(object.body, {
    status: 200,
    headers
  });
}

// ============================================================
// DELETE PROFILE PICTURE
// ============================================================

async function deleteProfilePicture(request, env) {
  if (request.method !== "DELETE") {
    return json(
      {
        success: false,
        message: "Method not allowed."
      },
      405
    );
  }

  if (!env.ACCOUNTS_DB || !env.PROFILE_BUCKET) {
    return json(
      {
        success: false,
        message: "Profile picture service is not connected."
      },
      500
    );
  }

  const auth = await authenticateUser(request, env);

  if (!auth) {
    return json(
      {
        success: false,
        message: "You must be logged in."
      },
      401
    );
  }

  let user;

  try {
    user = await env.ACCOUNTS_DB
      .prepare("SELECT profile_picture FROM users WHERE account_id = ? LIMIT 1")
      .bind(auth.accountId)
      .first();
  } catch (error) {
    console.error("PROFILE DELETE LOOKUP ERROR:", error);

    return json(
      {
        success: false,
        message: "Unable to find profile picture."
      },
      500
    );
  }

  if (user && user.profile_picture) {
    try {
      await env.PROFILE_BUCKET.delete(user.profile_picture);
    } catch (error) {
      console.error("R2 PROFILE DELETE ERROR:", error);

      return json(
        {
          success: false,
          message: "Unable to delete profile picture."
        },
        500
      );
    }
  }

  try {
    await env.ACCOUNTS_DB
      .prepare("UPDATE users SET profile_picture = NULL WHERE account_id = ?")
      .bind(auth.accountId)
      .run();
  } catch (error) {
    console.error("PROFILE CLEAR DATABASE ERROR:", error);

    return json(
      {
        success: false,
        message: "Unable to clear profile picture information."
      },
      500
    );
  }

  return json({
    success: true,
    profilePicture: null,
    message: "Profile picture deleted successfully."
  });
}

// ============================================================
// SESSION HELPER
// ============================================================

async function buildSession(accountId) {
  const tokenBytes = new Uint8Array(32);
  crypto.getRandomValues(tokenBytes);
  const rawToken = bytesToBase64Url(tokenBytes);
  const tokenHash = await sha256(rawToken);

  const expiresAt = new Date(
    Date.now() + SESSION_DAYS * 24 * 60 * 60 * 1000
  ).toISOString();

  const cookie =
    `haleel_session=${rawToken}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=${SESSION_DAYS * 24 * 60 * 60}`;

  return {
    tokenHash,
    expiresAt,
    cookie
  };
}

// ============================================================
// LOGIN RATE LIMIT HELPERS
// ============================================================

async function getLoginAttempts(env, accountId) {
  return await env.ACCOUNTS_DB
    .prepare(
      "SELECT attempts, locked_until FROM login_attempts WHERE account_id = ? LIMIT 1"
    )
    .bind(accountId)
    .first();
}

async function recordFailedLogin(env, accountId) {
  const record = await getLoginAttempts(env, accountId);

  let attempts = 1;

  if (record) {
    attempts = Number(record.attempts || 0) + 1;
  }

  let lockedUntil = null;

  if (attempts >= MAX_LOGIN_ATTEMPTS) {
    lockedUntil = new Date(
      Date.now() + LOGIN_LOCK_MINUTES * 60 * 1000
    ).toISOString();
  }

  await env.ACCOUNTS_DB
    .prepare(
      `INSERT OR REPLACE INTO login_attempts
       (account_id, attempts, locked_until, last_attempt)
       VALUES (?, ?, ?, CURRENT_TIMESTAMP)`
    )
    .bind(accountId, attempts, lockedUntil)
    .run();

  return {
    attempts,
    lockedUntil
  };
}

async function clearLoginAttempts(env, accountId) {
  await env.ACCOUNTS_DB
    .prepare("DELETE FROM login_attempts WHERE account_id = ?")
    .bind(accountId)
    .run();
}

// ============================================================
// AUDIT LOG HELPER
// ============================================================

async function logAudit(env, accountId, action, details = "") {
  try {
    await env.ACCOUNTS_DB
      .prepare(
        `INSERT INTO audit_logs
         (account_id, action, details)
         VALUES (?, ?, ?)`
      )
      .bind(accountId || null, action, details)
      .run();
  } catch (error) {
    console.error("AUDIT LOG ERROR:", error);
  }
}

// ============================================================
// CLEAR SESSION COOKIE
// ============================================================

function clearSessionCookie() {
  return (
    "haleel_session=; " +
    "HttpOnly; " +
    "Secure; " +
    "SameSite=Lax; " +
    "Path=/; " +
    "Max-Age=0"
  );
}

// ============================================================
// SHA-256
// ============================================================

async function sha256(value) {
  const data = new TextEncoder().encode(value);
  const hash = await crypto.subtle.digest("SHA-256", data);
  return bytesToBase64Url(new Uint8Array(hash));
}

// ============================================================
// PASSWORD HASH
// ============================================================

async function hashPassword(password) {
  const salt = new Uint8Array(16);
  crypto.getRandomValues(salt);

  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(password),
    {
      name: "PBKDF2"
    },
    false,
    ["deriveBits"]
  );

  const bits = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt,
      iterations: PBKDF2_ITERATIONS,
      hash: "SHA-256"
    },
    key,
    PASSWORD_HASH_LENGTH
  );

  const hash = new Uint8Array(bits);

  return (
    "pbkdf2$" +
    PBKDF2_ITERATIONS +
    "$" +
    bytesToBase64Url(salt) +
    "$" +
    bytesToBase64Url(hash)
  );
}

// ============================================================
// VERIFY PASSWORD
// ============================================================

async function verifyPassword(password, storedHash) {
  const parts = storedHash.split("$");

  if (parts.length !== 4 || parts[0] !== "pbkdf2") {
    return false;
  }

  const iterations = Number(parts[1]);

  if (!Number.isInteger(iterations) || iterations < 1) {
    return false;
  }

  let salt;
  let expectedHash;

  try {
    salt = base64UrlToBytes(parts[2]);
    expectedHash = base64UrlToBytes(parts[3]);
  } catch {
    return false;
  }

  if (salt.length === 0 || expectedHash.length === 0) {
    return false;
  }

  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(password),
    {
      name: "PBKDF2"
    },
    false,
    ["deriveBits"]
  );

  const bits = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt,
      iterations,
      hash: "SHA-256"
    },
    key,
    expectedHash.length * 8
  );

  const actualHash = new Uint8Array(bits);

  return timingSafeEqual(actualHash, expectedHash);
}

// ============================================================
// TIMING-SAFE COMPARISON
// ============================================================

function timingSafeEqual(a, b) {
  if (a.length !== b.length) {
    return false;
  }

  let difference = 0;

  for (let i = 0; i < a.length; i++) {
    difference |= a[i] ^ b[i];
  }

  return difference === 0;
}

// ============================================================
// COOKIE READER
// ============================================================

function getCookie(request, name) {
  const cookieHeader = request.headers.get("Cookie");

  if (!cookieHeader) {
    return null;
  }

  const cookies = cookieHeader.split(";");

  for (const cookie of cookies) {
    const trimmed = cookie.trim();
    const separator = trimmed.indexOf("=");

    if (separator === -1) {
      continue;
    }

    const key = trimmed.slice(0, separator);
    const value = trimmed.slice(separator + 1);

    if (key === name) {
      return value || null;
    }
  }

  return null;
}

// ============================================================
// JSON READER
// ============================================================

async function readJSON(request) {
  try {
    return await request.json();
  } catch {
    return null;
  }
}

// ============================================================
// JSON RESPONSE
// ============================================================

function json(data, status = 200) {
  const headers = new Headers({
    "Content-Type": "application/json; charset=UTF-8",
    "Cache-Control": "no-store",

    // Security Headers
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Cross-Origin-Resource-Policy": "same-origin"
  });

  return new Response(JSON.stringify(data), {
    status,
    headers
  });
}

// ============================================================
// BYTES -> BASE64URL
// ============================================================

function bytesToBase64Url(bytes) {
  let binary = "";

  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }

  return btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

// ============================================================
// BASE64URL -> BYTES
// ============================================================

function base64UrlToBytes(value) {
  const base64 = value.replace(/-/g, "+").replace(/_/g, "/");
  const padding = "=".repeat((4 - (base64.length % 4)) % 4);
  const binary = atob(base64 + padding);
  const bytes = new Uint8Array(binary.length);

  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }

  return bytes;
}
