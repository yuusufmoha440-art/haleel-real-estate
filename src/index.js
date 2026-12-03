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

      if (url.pathname === "/api/send-push") {
        return await sendPushNotification(request, env);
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
        `INSERT INTO fcm_tokens (account_id, token, platform, updated_at)
         VALUES (?, ?, ?, CURRENT_TIMESTAMP)
         ON CONFLICT(token) DO UPDATE SET
           account_id = excluded.account_id,
           platform = excluded.platform,
           updated_at = CURRENT_TIMESTAMP`
      )
      .bind(auth.accountId, fcmToken, platform)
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
        message: "You must be logged in."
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

  // Haddii targetAccountId la soo diro waxaa loo dirayaa akoonkaas, haddii kale waxaa loo dirayaa qofka hadda logged in ah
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
    targetAccountId = parsedTarget;
  }

  let rows;

  try {
    const result = await env.ACCOUNTS_DB
      .prepare(
        "SELECT token FROM fcm_tokens WHERE account_id = ?"
      )
      .bind(targetAccountId)
      .all();

    rows = result?.results || [];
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
        message: "No registered FCM tokens found for this account."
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

  return json({
    success: sentCount > 0,
    sentCount,
    failedCount,
    message:
      sentCount > 0
        ? "Push notification processed."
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
    throw new Error(`OAuth token error: ${errText}`); }  const tokenJson = await tokenResponse.json(); if (!tokenJson.access_token) { throw new Error("No access_token returned from Google OAuth."); }  return tokenJson.access_token; }  async function importRsaPrivateKey(pem) { const normalizedPem = pem .replace(/\\n/g, "\n") .replace(/-----BEGIN PRIVATE KEY-----/g, "") .replace(/-----END PRIVATE KEY-----/g, "") .replace(/\s+/g, "");  const binaryString = atob(normalizedPem); const bytes = new Uint8Array(binaryString.length); for (let i = 0; i < binaryString.length; i++) { bytes[i] = binaryString.charCodeAt(i); }  return await crypto.subtle.importKey( "pkcs8", bytes.buffer, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["sign"] ); }  async function dispatchFcmV1Message({ projectId, accessToken, token, title, body, data }) { const endpoint = `https://fcm.googleapis.com/v1/projects/${projectId}/messages:send`;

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
      Authorization: `Bearer ${accessToken}`, "Content-Type": "application/json; charset=UTF-8" }, body: JSON.stringify(messagePayload) });  if (response.ok) { return { ok: true, shouldDeleteToken: false }; }  let errorData = null; try { errorData = await response.json(); } catch { // ignore json parse error }  console.error("FCM SEND ERROR:", response.status, errorData);  const errorCode = errorData?.error?.details?.[0]?.errorCode \vert{}\vert{} errorData?.error?.status \vert{}\vert{} "";  const shouldDeleteToken = errorCode === "UNREGISTERED" \vert{}\vert{} errorCode === "INVALID_ARGUMENT" \vert{}\vert{} response.status === 404;  return { ok: false, shouldDeleteToken }; }  function stringifyDataValues(obj) { const result = {}; for (const [key, val] of Object.entries(obj)) { if (val !== undefined && val !== null) { result[String(key)] = typeof val === "string" ? val : JSON.stringify(val); } } return result; }  // ============================================================ // SIGN UP // ============================================================  async function signup(request, env) { if (request.method !== "POST") { return json( { success: false, message: "Method not allowed." }, 405 ); }  if (!env.ACCOUNTS_DB) { return json( { success: false, message: "Accounts database is not connected." }, 500 ); }  const body = await readJSON(request);  if (!body) { return json( { success: false, message: "Invalid request." }, 400 ); }  if ( typeof body.firstName !== "string" \vert{}\vert{} typeof body.middleName !== "string" \vert{}\vert{} typeof body.lastName !== "string" \vert{}\vert{} typeof body.phoneNumber !== "string" \vert{}\vert{} typeof body.password !== "string" ) { return json( { success: false, message: "First name, middle name, last name, phone number and password are required." }, 400 ); }  const firstName = body.firstName.trim(); const middleName = body.middleName.trim(); const lastName = body.lastName.trim(); const phoneNumber = body.phoneNumber.trim(); const password = body.password;  if (!firstName \vert{}\vert{} !middleName \vert{}\vert{} !lastName) { return json( { success: false, message: "First name, middle name and last name are required." }, 400 ); }  if (firstName.length > 100) { return json( { success: false, message: "First name is too long." }, 400 ); }  if (middleName.length > 100) { return json( { success: false, message: "Middle name is too long." }, 400 ); }  if (lastName.length > 100) { return json( { success: false, message: "Last name is too long." }, 400 ); }  if (!phoneNumber) { return json( { success: false, message: "Phone number is required." }, 400 ); }  if (phoneNumber.length > 30) { return json( { success: false, message: "Phone number is too long." }, 400 ); }  if (!/^[0-9+\-\s()]+$/.test(phoneNumber)) { return json( { success: false, message: "Invalid phone number." }, 400 ); }  if (password.length < 8) { return json( { success: false, message: "Password must contain at least 8 characters." }, 400 ); }  if (password.length > 128) { return json( { success: false, message: "Password is too long." }, 400 ); }  const strongPassword = /^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[!@#$\%^&*()_\-+=\[\]{};:'",.<>/?\\Vert{}`~]).{8,128}$/;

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
      signupProfilePicture =
        await prepareSignupProfilePicture(
          body.profilePicture
        );
    } catch (error) {
      console.error(
        "SIGNUP PROFILE PICTURE ERROR:",
        error
      );

      return json(
        {
          success: false,
          message:
            error.message ||
            "Invalid profile picture."
        },
        400
      );
    }
  }

  let existingPhone;

  try {
    existingPhone = await env.ACCOUNTS_DB
      .prepare(
        "SELECT account_id FROM users WHERE phone_number = ? LIMIT 1"
      )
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
        message:
          "This phone number is already registered."
      },
      409
    );
  }

  let sequence;

  try {
    sequence = await env.ACCOUNTS_DB
      .prepare(
        "SELECT next_id FROM account_sequence WHERE id = 1 LIMIT 1"
      )
      .first();
  } catch (error) {
    console.error(
      "ACCOUNT SEQUENCE READ ERROR:",
      error
    );

    return json(
      {
        success: false,
        message:
          "Unable to read account sequence."
      },
      500
    );
  }

  if (!sequence) {
    return json(
      {
        success: false,
        message:
          "Account sequence is not configured."
      },
      500
    );
  }

  const accountId = Number(sequence.next_id);

  if (
    !Number.isInteger(accountId) ||
    accountId < 1 ||
    accountId > MAX_ACCOUNT_ID
  ) {
    return json(
      {
        success: false,
        message:
          "No more account IDs are available."
      },
      409
    );
  }

  let passwordHash;

  try {
    passwordHash =
      await hashPassword(password);
  } catch (error) {
    console.error(
      "PASSWORD HASH ERROR:",
      error
    );

    return json(
      {
        success: false,
        message:
          "Unable to secure password."
      },
      500
    );
  }

  let session;

  try {
    session =
      await buildSession(accountId);
  } catch (error) {
    console.error(
      "SESSION BUILD ERROR:",
      error
    );

    return json(
      {
        success: false,
        message:
          "Unable to create session."
      },
      500
    );
  }

  let profilePictureKey = null;

  if (signupProfilePicture) {
    if (!env.PROFILE_BUCKET) {
      return json(
        {
          success: false,
          message:
            "Profile picture storage is not connected."
        },
        500
      );
    }

    const formattedAccountId =
      String(accountId).padStart(7, "0");

    const objectKey =
      "profile-pictures/" +
      formattedAccountId +
      "/" +
      crypto.randomUUID() +
      "." +
      signupProfilePicture.extension;

    try {
      await env.PROFILE_BUCKET.put(
        objectKey,
        signupProfilePicture.bytes,
        {
          httpMetadata: {
            contentType:
              signupProfilePicture.contentType,
            cacheControl:
              "private, max-age=3600"
          }
        }
      );

      profilePictureKey = objectKey;
    } catch (error) {
      console.error(
        "SIGNUP R2 PROFILE UPLOAD ERROR:",
        error
      );

      return json(
        {
          success: false,
          message:
            "Unable to save profile picture."
        },
        500
      );
    }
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
      .prepare(
        "UPDATE account_sequence SET next_id = next_id + 1 WHERE id = 1 AND next_id = ?"
      )
      .bind(accountId)
      .run();

    await env.ACCOUNTS_DB
      .prepare(
        "INSERT INTO sessions (account_id, token_hash, expires_at) VALUES (?, ?, ?)"
      )
      .bind(
        accountId,
        session.tokenHash,
        session.expiresAt
      )
      .run();
  } catch (error) {
    console.error(
      "SIGNUP DATABASE ERROR:",
      error
    );

    if (
      profilePictureKey &&
      env.PROFILE_BUCKET
    ) {
      try {
        await env.PROFILE_BUCKET.delete(
          profilePictureKey
        );
      } catch (deleteError) {
        console.error(
          "SIGNUP R2 ROLLBACK ERROR:",
          deleteError
        );
      }
    }

    return json(
      {
        success: false,
        message:
          "Unable to create account."
      },
      500
    );
  }

  const formattedAccountId =
    String(accountId).padStart(7, "0");

  return new Response(
    JSON.stringify({
      success: true,
      accountId:
        formattedAccountId,
      firstName:
        firstName,
      middleName:
        middleName,
      lastName:
        lastName,
      phoneNumber:
        phoneNumber,
      profilePicture:
        profilePictureKey,
      message:
        "Account created successfully."
    }),
    {
      status: 201,
      headers: {
        "Content-Type":
          "application/json; charset=UTF-8",
        "Cache-Control":
          "no-store",
        "Set-Cookie":
          session.cookie
      }
    }
  );
}

// ============================================================
// PREPARE SIGNUP PROFILE PICTURE
// ============================================================

async function prepareSignupProfilePicture(
  value
) {
  const match =
    value.match(
      /^data:(image\/(?:jpeg|png|webp|gif));base64,([\s\S]+)$/
    );

  if (!match) {
    throw new Error(
      "Profile picture must be a valid JPG, PNG, WEBP or GIF image."
    );
  }

  const contentType =
    match[1].toLowerCase();

  const extension =
    ALLOWED_PROFILE_TYPES[
      contentType
    ];

  if (!extension) {
    throw new Error(
      "Only JPG, PNG, WEBP and GIF images are allowed."
    );
  }

  const base64Data =
    match[2]
      .replace(/\s/g, "");

  if (!base64Data) {
    throw new Error(
      "The selected image is empty."
    );
  }

  const estimatedSize =
    Math.floor(
      (base64Data.length * 3) / 4
    );

  if (
    estimatedSize >
    MAX_PROFILE_IMAGE_SIZE
  ) {
    throw new Error(
      "Profile picture must be 5 MB or smaller."
    );
  }

  let binary;

  try {
    binary =
      atob(base64Data);
  } catch {
    throw new Error(
      "Invalid profile picture data."
    );
  }

  if (!binary.length) {
    throw new Error(
      "The selected image is empty."
    );
  }

  if (
    binary.length >
    MAX_PROFILE_IMAGE_SIZE
  ) {
    throw new Error(
      "Profile picture must be 5 MB or smaller."
    );
  }

  const bytes =
    new Uint8Array(
      binary.length
    );

  for (
    let i = 0;
    i < binary.length;
    i++
  ) {
    bytes[i] =
      binary.charCodeAt(i);
  }

  return {
    bytes:
      bytes,
    contentType:
      contentType,
    extension:
      extension
  };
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
        message:
          "Accounts database is not connected."
      },
      500
    );
  }

  const body =
    await readJSON(request);

  if (!body) {
    return json(
      {
        success: false,
        message: "Invalid request."
      },
      400
    );
  }

  const accountId =
    String(
      body.accountId || ""
    ).trim();

  const password =
    typeof body.password === "string"
      ? body.password
      : "";

  if (!/^\d{7}$/.test(accountId)) {
    return invalidLogin();
  }

  if (!password) {
    return invalidLogin();
  }

  const numericAccountId =
    Number(accountId);

  if (
    !Number.isInteger(
      numericAccountId
    ) ||
    numericAccountId < 1 ||
    numericAccountId > MAX_ACCOUNT_ID
  ) {
    return invalidLogin();
  }

  let user;

  try {
    user =
      await env.ACCOUNTS_DB
        .prepare(
          "SELECT account_id, password_hash, first_name, middle_name, last_name, phone_number, profile_picture FROM users WHERE account_id = ? LIMIT 1"
        )
        .bind(
          numericAccountId
        )
        .first();
  } catch (error) {
    console.error(
      "LOGIN DATABASE ERROR:",
      error
    );

    return json(
      {
        success: false,
        message:
          "Unable to access account database."
      },
      500
    );
  }

  if (!user) {
    return invalidLogin();
  }

  const loginAttempt = await getLoginAttempts(
    env,
    Number(user.account_id)
  );

  if (
    loginAttempt &&
    loginAttempt.locked_until &&
    new Date(loginAttempt.locked_until) > new Date()
  ) {
    return json(
      {
        success: false,
        message:
          "Too many failed login attempts. Please try again in 5 minutes."
      },
      429
    );
  }

  if (
    typeof user.password_hash !== "string" ||
    !user.password_hash
  ) {
    return invalidLogin();
  }

  let passwordCorrect;

  try {
    passwordCorrect =
      await verifyPassword(
        password,
        user.password_hash
      );
  } catch (error) {
    console.error(
      "PASSWORD VERIFY ERROR:",
      error
    );

    return invalidLogin();
  }

  if (!passwordCorrect) {
    const result = await recordFailedLogin(
      env,
      Number(user.account_id)
    );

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
    session =
      await buildSession(
        Number(user.account_id)
      );
  } catch (error) {
    console.error(
      "LOGIN SESSION BUILD ERROR:",
      error
    );

    return json(
      {
        success: false,
        message:
          "Unable to create login session."
      },
      500
    );
  }

  try {
    await env.ACCOUNTS_DB
      .prepare(
        "INSERT INTO sessions (account_id, token_hash, expires_at) VALUES (?, ?, ?)"
      )
      .bind(
        Number(user.account_id),
        session.tokenHash,
        session.expiresAt
      )
      .run();
  } catch (error) {
    console.error(
      "LOGIN SESSION ERROR:",
      error
    );

    return json(
      {
        success: false,
        message:
          "Unable to create login session."
      },
      500
    );
  }

  return new Response(
    JSON.stringify({
      success: true,

      accountId:
        String(
          user.account_id
        ).padStart(7, "0"),

      firstName:
        user.first_name || "",

      middleName:
        user.middle_name || "",

      lastName:
        user.last_name || "",

      phoneNumber:
        user.phone_number || "",

      profilePicture:
        user.profile_picture || null,

      message:
        "Login successful."
    }),
    {
      status: 200,
      headers: {
        "Content-Type":
          "application/json; charset=UTF-8",

        "Cache-Control":
          "no-store",

        "Set-Cookie":
          session.cookie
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
      message:
        "Invalid ID or
