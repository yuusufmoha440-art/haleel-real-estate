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
        message:
          "First name, middle name and last name are required."
      },
      400
    );
  }

  if (firstName.length > 100) {
    return json(
      {
        success: false,
        message: "First name is too long."
      },
      400
    );
  }

  if (middleName.length > 100) {
    return json(
      {
        success: false,
        message: "Middle name is too long."
      },
      400
    );
  }

  if (lastName.length > 100) {
    return json(
      {
        success: false,
        message: "Last name is too long."
      },
      400
    );
  }

  if (!phoneNumber) {
    return json(
      {
        success: false,
        message: "Phone number is required."
      },
      400
    );
  }

  if (phoneNumber.length > 30) {
    return json(
      {
        success: false,
        message: "Phone number is too long."
      },
      400
    );
  }

  if (!/^[0-9+\-\s()]+$/.test(phoneNumber)) {
    return json(
      {
        success: false,
        message: "Invalid phone number."
      },
      400
    );
  }

  if (password.length < 8) {
  return json(
    {
      success: false,
      message: "Password must contain at least 8 characters."
    },
    400
  );
}

if (password.length > 128) {
  return json(
    {
      success: false,
      message: "Password is too long."
    },
    400
  );
}

// Strong password validation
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

  // ----------------------------------------------------------
  // OPTIONAL PROFILE PICTURE FROM CREATE ACCOUNT
  // ----------------------------------------------------------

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

  // ----------------------------------------------------------
  // CHECK PHONE
  // ----------------------------------------------------------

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

  // ----------------------------------------------------------
  // ACCOUNT SEQUENCE
  // ----------------------------------------------------------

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

  // ----------------------------------------------------------
  // PASSWORD
  // ----------------------------------------------------------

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

  // ----------------------------------------------------------
// SESSION
// ----------------------------------------------------------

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

  // ----------------------------------------------------------
  // SAVE PROFILE PICTURE TO R2 BEFORE DATABASE INSERT
  // ----------------------------------------------------------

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

  // ----------------------------------------------------------
  // DATABASE INSERT
  // ----------------------------------------------------------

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

    // ROLLBACK R2 IF DATABASE INSERT FAILS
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

      // IMPORTANT:
      // This is now the R2 object key,
      // not null.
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

  // Base64 size check before decoding.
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

  if (
    typeof user.password_hash !==
      "string" ||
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
        "Invalid ID or password."
    },
    401
  );
}

// ============================================================
// CURRENT USER
// ============================================================

async function getCurrentUser(
  request,
  env
) {
  if (request.method !== "GET") {
    return json(
      {
        success: false,
        message:
          "Method not allowed."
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

  const token =
    getCookie(
      request,
      "haleel_session"
    );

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
    tokenHash =
      await sha256(token);
  } catch (error) {
    console.error(
      "TOKEN HASH ERROR:",
      error
    );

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
    session =
      await env.ACCOUNTS_DB
        .prepare(
          "SELECT account_id, expires_at FROM sessions WHERE token_hash = ? AND expires_at > ? LIMIT 1"
        )
        .bind(
          tokenHash,
          new Date().toISOString()
        )
        .first();
  } catch (error) {
    console.error(
      "SESSION LOOKUP ERROR:",
      error
    );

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
          "Content-Type":
            "application/json; charset=UTF-8",

          "Cache-Control":
            "no-store",

          "Set-Cookie":
            clearSessionCookie()
        }
      }
    );
  }

  let user;

  try {
    user =
      await env.ACCOUNTS_DB
        .prepare(
          "SELECT first_name, middle_name, last_name, phone_number, profile_picture, created_at FROM users WHERE account_id = ? LIMIT 1"
        )
        .bind(
          Number(
            session.account_id
          )
        )
        .first();
  } catch (error) {
    console.error(
      "CURRENT USER DATABASE ERROR:",
      error
    );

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
          "Content-Type":
            "application/json; charset=UTF-8",

          "Cache-Control":
            "no-store",

          "Set-Cookie":
            clearSessionCookie()
        }
      }
    );
  }

  return json({
    success: true,
    loggedIn: true,

    accountId:
      String(
        session.account_id
      ).padStart(7, "0"),

    firstName:
      user.first_name || "",

    middleName:
      user.middle_name || "",

    lastName:
      user.last_name || "",

    phoneNumber:
      user.phone_number || "",

    created_at:
      user.created_at || null,

    profilePicture:
      user.profile_picture || null
  });
}

// ============================================================
// LOGOUT
// ============================================================

async function logout(
  request,
  env
) {
  if (request.method !== "POST") {
    return json(
      {
        success: false,
        message:
          "Method not allowed."
      },
      405
    );
  }

  const token =
    getCookie(
      request,
      "haleel_session"
    );

  if (
    token &&
    env.ACCOUNTS_DB
  ) {
    try {
      const tokenHash =
        await sha256(token);

      await env.ACCOUNTS_DB
        .prepare(
          "DELETE FROM sessions WHERE token_hash = ?"
        )
        .bind(tokenHash)
        .run();
    } catch (error) {
      console.error(
        "LOGOUT DATABASE ERROR:",
        error
      );
    }
  }

  return new Response(
    JSON.stringify({
      success: true,
      message:
        "Logged out successfully."
    }),
    {
      status: 200,
      headers: {
        "Content-Type":
          "application/json; charset=UTF-8",

        "Cache-Control":
          "no-store",

        "Set-Cookie":
          clearSessionCookie()
      }
    }
  );
}

// ============================================================
// AUTHENTICATE USER
// ============================================================

async function authenticateUser(
  request,
  env
) {
  if (!env.ACCOUNTS_DB) {
    return null;
  }

  const token =
    getCookie(
      request,
      "haleel_session"
    );

  if (!token) {
    return null;
  }

  let tokenHash;

  try {
    tokenHash =
      await sha256(token);
  } catch {
    return null;
  }

  try {
    const session =
      await env.ACCOUNTS_DB
        .prepare(
          "SELECT account_id, expires_at FROM sessions WHERE token_hash = ? AND expires_at > ? LIMIT 1"
        )
        .bind(
          tokenHash,
          new Date().toISOString()
        )
        .first();

    if (!session) {
      return null;
    }

    return {
      accountId:
        Number(
          session.account_id
        ),

      tokenHash:
        tokenHash
    };
  } catch (error) {
    console.error(
      "AUTHENTICATION ERROR:",
      error
    );

    return null;
  }
}

// ============================================================
// UPLOAD PROFILE PICTURE
// ============================================================

async function uploadProfilePicture(
  request,
  env
) {
  if (request.method !== "POST") {
    return json(
      {
        success: false,
        message:
          "Method not allowed."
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

  const auth =
    await authenticateUser(
      request,
      env
    );

  if (!auth) {
    return json(
      {
        success: false,
        message:
          "You must be logged in."
      },
      401
    );
  }

  let formData;

  try {
    formData =
      await request.formData();
  } catch (error) {
    console.error(
      "PROFILE FORM ERROR:",
      error
    );

    return json(
      {
        success: false,
        message:
          "Invalid upload request."
      },
      400
    );
  }

  const file =
    formData.get(
      "profilePicture"
    ) ||
    formData.get(
      "profile_picture"
    ) ||
    formData.get("file");

  if (!(file instanceof File)) {
    return json(
      {
        success: false,
        message:
          "Profile picture file is required."
      },
      400
    );
  }

  if (!file.size) {
    return json(
      {
        success: false,
        message:
          "The selected image is empty."
      },
      400
    );
  }

  if (
    file.size >
    MAX_PROFILE_IMAGE_SIZE
  ) {
    return json(
      {
        success: false,
        message:
          "Profile picture must be 5 MB or smaller."
      },
      413
    );
  }

  const contentType =
    String(
      file.type || ""
    ).toLowerCase();

  const extension =
    ALLOWED_PROFILE_TYPES[
      contentType
    ];

  if (!extension) {
    return json(
      {
        success: false,
        message:
          "Only JPG, PNG, WEBP and GIF images are allowed."
      },
      415
    );
  }

  const accountId =
    String(
      auth.accountId
    ).padStart(7, "0");

  const uniqueId =
    crypto.randomUUID();

  const objectKey =
    "profile-pictures/" +
    accountId +
    "/" +
    uniqueId +
    "." +
    extension;

  let oldProfilePicture =
    null;

  try {
    const oldUser =
      await env.ACCOUNTS_DB
        .prepare(
          "SELECT profile_picture FROM users WHERE account_id = ? LIMIT 1"
        )
        .bind(
          auth.accountId
        )
        .first();

    if (oldUser) {
      oldProfilePicture =
        oldUser.profile_picture ||
        null;
    }
  } catch (error) {
    console.error(
      "OLD PROFILE LOOKUP ERROR:",
      error
    );

    return json(
      {
        success: false,
        message:
          "Unable to read current profile picture."
      },
      500
    );
  }

  try {
    await env.PROFILE_BUCKET.put(
      objectKey,
      file.stream(),
      {
        httpMetadata: {
          contentType:
            contentType,
          cacheControl:
            "private, max-age=3600"
        }
      }
    );
  } catch (error) {
    console.error(
      "R2 PROFILE UPLOAD ERROR:",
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

  try {
    await env.ACCOUNTS_DB
      .prepare(
        "UPDATE users SET profile_picture = ? WHERE account_id = ?"
      )
      .bind(
        objectKey,
        auth.accountId
      )
      .run();
  } catch (error) {
    console.error(
      "PROFILE DATABASE UPDATE ERROR:",
      error
    );

    try {
      await env.PROFILE_BUCKET.delete(
        objectKey
      );
    } catch (deleteError) {
      console.error(
        "ROLLBACK R2 DELETE ERROR:",
        deleteError
      );
    }

    return json(
      {
        success: false,
        message:
          "Unable to save profile picture information."
      },
      500
    );
  }

  if (
    oldProfilePicture &&
    oldProfilePicture !== objectKey
  ) {
    try {
      await env.PROFILE_BUCKET.delete(
        oldProfilePicture
      );
    } catch (error) {
      console.error(
        "OLD PROFILE DELETE ERROR:",
        error
      );
    }
  }

  return json({
    success: true,
    profilePicture:
      objectKey,
    message:
      "Profile picture updated successfully."
  });
}

// ============================================================
// GET PROFILE PICTURE
// ============================================================

async function getProfilePicture(
  request,
  env
) {
  if (request.method !== "GET") {
    return json(
      {
        success: false,
        message:
          "Method not allowed."
      },
      405
    );
  }

  if (
    !env.ACCOUNTS_DB ||
    !env.PROFILE_BUCKET
  ) {
    return json(
      {
        success: false,
        message:
          "Profile picture service is not connected."
      },
      500
    );
  }

  const auth =
    await authenticateUser(
      request,
      env
    );

  if (!auth) {
    return json(
      {
        success: false,
        message:
          "You must be logged in."
      },
      401
    );
  }

  let user;

  try {
    user =
      await env.ACCOUNTS_DB
        .prepare(
          "SELECT profile_picture FROM users WHERE account_id = ? LIMIT 1"
        )
        .bind(
          auth.accountId
        )
        .first();
  } catch (error) {
    console.error(
      "PROFILE LOOKUP ERROR:",
      error
    );

    return json(
      {
        success: false,
        message:
          "Unable to read profile picture."
      },
      500
    );
  }

  if (
    !user ||
    !user.profile_picture
  ) {
    return json(
      {
        success: false,
        message:
          "No profile picture found."
      },
      404
    );
  }

  let object;

  try {
    object =
      await env.PROFILE_BUCKET.get(
        user.profile_picture
      );
  } catch (error) {
    console.error(
      "R2 PROFILE GET ERROR:",
      error
    );

    return json(
      {
        success: false,
        message:
          "Unable to load profile picture."
      },
      500
    );
  }

  if (!object) {
    return json(
      {
        success: false,
        message:
          "Profile picture file was not found."
      },
      404
    );
  }

  const headers =
    new Headers();

  object.writeHttpMetadata(
    headers
  );

  headers.set(
    "ETag",
    object.httpEtag
  );

  headers.set(
    "Cache-Control",
    "private, max-age=3600"
  );

  return new Response(
    object.body,
    {
      status: 200,
      headers: headers
    }
  );
}

// ============================================================
// DELETE PROFILE PICTURE
// ============================================================

async function deleteProfilePicture(
  request,
  env
) {
  if (request.method !== "DELETE") {
    return json(
      {
        success: false,
        message:
          "Method not allowed."
      },
      405
    );
  }

  if (
    !env.ACCOUNTS_DB ||
    !env.PROFILE_BUCKET
  ) {
    return json(
      {
        success: false,
        message:
          "Profile picture service is not connected."
      },
      500
    );
  }

  const auth =
    await authenticateUser(
      request,
      env
    );

  if (!auth) {
    return json(
      {
        success: false,
        message:
          "You must be logged in."
      },
      401
    );
  }

  let user;

  try {
    user =
      await env.ACCOUNTS_DB
        .prepare(
          "SELECT profile_picture FROM users WHERE account_id = ? LIMIT 1"
        )
        .bind(
          auth.accountId
        )
        .first();
  } catch (error) {
    console.error(
      "PROFILE DELETE LOOKUP ERROR:",
      error
    );

    return json(
      {
        success: false,
        message:
          "Unable to find profile picture."
      },
      500
    );
  }

  if (
    user &&
    user.profile_picture
  ) {
    try {
      await env.PROFILE_BUCKET.delete(
        user.profile_picture
      );
    } catch (error) {
      console.error(
        "R2 PROFILE DELETE ERROR:",
        error
      );

      return json(
        {
          success: false,
          message:
            "Unable to delete profile picture."
        },
        500
      );
    }
  }

  try {
    await env.ACCOUNTS_DB
      .prepare(
        "UPDATE users SET profile_picture = NULL WHERE account_id = ?"
      )
      .bind(
        auth.accountId
      )
      .run();
  } catch (error) {
    console.error(
      "PROFILE CLEAR DATABASE ERROR:",
      error
    );

    return json(
      {
        success: false,
        message:
          "Unable to clear profile picture information."
      },
      500
    );
  }

  return json({
    success: true,
    profilePicture: null,
    message:
      "Profile picture deleted successfully."
  });
}

// ============================================================
// LOGIN RATE LIMIT HELPERS
// ============================================================

const MAX_LOGIN_ATTEMPTS = 5;
const LOGIN_LOCK_MINUTES = 5;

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
    .prepare(
      "DELETE FROM login_attempts WHERE account_id = ?"
    )
    .bind(accountId)
    .run();
}

// ============================================================
// AUDIT LOG HELPER
// ============================================================

async function logAudit(
  env,
  accountId,
  action,
  details = ""
) {
  try {
    await env.ACCOUNTS_DB
      .prepare(
        `INSERT INTO audit_logs
        (account_id, action, details)
        VALUES (?, ?, ?)`
      )
      .bind(
        accountId || null,
        action,
        details
      )
      .run();
  } catch (error) {
    console.error(
      "AUDIT LOG ERROR:",
      error
    );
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
  const data =
    new TextEncoder().encode(
      value
    );

  const hash =
    await crypto.subtle.digest(
      "SHA-256",
      data
    );

  return bytesToBase64Url(
    new Uint8Array(hash)
  );
}

// ============================================================
// PASSWORD HASH
// ============================================================

async function hashPassword(
  password
) {
  const salt =
    new Uint8Array(16);

  crypto.getRandomValues(
    salt
  );

  const key =
    await crypto.subtle.importKey(
      "raw",
      new TextEncoder().encode(
        password
      ),
      {
        name: "PBKDF2"
      },
      false,
      ["deriveBits"]
    );

  const bits =
    await crypto.subtle.deriveBits(
      {
        name: "PBKDF2",
        salt: salt,
        iterations:
          PBKDF2_ITERATIONS,
        hash: "SHA-256"
      },
      key,
      PASSWORD_HASH_LENGTH
    );

  const hash =
    new Uint8Array(bits);

  return (
    "pbkdf2$" +
    PBKDF2_ITERATIONS +
    "$" +
    bytesToBase64Url(
      salt
    ) +
    "$" +
    bytesToBase64Url(
      hash
    )
  );
}

// ============================================================
// VERIFY PASSWORD
// ============================================================

async function verifyPassword(
  password,
  storedHash
) {
  const parts =
    storedHash.split("$");

  if (
    parts.length !== 4 ||
    parts[0] !== "pbkdf2"
  ) {
    return false;
  }

  const iterations =
    Number(parts[1]);

  if (
    !Number.isInteger(
      iterations
    ) ||
    iterations < 1
  ) {
    return false;
  }

  let salt;
  let expectedHash;

  try {
    salt =
      base64UrlToBytes(
        parts[2]
      );

    expectedHash =
      base64UrlToBytes(
        parts[3]
      );
  } catch {
    return false;
  }

  if (
    salt.length === 0 ||
    expectedHash.length === 0
  ) {
    return false;
  }

  const key =
    await crypto.subtle.importKey(
      "raw",
      new TextEncoder().encode(
        password
      ),
      {
        name: "PBKDF2"
      },
      false,
      ["deriveBits"]
    );

  const bits =
    await crypto.subtle.deriveBits(
      {
        name: "PBKDF2",
        salt: salt,
        iterations:
          iterations,
        hash: "SHA-256"
      },
      key,
      expectedHash.length *
        8
    );

  const actualHash =
    new Uint8Array(bits);

  return timingSafeEqual(
    actualHash,
    expectedHash
  );
}

// ============================================================
// TIMING-SAFE COMPARISON
// ============================================================

function timingSafeEqual(
  a,
  b
) {
  if (a.length !== b.length) {
    return false;
  }

  let difference = 0;

  for (
    let i = 0;
    i < a.length;
    i++
  ) {
    difference |=
      a[i] ^ b[i];
  }

  return difference === 0;
}

// ============================================================
// COOKIE READER
// ============================================================

function getCookie(
  request,
  name
) {
  const cookieHeader =
    request.headers.get(
      "Cookie"
    );

  if (!cookieHeader) {
    return null;
  }

  const cookies =
    cookieHeader.split(";");

  for (const cookie of cookies) {
    const trimmed =
      cookie.trim();

    const separator =
      trimmed.indexOf("=");

    if (separator === -1) {
      continue;
    }

    const key =
      trimmed.slice(
        0,
        separator
      );

    const value =
      trimmed.slice(
        separator + 1
      );

    if (key === name) {
      return value || null;
    }
  }

  return null;
}

// ============================================================
// JSON READER
// ============================================================

async function readJSON(
  request
) {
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

  return new Response(
    JSON.stringify(data),
    {
      status,
      headers
    }
  );
}

// ============================================================
// BYTES → BASE64URL
// ============================================================

function bytesToBase64Url(
  bytes
) {
  let binary = "";

  for (const byte of bytes) {
    binary +=
      String.fromCharCode(
        byte
      );
  }

  return btoa(binary)
    .replace(
      /\+/g,
      "-"
    )
    .replace(
      /\//g,
      "_"
    )
    .replace(
      /=+$/g,
      ""
    );
}

// ============================================================
// BASE64URL → BYTES
// ============================================================

function base64UrlToBytes(
  value
) {
  const base64 =
    value
      .replace(
        /-/g,
        "+"
      )
      .replace(
        /_/g,
        "/"
      );

  const padding =
    "=".repeat(
      (4 -
        (base64.length %
          4)) %
        4
    );

  const binary =
    atob(
      base64 +
        padding
    );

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

  return bytes;
}
