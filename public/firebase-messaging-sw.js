importScripts("https://www.gstatic.com/firebasejs/10.7.1/firebase-app-compat.js");
importScripts("https://www.gstatic.com/firebasejs/10.7.1/firebase-messaging-compat.js");

firebase.initializeApp({
  apiKey: "AIzaSyCYx7b0FYIZqyXuk_t23uAaskTRMagyrKM",
  authDomain: "haleel-app-c0991.firebaseapp.com",
  projectId: "haleel-app-c0991",
  storageBucket: "haleel-app-c0991.firebasestorage.app",
  messagingSenderId: "364752293089",
  appId: "1:364752293089:web:0a804f44e9408759483ba0"
});

const messaging = firebase.messaging();

messaging.onBackgroundMessage((payload) => {
  console.log("Background message:", payload);

  self.registration.showNotification(
    payload.notification?.title || "Haleel App",
    {
      body: payload.notification?.body || "",
      icon: "/icons/haleel-statusbar-icon.png",
      badge: "/icons/haleel-statusbar-icon.png"
    }
  );
});
