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

  const title =
    payload.notification?.title ||
    payload.data?.title ||
    "Haleel App";

  const body =
    payload.notification?.body ||
    payload.data?.body ||
    "";

  const options = {
    body,
    icon: "/icon-192.png",
    badge: "/icon-192.png",
    data: payload.data || {},
    requireInteraction: false
  };

  self.registration.showNotification(title, options);
});

self.addEventListener("notificationclick", (event) => {
  event.notification.close();

  const url = event.notification.data?.url || "/";

  event.waitUntil(
    clients.matchAll({
      type: "window",
      includeUncontrolled: true
    }).then((clientList) => {
      for (const client of clientList) {
        if ("focus" in client) {
          client.focus();
          client.postMessage({
            type: "NOTIFICATION_CLICK",
            url
          });
          return;
        }
      }

      if (clients.openWindow) {
        return clients.openWindow(url);
      }
    })
  );
});
