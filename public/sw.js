self.addEventListener("push", (event) => {
  console.log("Push event received");

  if (event.data) {
    console.log("Push text:", event.data.text());

    try {
      console.log("Push JSON:", event.data.json());
    } catch (e) {
      console.log("Push payload is not JSON");
    }
  }

  let payload = {};

  if (event.data) {
    try {
      payload = event.data.json();
    } catch {
      payload = {
        notification: {
          body: event.data.text()
        }
      };
    }
  }

  const notification = payload.notification || {};
  const data = payload.data || {};

  const title = notification.title || "Haleel Real Estate";
  const body = notification.body || "";
  const icon = data.icon || "/icons/Haleel icons.png";
  const url = data.url || "/";

  event.waitUntil(
    self.registration.showNotification(title, {
      body,
      icon,
      badge: icon,
      data: { url }
    })
  );
});
