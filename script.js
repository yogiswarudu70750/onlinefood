/* ==========================================================================
   VoltBite Shared Frontend Utilities (Cart, API, Toasts, Live SNS Drawer)
   ========================================================================== */

const CART_KEY = "voltbite_cart_v1";

const VoltBite = {
  // ---------- Safe Formatting ----------
  money(val) {
    return `$${Number(val || 0).toFixed(2)}`;
  },

  esc(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  },

  humanStatus(status) {
    return String(status || "").replace(/_/g, " ");
  },

  timeAgo(iso) {
    if (!iso) return "";
    const diffMs = Date.now() - new Date(iso).getTime();
    const mins = Math.max(0, Math.floor(diffMs / 60000));
    if (mins < 1) return "just now";
    if (mins < 60) return `${mins}m ago`;
    const hrs = Math.floor(mins / 60);
    if (hrs < 24) return `${hrs}h ago`;
    return `${Math.floor(hrs / 24)}d ago`;
  },

  // ---------- Toast ----------
  toast(message, type = "info") {
    let container = document.getElementById("toastContainer");
    if (!container) {
      container = document.createElement("div");
      container.id = "toastContainer";
      container.className = "toast-container";
      document.body.appendChild(container);
    }
    const el = document.createElement("div");
    el.className = `toast ${type}`;
    const icon = type === "success" ? "✓" : type === "error" ? "!" : "⚡";
    el.innerHTML = `<span>${icon}</span><span>${this.esc(message)}</span>`;
    container.appendChild(el);
    setTimeout(() => {
      el.style.opacity = "0";
      el.style.transform = "translateY(8px)";
      el.style.transition = "all 0.2s ease";
      setTimeout(() => el.remove(), 220);
    }, 3400);
  },

  // ---------- API Client ----------
  async api(url, options = {}) {
    const headers = Object.assign(
      { "Content-Type": "application/json" },
      options.headers || {}
    );
    const config = Object.assign({}, options, { headers });
    if (config.body && typeof config.body !== "string") {
      config.body = JSON.stringify(config.body);
    }
    const res = await fetch(url, config);
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      const err = new Error(data.error || `Request failed (${res.status})`);
      err.status = res.status;
      err.payload = data;
      throw err;
    }
    return data;
  },

  // ---------- Persistent Cart (localStorage) ----------
  getCart() {
    try {
      const raw = localStorage.getItem(CART_KEY);
      const parsed = raw ? JSON.parse(raw) : null;
      if (parsed && Array.isArray(parsed.items)) return parsed;
    } catch (_) {}
    return {
      restaurant_id: null,
      restaurant_name: "",
      delivery_fee: 0,
      min_order: 0,
      items: [],
    };
  },

  saveCart(cart) {
    localStorage.setItem(CART_KEY, JSON.stringify(cart));
    this.updateCartBadge();
    window.dispatchEvent(new CustomEvent("voltbite:cart-updated", { detail: cart }));
  },

  clearCart() {
    this.saveCart({
      restaurant_id: null,
      restaurant_name: "",
      delivery_fee: 0,
      min_order: 0,
      items: [],
    });
  },

  addItem(restaurant, item) {
    const cart = this.getCart();
    if (cart.restaurant_id && cart.restaurant_id !== restaurant.restaurant_id && cart.items.length > 0) {
      const ok = window.confirm(
        `Your cart contains items from ${cart.restaurant_name}. Replace your cart with ${restaurant.name}?`
      );
      if (!ok) return false;
      cart.items = [];
    }
    cart.restaurant_id = restaurant.restaurant_id;
    cart.restaurant_name = restaurant.name;
    cart.delivery_fee = Number(restaurant.delivery_fee || 0);
    cart.min_order = Number(restaurant.min_order || 0);

    const existing = cart.items.find((i) => i.item_id === item.item_id);
    if (existing) {
      existing.quantity += 1;
    } else {
      cart.items.push({
        item_id: item.item_id,
        name: item.name,
        price: Number(item.price),
        quantity: 1,
      });
    }
    this.saveCart(cart);
    this.toast(`Added ${item.name} to cart`, "success");
    return true;
  },

  changeQty(itemId, delta) {
    const cart = this.getCart();
    const idx = cart.items.findIndex((i) => i.item_id === itemId);
    if (idx === -1) return;
    cart.items[idx].quantity += delta;
    if (cart.items[idx].quantity <= 0) {
      cart.items.splice(idx, 1);
    }
    if (cart.items.length === 0) {
      cart.restaurant_id = null;
      cart.restaurant_name = "";
      cart.delivery_fee = 0;
      cart.min_order = 0;
    }
    this.saveCart(cart);
  },

  cartCount() {
    return this.getCart().items.reduce((sum, i) => sum + Number(i.quantity || 0), 0);
  },

  cartSubtotal() {
    return this.getCart().items.reduce(
      (sum, i) => sum + Number(i.price || 0) * Number(i.quantity || 0),
      0
    );
  },

  updateCartBadge() {
    const count = this.cartCount();
    document.querySelectorAll("[data-cart-badge]").forEach((el) => {
      el.textContent = count;
      el.style.display = count > 0 ? "inline-flex" : "none";
    });
  },

  // ---------- Notifications Drawer (SNS Feed) ----------
  async loadNotifications() {
    const body = document.getElementById("notifDrawerBody");
    const badge = document.getElementById("notifBadge");
    if (!body) return;
    try {
      const data = await this.api("/api/notifications");
      const notes = data.notifications || [];
      if (badge) {
        badge.textContent = notes.length;
        badge.style.display = notes.length > 0 ? "inline-flex" : "none";
      }
      if (!notes.length) {
        body.innerHTML = `<div class="empty-state"><div class="empty-icon">🔔</div><p>No SNS notifications yet. Place or update an order to see real-time events.</p></div>`;
        return;
      }
      body.innerHTML = notes
        .map(
          (n) => `
          <div class="note-card">
            <div class="flex-between">
              <span class="badge ${n.delivery_mode === "aws_sns" ? "badge-open" : "badge-cloud"}">${this.esc(
            n.delivery_mode === "aws_sns" ? "AWS SNS" : "SNS SIM"
          )}</span>
              <span class="small muted">${this.timeAgo(n.created_at)}</span>
            </div>
            <h5>${this.esc(n.subject)}</h5>
            <p>${this.esc(n.message)}</p>
            <div class="small muted mt-1">Event: <strong>${this.esc(n.event_type)}</strong> · ID: <code>${this.esc(
            (n.sns_message_id || "").slice(0, 18)
          )}</code></div>
          </div>`
        )
        .join("");
    } catch (_) {
      body.innerHTML = `<p class="muted small">Sign in to view live order & SNS notifications.</p>`;
    }
  },

  openDrawer() {
    document.getElementById("notifDrawer")?.classList.add("open");
    document.getElementById("notifBackdrop")?.classList.add("open");
    this.loadNotifications();
  },

  closeDrawer() {
    document.getElementById("notifDrawer")?.classList.remove("open");
    document.getElementById("notifBackdrop")?.classList.remove("open");
  },

  async logout() {
    try {
      await this.api("/api/auth/logout", { method: "POST" });
      this.toast("Signed out", "info");
      window.location.href = "/";
    } catch (err) {
      this.toast(err.message, "error");
    }
  },
};

document.addEventListener("DOMContentLoaded", () => {
  VoltBite.updateCartBadge();

  document.getElementById("notifToggleBtn")?.addEventListener("click", () => VoltBite.openDrawer());
  document.getElementById("notifCloseBtn")?.addEventListener("click", () => VoltBite.closeDrawer());
  document.getElementById("notifBackdrop")?.addEventListener("click", () => VoltBite.closeDrawer());
  document.getElementById("logoutBtn")?.addEventListener("click", () => VoltBite.logout());
  document.getElementById("mobileMenuBtn")?.addEventListener("click", () => {
    document.getElementById("navLinks")?.classList.toggle("open");
  });

  if (document.body.dataset.auth === "1") {
    VoltBite.loadNotifications();
    setInterval(() => {
      if (!document.hidden) VoltBite.loadNotifications();
    }, 10000);
  }
});
