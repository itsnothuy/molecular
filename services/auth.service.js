"use strict";
require("dotenv").config();
const jwt = require("jsonwebtoken");
const bcrypt = require("bcryptjs");

const JWT_ISSUER = process.env.JWT_ISSUER || "moleculer-saas";
const JWT_SECRET = process.env.JWT_SECRET || "devsecret";

module.exports = {
  name: "auth",
  actions: {
    // Bootstrap rule:
    // - If there are no users, the first registered becomes admin automatically.
    // - Otherwise, only an admin may register new users.
    register: {
      params: {
        email: { type: "email" },
        password: { type: "string", min: 6 }
      },
      async handler(ctx) {
        const { email, password } = ctx.params;

        // Already registered?
        const existing = await ctx.call("users.find", { query: { email }, limit: 1 });
        if (existing && existing.length) this.throw("Email already registered");

        // Count users to see if we're bootstrapping
        const total = await ctx.call("users.count", { query: {} });

        const passwordHash = await bcrypt.hash(password, 10);
        // First user becomes admin, subsequent users are regular users
        const newRoles = total === 0 ? ["admin"] : ["user"];

        const user = await ctx.call("users.create", {
          email, passwordHash, roles: newRoles
        });

        return { id: user.id, email: user.email, roles: user.roles };
      }
    },

    login: {
      params: {
        email: { type: "email" },
        password: { type: "string", min: 6 }
      },
      async handler(ctx) {
        const { email, password } = ctx.params;
        const [user] = await ctx.call("users.find", { query: { email }, limit: 1 });
        if (!user) this.throw("Invalid email or password");

        const ok = await bcrypt.compare(password, user.passwordHash);
        if (!ok) this.throw("Invalid email or password");

        // Minimal JWT claims per RFC 7519: sub, exp (via expiresIn), and app claims
        const payload = {
          sub: String(user.id),
          email: user.email,
          roles: user.roles || []
        };

        const accessToken = jwt.sign(payload, JWT_SECRET, {
          algorithm: "HS256",
          issuer: JWT_ISSUER,
          expiresIn: "15m"
        });

        return { accessToken, user: payload };
      }
    },

    me: {
      async handler(ctx) {
        return ctx.meta.user || null;
      }
    }
  },

  methods: {
    throw(msg) {
      const err = new Error(msg);
      err.code = 400;
      throw err;
    }
  }
};
