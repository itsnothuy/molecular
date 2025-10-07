"use strict";
const ApiGateway = require("moleculer-web");
const E = ApiGateway.Errors;
const jwt = require("jsonwebtoken");

module.exports = {
  name: "api",
  mixins: [ApiGateway],
  settings: {
    port: process.env.PORT || 3000,
    cors: { origin: "*", credentials: false },
    bodyParsers: { json: true, urlencoded: { extended: true } },

    // Rate limit to slow brute-force (per IP, 30 req/min by default)
    rateLimit: { window: 60 * 1000, limit: 30, headers: true }, // docs show this shape
    // Routes & aliases
    routes: [{
      path: "/api",
      aliases: {
        "POST /auth/register": "auth.register",
        "POST /auth/login": "auth.login",
        "GET /me": "auth.me", 

        "GET /items": "items.list",     // any logged-in user
        "POST /items": "items.create"   // admin only
      },
      authentication: true,
      authorization: true,
      mappingPolicy: "restrict"
    }]
  },

  methods: {
    // Decodes JWT from Authorization: Bearer <token>; attaches to ctx.meta.user
    async authenticate(ctx, route, req) {
      const open = ["/api/auth/login"];
      const url = req.originalUrl || req.url;
      if (open.includes(url)) return null;

      const hdr = req.headers["authorization"];
      if (!hdr || !hdr.startsWith("Bearer ")) {
        // Anonymous; will be denied in authorize
        return null;
      }
      const token = hdr.slice(7);
      try {
        const user = jwt.verify(
          token,
          process.env.JWT_SECRET || "devsecret",
          { algorithms: ["HS256"], issuer: process.env.JWT_ISSUER || "moleculer-saas" }
        );
        return user; // becomes ctx.meta.user
      } catch {
        throw new E.UnAuthorizedError(E.ERR_INVALID_TOKEN);
      }
    },

    // RBAC: any logged-in user can GET /items; only admin can POST /items
    async authorize(ctx, route, req) {
      const open = ["/api/auth/login"];
      const url = req.originalUrl || req.url;
      if (open.includes(url)) return;

      // For register endpoint, allow if no users exist (bootstrap) or if user is admin
      if (url === "/api/auth/register") {
        if (!ctx.meta.user) {
          // Check if this is bootstrap (no users exist)
          const total = await ctx.call("users.count", { query: {} });
          if (total === 0) return; // Allow bootstrap
          throw new E.UnAuthorizedError(E.ERR_NO_TOKEN);
        }
        // If user exists, check if they're admin
        const roles = ctx.meta.user.roles || [];
        if (!roles.includes("admin")) {
          throw new E.UnAuthorizedError("ERR_NOT_AUTHORIZED");
        }
        return;
      }

      if (!ctx.meta.user) throw new E.UnAuthorizedError(E.ERR_NO_TOKEN);

      // Only admins may create items
      if (req.$action?.name === "items.create") {
        const roles = ctx.meta.user.roles || [];
        if (!roles.includes("admin")) {
          throw new E.UnAuthorizedError("ERR_NOT_AUTHORIZED");
        }
      }
    }
  }
};
