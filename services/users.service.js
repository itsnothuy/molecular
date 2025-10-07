"use strict";
const DbService = require("moleculer-db");

module.exports = {
  name: "users",
  mixins: [DbService], // memory adapter by default
  settings: {
    fields: ["_id", "email", "passwordHash", "roles"],
    entityValidator: {
      email: { type: "email" },
      passwordHash: { type: "string" },
      roles: { type: "array", items: "string", optional: true }
    }
  }
};

