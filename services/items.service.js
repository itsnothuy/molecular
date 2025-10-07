"use strict";
const DbService = require("moleculer-db");

module.exports = {
  name: "items",
  mixins: [DbService], // in-memory
  settings: {
    fields: ["_id", "name", "qty"],
    entityValidator: {
      name: { type: "string", min: 1 },
      qty: { type: "number", integer: true, min: 0 }
    }
  },

  actions: {
    // Expose clean list endpoint for GET /items
    list: {
      params: { page: { type: "number", integer: true, min: 1, optional: true } },
      async handler(ctx) {
        return this.adapter.find({});
      }
    },
    // POST /items (admin only via authorize in API)
    create: {
      params: { name: { type: "string", min: 1 }, qty: { type: "number", integer: true, min: 0 } },
      async handler(ctx) {
        const entity = await this.adapter.insert({ name: ctx.params.name, qty: ctx.params.qty });
        return entity;
      }
    }
  }
};


