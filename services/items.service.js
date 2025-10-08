"use strict";
const Sequelize = require("sequelize");
const DbService = require("moleculer-db");
const DbAdapter = require("moleculer-db-adapter-sequelize");

module.exports = {
  name: "items",
  mixins: [DbService],
  adapter: new DbAdapter({
    dialect: "mariadb",
    host: process.env.MYSQL_HOST,
    port: 3307, // MariaDB container port from docker-compose
    username: process.env.MYSQL_USER,
    password: process.env.MYSQL_PASSWORD,
    database: process.env.MYSQL_DATABASE
  }),
  model: {
    name: "Item",
    define: {
      name: { type: Sequelize.STRING, allowNull: false },
      qty: { type: Sequelize.INTEGER, allowNull: false }
    },
    options: {
      timestamps: true
    }
  },
  settings: {
    fields: ["id", "name", "qty"],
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


