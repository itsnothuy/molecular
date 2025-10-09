"use strict";
const Sequelize = require("sequelize");
const DbService = require("moleculer-db");
const DbAdapter = require("moleculer-db-adapter-sequelize");

module.exports = {
  name: "users",
  mixins: [DbService],
  adapter: new DbAdapter({
    dialect: "mysql",
    host: process.env.MYSQL_HOST,
    port: process.env.MYSQL_PORT || 3306,
    username: process.env.MYSQL_USER,
    password: process.env.MYSQL_PASSWORD,
    database: process.env.MYSQL_DATABASE
  }),
  model: {
    name: "User",
    define: {
      email: { type: Sequelize.STRING, allowNull: false, unique: true },
      passwordHash: { type: Sequelize.STRING, allowNull: false },
      roles: { type: Sequelize.JSON, allowNull: true }
    },
    options: {
      timestamps: true
    }
  },
  settings: {
    fields: ["id", "email", "passwordHash", "roles"],
    entityValidator: {
      email: { type: "email" },
      passwordHash: { type: "string" },
      roles: { type: "array", items: "string", optional: true }
    }
  }
};

