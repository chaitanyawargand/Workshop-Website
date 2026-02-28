import pkg from "pg";
const { Pool } = pkg;

export const pool = new Pool({
  user: "postgres",
  host: "localhost",
  database: "authlab",
  password: "Bfeb14035",
  port: 5432
});