
const express = require("express");
const cors = require("cors");
const initSqlJs = require("sql.js");
const fs = require("fs");
const path = require("path");

const app = express();

app.use(cors());
app.use(express.json());

const dbPath = path.join(__dirname, "incidents.db");

let db;

// Initialize SQLite Database
async function initializeDatabase() {
  const SQL = await initSqlJs();

  if (fs.existsSync(dbPath)) {
    const fileBuffer = fs.readFileSync(dbPath);
    db = new SQL.Database(fileBuffer);
  } else {
    db = new SQL.Database();
  }

  db.run(`
    CREATE TABLE IF NOT EXISTS incidents (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      title TEXT NOT NULL,
      severity TEXT NOT NULL,
      status TEXT NOT NULL,
      description TEXT,
      assignee TEXT DEFAULT 'Unassigned'
    )
  `);

  // Add assignee column to an existing database if missing
  const tableInfo = db.exec("PRAGMA table_info(incidents)");
  const columns = tableInfo[0].values.map((row) => row[1]);

  if (!columns.includes("assignee")) {
    db.run(
      "ALTER TABLE incidents ADD COLUMN assignee TEXT DEFAULT 'Unassigned'"
    );
  }
    // Create Policies Table
  db.run(`
    CREATE TABLE IF NOT EXISTS policies (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      description TEXT,
      enabled INTEGER DEFAULT 1
    )
  `);

  // Insert Default Policies
  const policyResult = db.exec(
    "SELECT COUNT(*) AS count FROM policies"
  );

  const policyCount = policyResult[0].values[0][0];

  if (policyCount === 0) {
    db.run(`
      INSERT INTO policies (name, description, enabled)
      VALUES
      ('Test New Policy', 'Monitor data protection activities', 1),
      ('Test Security Policy', 'Protect sensitive organizational data', 1),
      ('Integration Test Policy', 'Test policy integration functionality', 0)
    `);
  }

  const result = db.exec("SELECT COUNT(*) AS count FROM incidents");
  const count = result[0].values[0][0];

  if (count === 0) {
    db.run(`
      INSERT INTO incidents (title, severity, status, description)
      VALUES
      ('Unauthorized USB Data Transfer', 'High', 'Open',
       'Sensitive data copied to USB device'),
      ('Suspicious File Upload', 'Medium', 'In Progress',
       'Unusual file upload detected'),
      ('Policy Violation Detected', 'Low', 'Resolved',
       'User violated data protection policy')
    `);
  }

  saveDatabase();

  console.log("SQLite Database Connected Successfully!");
}

// Save Database
function saveDatabase() {
  const data = db.export();
  const buffer = Buffer.from(data);
  fs.writeFileSync(dbPath, buffer);
}
// GET API - Fetch Policies
app.get("/api/policies", (req, res) => {
  try {
    const result = db.exec(
      "SELECT * FROM policies ORDER BY id ASC"
    );

    if (result.length === 0) {
      return res.json([]);
    }

    const columns = result[0].columns;
    const rows = result[0].values;

    const policies = rows.map((row) => {
      const policy = {};

      columns.forEach((column, index) => {
        policy[column] = row[index];
      });

      return policy;
    });

    res.json(policies);
  } catch (error) {
    console.error("GET Policies API Error:", error.message);
    res.status(500).json({ error: error.message });
  }
});


// GET API - Fetch Incidents
app.get("/api/incidents", (req, res) => {
  try {
    const result = db.exec("SELECT * FROM incidents ORDER BY id DESC");

    if (result.length === 0) {
      return res.json([]);
    }

    const columns = result[0].columns;
    const rows = result[0].values;

    const incidents = rows.map((row) => {
      const incident = {};

      columns.forEach((column, index) => {
        incident[column] = row[index];
      });

      return incident;
    });

    res.json(incidents);
  } catch (error) {
    console.error("GET API Error:", error.message);
    res.status(500).json({ error: error.message });
  }
});

// POST API - Add New Incident
app.post("/api/incidents", (req, res) => {
  try {
    const { title, severity, status, description } = req.body;

    if (!title || !severity || !status) {
      return res.status(400).json({
        error: "Title, severity, and status are required",
      });
    }

    db.run(
      `INSERT INTO incidents (title, severity, status, description, assignee)
       VALUES (?, ?, ?, ?, ?)`,
      [
        title.trim(),
        severity.trim(),
        status.trim(),
        description || "",
        "Unassigned",
      ]
    );

    saveDatabase();

    const result = db.exec("SELECT last_insert_rowid() AS id");
    const id = result[0].values[0][0];

    res.status(201).json({
      message: "Incident saved successfully",
      id: id,
    });
  } catch (error) {
    console.error("POST API Error:", error.message);
    res.status(500).json({ error: error.message });
  }
});
// PUT API - Update Policy Status
app.put("/api/policies/:id", (req, res) => {
  try {
    const id = Number(req.params.id);
    const { enabled } = req.body;

    if (!Number.isInteger(id) || id <= 0) {
      return res.status(400).json({
        error: "Invalid policy ID",
      });
    }

    if (typeof enabled !== "boolean") {
      return res.status(400).json({
        error: "Enabled must be true or false",
      });
    }

    const result = db.exec(
      "SELECT * FROM policies WHERE id = " + id
    );

    if (result.length === 0 || result[0].values.length === 0) {
      return res.status(404).json({
        error: "Policy not found",
      });
    }

    db.run(
      "UPDATE policies SET enabled = ? WHERE id = ?",
      [enabled ? 1 : 0, id]
    );

    saveDatabase();

    res.json({
      message: "Policy updated successfully",
      id,
      enabled,
    });
  } catch (error) {
    console.error("PUT Policy API Error:", error.message);
    res.status(500).json({ error: error.message });
  }
});

// PUT API - Update Incident Status and Assignee
app.put("/api/incidents/:id", (req, res) => {
  try {
    const id = Number(req.params.id);
    const { status, assignee } = req.body;

    if (!Number.isInteger(id) || id <= 0) {
      return res.status(400).json({ error: "Invalid incident ID" });
    }

    const result = db.exec(
      "SELECT * FROM incidents WHERE id = " + id
    );

    if (result.length === 0 || result[0].values.length === 0) {
      return res.status(404).json({ error: "Incident not found" });
    }

    const updates = [];
    const values = [];

    if (typeof status === "string") {
      const databaseStatus =
        status === "Investigating" ? "In Progress" : status;

      updates.push("status = ?");
      values.push(databaseStatus);
    }

    if (typeof assignee === "string") {
      updates.push("assignee = ?");
      values.push(assignee);
    }

    if (updates.length === 0) {
      return res.status(400).json({
        error: "Status or assignee is required",
      });
    }

    values.push(id);

    db.run(
      `UPDATE incidents SET ${updates.join(", ")} WHERE id = ?`,
      values
    );

    saveDatabase();

    res.json({
      message: "Incident updated successfully",
      id: id,
    });
  } catch (error) {
    console.error("PUT API Error:", error.message);
    res.status(500).json({ error: error.message });
  }
});

// Home API
app.get("/", (req, res) => {
  res.send("AepttasShield Backend is running!");
});

// Start Backend
async function startServer() {
  try {
    await initializeDatabase();

    app.listen(5000, () => {
      console.log("Backend running on http://localhost:5000");
    });
  } catch (error) {
    console.error("Backend Startup Error:", error.message);
  }
}

startServer();
