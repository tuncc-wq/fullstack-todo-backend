const express = require("express");
const cors = require("cors");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");

const app = express();
app.use(cors());
app.use(express.json());

const JWT_SECRET = "mysecretkey123";

let users = [];
let tasks = [];
let nextTaskId = 1;

// Check if token is valid
function auth(req, res, next) {
  const header = req.headers.authorization;
  if (!header) return res.status(401).json({ error: "No token" });
  const token = header.split(" ")[1];
  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    res.status(401).json({ error: "Invalid token" });
  }
}

// Register
app.post("/register", async (req, res) => {
  const { email, password } = req.body;
  if (!email || !password) return res.status(400).json({ error: "Email and password required" });
  if (users.find(u => u.email === email)) return res.status(400).json({ error: "Email already exists" });
  const hashed = await bcrypt.hash(password, 10);
  const user = { id: Date.now(), email, password: hashed };
  users.push(user);
  const token = jwt.sign({ id: user.id, email }, JWT_SECRET, { expiresIn: "7d" });
  res.status(201).json({ token, user: { id: user.id, email } });
});

// Login
app.post("/login", async (req, res) => {
  const { email, password } = req.body;
  const user = users.find(u => u.email === email);
  if (!user) return res.status(400).json({ error: "Wrong email or password" });
  const valid = await bcrypt.compare(password, user.password);
  if (!valid) return res.status(400).json({ error: "Wrong email or password" });
  const token = jwt.sign({ id: user.id, email }, JWT_SECRET, { expiresIn: "7d" });
  res.json({ token, user: { id: user.id, email } });
});

// Get all tasks (login required)
app.get("/tasks", auth, (req, res) => {
  const userTasks = tasks.filter(t => t.userId === req.user.id);
  res.json(userTasks);
});

// Add a task (login required)
app.post("/tasks", auth, (req, res) => {
  const { text } = req.body;
  if (!text) return res.status(400).json({ error: "Task text required" });
  const task = { id: nextTaskId++, text, done: false, userId: req.user.id };
  tasks.push(task);
  res.status(201).json(task);
});

// Mark task done or edit it (login required)
app.put("/tasks/:id", auth, (req, res) => {
  const task = tasks.find(t => t.id === parseInt(req.params.id) && t.userId === req.user.id);
  if (!task) return res.status(404).json({ error: "Task not found" });
  if (req.body.text !== undefined) task.text = req.body.text;
  if (req.body.done !== undefined) task.done = req.body.done;
  res.json(task);
});

// Delete a task (login required)
app.delete("/tasks/:id", auth, (req, res) => {
  const index = tasks.findIndex(t => t.id === parseInt(req.params.id) && t.userId === req.user.id);
  if (index === -1) return res.status(404).json({ error: "Task not found" });
  tasks.splice(index, 1);
  res.json({ message: "Deleted" });
});

app.listen(4000, () => console.log("Backend running on http://localhost:4000"));