const express = require("express");
const cors = require("cors");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");

const connectDB = require("./db");
const User = require("./User");
const Product = require("./Product");
const Order = require("./Order");

const app = express();
app.use(cors());
app.use(express.json());

connectDB();

// Middleware to check auth
const auth = (req, res, next) => {
  const token = req.headers.authorization;
  if (!token) return res.status(401).send("Unauthorized");
  try {
    const decoded = jwt.verify(token, "secret");
    req.userId = decoded.id;
    next();
  } catch {
    res.status(401).send("Invalid Token");
  }
};

// Middleware to check admin
const admin = async (req, res, next) => {
  const user = await User.findById(req.userId);
  if (!user || !user.isAdmin) return res.status(403).send("Admin Only");
  next();
};

// Signup
app.post("/signup", async (req, res) => {
  const { email, password } = req.body;
  const hash = await bcrypt.hash(password, 10);
  await User.create({ email, password: hash });
  res.send({ message: "User Created" });
});

// Login
app.post("/login", async (req, res) => {
  const { email, password } = req.body;
  const user = await User.findOne({ email });
  if (!user) return res.status(401).send("User not found");
  const match = await bcrypt.compare(password, user.password);
  if (!match) return res.status(401).send("Incorrect password");
  const token = jwt.sign({ id: user._id }, "secret");
  res.json({ token, isAdmin: user.isAdmin });
});

// Add Product (Admin)
app.post("/add", auth, admin, async (req, res) => {
  const { name, price } = req.body;
  await Product.create({ name, price });
  res.send({ message: "Product Added" });
});

// Get Products
app.get("/products", async (req, res) => {
  const products = await Product.find();
  res.json(products);
});

// Create Order
app.post("/order", auth, async (req, res) => {
  const { items } = req.body;
  const total = items.reduce((a, b) => a + b.price, 0);
  const order = await Order.create({ user: req.userId, items, total });
  res.send({ message: "Order Placed", order });
});

// Get Orders (Admin)
app.get("/orders", auth, admin, async (req, res) => {
  const orders = await Order.find().populate("user", "email");
  res.json(orders);
});

app.listen(process.env.PORT || 10000, () => console.log("Server running"));
