const express = require("express");
const serverless = require("serverless-http");

const app = express();
const router = express.Router();

// আপনার API রুটগুলো এখানে লিখুন
router.get("/", (req, res) => {
  res.json({ message: "Netlify থেকে ব্যাকএন্ড সফলভাবে চলছে!" });
});

router.get("/users", (req, res) => {
  res.json([{ id: 1, name: "Rahim" }]);
});

// রুটগুলোকে নির্দিষ্ট পাথে যুক্ত করুন
app.use("/.netlify/functions/api", router);

// app.listen() এর পরিবর্তে এটি ব্যবহার করুন
module.exports.handler = serverless(app);
