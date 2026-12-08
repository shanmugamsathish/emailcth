const express = require("express");
const cors = require("cors");
const multer = require("multer");
const nodemailer = require("nodemailer");
require("dotenv").config();

const app = express();

const allowedOrigins = (process.env.CLIENT_ORIGIN || "http://localhost:3000")
  .split(",")
  .map((origin) => origin.trim());

app.use(
  cors({
    origin: function (origin, callback) {
      if (!origin || allowedOrigins.includes(origin)) {
        return callback(null, true);
      }
      return callback(new Error("Not allowed by CORS"));
    },
  })
);

app.use(express.json());

const upload = multer({
  storage: multer.memoryStorage(),
  limits: {
    fileSize: 15 * 1024 * 1024, // 15 MB per file
    files: 10,
  },
});

const transporter = nodemailer.createTransport({
  host: process.env.SMTP_HOST,
  port: Number(process.env.SMTP_PORT) || 587,
  secure: process.env.SMTP_SECURE === "true",
  auth: {
    user: process.env.SMTP_USER,
    pass: process.env.SMTP_PASS,
  },
});

// Optional health check
app.get("/api/health", (req, res) => {
  res.status(200).json({ ok: true, service: "bulkemail-api" });
});

app.post("/api/send-email", upload.array("attachments", 10), async (req, res) => {
  try {
    const { fromEmail, fromName, toEmail, subject, body } = req.body;

    if (!toEmail || !subject || !body) {
      return res.status(400).json({
        success: false,
        error: "toEmail, subject, and body are required.",
      });
    }

    const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    if (!emailRegex.test(String(toEmail).trim())) {
      return res.status(400).json({
        success: false,
        error: `Invalid recipient email: ${toEmail}`,
      });
    }

    // Use manually entered From email if provided; fall back to authenticated SMTP user
    const resolvedFromEmail =
      fromEmail && emailRegex.test(String(fromEmail).trim())
        ? String(fromEmail).trim()
        : process.env.SMTP_USER;

    const formattedFrom = fromName && String(fromName).trim()
      ? `"${String(fromName).trim().replace(/"/g, "")}" <${resolvedFromEmail}>`
      : resolvedFromEmail;

    const mailAttachments = (req.files || []).map((file) => ({
      filename: file.originalname,
      content: file.buffer,
      contentType: file.mimetype,
    }));

    const info = await transporter.sendMail({
      from: formattedFrom,
      to: String(toEmail).trim(),
      subject: String(subject).trim(),
      text: String(body),
      attachments: mailAttachments,
    });

    return res.status(200).json({
      success: true,
      messageId: info.messageId,
    });
  } catch (err) {
    console.error("Error sending email:", err);
    return res.status(500).json({
      success: false,
      error: err.message || "Failed to send email.",
    });
  }
});

const PORT = Number(process.env.PORT) || 5000;
app.listen(PORT, () => {
  console.log(`Bulk Email API listening on http://localhost:${PORT}`);
});