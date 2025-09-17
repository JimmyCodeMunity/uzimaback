const mongoose = require("mongoose");
const bcrypt = require("bcryptjs");
const User = require("../model/User");
const jwt = require("jsonwebtoken");
const sendEmailService = require("../utils/sendmail/sendEmail");
const crypto = require("crypto");

const createUser = async (req, res) => {
  console.log(req.body);
  try {
    const {
      username,
      firstName,
      lastName,
      email,
      password,
      resetPasswordToken,
      resetPasswordExpire,
    } = req.body;

    // check for existing users
    const existinguser = await User.findOne({ email });
    if (existinguser) {
      return res.status(400).json({ message: "User already exists" });
    }

    // hash password
    const salt = await bcrypt.genSalt(10);
    const hashedPassword = await bcrypt.hash(password, salt);
    // generate 6 digit otp and save it inform of a crypto but send teh code to email
    const otp = Math.floor(100000 + Math.random() * 900000);
    const otpCrypto = crypto.randomBytes(32).toString("hex") + otp;
    console.log("otp", otp);
    console.log("otpsecret", process.env.OTP_VERIFY_SECRET);
    const otpsecret = process.env.OTP_VERIFY_SECRET;

    // send verification link to email
    const emailContent = `
    <h1>Verify Email</h1>
    <p>Your verification code is ${otp}</p>
    <p>Code will expire in 1 hour</p>
    `;

    const user = await User.create({
      username,
      firstName,
      lastName,
      email,
      password: hashedPassword,
      otpEnabled: false,
      otpSecret: null,
      verificationToken: otp,
      resetPasswordToken,
      resetPasswordExpire,
    });

    await sendEmailService(email, "Verify Email", emailContent);

    // response send to client
    res.status(201).json({
      user,
      message:
        "User created successfully.Please check email to verify your account.",
    });
  } catch (error) {
    console.log(error);
    res.status(500).json({ message: error.message });
  }
};

const mobileUserLogin = async (req, res) => {
  try {
    const { email, password } = req.body;
    if (!email || !password) {
      return res
        .status(400)
        .json({ message: "Email and password are required" });
    }
    const user = await User.findOne({ email });
    if (!user) {
      return res
        .status(401)
        .json({ message: "User with that email does not exist" });
    }
    const isPasswordValid = await bcrypt.compare(password, user.password);
    if (!isPasswordValid) {
      return res
        .status(401)
        .json({ message: "Login Failed.Invalid Creadentials" });
    }

    const today = new Date();
    const lastLogin = user.lastLoginDate;
    const daysDifference = lastLogin
      ? Math.floor((today - new Date(lastLogin)) / (1000 * 60 * 60 * 24))
      : null;

    if (daysDifference === 1) {
      user.loginStreak += 1;
    } else if (daysDifference > 1 || daysDifference === null) {
      user.loginStreak = 1;
    }
    user.lastLoginDate = today;

    if (user.loginStreak === 3 && !user.badges.includes("Streak Badge")) {
      user.badges.push("3-Day Streak");
    }

    if (user.loginStreak === 7 && !user.badges.includes("Streak Badge")) {
      user.badges.push("7-Day Streak");
    }
    await user.save();
    const token = jwt.sign({ userId: user._id }, process.env.JWT_SECRET, {
      expiresIn: "1h",
    });
    // log user
    return res.status(200).json({ token, status: "ok" });
  } catch (error) {
    return res.status(500).json({ message: error.message });
  }
};

const mobileGetUserdata = async (req, res) => {
  try {
    const { token } = req.body;
    if (!token) {
      return res.status(400).json({ message: "Token is required" });
    }
    const decoded = jwt.verify(token, process.env.JWT_SECRET);
    const user = await User.findById(decoded.userId);
    if (!user) {
      return res.status(404).json({ message: "User not found" });
    }
    return res.status(200).json({ user, status: "ok" });
  } catch (error) {
    return res.status(500).json({ message: error.message });
  }
};

const mobileUpdateFirstLogin = async (req, res) => {
  try {
    const { token } = req.body;
    if (!token) {
      return res.status(400).json({ message: "Token is required" });
    }
    const decoded = jwt.verify(token, process.env.JWT_SECRET);
    const user = await User.findById(decoded.userId);
    if (!user) {
      return res.status(404).json({ message: "User not found" });
    }
    user.firstLogin = true;
    await user.save();
    return res.status(200).json({ status: "ok", user });
  } catch (error) {
    return res.status(500).json({ message: error.message });
  }
};

// update userdata
const mobileUpdateUserdata = async (req, res) => {
  try {
    const { token } = req.body;
    if (!token) {
      return res.status(400).json({ message: "Token is required" });
    }
    const decoded = jwt.verify(token, process.env.JWT_SECRET);
    const user = await User.findById(decoded.userId);
    if (!user) {
      return res.status(404).json({ message: "User not found" });
    }
    user.avatarName = req.body.avatarName || user.avatarName;
    user.firstName = req.body.firstName || user.firstName;
    user.lastName = req.body.lastName || user.lastName;
    user.username = req.body.username || user.username;
    await user.save();
    return res.status(200).json({ status: "ok", user });
  } catch (error) {
    return res.status(500).json({ message: error.message });
  }
};

// verify otp
const mobileVerifyOTP = async (req, res) => {
  try {
    const { otp, token } = req.body;
    console.log(otp, token);
    if (!token || !otp) {
      return res.status(400).json({ message: "Token or OTP is required" });
    }
    const decoded = jwt.verify(token, process.env.JWT_SECRET);
    const user = await User.findById(decoded.userId);
    if (!user) {
      return res.status(404).json({ message: "User not found" });
    }
    // decode verification token for this user

    if (user.verificationToken !== otp) {
      return res.status(400).json({ message: "Invalid OTP" });
    }
    // return res.status(200).json({ status: "ok" });
    user.isVerified = true;
    await user.save();
    return res.status(200).json({ status: "ok", user });
  } catch (error) {
    res.status(500).json({ message: error.message });
  }
};

module.exports = {
  mobileUserLogin,
  mobileGetUserdata,
  mobileUpdateFirstLogin,
  mobileUpdateUserdata,
  mobileVerifyOTP,
  createUser,
};
