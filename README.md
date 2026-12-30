# THAP Cyber 🛡️

### Smart Phishing URL Detection and Cybersecurity Awareness Application

**THAP Cyber** is an Android cybersecurity application designed to help users identify potentially malicious and phishing URLs before visiting them. It analyses submitted URLs using security indicators and VirusTotal threat intelligence to provide a risk assessment.

## 🚀 Project Overview

Phishing attacks are commonly used to trick users into visiting fraudulent websites and revealing sensitive information. THAP Cyber aims to make URL security checking more accessible through a simple Android application.

## ✨ Key Features

- **Phishing URL Detection:** Analyse submitted URLs for potential threats.
- **VirusTotal Integration:** Check URLs against VirusTotal security intelligence.
- **Risk Classification:** Display Low, Medium, or High Risk results.
- **Risk Explanation:** Explain why a URL received its risk classification using available scan results.
- **Scan History:** Maintain a history of previously checked URLs.
- **User-Friendly Interface:** Android interface designed for easy navigation.

## 🛠️ Technologies Used

| Technology | Purpose |
|---|---|
| Kotlin | Android application development |
| Jetpack Compose | User interface |
| Android Studio | Development environment |
| Python | Backend development |
| Flask | Backend API |
| SQLite | Database management |
| VirusTotal API | URL threat intelligence |
| Git & GitHub | Version control |

## ⚙️ How THAP Cyber Works

1. The user opens the THAP Cyber Android application.
2. The user enters a URL for security checking.
3. The application sends the URL to the backend.
4. The backend communicates with the VirusTotal API.
5. Available security analysis results are processed.
6. The application displays the risk classification.
7. The application provides explanations based on the available scan data.

## 📊 Risk Classification

THAP Cyber uses three risk categories:

- **Low Risk:** No significant warning indicators were found.
- **Medium Risk:** Suspicious indicators require caution.
- **High Risk:** Malicious detections or a high risk score indicate that the URL should be avoided.

Risk explanations are based on the available security analysis results.

## 📁 Project Structure

```text
ThapCyber/
│
├── app/
│   └── Android application source code
│
├── backend/
│   ├── database.py
│   ├── requirements.txt
│   ├── server.py
│   ├── server_backup.py
│   └── server_before_polling.py
│
├── gradle/
├── .gitignore
├── build.gradle.kts
├── gradle.properties
├── gradlew
├── gradlew.bat
└── settings.gradle.kts
```

## 🔐 Security

- API credentials should be stored securely in environment variables.
- Private credentials and `.env` files should never be committed to GitHub.
- Users should exercise caution when visiting suspicious websites.

## 📸 Application Screenshots

Screenshots of the Android application and its main features will be added here.

## 🎯 Project Objective

The main objective of THAP Cyber is to develop an accessible cybersecurity tool that helps users recognise potentially dangerous URLs and improve their awareness of phishing threats.

## 👨‍💻 Developer

**Developed as a Final Year ICT Project.**

**Project Name:** THAP Cyber

**Repository:** [THAP Cyber on GitHub](https://github.com/marialmeenmagermakoi120641-dotcom/ThapCyber)

---

*THAP Cyber – Making the digital environment safer, one URL at a time.*
