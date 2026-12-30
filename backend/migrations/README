# TrustLens
### AI-Powered Digital Trust & Scam Detection Platform

**Currently in Development**

*Verify before you trust. Stay informed before you act.*

TrustLens is an intelligent digital safety platform designed to help users identify potentially fraudulent online activities, including phishing URLs, suspicious messages, fake job and internship offers, and deceptive payment requests.

The project aims to combine rule-based detection, Machine Learning, Natural Language Processing (NLP), and external threat intelligence to analyse suspicious digital content and provide understandable, evidence-based risk assessments.

> Our goal is not just to identify potential scams, but also to explain the warning signs behind them.

---

## Overview

Digital scams are becoming increasingly sophisticated, making it difficult for individuals to distinguish legitimate online interactions from fraudulent ones.

TrustLens aims to address this problem through a unified platform where users can submit suspicious digital content and receive an analysis of potential risks, supporting evidence, and actionable insights.

## Problem Statement

Online fraud frequently takes advantage of trust, urgency, and a lack of accessible security information.

Common examples include:

- Phishing websites designed to steal personal information.
- Fake internship and employment opportunities.
- Fraudulent scholarship and financial assistance offers.
- Suspicious UPI and payment-related messages.
- Impersonation and social engineering attempts.
- Malicious links distributed through messages and social media.

Existing solutions may identify some threats but do not always provide explanations that ordinary users can easily understand.

## Proposed Solution

TrustLens is designed to analyse different forms of suspicious digital content through a multi-layered detection approach.

### Planned User Workflow

1. Submit a suspicious URL, text message, job offer, or payment-related message.
2. Validate and preprocess the submitted content.
3. Analyse the content using multiple detection mechanisms.
4. Evaluate identified warning signals and available threat information.
5. Generate a risk assessment with supporting evidence.
6. Present an understandable explanation and recommended precautions.

## Planned Features

| Feature | Planned Functionality |
|---|---|
| URL Analysis | Identify suspicious URLs and phishing indicators. |
| Message Analysis | Analyse suspicious text and social engineering patterns. |
| Job & Internship Verification | Examine potentially fraudulent recruitment offers. |
| Payment Scam Detection | Identify warning signs in suspicious payment requests. |
| Risk Scoring | Generate a risk score and confidence estimate. |
| Evidence-Based Results | Display signals supporting an assessment. |
| AI-Assisted Explanations | Translate technical findings into understandable language. |
| Investigation History | Allow users to revisit previous analyses. |
| Personal Blocklist | Maintain a user-managed list of high-risk websites. |
| Multilingual Support | Work towards accessible results, including Hindi. |

*All features above are planned and will be implemented progressively.*

---

## Planned Technology Stack

The following technologies are selected as the intended development stack. The final implementation may evolve as the project progresses.

### Frontend
- React.js
- TypeScript
- Vite
- Tailwind CSS

**Purpose:** Build a responsive, accessible interface for submitting suspicious content, displaying risk assessments, and managing investigation history.

### Backend
- Python
- FastAPI
- Pydantic

**Purpose:** Handle API requests, input validation, application logic, detection workflows, and communication between the frontend and analysis services.

### Database & ORM
- PostgreSQL
- SQLAlchemy
- Alembic

**Purpose:** Store user information, investigations, associated evidence, and risk assessment records with structured database management and version-controlled migrations.

### Artificial Intelligence & Machine Learning
- Pandas
- Scikit-learn
- Natural Language Processing (NLP)
- Hugging Face
- External LLM API Integration

**Purpose:** Support suspicious pattern identification, text analysis, classification, and human-readable explanations.

The planned approach is hybrid: rule-based detection, ML/NLP models, and threat intelligence will contribute to risk assessment. LLMs will primarily assist with explaining findings rather than acting as the sole decision-maker.

### Testing & DevOps
- Pytest
- HTTPX
- Playwright
- Docker
- GitHub Actions

**Purpose:** Support automated testing, API verification, frontend testing, containerisation, and continuous integration.

---

## Proposed System Architecture

TrustLens is planned around a modular monolithic backend architecture, allowing different detection components to remain independently maintainable.

```text
                    TRUSTLENS
                        |
               React + TypeScript
                        |
                   REST APIs
                        |
                 FastAPI Backend
                        |
                Input Validation
                        |
               Analysis Orchestrator
                        |
         +--------------+--------------+
         |              |              |
     Rule-Based       ML / NLP     Threat Intel
     Detection        Analysis      Integration
         |              |              |
         +--------------+--------------+
                        |
                 Risk Assessment
                        |
                Explanation Layer
                        |
                   PostgreSQL
                        |
                Results & History
```

*This diagram represents the proposed architecture, not a completed implementation.*

## Planned Risk Assessment Approach

Rather than relying on a single detection mechanism, TrustLens aims to use multiple complementary layers.

### 1. Rule-Based Detection
Identify known suspicious patterns, unusual URL structures, risky keywords, and common scam indicators.

### 2. Machine Learning
Explore classification models to identify suspicious patterns from structured and labelled data.

### 3. Natural Language Processing
Analyse message content, language patterns, urgency, misleading claims, and potential social engineering techniques.

### 4. Threat Intelligence
Integrate external threat information to improve the identification of known malicious websites and indicators.

### 5. AI-Assisted Explanations
Convert technical detection findings into clear explanations that help users understand potential risks.

---

## Planned Database Structure

The proposed database will include the following core entities:

| Table | Responsibility |
|---|---|
| users | User accounts and related information |
| investigations | Submitted content and investigation records |
| evidence | Evidence associated with investigations |
| risk_assessments | Risk scores, confidence and assessment results |

Additional entities may be introduced for authentication, user preferences, blocklists, and threat intelligence as development progresses.

## Repository Structure

The intended project organisation:

```text
TrustLens/
|
├── frontend/
|   ├── src/
|   ├── public/
|   └── package.json
|
├── backend/
|   ├── app/
|   |   ├── api/
|   |   ├── core/
|   |   ├── db/
|   |   ├── models/
|   |   ├── schemas/
|   |   ├── services/
|   |   └── main.py
|   |
|   ├── tests/
|   └── requirements.txt
|
├── .gitignore
├── .env.example
└── README.md
```

*The structure will expand as frontend, detection, and infrastructure modules are implemented.*

---

## Security Considerations

Security is a core design consideration for TrustLens.

Planned measures include:

- Input validation and safe content processing.
- Authentication and authorisation.
- API rate limiting.
- Protection against Server-Side Request Forgery (SSRF) during URL analysis.
- Secure environment variable and API key management.
- Controlled access to user investigation records.
- Safe integration with external services.
- Testing against common application security vulnerabilities.

## Development Roadmap

| Phase | Planned Milestone | Status |
|---|---|---|
| 01 | Repository and project foundation | Started |
| 02 | Backend setup and database integration | Started |
| 03 | Authentication and investigation APIs | Planned |
| 04 | Frontend development and API integration | Planned |
| 05 | Rule-based detection engine | Planned |
| 06 | ML/NLP integration | Planned |
| 07 | Risk scoring and evidence-based explanations | Planned |
| 08 | Testing and security hardening | Planned |
| 09 | Deployment and documentation | Planned |

## Future Scope

Potential extensions beyond the initial version include:

- QR code-based scam detection.
- Screenshot-based suspicious content analysis.
- Browser extension for website risk warnings.
- Threat relationship graphs for identifying connected scam campaigns.
- Early warning mechanisms for emerging fraud patterns.
- Improved multilingual analysis.

## Getting Started

The project is currently under development. Setup instructions and complete usage documentation will be added as the frontend, backend, and detection services become ready for integrated use.

The current backend foundation uses FastAPI and PostgreSQL.

## Contributing

Contributions, suggestions, and feedback are welcome as the project evolves.

```bash
# Fork and clone the repository
git clone https://github.com/btbtc25022chhavi-gif/TrustLens.git

# Create a feature branch
git checkout -b feature/your-feature

# Stage changes
git add .

# Commit changes
git commit -m "feat: describe your changes"

# Push your branch
git push origin feature/your-feature
```

## Project Status

TrustLens is an actively developing software engineering project.

The initial repository structure, backend foundation, FastAPI endpoints, PostgreSQL connectivity, and database migration setup have been established. The broader detection engine and complete application are part of the planned development process.

---

**TrustLens — Building a safer digital world through intelligent verification.**