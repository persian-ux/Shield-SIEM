# Shield SIEM Lite

**A Lightweight Security Information and Event Management Platform**

Shield SIEM Lite is a cybersecurity monitoring platform designed to collect, normalize, store, and analyze security events from servers and network sources. It aims to help security teams identify suspicious activities, investigate incidents, and monitor infrastructure through a centralized dashboard.

## Current Technology Stack

- **Frontend:** React, Vite
- **Backend:** Python, FastAPI
- **Database:** SQLite, SQLAlchemy
- **API Documentation:** Swagger / OpenAPI
- **Development Environment:** Ubuntu Linux

## Implemented Features

- FastAPI backend with health and status endpoints.
- Asynchronous SQLAlchemy database integration.
- Security event database model.
- REST API for submitting security events.
- REST API for retrieving stored events.
- Persistent SQLite event storage.

## Planned Features

- Linux server log collection.
- Log parsing and normalization.
- SSH brute-force detection.
- Correlation rules and threat detection.
- Automated security alerts.
- SOC analyst dashboard.
- Security administration and log-source management.
- Event filtering, investigation, and reporting.
- Docker and Docker Compose deployment.
- CI/CD automation.

## Project Structure

```text
shield-siem-lite/
├── backend/
│   └── app/
│       ├── api/
│       ├── core/
│       ├── models/
│       └── schemas/
├── collector/
├── database/
├── detection-engine/
│   └── rules/
├── docs/
├── frontend/
└── nginx/
```

## Development Status

The initial backend and database foundation is implemented. Security events can currently be submitted through the REST API and retrieved from persistent storage.

Threat detection, log collection, dashboard development, and deployment are planned development milestones.

## Project Vision

Shield SIEM Lite is part of a cybersecurity and DevOps project portfolio, alongside Shield BackupVault. Its objective is to demonstrate practical security monitoring, event analysis, threat detection, and infrastructure automation.
