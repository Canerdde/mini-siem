# 🛡️ Mini SIEM - Security Information and Event Management System

A production-ready, enterprise-grade SIEM (Security Information and Event Management) system built with modern technologies. This system provides real-time threat detection, automated incident response, and comprehensive security monitoring capabilities.

## 🎯 Overview

Mini SIEM is a full-stack security monitoring platform designed for SOC (Security Operations Center) teams. It ingests security logs, analyzes them in real-time, detects various threat types, and automatically responds to security incidents through SOAR (Security Orchestration, Automation, and Response) capabilities.

## ✨ Key Features

### 🔍 Real-Time Threat Detection
- **SQL Injection Detection**: Pattern-based detection of SQL injection attempts
- **XSS (Cross-Site Scripting) Detection**: Identifies script injection attacks
- **Brute Force Detection**: Monitors failed login attempts with configurable thresholds
- **Suspicious IP Tracking**: Identifies unusual activity patterns from specific IPs
- **Unauthorized Access Detection**: Monitors access violations and privilege escalations
- **Malicious Payload Detection**: Detects suspicious request payloads

### 🎯 MITRE ATT&CK Framework Integration
- Automatic mapping of detected threats to MITRE ATT&CK techniques
- Technique identification (e.g., T1110 for Brute Force, T1190 for SQL Injection)
- Tactic distribution analysis
- Attack technique statistics and visualization

### 🤖 SOAR (Security Orchestration & Automation)
- **Automated Playbooks**: Define custom response actions for different threat types
- **IP Blocking**: Automatically block malicious IP addresses
- **Email Notifications**: Send alerts via email for critical incidents
- **Slack Integration**: Real-time notifications to Slack channels
- **Webhook Support**: Integrate with external systems
- **Auto-Resolution**: Automatically resolve low-risk alerts
- **Resource Isolation**: Isolate compromised resources

### 📊 Risk Scoring Engine
- Dynamic risk calculation (0-100 scale) based on:
  - Threat severity
  - Attack frequency
  - Historical behavior
  - Time-based factors
- Automatic risk score updates
- Risk-based alert prioritization

### 🔗 Correlation Engine
- **Attack Chain Detection**: Identifies multi-stage attack patterns
- **Correlated Attacks**: Groups related alerts from the same source
- **Pattern Recognition**: Detects complex attack sequences
- **Enhanced Risk Assessment**: Higher risk scores for correlated attacks

### 📈 Real-Time Dashboard
- Live statistics and metrics
- Threat distribution charts
- Severity breakdown visualization
- Top source IPs monitoring
- Recent alerts table with real-time updates
- Timeline visualization
- MITRE ATT&CK matrix display
- Attack chain visualization

### 🔔 Multi-Channel Notifications
- **Email**: HTML-formatted email alerts for high/critical severity incidents
- **Slack**: Real-time notifications to Slack workspaces
- **Webhook**: Custom webhook integrations
- **In-App**: Real-time toast notifications via WebSocket

### 📋 Rule Engine
- **Dynamic Detection Rules**: Create custom detection rules without code changes
- **Configurable Thresholds**: Adjust detection sensitivity
- **Time-Window Analysis**: Define time-based detection windows
- **Rule Management**: Enable/disable rules dynamically

## 🏗️ Architecture

```
┌─────────────┐
│  Log Source │  (Web servers, applications, firewalls, etc.)
└──────┬──────┘
       │
       ▼
┌─────────────┐
│  Collector  │  (Log ingestion via REST API)
└──────┬──────┘
       │
       ▼
┌─────────────┐
│  Analyzer   │  (Log analysis and pattern matching)
└──────┬──────┘
       │
       ▼
┌─────────────┐
│  Detector   │  (Threat detection engine)
└──────┬──────┘
       │
       ├──► Rule Engine ──► Custom Detection Rules
       ├──► MITRE Mapper ──► ATT&CK Framework Mapping
       └──► Risk Engine ──► Risk Score Calculation
       │
       ▼
┌─────────────┐
│   Alerts    │  (Alert generation and management)
└──────┬──────┘
       │
       ├──► Correlation Engine ──► Attack Chain Detection
       └──► SOAR Engine ──► Automated Response Actions
       │
       ▼
┌─────────────┐
│  Dashboard  │  (Real-time visualization via WebSocket)
└─────────────┘
```

## 🛠️ Technology Stack

### Backend
- **Framework**: FastAPI (Python 3.11+)
- **Database**: PostgreSQL 15
- **Cache**: Redis 7
- **ORM**: SQLAlchemy
- **WebSocket**: Real-time bidirectional communication
- **Validation**: Pydantic

### Frontend
- **Framework**: Next.js 14
- **Language**: TypeScript
- **Styling**: Tailwind CSS
- **Charts**: Recharts
- **Animations**: Framer Motion
- **State Management**: React Hooks

### DevOps
- **Containerization**: Docker & Docker Compose
- **Orchestration**: Docker Compose
- **Health Checks**: Built-in health monitoring

## 📁 Project Structure

```
mini-siem/
├── backend/
│   ├── app/
│   │   ├── main.py              # FastAPI application entry point
│   │   ├── config.py            # Configuration settings
│   │   ├── database.py          # Database connection and setup
│   │   ├── models.py            # SQLAlchemy database models
│   │   ├── schemas.py           # Pydantic request/response schemas
│   │   ├── collector.py        # Log collection handler
│   │   ├── analyzer.py         # Log analysis engine
│   │   ├── detector.py         # Threat detection logic
│   │   ├── alerts.py           # Alert management
│   │   ├── dashboard.py        # Dashboard API endpoints
│   │   ├── rule_engine.py      # Dynamic rule evaluation
│   │   ├── risk_engine.py      # Risk score calculation
│   │   ├── correlation_engine.py # Attack correlation
│   │   ├── mitre_mapper.py     # MITRE ATT&CK mapping
│   │   ├── soar_engine.py      # SOAR automation engine
│   │   ├── notifications.py    # Email/Slack/Webhook notifications
│   │   └── websocket_manager.py # WebSocket connection management
│   ├── tests/
│   ├── requirements.txt
│   └── Dockerfile
├── frontend/
│   ├── app/
│   │   ├── dashboard/          # Dashboard page
│   │   ├── alerts/            # Alerts management page
│   │   ├── logs/              # Logs viewer page
│   │   └── playbooks/          # SOAR playbooks page
│   ├── components/
│   │   ├── StatsCard.tsx      # Statistics cards
│   │   ├── Charts.tsx         # Chart components
│   │   ├── AlertTable.tsx     # Alert table
│   │   ├── MitreMatrix.tsx    # MITRE ATT&CK matrix
│   │   ├── AttackChains.tsx    # Attack chain visualization
│   │   └── ...
│   ├── services/
│   │   ├── api.ts             # API client
│   │   └── socket.ts          # WebSocket client
│   └── package.json
├── docker-compose.yml
├── env.example
└── README.md
```

## 🚀 Quick Start

### Prerequisites

- **Docker** & **Docker Compose** (Recommended)
- **Node.js** 20+ (for local frontend development)
- **Python** 3.11+ (for local backend development)

### Installation

1. **Clone the repository:**
```bash
git clone <repository-url>
cd mini-siem
```

2. **Configure environment variables:**
```bash
cp env.example .env
# Edit .env file with your settings (optional for basic setup)
```

3. **Start all services with Docker Compose:**
```bash
docker-compose up -d
```

4. **Access the application:**
- **Frontend Dashboard**: http://localhost:3000
- **Backend API**: http://localhost:8000
- **API Documentation**: http://localhost:8000/docs
- **Health Check**: http://localhost:8000/health

### Local Development

#### Backend Setup

```bash
cd backend
pip install -r requirements.txt
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

#### Frontend Setup

```bash
cd frontend
npm install
npm run dev
```

## 📡 API Endpoints

### Logs
- `POST /api/v1/logs` - Ingest a security log entry
- `GET /api/v1/logs` - Retrieve logs with pagination and filters
- `GET /api/v1/logs/{id}` - Get specific log entry

### Alerts
- `GET /api/v1/alerts` - Get alerts with filters (severity, status, threat_type)
- `GET /api/v1/alerts/{id}` - Get specific alert details
- `PATCH /api/v1/alerts/{id}` - Update alert status (resolve, mark as false positive)
- `POST /api/v1/alerts/recalculate-risk-scores` - Recalculate risk scores for all alerts

### Dashboard
- `GET /api/v1/dashboard` - Get dashboard statistics
- `GET /api/v1/dashboard/threats` - Get threat type distribution
- `GET /api/v1/dashboard/timeline?hours=24` - Get timeline data for charts
- `GET /api/v1/attack-chains` - Get correlated attack chains
- `GET /api/v1/mitre/statistics` - Get MITRE ATT&CK statistics

### Detection Rules
- `GET /api/v1/rules` - Get all detection rules
- `POST /api/v1/rules` - Create a new detection rule
- `PATCH /api/v1/rules/{id}` - Update a detection rule
- `DELETE /api/v1/rules/{id}` - Delete a detection rule

### SOAR Playbooks
- `GET /api/v1/playbooks` - Get all SOAR playbooks
- `POST /api/v1/playbooks` - Create a new playbook
- `GET /api/v1/playbooks/{id}` - Get specific playbook
- `PATCH /api/v1/playbooks/{id}` - Update a playbook
- `DELETE /api/v1/playbooks/{id}` - Delete a playbook

### WebSocket
- `WS /ws` - Real-time updates for logs, alerts, and dashboard statistics

### Health
- `GET /health` - Health check endpoint

## 🔧 Configuration

Configuration is managed through environment variables. See `env.example` for all available options.

### Required Settings

```env
DATABASE_URL=postgresql://siem_user:siem_password@db:5432/siem_db
REDIS_HOST=redis
REDIS_PORT=6379
```

### Optional Settings

#### Email Notifications (Gmail Example)
```env
SMTP_HOST=smtp.gmail.com
SMTP_PORT=587
SMTP_USER=your-email@gmail.com
SMTP_PASSWORD=your-app-password
EMAIL_FROM=your-email@gmail.com
EMAIL_TO=security@company.com
```

**Note**: For Gmail, you need to create an [App Password](https://support.google.com/accounts/answer/185833).

#### Slack Integration
```env
SLACK_WEBHOOK_URL=https://hooks.slack.com/services/YOUR/WEBHOOK/URL
```

#### Webhook Integration
```env
WEBHOOK_URL=https://your-webhook-endpoint.com/alerts
```

## 📊 Dashboard Features

### Real-Time Monitoring
- **Live Statistics**: Total logs, alerts, and threat counts
- **Severity Breakdown**: Visual representation of alert severities
- **Threat Distribution**: Pie charts showing threat type distribution
- **Top Source IPs**: Most active IP addresses
- **Timeline Charts**: Historical data visualization

### MITRE ATT&CK Framework
- **Technique Mapping**: Each alert mapped to MITRE ATT&CK techniques
- **Tactic Distribution**: Breakdown by ATT&CK tactics
- **Technique Statistics**: Count of alerts per technique
- **Matrix Visualization**: Interactive MITRE ATT&CK matrix

### Attack Chains
- **Correlated Attacks**: Multi-stage attack detection
- **Attack Chain Visualization**: Visual representation of attack sequences
- **Risk Score Enhancement**: Higher risk scores for correlated attacks

### Alert Management
- **Real-Time Updates**: WebSocket-powered live updates
- **Filtering**: Filter by severity, status, threat type
- **Risk Score Display**: Color-coded risk scores
- **MITRE ID Display**: Technique IDs for each alert
- **Quick Actions**: Resolve, mark as false positive

## 🛡️ Security Features

### Threat Detection Capabilities

1. **SQL Injection**
   - Pattern matching for SQL keywords
   - Detection of UNION SELECT, DROP TABLE, etc.
   - Request body and parameter analysis

2. **XSS (Cross-Site Scripting)**
   - Script tag detection
   - JavaScript event handler detection
   - iframe injection detection

3. **Brute Force Attacks**
   - Failed login attempt tracking
   - Configurable threshold (default: 5 attempts)
   - Time-window analysis (default: 5 minutes)

4. **Suspicious IP Activity**
   - High request volume detection
   - Unusual access pattern identification

5. **Unauthorized Access**
   - 403 Forbidden response monitoring
   - Privilege escalation detection

6. **Malicious Payloads**
   - Suspicious request body patterns
   - Command injection attempts

## 🧪 Testing

### Running Tests

```bash
cd backend
pytest
```

### Demo Script

A comprehensive demo script is included to showcase all features:

```powershell
.\demo-linkedin.ps1
```

This script demonstrates:
- Normal traffic logging
- SQL Injection detection
- XSS attack detection
- Brute Force detection with SOAR automation
- Email notifications
- Correlation engine
- Risk score calculation

## 📝 Example Usage

### Sending a Log Entry

```bash
curl -X POST "http://localhost:8000/api/v1/logs" \
  -H "Content-Type: application/json" \
  -d '{
    "source_ip": "192.168.1.100",
    "method": "POST",
    "path": "/api/login",
    "status_code": 401,
    "event_type": "failed_login",
    "username": "admin"
  }'
```

### Creating a SOAR Playbook

```bash
curl -X POST "http://localhost:8000/api/v1/playbooks" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "Block Brute Force IPs",
    "description": "Automatically block IPs that trigger brute force alerts",
    "trigger": "brute_force",
    "severity": "high",
    "action": "block_ip",
    "enabled": true
  }'
```

## 🎯 Use Cases

- **SOC Operations**: Security Operations Center monitoring and alerting
- **Threat Hunting**: Proactive threat detection and investigation
- **Incident Response**: Automated response to security incidents
- **Compliance**: Security event logging and reporting
- **Security Analytics**: Pattern analysis and threat intelligence

## 🔐 Security Considerations

- **Environment Variables**: Never commit `.env` files to version control
- **Database Credentials**: Use strong passwords in production
- **Email Credentials**: Use App Passwords for Gmail, not regular passwords
- **CORS**: Configure CORS properly for production environments
- **HTTPS**: Use HTTPS in production for all communications

## 📚 Documentation

- **API Documentation**: Available at http://localhost:8000/docs (Swagger UI)
- **Realtime API**: WebSocket documentation in API docs

## 🤝 Contributing

Contributions are welcome! Please feel free to submit a Pull Request.

1. Fork the repository
2. Create your feature branch (`git checkout -b feature/AmazingFeature`)
3. Commit your changes (`git commit -m 'Add some AmazingFeature'`)
4. Push to the branch (`git push origin feature/AmazingFeature`)
5. Open a Pull Request

## 📄 License

This project is open source and available under the [MIT License](LICENSE).

## 📧 Support

For questions, issues, or feature requests, please open an issue on GitHub.

## 🙏 Acknowledgments

- Built with [FastAPI](https://fastapi.tiangolo.com/)
- Frontend powered by [Next.js](https://nextjs.org/)
- Charts by [Recharts](https://recharts.org/)
- MITRE ATT&CK Framework: https://attack.mitre.org/

---

**Made with ❤️ for the cybersecurity community**
