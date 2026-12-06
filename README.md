# <img src="./frontend/public/vigipastore.svg" alt="VigiPastore Logo" width="50" height="50" style="vertical-align: middle; margin-right: 10px;"> VigiPastore

![License](https://img.shields.io/badge/license-GPL--3.0-blue)
![Python](https://img.shields.io/badge/python-3.11%2B-blue)
![Node](https://img.shields.io/badge/node-18%2B-green)

<img src="./cover.svg" alt="VigiPastore Cover" width="450" height="250" style="vertical-align: middle; margin: 10px;">

An experimental personal password vault and open-source community project.

**Security status:** The current web application is intended for development and learning, not for storing real passwords. It has not had an independent security audit. Some vault metadata, including login IDs, titles, notes and tags, is stored unencrypted. The record update path also needs an ownership check before a shared deployment.

The planned direction is an offline-first desktop and mobile vault with encrypted, two-way local-network sync. See the [roadmap](docs/roadmap.md) and [design specification](docs/local-first-design.md). These describe planned work, not capabilities available today. The current web application is preserved at the `baseline-pre-desktop` Git tag.

The [Rust core](core/README.md) implements the new vault's encryption, format validation, transactional SQLite record storage, configurable password generation, authenticated encrypted backup and separate-vault recovery. The experimental [desktop application](docs/desktop.md) provides the offline interface; sync remains future work. The core remains experimental; macOS creation uses a measured, versioned KDF profile.

## Desktop development and releases

The desktop app uses Node 22.22.2, Rust 1.100.1 and native Tauri prerequisites.
See [desktop setup](docs/desktop.md), [release preparation](docs/releases.md),
[security reporting](SECURITY.md) and [release security review](docs/release-security-review.md).
The first planned release, v0.1.0, targets macOS ARM64. Android and local-network
sync follow; Windows distribution is deferred. Standard macOS ARM64 builds support
vault creation with the measured experimental profile. Windows manual verification is tracked
in [issue #14](https://github.com/h3yzack/vigipastore/issues/14). No general-use
release readiness is claimed.

The setup and features below describe the separate legacy web application.

## Legacy web features

- **Password records**: Create, edit, delete, search and tag vault records.
- **OPAQUE-based authentication for privacy-preserving login**: Login process uses OPAQUE protocol to verify credentials without exposing passwords to the server.
- **Client-side password encryption**: The password payload is encrypted before transmission; other record fields are currently stored in plaintext.

## Project Structure

```
├── backend/          # Python FastAPI backend
├── core/             # Rust encrypted vault and local SQLite storage
├── desktop/          # Tauri + React offline desktop app
├── frontend/         # Legacy React + Vite web frontend
└── deployments/      # Docker Compose deployment
```

## Prerequisites

- Python 3.11+
- Node.js 18+
- Docker & Docker Compose


## Tech Stack

- **Backend:** Python: FastAPI (REST API), SQLAlchemy (ORM), PostgreSQL (database), JWT & OPAQUE (authentication)
- **Frontend:** React (TypeScript), Vite (build tool), Tailwind CSS & Ant Design (styling)
- **Deployment:** Docker, Docker Compose, nginx (reverse proxy)

## Installation

### Local Development Setup

1. **Clone the repository:**
   ```bash
   git clone https://github.com/h3yzack/vigipastore.git
   cd vigipastore
   ```

2. **Backend Setup:**
   ```bash
   cd backend
   python -m venv .venv
   source .venv/bin/activate  # On Windows: .venv\Scripts\activate
   pip install -r requirements.txt
   # Run database migrations
   alembic upgrade head
   ```

3. **Frontend Setup:**
   ```bash
   cd frontend
   npm install
   ```

4. **Configure Environment (Optional):**
   
   Set up `.env` files in `backend/` directory if needed for custom configurations.

   ```bash
   cd backend
   cp .env.example .env
   # Edit .env with your actual configuration
   ```

4. **Configure Environment (Optional):**
   
   Set up `.env` files in `backend/` and `frontend/` directories if needed for custom configurations.

5. **Start the Application:**
   - Backend: `uvicorn app.main:app --reload` or `make run` (from backend directory)
   - Frontend: `npm run dev` (from frontend directory)
   - Access the app at `http://localhost:5173` (frontend) and `http://localhost:8000/docs` (API docs)

### Docker Deployment

For production or testing the full stack:

```bash
cd deployments
docker-compose up --build
```

This starts all services including PostgreSQL, backend API, frontend, and nginx reverse proxy.

## Usage

1. Open your browser and navigate to `http://localhost:5173` (local dev) or `http://localhost:8080` (Docker).
2. Register a new account or log in.
3. Create and manage your password vaults securely.
4. Password payloads are encrypted client-side; other record fields are not.

## Security Notice

This project is experimental and is not ready for real credentials or production use. Do not expose the current backend as a shared service until the known authorization issue has been addressed and security has been reviewed.

## Contributing

Contributions are welcome! 

## License

This project is licensed under the GNU General Public License v3.0 - see the [LICENSE](LICENSE) file for details.
