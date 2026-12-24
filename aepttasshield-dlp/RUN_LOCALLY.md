# Run AepttasShield locally in VS Code

This package runs the website in your browser from your computer.

## Start the website

1. Extract the ZIP and open the extracted folder in VS Code.
2. Install Node.js 20 or newer if it is not already installed.
3. Open **Terminal → New Terminal** in VS Code.
4. Run:
   ```sh
   npm install
   npm run dev
   ```
5. Open the local address printed in the terminal (usually `http://localhost:3000`).

No sign-in or backend URL is required for the local sample-data experience.

## Optional Antigravity backend connection

Copy `.env.example` to `.env`, then set `VITE_API_URL` to your backend's base URL. Follow `BACKEND_API_CONTRACT.md` for the endpoints and response shapes this website currently expects. Do not put passwords, private keys, or server secrets in `VITE_` variables.

Data Discovery and Data Lineage remain local sample previews until their backend services are provided.
