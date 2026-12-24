# Welcome to your Lovable project

This project was built with [Lovable](https://lovable.dev).

## Build with Lovable

Open your project in the [Lovable editor](https://lovable.dev) and keep building.

- **Ship faster**: describe what you want to build and Lovable handles the code.
- **Stay in sync**: connect the project to GitHub and every change made in Lovable is committed straight to your repository.
- **Full ownership**: this code is yours. Push to your repository and your changes sync back into Lovable, ready for your next prompt.

## Development

Prefer working locally? You need Node.js and npm — [install with nvm](https://github.com/nvm-sh/nvm#installing-and-updating).

```sh
git clone <this-repository-url>
cd <repository-name>
npm i
npm run dev
```

## Built with

- TanStack Start
- TypeScript
- React
- Tailwind CSS

## Backend connection

The website's API adapter uses local sample data until `VITE_API_URL` is set. To connect an Antigravity backend, add its base URL (without a trailing slash) to your local `.env` file, preserving any existing entries. See [BACKEND_API_CONTRACT.md](./BACKEND_API_CONTRACT.md) for the routes and JSON shapes this frontend currently expects. Live authentication, Data Discovery scans, Data Lineage services, and persistent storage are not connected by this frontend yet.
