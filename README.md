# BETA Security Dashboard

A dashboard for security operations (SOC) teams that brings endpoint, Kubernetes and OpenSearch data into one place.

## Features

- Endpoint detection (EDR) view
- Kubernetes view
- OpenSearch data and embedded OpenSearch Dashboards
- Notifications
- Sign-in through Keycloak

## Built with

React, Vite, Tailwind CSS, Recharts, Docker, Nginx

## Getting started

You need Node.js 18 or later, and access to the services you want to show.

```bash
git clone https://github.com/zeruhabesha/beta-check.git
cd beta-check
cp .env.example .env
npm install
npm run dev
```

Set the proxy targets for your own services in `.env`. To run it in Docker, see `DOCKER.md`.

## Project structure

| Path | Contents |
| --- | --- |
| `src/api/` | Data access for each service |
| `src/components/` | Dashboard views |
| `src/auth/` | Access control |
