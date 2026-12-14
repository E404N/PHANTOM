# Contributing to PHANTOM

Thank you for your interest in contributing to **PHANTOM** by **Error404NotFound!**.

## Development Workflow

1. Fork the repository and create a feature branch from `main`.
2. Install dependencies with `npm install`.
3. Copy `.env.example` to `.env` if setting custom runtime options.
4. Run `npm run dev` to start the Express API and Vite development server on port `3000`.
5. Ensure `npm run lint` and `npm run build` pass before opening a pull request.

## Engineering Guidelines

- Use strict TypeScript types and validate all external inputs with Zod.
- Keep defensive boundaries intact: never introduce unguarded outbound requests, shell execution of user input, or client-side storage of session tokens.
- Clearly distinguish observed evidence from inferred risk scores in UI and API responses.
- Never fabricate metrics, benchmark percentages, or external integration responses.
