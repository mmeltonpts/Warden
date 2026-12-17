/**
 * Prisma CLI configuration (Prisma 7: the connection string moved here from schema.prisma).
 *
 * The CLI no longer reads `.env` itself, so `prisma migrate deploy` run by hand or by the deploy
 * script loads it here: only when DATABASE_URL is not already set, never over a set name. CI and
 * the Docker build run `prisma generate` with no database at all, which is why the URL is read
 * from process.env and may be undefined (Prisma's env() helper would throw there).
 */
import { existsSync } from 'node:fs';
import { defineConfig } from 'prisma/config';

if (!process.env.DATABASE_URL && existsSync('.env')) process.loadEnvFile('.env');

export default defineConfig({
  schema: 'prisma/schema.prisma',
  migrations: { path: 'prisma/migrations' },
  datasource: { url: process.env.DATABASE_URL }
});
