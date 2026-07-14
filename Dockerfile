# botauth broker — deploy to any managed container host (Fly, Railway, Render, Cloud Run).
FROM node:24-slim
RUN corepack enable
WORKDIR /app
COPY pnpm-workspace.yaml package.json pnpm-lock.yaml* tsconfig.base.json ./
COPY packages ./packages
COPY apps ./apps
COPY scripts ./scripts
RUN pnpm install --prod=false
ENV PORT=8080 DB_PATH=/data/botauth.db
EXPOSE 8080
# durable state lives in /data (mount a volume there)
CMD ["pnpm","--filter","@botauth/broker","start"]
