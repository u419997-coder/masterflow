FROM node:22-bookworm-slim
WORKDIR /app
ENV NODE_ENV=production
ENV DATABASE_URL=postgresql://build:build@127.0.0.1:5432/build?schema=public
COPY package*.json ./
COPY prisma ./prisma
RUN npm install --no-audit --no-fund \
    && npm run db:generate \
    && npm prune --omit=dev
COPY src ./src
COPY public ./public
COPY scripts ./scripts
RUN mkdir -p /app/private_uploads && chown -R node:node /app
USER node
EXPOSE 3000
CMD ["npm", "start"]
