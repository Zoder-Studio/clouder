FROM node:22-alpine

WORKDIR /app
ENV NODE_ENV=production

COPY server.js config.toml ./
COPY web ./web
RUN mkdir -p data && chown node:node data

USER node
EXPOSE 3000

CMD ["node", "server.js"]