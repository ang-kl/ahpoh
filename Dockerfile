FROM node:24-alpine
WORKDIR /app
ENV NODE_ENV=production
COPY --chown=node:node package.json server.js gate.js access.html ./
USER node
CMD ["node","server.js"]
