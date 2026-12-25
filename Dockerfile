FROM node:20-alpine
WORKDIR /app
RUN apk add --no-cache git
COPY package.json ./
RUN npm install --omit=dev --no-audit --no-fund
COPY index.js README.md ./
ENV NODE_ENV=production
EXPOSE 3210
CMD ["node", "index.js"]









