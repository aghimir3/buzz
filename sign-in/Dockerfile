FROM node:24-alpine
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts
COPY src src
RUN mkdir /data && chown node:node /data
ENV NODE_ENV=production
USER node
VOLUME /data
EXPOSE 8080
CMD ["node", "src/main.ts"]
