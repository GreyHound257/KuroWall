FROM node:22-alpine
WORKDIR /app
COPY package.json ./
COPY packages/shared ./packages/shared
COPY apps/api ./apps/api
RUN npm install --workspaces --if-present && npm run build:shared && npm --workspace=apps/api run build
EXPOSE 4000
CMD ["npm", "--workspace=apps/api", "run", "start"]
