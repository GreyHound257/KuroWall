FROM node:22-alpine
WORKDIR /app
COPY package.json ./
COPY packages/shared ./packages/shared
COPY apps/web-dashboard ./apps/web-dashboard
RUN npm install --workspaces --if-present && npm run build:shared && npm --workspace=apps/web-dashboard run build
EXPOSE 3000
CMD ["npm", "--workspace=apps/web-dashboard", "run", "start"]
