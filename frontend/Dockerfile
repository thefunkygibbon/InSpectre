FROM node:20-alpine AS builder
WORKDIR /app

COPY package.json ./
RUN npm install
COPY . .

RUN npm run build

FROM nginx:alpine
COPY --from=builder /app/dist /usr/share/nginx/html
COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY --chmod=755 docker-entrypoint.d/15-runtime-config.sh /docker-entrypoint.d/15-runtime-config.sh
EXPOSE 80
CMD ["nginx", "-g", "daemon off;"]
