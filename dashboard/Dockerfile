FROM node:22-alpine AS builder
WORKDIR /app
COPY dashboard/package.json ./
RUN npm install --no-audit --no-fund
COPY dashboard ./
RUN npm run build

FROM nginx:1.27-alpine
COPY dashboard/nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=builder /app/dist /usr/share/nginx/html
EXPOSE 3001
CMD ["nginx", "-g", "daemon off;"]
