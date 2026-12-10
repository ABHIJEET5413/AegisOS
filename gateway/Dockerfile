FROM node:22-alpine

WORKDIR /app
RUN addgroup -S aegis && adduser -S aegis -G aegis

COPY gateway/package.json gateway/server.js ./
RUN chown -R aegis:aegis /app

USER aegis
ENV GATEWAY_PORT=8080
ENV GATEWAY_CONTROL_PORT=8081
ENV GATEWAY_CONTROL_HOST=0.0.0.0
EXPOSE 8080 8081

HEALTHCHECK --interval=10s --timeout=3s --retries=5 \
  CMD node -e "fetch('http://127.0.0.1:8081/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"

CMD ["node", "server.js"]
