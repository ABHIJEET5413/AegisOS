FROM node:22-slim

WORKDIR /app
RUN groupadd -r aegis && useradd -r -g aegis aegis

COPY honeypot/package.json ./
RUN npm install --omit=dev --no-audit --no-fund
COPY honeypot/synthesizer.js honeypot/server.js ./
RUN mkdir -p /app/data && chown -R aegis:aegis /app

USER aegis
ENV HONEYPOT_PORT=5000
EXPOSE 5000

HEALTHCHECK --interval=10s --timeout=3s --retries=5 \
  CMD node -e "fetch('http://127.0.0.1:5000/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"

CMD ["node", "server.js"]
