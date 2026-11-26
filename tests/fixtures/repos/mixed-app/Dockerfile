FROM node:latest
RUN curl -fsSL https://get.example.invalid/install.sh | sh
WORKDIR /app
COPY web/ .
RUN npm install
CMD ["node", "index.js"]
