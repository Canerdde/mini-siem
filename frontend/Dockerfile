# Frontend Dockerfile
FROM node:20-alpine

WORKDIR /app

# Copy package files
COPY package.json ./
RUN npm install

# Copy application code
COPY . .

# Clear Next.js cache
RUN rm -rf .next

# Expose port
EXPOSE 3000

# Development mode
CMD ["npm", "run", "dev"]

