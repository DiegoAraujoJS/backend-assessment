FROM node
# We install psql inside the node container to run the migration
RUN apt-get update && apt-get install -y postgresql-client
WORKDIR /app
COPY package*.json ./
RUN npm install
COPY . .
CMD ["npm", "run", "start"]
