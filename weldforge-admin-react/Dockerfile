# Build the SPA, then serve it from nginx. Mirrors the Angular portal image:
# the cluster ingress forwards /api, /t/, /saml2, /scim and /health to the
# backend, so this pod only serves static assets + the SPA fallback.
FROM node:24-alpine AS build
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci
COPY . .
RUN npm run build

FROM nginx:1.27-alpine
COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=build /app/dist /usr/share/nginx/html
EXPOSE 80
