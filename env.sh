#!/bin/sh
# Generate a JSON file with environment variables at runtime
# This file is loaded by the browser and sets window._env_

cat <<EOF > /usr/share/nginx/html/env-config.js
window._env_ = {
  "OPENSEARCH_URL": "${VITE_OPENSEARCH_URL-${OPENSEARCH_URL-}}",
  "OPENSEARCH_DASHBOARDS_URL": "${VITE_OPENSEARCH_DASHBOARDS_URL-${OPENSEARCH_DASHBOARDS_URL-}}",
  "KAFKA_UI_URL": "${VITE_KAFKA_UI_URL:-http://localhost:9090}",
  "KEYCLOAK_URL": "${VITE_KEYCLOAK_URL-${KEYCLOAK_URL-}}",
  "KEYCLOAK_REALM": "${VITE_KEYCLOAK_REALM-${KEYCLOAK_REALM-master}}",
  "KEYCLOAK_CLIENT_ID": "${VITE_KEYCLOAK_CLIENT_ID-${KEYCLOAK_CLIENT_ID-security-admin-console}}",
  "KEYCLOAK_REDIRECT_URI": "${VITE_KEYCLOAK_REDIRECT_URI-${KEYCLOAK_REDIRECT_URI-}}",
  "KEYCLOAK_LOGOUT_REDIRECT_URI": "${VITE_KEYCLOAK_LOGOUT_REDIRECT_URI-${KEYCLOAK_LOGOUT_REDIRECT_URI-}}"
};
EOF

OPENSEARCH_PROXY_TARGET="${OPENSEARCH_PROXY_TARGET:-http://opensearch:9200}"
KUBERNETES_PROXY_TARGET="${KUBERNETES_PROXY_TARGET:-http://host.docker.internal:8001}"
DASHBOARDS_PROXY_TARGET="${DASHBOARDS_PROXY_TARGET:-http://dashboards:5601}"
DASHBOARDS_PROXY_PATH="${DASHBOARDS_PROXY_PATH-}"
KUBERNETES_AUTH_DIRECTIVE=""
KUBERNETES_SSL_DIRECTIVES="proxy_ssl_verify off;"
DASHBOARDS_REWRITE_DIRECTIVE=""

if [ -n "${DASHBOARDS_PROXY_PATH}" ]; then
  DASHBOARDS_REWRITE_DIRECTIVE="rewrite ^(.*)$ ${DASHBOARDS_PROXY_PATH}\$1 break;"
fi

if [ -n "${KUBERNETES_PROXY_TOKEN:-}" ]; then
  KUBERNETES_AUTH_DIRECTIVE="proxy_set_header Authorization \"Bearer ${KUBERNETES_PROXY_TOKEN}\";"
fi

if [ -n "${KUBERNETES_PROXY_CLIENT_CERT_DATA:-}" ] && [ -n "${KUBERNETES_PROXY_CLIENT_KEY_DATA:-}" ]; then
  K8S_CERT_FILE="$(mktemp -p /tmp k8s-client-cert.XXXXXX)"
  K8S_KEY_FILE="$(mktemp -p /tmp k8s-client-key.XXXXXX)"
  printf '%s' "${KUBERNETES_PROXY_CLIENT_CERT_DATA}" | base64 -d > "${K8S_CERT_FILE}"
  printf '%s' "${KUBERNETES_PROXY_CLIENT_KEY_DATA}" | base64 -d > "${K8S_KEY_FILE}"
  KUBERNETES_SSL_DIRECTIVES="proxy_ssl_certificate ${K8S_CERT_FILE};
        proxy_ssl_certificate_key ${K8S_KEY_FILE};
        proxy_ssl_verify off;"
fi

if [ -n "${KUBERNETES_PROXY_CA_DATA:-}" ]; then
  K8S_CA_FILE="$(mktemp -p /tmp k8s-ca.XXXXXX)"
  printf '%s' "${KUBERNETES_PROXY_CA_DATA}" | base64 -d > "${K8S_CA_FILE}"
  KUBERNETES_SSL_DIRECTIVES="proxy_ssl_trusted_certificate ${K8S_CA_FILE};
        ${KUBERNETES_SSL_DIRECTIVES}"
fi

cat <<EOF > /etc/nginx/conf.d/default.conf
server {
    listen 80;
    server_name localhost;

    resolver 127.0.0.11 valid=30s;

    location = /index.html {
        root /usr/share/nginx/html;
        add_header Cache-Control "no-store, no-cache, must-revalidate, max-age=0" always;
        expires -1;
    }

    location = /env-config.js {
        root /usr/share/nginx/html;
        add_header Cache-Control "no-store, no-cache, must-revalidate, max-age=0" always;
        expires -1;
    }

    location / {
        root /usr/share/nginx/html;
        index index.html index.htm;
        add_header Cache-Control "no-store, no-cache, must-revalidate, max-age=0" always;
        expires -1;
        try_files \$uri \$uri/ /index.html;
    }

    location /api/opensearch/ {
        set \$backend "${OPENSEARCH_PROXY_TARGET}";
        rewrite ^/api/opensearch/?(.*)$ /\$1 break;
        proxy_pass \$backend;
        proxy_http_version 1.1;
        proxy_set_header Upgrade \$http_upgrade;
        proxy_set_header Connection 'upgrade';
        proxy_set_header Host \$host;
        proxy_cache_bypass \$http_upgrade;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
        proxy_ssl_verify off;
    }

    location /api/kubernetes/ {
        set \$backend "${KUBERNETES_PROXY_TARGET}";
        rewrite ^/api/kubernetes/?(.*)$ /\$1 break;
        proxy_pass \$backend;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
        ${KUBERNETES_AUTH_DIRECTIVE}
        ${KUBERNETES_SSL_DIRECTIVES}
    }

    location /api/v1/ {
        set \$backend "${KUBERNETES_PROXY_TARGET}";
        proxy_pass \$backend;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
        ${KUBERNETES_AUTH_DIRECTIVE}
        ${KUBERNETES_SSL_DIRECTIVES}
    }

    location /app/ {
        set \$backend "${DASHBOARDS_PROXY_TARGET}";
        ${DASHBOARDS_REWRITE_DIRECTIVE}
        proxy_pass \$backend;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
        ${KUBERNETES_AUTH_DIRECTIVE}
        ${KUBERNETES_SSL_DIRECTIVES}
    }

    location = /bootstrap.js {
        set \$backend "${DASHBOARDS_PROXY_TARGET}";
        ${DASHBOARDS_REWRITE_DIRECTIVE}
        proxy_pass \$backend;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
        ${KUBERNETES_AUTH_DIRECTIVE}
        ${KUBERNETES_SSL_DIRECTIVES}
    }

    location /ui/ {
        set \$backend "${DASHBOARDS_PROXY_TARGET}";
        ${DASHBOARDS_REWRITE_DIRECTIVE}
        proxy_pass \$backend;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
        ${KUBERNETES_AUTH_DIRECTIVE}
        ${KUBERNETES_SSL_DIRECTIVES}
    }

    location /translations/ {
        set \$backend "${DASHBOARDS_PROXY_TARGET}";
        ${DASHBOARDS_REWRITE_DIRECTIVE}
        proxy_pass \$backend;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
        ${KUBERNETES_AUTH_DIRECTIVE}
        ${KUBERNETES_SSL_DIRECTIVES}
    }

    location /node_modules/ {
        set \$backend "${DASHBOARDS_PROXY_TARGET}";
        ${DASHBOARDS_REWRITE_DIRECTIVE}
        proxy_pass \$backend;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
        ${KUBERNETES_AUTH_DIRECTIVE}
        ${KUBERNETES_SSL_DIRECTIVES}
    }

    location /internal/ {
        set \$backend "${DASHBOARDS_PROXY_TARGET}";
        ${DASHBOARDS_REWRITE_DIRECTIVE}
        proxy_pass \$backend;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
        ${KUBERNETES_AUTH_DIRECTIVE}
        ${KUBERNETES_SSL_DIRECTIVES}
    }

    location /goto/ {
        set \$backend "${DASHBOARDS_PROXY_TARGET}";
        ${DASHBOARDS_REWRITE_DIRECTIVE}
        proxy_pass \$backend;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
        ${KUBERNETES_AUTH_DIRECTIVE}
        ${KUBERNETES_SSL_DIRECTIVES}
    }

    location /api/ {
        set \$backend "${DASHBOARDS_PROXY_TARGET}";
        ${DASHBOARDS_REWRITE_DIRECTIVE}
        proxy_pass \$backend;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
        ${KUBERNETES_AUTH_DIRECTIVE}
        ${KUBERNETES_SSL_DIRECTIVES}
    }

    location ~ ^/[0-9]+/ {
        set \$backend "${DASHBOARDS_PROXY_TARGET}";
        ${DASHBOARDS_REWRITE_DIRECTIVE}
        proxy_pass \$backend;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
        ${KUBERNETES_AUTH_DIRECTIVE}
        ${KUBERNETES_SSL_DIRECTIVES}
    }

    error_page 500 502 503 504 /50x.html;
    location = /50x.html {
        root /usr/share/nginx/html;
    }
}
EOF

# Now start Nginx
exec "$@"
